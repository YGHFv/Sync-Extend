use super::{OperationAndCloseFailure, Result, normal_absolute, remaining, reread};
use clap::Args;
use serde::Serialize;
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
use sync_extend_core_model::{
    ContentId, DeviceId, SpaceId,
    operation_batch::{MAX_OPERATION_BATCH, MAX_OPERATION_BATCH_BYTES},
};
use sync_extend_platform_fs::UnixProtectedArtifactSource;
use sync_extend_transport::ForwardedPageEnvelope;

#[derive(Args)]
pub(super) struct PreparePage {
    #[arg(long)]
    envelope: PathBuf,
    #[arg(long)]
    digest: ContentId,
    #[arg(long)]
    space: SpaceId,
    #[arg(long)]
    origin: DeviceId,
    #[arg(long)]
    forwarder: DeviceId,
    #[arg(long)]
    receiver: DeviceId,
    #[arg(long)]
    after_sequence: u64,
    #[arg(long)]
    maximum_steps: usize,
    #[arg(long, default_value_t = 60_000, value_parser = clap::value_parser!(u64).range(1..=60000))]
    timeout_ms: u64,
}

#[derive(Serialize)]
pub(super) struct PageInspection {
    request_id: ContentId,
    envelope_digest: ContentId,
    after_sequence: u64,
    last_prefix_sequence: u64,
    page_operations: usize,
    prefix_operations: usize,
    remaining_operations: usize,
    applied: bool,
    input_closed_descriptors: usize,
}

impl PreparePage {
    pub(super) fn inspect(&self) -> Result<PageInspection> {
        let deadline = Instant::now() + Duration::from_millis(self.timeout_ms);
        normal_absolute(&self.envelope)?;
        if !(1..=MAX_OPERATION_BATCH).contains(&self.maximum_steps) {
            return Err("forwarded prefix step limit outside the operation batch bound".into());
        }
        let source = UnixProtectedArtifactSource::open_original(
            &self.envelope,
            MAX_OPERATION_BATCH_BYTES,
            true,
        )?;
        let inspected = (|| -> Result<PageInspection> {
            let bytes = source.read_bounded_until(deadline)?;
            if ContentId::hash(&bytes) != self.digest {
                return Err("forwarded envelope digest differs".into());
            }
            let envelope: ForwardedPageEnvelope = serde_json::from_slice(&bytes)?;
            let page = &envelope.signed_page.page;
            if page.operations.is_empty()
                || page.space_id != self.space
                || page.origin_device != self.origin
                || page.forwarding_device != self.forwarder
                || page.receiver_device != self.receiver
                || page.after_sequence != self.after_sequence
            {
                return Err(
                    "forwarded page owner, original cursor or operation count differs".into(),
                );
            }
            envelope.validate()?;
            let prefix = self.maximum_steps.min(page.operations.len());
            let request_id = page.request_id()?;
            reread(&source, &bytes, deadline)?;
            Ok(PageInspection {
                request_id,
                envelope_digest: self.digest.clone(),
                after_sequence: page.after_sequence,
                last_prefix_sequence: page.operations[prefix - 1].operation.payload.origin_seq,
                page_operations: page.operations.len(),
                prefix_operations: prefix,
                remaining_operations: page.operations.len() - prefix,
                applied: false,
                input_closed_descriptors: 0,
            })
        })();
        let closed = source
            .close_retaining()
            .map_err(|failure| failure.close_remaining().retain_and_report());
        match (inspected, closed) {
            (Ok(mut result), Ok(closed)) => {
                remaining(deadline)?;
                result.input_closed_descriptors = closed.actual_closed_descriptors();
                Ok(result)
            }
            (Err(error), Ok(_)) => Err(error),
            (Ok(_), Err(error)) => Err(error.into()),
            (Err(first), Err(close)) => Err(Box::new(OperationAndCloseFailure { first, close })),
        }
    }
}
