//! Immutable evidence only. Reopening rechecks every signature and the live Journal.
use crate::{OriginalExchangeReceipt, ReconcileError, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use sync_extend_core_model::{ContentId, EntryId};
use sync_extend_transport::{SignedOriginalOperationPage, SupportedOriginalSessionPlan};

const MAX_PROOF_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ALL_PROOF_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SupportedOriginalPageProof {
    pub page: SignedOriginalOperationPage,
    pub outcome: OriginalExchangeReceipt,
}

impl SupportedOriginalPageProof {
    pub(crate) fn validate(
        &self,
        plan: &SupportedOriginalSessionPlan,
        origin: usize,
    ) -> Result<u64> {
        let page = &self.page.page;
        plan.validate_page(page)?;
        self.page.verify(
            &plan.origins[origin].peer,
            &plan.origins[1 - origin].peer,
            &page.channel_binding,
            page.after_sequence,
        )?;
        if page.operations.is_empty()
            || self.outcome.protocol_version != sync_extend_core_model::PROTOCOL_VERSION
            || self.outcome.request_id != page.request_id()?
            || self.outcome.target_refusal.is_some()
        {
            return Err(ReconcileError::Invariant(
                "supported session proof incomplete/refused",
            ));
        }
        let received = self
            .outcome
            .received
            .as_ref()
            .ok_or(ReconcileError::Invariant(
                "supported session missing Received",
            ))?;
        received.verify(&plan.origins[1 - origin].peer, page)?;
        let applied = self
            .outcome
            .applied
            .as_ref()
            .ok_or(ReconcileError::Invariant(
                "supported session missing Applied",
            ))?;
        applied.verify(&plan.origins[1 - origin].peer, page)?;
        for vector in [
            &received.receipt.received_vector,
            &applied.receipt.applied_vector,
        ] {
            if vector.0.iter().any(|(device, seq)| {
                !plan
                    .origins
                    .iter()
                    .any(|o| &o.peer.device_id == device && *seq <= o.advertised_tip)
            }) {
                return Err(ReconcileError::Invariant(
                    "supported session proof vector outside advertised scope",
                ));
            }
        }
        Ok(page
            .operations
            .last()
            .ok_or(ReconcileError::Invariant("supported session empty proof"))?
            .operation
            .payload
            .origin_seq)
    }
}

pub(crate) struct SupportedOriginalSessionStore {
    directory: PathBuf,
    pub(crate) plan: SupportedOriginalSessionPlan,
    pub(crate) proofs: [Vec<SupportedOriginalPageProof>; 2],
    pub(crate) coverage: [u64; 2],
    bytes: u64,
}

pub(crate) fn read_bounded<T: DeserializeOwned>(path: &Path, max: u64) -> Result<T> {
    crate::check_ancestors(path)?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || sync_extend_cas::is_reparse(&meta)
        || meta.len() > max
    {
        return Err(ReconcileError::Invariant(
            "supported session unsafe/oversize evidence",
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(max + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(ReconcileError::ResourceLimit(
            "supported session evidence bytes",
        ));
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn publish<T: Serialize>(directory: &Path, name: &str, value: &T, max: u64) -> Result<u64> {
    crate::check_ancestors(directory)?;
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() as u64 > max {
        return Err(ReconcileError::ResourceLimit(
            "supported session evidence write bytes",
        ));
    }
    let target = directory.join(name);
    let temporary = directory.join(format!(".session-{}.tmp", EntryId::random()?));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    // Publication refuses replacement. A partial private temp is never a cursor.
    fs::hard_link(&temporary, &target)?;
    sync_extend_cas::sync_directory(directory)?;
    fs::remove_file(&temporary)?;
    sync_extend_cas::sync_directory(directory)?;
    Ok(bytes.len() as u64)
}

impl SupportedOriginalSessionStore {
    pub(crate) fn open(data: &Path, plan: &SupportedOriginalSessionPlan) -> Result<Self> {
        let base = data.join("supported-original-sessions");
        crate::check_ancestors(&base)?;
        crate::create_private_directory(&base)?;
        let directory = base.join(plan.id()?.as_str());
        crate::check_ancestors(&directory)?;
        crate::create_private_directory(&directory)?;
        let path = directory.join("plan.json");
        if path.try_exists()? {
            if read_bounded::<SupportedOriginalSessionPlan>(&path, 64 * 1024)? != *plan {
                return Err(ReconcileError::Invariant(
                    "supported session persisted plan differs",
                ));
            }
        } else {
            publish(&directory, "plan.json", plan, 64 * 1024)?;
        }
        let mut entries = Vec::new();
        // Bound discovery before collecting. Unknown/temp files cannot advance a cursor.
        let limit = plan
            .origins
            .iter()
            .map(|o| o.advertised_tip as usize)
            .sum::<usize>()
            + 1024;
        for entry in fs::read_dir(&directory)? {
            if entries.len() >= limit {
                return Err(ReconcileError::ResourceLimit(
                    "supported session evidence entry bound",
                ));
            }
            entries.push(entry?.path());
        }
        entries.sort();
        let mut result = Self {
            directory,
            plan: plan.clone(),
            proofs: [Vec::new(), Vec::new()],
            coverage: [0, 0],
            bytes: 0,
        };
        for path in entries {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(ReconcileError::Invariant("supported session evidence name"))?;
            if !name.starts_with("page-") {
                continue;
            }
            let proof: SupportedOriginalPageProof = read_bounded(&path, MAX_PROOF_BYTES)?;
            let origin = plan
                .origins
                .iter()
                .position(|o| o.peer.device_id == proof.page.page.origin_device)
                .ok_or(ReconcileError::Invariant(
                    "supported session evidence origin",
                ))?;
            let last = proof.validate(plan, origin)?;
            if name != Self::name(origin, proof.page.page.after_sequence, last)
                || proof.page.page.after_sequence != result.coverage[origin]
            {
                return Err(ReconcileError::Invariant(
                    "supported session persisted proof gap/overlap/name",
                ));
            }
            result.bytes = result
                .bytes
                .checked_add(fs::metadata(&path)?.len())
                .filter(|b| *b <= MAX_ALL_PROOF_BYTES)
                .ok_or(ReconcileError::ResourceLimit(
                    "supported session complete proof bytes",
                ))?;
            result.coverage[origin] = last;
            result.proofs[origin].push(proof);
        }
        result.validate_content_totals()?;
        Ok(result)
    }

    fn name(origin: usize, after: u64, last: u64) -> String {
        format!("page-{origin}-{after:020}-{last:020}.json")
    }

    fn validate_content_totals(&self) -> Result<()> {
        for proofs in &self.proofs {
            let mut bytes = 0u64;
            for proof in proofs {
                for signed in &proof.page.page.operations {
                    bytes = bytes
                        .checked_add(self.plan.validate_operation(&signed.operation)?)
                        .filter(|b| *b <= self.plan.budget.max_origin_content_bytes)
                        .ok_or(ReconcileError::ResourceLimit(
                            "supported session cumulative origin content",
                        ))?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn reserve_turn(&self, directions: usize) -> Result<()> {
        if self.bytes + MAX_PROOF_BYTES * directions as u64 > MAX_ALL_PROOF_BYTES {
            return Err(ReconcileError::ResourceLimit(
                "supported session conservative proof reserve",
            ));
        }
        Ok(())
    }

    pub(crate) fn record(
        &mut self,
        origin: usize,
        proof: SupportedOriginalPageProof,
    ) -> Result<()> {
        let last = proof.validate(&self.plan, origin)?;
        let after = proof.page.page.after_sequence;
        if last <= self.coverage[origin] {
            // Exact deterministic page boundaries can repeat after an outcome/ack loss.
            // Recheck every operation against the retained prefix, not its old channel.
            let old = self.proofs[origin]
                .iter()
                .find(|p| p.page.page.after_sequence == after)
                .ok_or(ReconcileError::Invariant(
                    "supported session repeated page outside prefix",
                ))?;
            if old.page.page.operations != proof.page.page.operations
                || old.page.page.tip_sequence != proof.page.page.tip_sequence
            {
                return Err(ReconcileError::Invariant(
                    "supported session repeated originals differ",
                ));
            }
            return Ok(());
        }
        if after != self.coverage[origin] {
            return Err(ReconcileError::Invariant(
                "supported session new proof skips prefix",
            ));
        }
        self.proofs[origin].push(proof.clone());
        self.validate_content_totals()?;
        let size = publish(
            &self.directory,
            &Self::name(origin, after, last),
            &proof,
            MAX_PROOF_BYTES,
        )?;
        self.bytes += size;
        self.coverage[origin] = last;
        Ok(())
    }

    pub(crate) fn record_terminal<T: Serialize>(&self, value: &T) -> Result<ContentId> {
        let name = format!("attempt-{}.json", EntryId::random()?);
        publish(&self.directory, &name, value, 128 * 1024)?;
        Ok(ContentId::hash(&serde_json::to_vec(value)?))
    }
}
