//! Offline metadata reception only from the existing authenticated original inbox.
use sync_extend_core_model::ContentId;
use sync_extend_reconcile::{LocalSpace, OriginalMetadataReceive};

pub(super) fn receive(
    mut local: LocalSpace,
    request: &ContentId,
) -> sync_extend_reconcile::Result<OriginalMetadataReceive> {
    // The shared receiver audits the immutable signed envelope, exact local
    // receiver identity, current origin approval and every original signature.
    // Pending dependencies cannot produce a falsely complete received receipt.
    // Neither native application nor an applied/backup receipt is requested.
    local.receive_original_page(request)
}
