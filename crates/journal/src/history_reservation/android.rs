//! Android original-FD adapters to the existing durable reservation/phase SQL.
//! No path NativePublication or second SQL catalog is constructed here.
use super::{OriginalLocalHistoryReservation, Stored, phase_evidence::Phase};
use crate::{JournalError, Result};
use sync_extend_core_model::ContentId;
use sync_extend_platform_fs::{AndroidTargetLineage, AndroidTargetCreator, AndroidTargetCreatorFacts};

pub(crate) fn lineage(actual: &AndroidTargetLineage) -> Result<super::AndroidLineage> {
    Ok(super::AndroidLineage { parent_relative: actual.parent_relative.clone(), component: actual.component.clone(),
        root: actual.root, parent: actual.parent, creator: actual.creator,
        content: actual.content_id.parse()?, bytes: u64::from(actual.length) })
}

pub(crate) fn append(connection: &rusqlite::Connection, issuer: &std::sync::Arc<()>, maximum: usize,
    reservation: &OriginalLocalHistoryReservation, sequence: u32,
    actual: &AndroidTargetLineage, publication: Option<(&AndroidTargetCreator, AndroidTargetCreatorFacts)>) -> Result<()> {
    let stored: Stored = serde_json::from_str(reservation.exact_json())?;
    stored.validate(maximum)?;
    let bound = stored.android_lineage.as_ref().ok_or(JournalError::Invariant("Android durable lineage absent"))?;
    if stored.version != 4 || bound.parent_relative != actual.parent_relative || bound.component != actual.component
        || bound.root != actual.root || bound.parent != actual.parent || bound.creator != actual.creator
        || bound.content.as_str() != actual.content_id || bound.bytes != u64::from(actual.length) || sequence > 3 {
        return Err(JournalError::Invariant("Android actual creator differs from durable generation"));
    }
    if sequence == 3 {
        let (published, facts) = publication.ok_or(JournalError::Invariant("Android publication observation required"))?;
        if !facts.link_call_succeeded || !facts.slot_verified || !facts.parent_synced || !facts.content_verified
            || !facts.file_synced || facts.bytes_written != bound.bytes || published.component() != bound.component
            || published.content_id() != bound.content.as_str() || u64::from(published.length()) != bound.bytes
            || published.identity() != bound.creator || published.parent_identity() != bound.parent {
            return Err(JournalError::Invariant("Android final phase requires actual synced no-replace original"));
        }
    } else if publication.is_some() {
        return Err(JournalError::Invariant("prepublication phase claims target publication"));
    }
    let stages = ["android_fd_intent_committed", "android_fd_link_requested",
        "android_fd_creator_observed", "android_fd_target_published_and_synced"];
    let digest = ContentId::hash(reservation.exact_json().as_bytes());
    super::append::append(connection, issuer, maximum, reservation, Phase {
        version: 1, attempt: reservation.attempt().clone(), sequence, predecessor: None,
        stage: stages[sequence as usize].into(), original_reservation_digest: digest.clone(), intent_digest: digest,
        original_file_key: (sequence >= 2).then_some(bound.creator),
        original_parent_key: (sequence >= 2).then_some(bound.parent),
        payload_digest: if sequence == 3 { Some(bound.content.clone()) }
            else if sequence == 2 { Some(ContentId::hash(b"")) } else { None },
        payload_bytes: if sequence == 3 { bound.bytes } else { 0 },
        // The original source had no pathname (O_TMPFILE), and after link it
        // has exactly the one final slot. No vacated source path is invented.
        original_create_slot_absent: sequence == 3,
    }, maximum)?;
    Ok(())
}
