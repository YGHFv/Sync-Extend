//! Narrow portability for received, individually signed original-download holds.
//!
//! These existing reference rows contain logical CAS pins, not pathname/native
//! authority. Keep every original cell and pin. No worker/release capability is
//! issued and all native/handoff families keep the conservative owner gate.
use crate::{JournalError, JournalReadView, Result};
use rusqlite::Connection;
use std::collections::BTreeMap;
use sync_extend_core_model::{reference_owner::ReferenceOwnerKind, Change, ContentId, EntryId, SpaceId};

fn require_bounded_operations(database: &Connection, space: &SpaceId, max: usize) -> Result<()> {
    let scan_limit = i64::try_from(max)
        .ok()
        .and_then(|value| value.checked_add(1))
        .ok_or(JournalError::Invariant("portable original download operation limit"))?;
    let mut statement = database.prepare_cached(
        "SELECT 1 FROM main.operations WHERE space_id=?1 LIMIT ?2",
    )?;
    let mut rows = statement.query(rusqlite::params![space.as_str(), scan_limit])?;
    let mut count = 0usize;
    while rows.next()?.is_some() {
        if count == max {
            return Err(JournalError::Invariant("portable original download operation limit"));
        }
        count = count
            .checked_add(1)
            .ok_or(JournalError::Invariant("portable original download operation limit"))?;
    }
    Ok(())
}

pub(super) fn audit(database: &Connection, space: &SpaceId, max: usize) -> Result<()> {
    let view = JournalReadView { connection: database, dav_read_charge_cache: None };
    // Exact intent hashes, spaces, chunk lengths/membership, terminal adapters
    // and CAS admission are checked by the existing production decoder.
    let owners = view.reference_reservations(space, max)?;
    if owners.is_empty() { return Ok(()); }
    if owners.len() > max { return Err(JournalError::Invariant("portable original download owner limit")); }
    let device = view.state("device_id")?.ok_or(JournalError::Invariant("portable original download device absent"))?;
    let device: sync_extend_core_model::DeviceId = device.parse()?;
    // Enforce this subset's explicit max before deserializing operation payloads.
    require_bounded_operations(database, space, max)?;
    let operations = view.operations(space)?.into_iter().map(|operation| (operation.op_id.clone(), operation)).collect::<BTreeMap<_,_>>();
    if operations.len() > max { return Err(JournalError::Invariant("portable original download operation limit")); }
    // This complete typed audit checks each page signature, receiver/channel,
    // every individual signature and the exact immutable provenance row.
    let pages = crate::original_page_inbox::audit(database)?;
    if pages.len() > max { return Err(JournalError::Invariant("portable original download page limit")); }
    let mut expected = BTreeMap::new();
    let mut count = 0usize;
    for envelope in pages {
        if envelope.receiver.space_id != *space || envelope.receiver.device_id != device
            || envelope.source.device_id == device || envelope.source.space_id != *space {
            return Err(JournalError::Invariant("portable original download exact receiver"));
        }
        for signed in envelope.signed_page.page.operations {
            count = count.checked_add(1).filter(|count| *count <= max)
                .ok_or(JournalError::Invariant("portable original download aggregate page limit"))?;
            let operation = signed.operation;
            let Change::Put { entry } = &operation.payload.change else { continue; };
            let Some(file) = &entry.content else { continue; };
            // Unreceived offers and arbitrary logical downloads do not acquire
            // this exemption. Mapping cannot turn an inbox into a received op.
            if operations.get(&operation.op_id) != Some(&operation) { continue; }
            let digest = ContentId::hash(&serde_json::to_vec(&(
                "original-operation-content-owner-v1", space, &device, &operation.op_id,
            ))?);
            let owner: EntryId = digest.as_str()[..32].parse()?;
            let intent = crate::ReferenceReservationIntent {
                owner_id: owner.clone(),
                scope: sync_extend_core_model::reference_owner::ReferenceOwnerScope {
                    format_version: sync_extend_core_model::FORMAT_VERSION,
                    space_id: space.clone(), kind: ReferenceOwnerKind::Download,
                    target_device: None, files: vec![file.clone()],
                },
                created_at_ms: operation.payload.created_at_ms,
            };
            if expected.insert(owner, intent.clone()).is_some_and(|prior| prior != intent) {
                return Err(JournalError::Invariant("portable original download owner collision"));
            }
        }
    }
    for owner in owners {
        if owner.state != "reserved" || owner.snapshot_handoff.is_some()
            || expected.get(&owner.intent.owner_id) != Some(&owner.intent) {
            return Err(JournalError::Invariant("portable original download requires exact signed received Put owner"));
        }
    }
    Ok(())
}
