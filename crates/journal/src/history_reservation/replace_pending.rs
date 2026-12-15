//! Real shared v2 writer adapter. No alternate catalog, native effect or token
//! reconstruction. Its capture survives a writer error and every later audit.
use super::{OriginalLocalHistoryReservation, KEY};
use crate::{JournalError, JournalReadView, Result};
use rusqlite::{Connection, OptionalExtension};
use std::sync::Arc;
use sync_extend_core_model::{ContentId, EntryKind, Manifest, Operation, PortablePath,
    persisted_rename::RenameObservationMap};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum SqlOutcome { #[default] NotCalled, CalledNotConfirmed, Confirmed }

#[derive(Default)]
pub(crate) struct Attempt {
    pub(crate) outcome: SqlOutcome,
    pub(crate) reservation: Option<OriginalLocalHistoryReservation>,
    pub(crate) captured_intent: Option<String>,
    pub(crate) paired_readback: bool,
    pub(crate) phases_committed:u32,
    pub(crate) phase_outcomes:[SqlOutcome;4],
    pub(crate) history_outcome:SqlOutcome,
    pub(crate) history:Option<crate::LocalHistoryCommitReceipt>,
    pub(crate) chain:Option<crate::OriginalNativePhaseChain>,
    pub(crate) history_readback:bool,
    pub(crate) original_binding:Option<OriginalBinding>,
}

/// Descriptive inputs obtained by the Android caller from its SAME retained
/// graph. This crate-private value never mints a native or SQL capability.
#[derive(Clone)]
pub(crate) struct OriginalBinding {
    pub(crate) root: (u64, u64),
    pub(crate) namespace: (u64, u64),
    pub(crate) old_path: String,
    pub(crate) old_identity: (u64, u64),
    pub(crate) old_content: String,
    pub(crate) old_length: u64,
    pub(crate) new_content: String,
    pub(crate) new_length: u32,
}

/// Copied only from live same-graph native/VFS observations just before append.
/// The pure persisted validator cannot prove these physical relationships.
pub(crate) struct PhaseObservation {
    pub(crate) root:(u64,u64),pub(crate) namespace:(u64,u64),
    pub(crate) old_identity:(u64,u64),pub(crate) new_identity:(u64,u64),
    pub(crate) target_parent:(u64,u64),pub(crate) digest:String,
    pub(crate) bytes:u64,pub(crate) scratch_absent:bool,
}

fn view(connection: &Connection) -> JournalReadView<'_> {
    JournalReadView { connection, dav_read_charge_cache: None }
}

impl Attempt {
    pub(crate) fn intent(&self) -> Option<&str> {
        self.reservation.as_ref().map(|r| r.exact_json()).or(self.captured_intent.as_deref())
    }

    /// Called inside the one original primary/CAS SQL loan. Successful return
    /// from reserve_on_original means its actual transaction COMMIT returned
    /// Ok. Capture the live token BEFORE any readback or outer loan check.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reserve(&mut self, primary: &Connection, cas: &Connection,
        issuer: &Arc<()>, maximum: usize, baseline: &Manifest, planned: &Manifest,
        operations: &[Operation], timestamp: u64, observations: &RenameObservationMap,
        path: &PortablePath, actual: &OriginalBinding) -> Result<()> {
        if self.outcome != SqlOutcome::NotCalled || self.reservation.is_some()
            || self.captured_intent.is_some() {
            return Err(JournalError::Invariant("Android REPLACE reservation already called"));
        }
        admit(primary, cas, maximum, baseline, planned, observations, path, actual)?;
        self.original_binding=Some(actual.clone());
        self.outcome = SqlOutcome::CalledNotConfirmed;
        let reservation = super::reserve_on_original(primary, issuer, maximum,
            baseline, planned, operations, timestamp, observations, path, maximum,
            2, None, Some(&mut self.captured_intent))?;
        self.reservation = Some(reservation);
        self.outcome = SqlOutcome::Confirmed;
        self.readback(primary, cas)?;
        Ok(())
    }

    pub(crate) fn readback(&mut self, primary: &Connection, cas: &Connection) -> Result<()> {
        if self.outcome != SqlOutcome::Confirmed {
            return Err(JournalError::Invariant("Android REPLACE no confirmed original COMMIT"));
        }
        let reservation = self.reservation.as_ref()
            .ok_or(JournalError::Invariant("Android REPLACE live reservation absent"))?;
        for connection in [primary, cas] {
            if !connection.is_autocommit() {
                return Err(JournalError::Invariant("Android REPLACE original transaction not ended"));
            }
            let exact: Option<String> = connection.query_row(
                "SELECT value FROM local_state WHERE key=?1", [KEY], |row| row.get(0)).optional()?;
            if exact.as_deref() != Some(reservation.exact_json()) {
                return Err(JournalError::Invariant("Android REPLACE paired committed intent differs"));
            }
            super::liability::verify_pending_connection(connection, reservation.exact_json())?;
            // The actual pending query validates both pending and retained rows
            // and includes the v2 old/new pin set supplied by next03.
            let _ = super::original_reserved_content(connection)?;
            let issued=reservation.original_issued_phases.lock()
                .map_err(|_|JournalError::Invariant("REPLACE live phase lock poisoned"))?;
            if issued.len()!=self.phases_committed as usize {
                return Err(JournalError::Invariant("REPLACE captured committed phase count differs from live issuer"));
            }
            super::phase_chain::verify_live_prefix(connection,reservation,&issued)?;
        }
        self.paired_readback = true;
        Ok(())
    }

    pub(crate) fn append_phase(&mut self,primary:&Connection,cas:&Connection,
        issuer:&Arc<()>,maximum:usize,sequence:u32,actual:Option<&PhaseObservation>)->Result<()> {
        if sequence>3 || self.phases_committed!=sequence || self.history_outcome!=SqlOutcome::NotCalled
            || self.phase_outcomes[sequence as usize]!=SqlOutcome::NotCalled {
            return Err(JournalError::Invariant("REPLACE original phase ordering"));
        }
        self.readback(primary,cas)?;
        let reservation=self.reservation.as_ref().ok_or(JournalError::Invariant("REPLACE live reservation absent"))?;
        let stored:super::Stored=serde_json::from_str(reservation.exact_json())?;
        stored.validate(maximum)?;
        if stored.version!=2 {return Err(JournalError::Invariant("REPLACE phase requires durable v2"));}
        let original=self.original_binding.as_ref().ok_or(JournalError::Invariant("REPLACE original binding absent"))?;
        if sequence>=2 {
            let live=actual.ok_or(JournalError::Invariant("REPLACE actual staged native facts absent"))?;
            if live.root!=original.root || live.namespace!=original.namespace || live.old_identity!=original.old_identity
                || live.new_identity==original.old_identity || live.new_identity.0!=original.root.0
                || live.target_parent.0!=original.root.0 || live.new_identity.1==0 || live.target_parent.1==0
                || live.digest!=original.new_content || live.bytes!=u64::from(original.new_length)
                || live.scratch_absent!=(sequence==3) {
                return Err(JournalError::Invariant("REPLACE actual graph/new/held-parent/payload differs"));
            }
        } else if actual.is_some() {return Err(JournalError::Invariant("REPLACE prewrite phase claims new inode"));}
        let digest=ContentId::hash(reservation.exact_json().as_bytes());
        let stages=["android_replace_intent_committed","android_replace_switch_requested",
            "android_replace_payload_staged","android_replace_published_scratch_absent"];
        self.phase_outcomes[sequence as usize]=SqlOutcome::CalledNotConfirmed;
        super::append::append(primary,issuer,maximum,reservation,super::phase_evidence::Phase {
            version:2,attempt:reservation.attempt().clone(),sequence,predecessor:None,
            stage:stages[sequence as usize].into(),original_reservation_digest:digest.clone(),intent_digest:digest,
            original_file_key:actual.map(|a|a.new_identity),original_parent_key:actual.map(|a|a.target_parent),
            payload_digest:actual.map(|a|a.digest.parse()).transpose()?,
            payload_bytes:actual.map_or(0,|a|a.bytes),original_create_slot_absent:actual.is_some_and(|a|a.scratch_absent),
        },maximum)?;
        self.phase_outcomes[sequence as usize]=SqlOutcome::Confirmed;
        self.phases_committed=sequence+1;
        // Save actual inner COMMIT count before the separate reader can fail.
        self.readback(primary,cas)
    }

    pub(crate) fn commit_history(&mut self,primary:&Connection,cas:&Connection,issuer:&Arc<()>,
        maximum:usize,actual:&PhaseObservation)->Result<()> {
        if self.phases_committed!=4 || self.history_outcome!=SqlOutcome::NotCalled || !actual.scratch_absent {
            return Err(JournalError::Invariant("REPLACE history needs exact four completed phases"));
        }
        self.readback(primary,cas)?;
        let reservation=self.reservation.as_ref().ok_or(JournalError::Invariant("REPLACE live reservation absent"))?;
        let stored:super::Stored=serde_json::from_str(reservation.exact_json())?;
        let original=self.original_binding.as_ref().ok_or(JournalError::Invariant("REPLACE original binding absent"))?;
        if actual.root!=original.root || actual.namespace!=original.namespace || actual.old_identity!=original.old_identity
            || actual.new_identity==actual.old_identity || actual.new_identity.0!=original.root.0
            || actual.target_parent.0!=original.root.0 || actual.digest!=original.new_content
            || actual.bytes!=u64::from(original.new_length) {
            return Err(JournalError::Invariant("REPLACE final live graph differs"));
        }
        let mut observations=stored.observations.clone();
        let selected=observations.entries.iter_mut().find(|record|record.observed.path==stored.future_path)
            .ok_or(JournalError::Invariant("REPLACE future observation absent"))?;
        if !selected.observed.single_link {return Err(JournalError::Invariant("REPLACE final observation links1 required"));}
        selected.observed.physical_identity=ContentId::hash(format!("inode:{}:{}",actual.new_identity.0,actual.new_identity.1).as_bytes());
        self.history_outcome=SqlOutcome::CalledNotConfirmed;
        let (history,chain)=super::commit_on_original(primary,issuer,maximum,Some(&stored.baseline.root()?),
            &stored.planned,&stored.operations,stored.timestamp,Some((&observations,maximum)),Some(reservation))?;
        // Actual COMMIT returned: retain both full objects before any readback,
        // capacity check, outer callback verification or original close.
        self.history=Some(history);self.chain=chain;self.history_outcome=SqlOutcome::Confirmed;
        self.read_committed(primary,cas,maximum,&stored,&observations)
    }

    fn read_committed(&mut self,primary:&Connection,cas:&Connection,maximum:usize,
        stored:&super::Stored,observations:&RenameObservationMap)->Result<()> {
        if self.history_outcome!=SqlOutcome::Confirmed || self.history.is_none() || self.chain.is_none() {
            return Err(JournalError::Invariant("REPLACE committed receipt/chain absent"));
        }
        let receipt=self.history.as_ref().expect("captured full COMMIT receipt");
        let reservation=self.reservation.as_ref().ok_or(JournalError::Invariant("REPLACE live issued reservation absent"))?;
        let chain=self.chain.as_ref().expect("captured complete phase chain");
        let snapshot=stored.planned.root()?;
        let baseline=stored.baseline.root()?;
        let snapshot_json=serde_json::to_string(&stored.planned)?;
        let operation_json=stored.operations.iter().map(serde_json::to_string).collect::<std::result::Result<Vec<_>,_>>()?;
        let observation_bytes=crate::rename_observation::serialize_observation(observations)?;
        let observation_json=std::str::from_utf8(&observation_bytes)
            .map_err(|_|JournalError::Invariant("REPLACE observation canonical UTF8"))?;
        let evidence=ContentId::hash(&serde_json::to_vec(&(1u32,Some(&baseline),&snapshot_json,
            &operation_json,Some(observation_json),stored.timestamp))?);
        if receipt.snapshot()!=&snapshot || receipt.baseline()!=Some(&baseline)
            || receipt.snapshot_json()!=snapshot_json || receipt.operation_json()!=operation_json
            || receipt.observation_json()!=Some(observation_json) || receipt.evidence_digest()!=&evidence
            || chain.original_attempt()!=reservation.attempt() || chain.exact_phase_json().len()!=4 {
            return Err(JournalError::Invariant("REPLACE full original receipt/chain differs from reserved actual plan"));
        }
        for connection in [primary,cas] {
            super::transaction::read(connection, |connection| {
                if view(connection).audited_state(KEY)?.is_some()
                    || view(connection).current(&stored.planned.space_id)?.as_ref()!=Some(&stored.planned)
                    || crate::rename_observation::audit_observation(connection,&stored.planned.space_id,maximum)?.as_ref()!=Some(observations) {
                    return Err(JournalError::Invariant("REPLACE committed original current/observation/KEY readback differs"));
                }
                if view(connection).snapshot(&stored.planned.space_id,&snapshot)?!=stored.planned
                    || view(connection).snapshot(&stored.baseline.space_id,&baseline)?!=stored.baseline {
                    return Err(JournalError::Invariant("REPLACE original new/old snapshots differ"));
                }
                let (actual_snapshot,created,state):(String,i64,String)=connection.query_row(
                    "SELECT manifest,created_at_ms,state FROM snapshots WHERE space_id=?1 AND snapshot_id=?2",
                    rusqlite::params![stored.planned.space_id.as_str(),snapshot.as_str()],
                    |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
                if actual_snapshot!=receipt.snapshot_json() || created<0 || state!="materialized" {
                    return Err(JournalError::Invariant("REPLACE original receipt snapshot row differs"));
                }
                for (operation,exact) in stored.operations.iter().zip(receipt.operation_json()) {
                    let (space,device,sequence,json,state):(String,String,i64,String,String)=connection.query_row(
                        "SELECT space_id,origin_device_id,origin_seq,payload,state FROM operations WHERE op_id=?1",
                        [operation.op_id.as_str()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)))?;
                    let cursor:i64=connection.query_row(
                        "SELECT contiguous_seq FROM receive_cursors WHERE space_id=?1 AND device_id=?2",
                        rusqlite::params![operation.payload.space_id.as_str(),operation.payload.origin_device_id.as_str()],|row|row.get(0))?;
                    if space!=operation.payload.space_id.as_str() || device!=operation.payload.origin_device_id.as_str()
                        || sequence!=crate::sql_integer(operation.payload.origin_seq)? || json!=*exact
                        || state!="materialized" || cursor!=sequence {
                        return Err(JournalError::Invariant("REPLACE original receipt operation/cursor differs"));
                    }
                }
                let (observation_snapshot,json,digest):(String,String,String)=connection.query_row(
                    "SELECT snapshot_id,observation,observation_hash FROM rename_observations WHERE space_id=?1",
                    [stored.planned.space_id.as_str()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
                if observation_snapshot!=snapshot.as_str() || json!=observation_json || digest!=ContentId::hash(json.as_bytes()).as_str() {
                    return Err(JournalError::Invariant("REPLACE original receipt observation row differs"));
                }
                for manifest in [&stored.baseline,&stored.planned] {
                    let expected:std::collections::BTreeSet<_>=manifest.entries.values().filter_map(|entry|entry.content.as_ref())
                        .flat_map(|content|content.chunks.iter().map(|chunk|chunk.content_id.to_string())).collect();
                    let mut query=connection.prepare("SELECT content_id FROM snapshot_objects WHERE snapshot_id=?1 ORDER BY content_id LIMIT ?2")?;
                    let actual=query.query_map(rusqlite::params![manifest.root()?.as_str(),
                        i64::try_from(sync_extend_core_model::limits::MAX_CHUNKS+1).map_err(|_|JournalError::Invariant("REPLACE ref bound"))?],
                        |row|row.get::<_,String>(0))?.collect::<std::result::Result<std::collections::BTreeSet<_>,_>>()?;
                    if actual!=expected {return Err(JournalError::Invariant("REPLACE original old/new history snapshot refs differ"));}
                }
                super::phase_evidence::validate_connection(connection)?;
                let issued=reservation.original_issued_phases.lock().map_err(|_|JournalError::Invariant("REPLACE live phase lock poisoned"))?;
                super::phase_chain::verify_live_prefix(connection,reservation,&issued)?;
                if issued.as_slice()!=chain.exact_phase_json() {return Err(JournalError::Invariant("REPLACE captured chain differs from live issued prefix"));}
                drop(issued);
                super::liability::verify_pending_connection(connection,reservation.exact_json())?;
                let required=super::liability::reservation_content(stored)?;
                if !required.is_subset(&super::liability::protected_content(connection)?)
                    || !required.is_subset(&super::original_reserved_content(connection)?) {
                    return Err(JournalError::Invariant("REPLACE old/new CAS retained liabilities absent"));
                }
                let inventory=view(connection).audit_local_commit_capacity(&stored.planned.space_id,
                    crate::storage_policy::capacity_limits(maximum)?)?;
                if !inventory.report.within_accounted_limits() || !inventory.report.coverage_gaps().is_empty() {
                    return Err(JournalError::Invariant("REPLACE committed original capacity differs"));
                }
                Ok(())
            })?;
        }
        self.history_readback=true;Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn admit(primary: &Connection, cas: &Connection, maximum: usize,
    baseline: &Manifest, planned: &Manifest, observations: &RenameObservationMap,
    path: &PortablePath, actual: &OriginalBinding) -> Result<()> {
    crate::storage_policy::validate(maximum)?;
    baseline.validate()?;
    planned.validate()?;
    observations.validate(planned, maximum)?;
    if actual.root.0 == 0 || actual.root.1 == 0 || actual.namespace.0 == 0
        || actual.namespace.1 == 0 || actual.old_identity.0 == 0 || actual.old_identity.1 == 0
        || actual.old_path != path.as_str() || actual.new_length == 0
        || actual.new_length > 4 * 1024 * 1024 {
        return Err(JournalError::Invariant("Android REPLACE bounded actual graph binding"));
    }
    let root = ContentId::hash(format!("inode:{}:{}", actual.root.0, actual.root.1).as_bytes());
    let epoch = ContentId::hash(format!("android-original-request-namespace:{}:{}",
        actual.namespace.0, actual.namespace.1).as_bytes());
    let physical = ContentId::hash(format!("inode:{}:{}", actual.old_identity.0, actual.old_identity.1).as_bytes());
    if observations.scope.local_root_identity != root || observations.scope.platform_epoch != epoch {
        return Err(JournalError::Invariant("Android REPLACE actual root or namespace scope differs"));
    }
    let old = baseline.entries.values().find(|entry| entry.path == *path)
        .ok_or(JournalError::Invariant("Android REPLACE selected baseline absent"))?;
    let new = planned.entries.get(&old.entry_id)
        .ok_or(JournalError::Invariant("Android REPLACE planned selected entry absent"))?;
    let old_content = old.content.as_ref()
        .ok_or(JournalError::Invariant("Android REPLACE old file content absent"))?;
    let new_content = new.content.as_ref()
        .ok_or(JournalError::Invariant("Android REPLACE new file content absent"))?;
    if old.kind != EntryKind::File || new.kind != EntryKind::File || new.path != *path
        || old_content.content_id.as_str() != actual.old_content || old_content.length != actual.old_length
        || new_content.content_id.as_str() != actual.new_content || new_content.length != u64::from(actual.new_length)
        || new_content.chunks.len() != 1 || new_content.chunks[0].content_id != new_content.content_id
        || new_content.chunks[0].length != actual.new_length || old_content.content_id == new_content.content_id {
        return Err(JournalError::Invariant("Android REPLACE actual old/new CAS differs from complete plan"));
    }
    for connection in [primary, cas] {
        if !connection.is_autocommit() {
            return Err(JournalError::Invariant("Android REPLACE admission original transaction active"));
        }
        super::transaction::read(connection, |connection| {
            let original = view(connection);
            let inventory = original.audit_local_commit_capacity(&baseline.space_id,
                crate::storage_policy::capacity_limits(maximum)?)?;
            crate::storage_policy::receive::tree_gate(&inventory)?;
            crate::storage_policy::receive::completion_gate(&inventory)?;
            if !inventory.report.coverage_gaps().is_empty() || !inventory.report.within_accounted_limits()
                || inventory.rows.iter().any(|row| row.table().starts_with("remote_"))
                || original.audited_state(KEY)?.is_some()
                || original.audited_state("space_id")?.as_deref() != Some(baseline.space_id.as_str())
                || original.audited_state("worktree")?.as_deref() != Some("/data/adb/sync-extend-native/worktree")
                || original.current(&baseline.space_id)?.as_ref() != Some(baseline) {
                return Err(JournalError::Invariant("Android REPLACE original current identity or recovery gate"));
            }
            let prior = crate::rename_observation::audit_observation(connection, &baseline.space_id, maximum)?
                .ok_or(JournalError::Invariant("Android REPLACE actual prior observation absent"))?;
            let selected = prior.entries.iter().find(|record| record.entry_id == old.entry_id)
                .ok_or(JournalError::Invariant("Android REPLACE selected prior observation absent"))?;
            if prior.scope.local_root_identity != root || prior.scope.platform_epoch != epoch
                || selected.observed.path != old.path || selected.observed.kind != old.kind
                || selected.observed.content != old.content || selected.observed.physical_identity != physical
                || !selected.observed.single_link
                || prior.entries.iter().filter(|record| record.entry_id != old.entry_id).any(|record|
                    observations.entries.iter().find(|next| next.entry_id == record.entry_id) != Some(record)) {
                return Err(JournalError::Invariant("Android REPLACE persisted prior does not bind selected original"));
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Data only, never an OriginalLocalHistoryReservation, FD or restart issuer.
/// Keep the private rows for exact paired comparison; only the typed projection
/// is returned across the Android boundary, never persisted intent JSON.
pub(crate) struct ReentrySnapshot {
    rows: Vec<crate::JournalStoredRow>,
    diagnostic: Option<crate::OriginalLocalHistoryAttemptDiagnostic>,
    phase_count: u32,
    phase_version: Option<u32>,
}
pub(crate) type ReentryProjection = (Option<crate::OriginalLocalHistoryAttemptDiagnostic>, u32, Option<u32>);

fn reentry_preflight(connection: &Connection, maximum: usize, attempt: &sync_extend_core_model::EntryId) -> Result<()> {
    crate::storage_policy::validate(maximum)?;
    // The production inventory has a whole-catalog SQL byte/count preflight.
    // Add stricter limits BEFORE its family auditors deserialize local_state.
    let (count, largest_key, largest_value, total): (i64,i64,i64,i64) = connection.query_row(
        "SELECT count(*),coalesce(max(length(CAST(key AS BLOB))),0),
         coalesce(max(length(CAST(value AS BLOB))),0),
         coalesce(sum(length(CAST(key AS BLOB))+length(CAST(value AS BLOB))),0)
         FROM main.local_state", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    if count < 0 || count as usize > maximum || largest_key > 4096 || largest_value > crate::MAX_OPERATION_BYTES as i64
        || total < 0 || total as u64 > (maximum as u64).saturating_mul(1024) {
        return Err(JournalError::Invariant("Android pending inspection local-state allocation bound"));
    }
    let invalid: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.local_state WHERE typeof(key)!='text' OR typeof(value)!='text'
         OR ((substr(key,1,29)='original.native-create.phase.' OR substr(key,1,30)='original.native-create.cursor.')
             AND (length(CAST(value AS BLOB))=0 OR length(CAST(value AS BLOB))>4096)))",
        [], |r|r.get(0))?;
    // Use instr as well: no hand-counted prefix length can admit an oversize row.
    let oversized: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.local_state WHERE
         (instr(key,'original.native-create.phase.')=1 OR instr(key,'original.native-create.cursor.')=1)
         AND (length(CAST(value AS BLOB))=0 OR length(CAST(value AS BLOB))>4096))",[],|r|r.get(0))?;
    if invalid || oversized {return Err(JournalError::Invariant("Android pending inspection bounded text/phase required"));}
    // Count the exact requested attempt before ANY family validator can
    // materialize phase records. A foreign prefix suffix is not an alias.
    let prefix=format!("{}{}.",super::phase_evidence::PREFIX,attempt);
    let cursor=format!("{}{}",super::phase_chain::PREFIX,attempt);
    let (phases,cursors):(i64,i64)=connection.query_row(
        "SELECT coalesce(sum(CASE WHEN instr(key,?1)=1 THEN 1 ELSE 0 END),0),
         coalesce(sum(CASE WHEN key=?2 THEN 1 ELSE 0 END),0) FROM main.local_state",
        rusqlite::params![prefix,cursor],|r|Ok((r.get(0)?,r.get(1)?)))?;
    if !(0..=4).contains(&phases) || !(0..=1).contains(&cursors) {
        return Err(JournalError::Invariant("Android pending inspection phase/cursor allocation bound"));
    }
    Ok(())
}

pub(crate) fn reentry_scope_mismatch(error:&JournalError)->bool {
    match error {
        JournalError::Invariant("Android pending inspection explicit scope mismatch")=>true,
        JournalError::Terminal{first,..}=>reentry_scope_mismatch(first),
        _=>false,
    }
}

pub(crate) fn inspect_reentry_snapshot(connection: &Connection, space: &sync_extend_core_model::SpaceId,
    attempt: &sync_extend_core_model::EntryId, digest: &ContentId, path: &PortablePath,
    maximum: usize) -> Result<ReentrySnapshot> {
    if connection.is_autocommit() {return Err(JournalError::Invariant("Android pending inspection needs actual read snapshot"));}
    reentry_preflight(connection,maximum,attempt)?;
    crate::backup_image::validate_current_catalog(connection)?;
    let version:u32=connection.pragma_query_value(Some("main"),"user_version",|r|r.get(0))?;
    if version!=crate::SCHEMA_VERSION {return Err(JournalError::Invariant("Android pending inspection schema version differs"));}
    let exact:Option<String>=connection.query_row("SELECT value FROM main.local_state WHERE key=?1",[KEY],|r|r.get(0)).optional()?;
    let mut expected_stored=None;
    if let Some(json)=exact.as_ref() {
        let stored:super::Stored=serde_json::from_str(json)?;stored.validate(maximum)?;
        if stored.version!=2 || &stored.attempt!=attempt || &ContentId::hash(json.as_bytes())!=digest
            || &stored.baseline.space_id!=space || &stored.future_path!=path {
            return Err(JournalError::Invariant("Android pending inspection explicit scope mismatch"));
        }
        expected_stored=Some(stored);
    }
    // Both original validators are mandatory. The diagnostics auditor alone
    // does NOT prove phase/cursor validity or the Android phase2 purpose.
    if view(connection).audited_state("space_id")?.as_deref()!=Some(space.as_str())
        || view(connection).audited_state("worktree")?.as_deref()!=Some("/data/adb/sync-extend-native/worktree") {
        return Err(JournalError::Invariant("Android pending inspection explicit scope mismatch"));
    }
    let inventory=view(connection).audit_local_commit_capacity(space,crate::storage_policy::capacity_limits(maximum)?)?;
    super::phase_evidence::validate_connection(connection)?;
    super::phase_chain::validate_connection(connection)?;
    if !inventory.report.within_accounted_limits() || !inventory.report.coverage_gaps().is_empty()
        || inventory.rows.iter().any(|r|r.table().starts_with("remote_")) {
        return Err(JournalError::Invariant("Android pending inspection actual catalog/identity coverage"));
    }
    let mut diagnostics=super::audit_recovered_attempt_rows(&inventory.rows,space,maximum)?;
    let diagnostic=if expected_stored.is_some() {
        let index=diagnostics.iter().position(|d|&d.attempt==attempt && &d.exact_record_digest==digest
            && d.state=="pending_live_issuer_unavailable_after_restart")
            .ok_or(JournalError::Invariant("Android pending inspection actual typed diagnostic absent"))?;
        Some(diagnostics.remove(index))
    } else {None};
    let mut count=0u32;let mut phase_version=None;
    if let Some(stored)=expected_stored {
        let prefix=format!("{}{}.",super::phase_evidence::PREFIX,attempt);
        let mut query=connection.prepare("SELECT key,value FROM main.local_state WHERE instr(key,?1)=1 ORDER BY key LIMIT 5")?;
        let mut rows=query.query([prefix])?;let mut previous=None;let mut previous_json:Option<String>=None;
        while let Some(row)=rows.next()? {
            if count==4 {return Err(JournalError::Invariant("Android pending inspection fifth phase"));}
            let key:String=row.get(0)?;let json:String=row.get(1)?;
            let phase=super::phase_evidence::validate(&key,&json,&stored,previous.as_ref(),previous_json.as_deref())?;
            if phase.sequence!=count {return Err(JournalError::Invariant("Android pending inspection noncontiguous phase"));}
            phase_version=Some(phase.version);previous=Some(phase);previous_json=Some(json);count+=1;
        }
    }
    Ok(ReentrySnapshot{rows:inventory.rows,diagnostic,phase_count:count,phase_version})
}

/// Actual paired Deferred snapshots with explicit rollback of BOTH readers.
/// Capture the typed observation before rollback and outer VFS-tail checks;
/// captured data remains descriptive even when the later terminal fails.
#[allow(clippy::too_many_arguments)]
pub(crate) fn inspect_reentry_pair(primary:&Connection,cas:&Connection,
    space:&sync_extend_core_model::SpaceId,attempt:&sync_extend_core_model::EntryId,digest:&ContentId,
    path:&PortablePath,maximum:usize,deadline:std::time::Instant,
    captured:&mut Option<ReentryProjection>) -> Result<()> {
    use rusqlite::{Transaction,TransactionBehavior,DropBehavior};
    if !primary.is_autocommit() || !cas.is_autocommit() || std::time::Instant::now()>=deadline {
        return Err(JournalError::Invariant("Android pending inspection original pair/deadline"));
    }
    let versions=[primary.pragma_query_value(Some("main"),"data_version",|r|r.get::<_,i64>(0))?,
        cas.pragma_query_value(Some("main"),"data_version",|r|r.get::<_,i64>(0))?];
    let mut first=Transaction::new_unchecked(primary,TransactionBehavior::Deferred)?;first.set_drop_behavior(DropBehavior::Ignore);
    let mut second=match Transaction::new_unchecked(cas,TransactionBehavior::Deferred) {
        Ok(mut tx)=>{tx.set_drop_behavior(DropBehavior::Ignore);tx},
        Err(error)=>{let original:JournalError=error.into();return match first.rollback(){
            Ok(())=>Err(original),Err(later)=>Err(JournalError::Terminal{first:Box::new(original),later:vec![later.into()]})};}
    };
    let work=(||->Result<()> {
        let _:i64=first.query_row("SELECT count(*) FROM main.sqlite_schema",[],|r|r.get(0))?;
        let _:i64=second.query_row("SELECT count(*) FROM main.sqlite_schema",[],|r|r.get(0))?;
        let a=inspect_reentry_snapshot(&first,space,attempt,digest,path,maximum)?;
        let b=inspect_reentry_snapshot(&second,space,attempt,digest,path,maximum)?;
        if a.rows!=b.rows || a.phase_count!=b.phase_count || a.phase_version!=b.phase_version
            || std::time::Instant::now()>=deadline {
            return Err(JournalError::Invariant("Android pending inspection paired current raw generation differs"));
        }
        *captured=Some((a.diagnostic,a.phase_count,a.phase_version));
        Ok(())
    })();
    let end_first=first.rollback().map_err(JournalError::from);
    let end_second=second.rollback().map_err(JournalError::from);
    let mut first_error=work.err();let mut later=Vec::new();
    for terminal in [end_first,end_second] {if let Err(error)=terminal {
        if first_error.is_some(){later.push(error)}else{first_error=Some(error)}
    }}
    let tail=(||->Result<()> {
        if !primary.is_autocommit() || !cas.is_autocommit() || std::time::Instant::now()>=deadline
            || primary.pragma_query_value(Some("main"),"data_version",|r|r.get::<_,i64>(0))?!=versions[0]
            || cas.pragma_query_value(Some("main"),"data_version",|r|r.get::<_,i64>(0))?!=versions[1] {
            return Err(JournalError::Invariant("Android pending inspection original snapshot terminal changed"));
        }Ok(())
    })();
    if let Err(error)=tail {if first_error.is_some(){later.push(error)}else{first_error=Some(error)}}
    match first_error {Some(error) if !later.is_empty()=>Err(JournalError::Terminal{first:Box::new(error),later}),Some(error)=>Err(error),None=>Ok(())}
}

/// Descriptive expectations from an actual bounded SQL snapshot, never a
/// reservation, issuer, FD or restart authority. Deliberately not Serialize.
#[derive(Debug,Clone,PartialEq,Eq)]
pub(crate) struct NativeObservationPlan {
    pub(crate) attempt:sync_extend_core_model::EntryId,
    pub(crate) path:PortablePath,
    pub(crate) record_digest:ContentId,
    pub(crate) baseline:String,
    pub(crate) planned:String,
    pub(crate) old_digest:String,
    pub(crate) old_length:u64,
    pub(crate) new_digest:String,
    pub(crate) new_length:u64,
    pub(crate) old_physical:ContentId,
    pub(crate) root_identity:ContentId,
    pub(crate) namespace_epoch:ContentId,
    pub(crate) new_file_key:Option<(u64,u64)>,
    pub(crate) new_parent_key:Option<(u64,u64)>,
    pub(crate) phase_count:u32,
    pub(crate) phase_version:Option<u32>,
}
pub(crate) struct NativeObservationSnapshot {
    snapshot:ReentrySnapshot,
    pub(crate) plan:Option<NativeObservationPlan>,
    pub(crate) generations:[i64;2],
}
impl NativeObservationSnapshot {
    pub(crate) fn same_generation(&self,other:&Self)->bool {
        self.generations==other.generations && self.plan==other.plan
            && self.snapshot.rows==other.snapshot.rows
            && self.snapshot.phase_count==other.snapshot.phase_count
            && self.snapshot.phase_version==other.snapshot.phase_version
    }
    pub(crate) fn safe_facts(&self)->serde_json::Value {
        let purpose=match self.snapshot.phase_version {Some(2)=>"ANDROID_REPLACE_PHASE_PREFIX_OBSERVED",
            Some(1)=>"LEGACY_V2_PHASE_PREFIX",_=>"UNKNOWN"};
        serde_json::json!({"pending":self.snapshot.diagnostic,
            "persisted_phase_count":self.snapshot.phase_count,"persisted_phase_version":self.snapshot.phase_version,
            "purpose":purpose,"native_slots":{"user":{"state":"UNOBSERVED"},
                "backup":{"state":"UNOBSERVED"},"scratch":{"state":"UNOBSERVED"}},
            "native_match":if self.plan.is_some(){"NATIVE_OBSERVATION_INCOMPLETE"}else{"NO_MATCHING_PENDING_OBSERVED"},
            "native_scope_matches":false,"new_identity_binding":"UNOBSERVED",
            "raw_generations_equal":false,"native_slots_stable":false,"historical_boot_continuity":"UNKNOWN"})
    }
}

fn native_observation_plan(connection:&Connection,snapshot:&ReentrySnapshot,
    space:&sync_extend_core_model::SpaceId,attempt:&sync_extend_core_model::EntryId,digest:&ContentId,
    path:&PortablePath,maximum:usize)->Result<Option<NativeObservationPlan>> {
    // The complete production snapshot preflight/validators have already run
    // on this same real transaction before any of these bounded text reads.
    if snapshot.diagnostic.is_none(){return Ok(None);}
    let json:String=connection.query_row("SELECT value FROM main.local_state WHERE key=?1",[KEY],|r|r.get(0))?;
    let stored:super::Stored=serde_json::from_str(&json)?;stored.validate(maximum)?;
    if stored.version!=2 || &stored.attempt!=attempt || &ContentId::hash(json.as_bytes())!=digest
        || &stored.future_path!=path || &stored.baseline.space_id!=space {
        return Err(JournalError::Invariant("Android pending inspection explicit scope mismatch"));
    }
    if view(connection).current(space)?.as_ref()!=Some(&stored.baseline) {
        return Err(JournalError::Invariant("Android native observation actual baseline current differs"));
    }
    let prior=crate::rename_observation::audit_observation(connection,space,maximum)?
        .ok_or(JournalError::Invariant("Android native observation actual prior absent"))?;
    prior.validate(&stored.baseline,maximum)?;
    let baseline=stored.baseline.root()?;
    if prior.scope.space_id!=*space || prior.scope.prior_snapshot!=baseline {
        return Err(JournalError::Invariant("Android native observation actual prior scope differs"));
    }
    let old=stored.baseline.entries.values().find(|e|e.path==*path)
        .ok_or(JournalError::Invariant("Android native observation selected old entry absent"))?;
    let new=stored.planned.entries.get(&old.entry_id)
        .ok_or(JournalError::Invariant("Android native observation selected planned entry absent"))?;
    let old_content=old.content.as_ref().ok_or(JournalError::Invariant("Android native observation old file absent"))?;
    let new_content=new.content.as_ref().ok_or(JournalError::Invariant("Android native observation new file absent"))?;
    let observed=prior.entries.iter().find(|r|r.entry_id==old.entry_id)
        .ok_or(JournalError::Invariant("Android native observation actual selected prior absent"))?;
    if old.kind!=EntryKind::File || new.kind!=EntryKind::File || new.path!=*path
        || observed.observed.path!=old.path || observed.observed.kind!=old.kind
        || observed.observed.content!=old.content || !observed.observed.single_link
        || old_content.content_id==new_content.content_id || old_content.length>4*1024*1024
        || new_content.length==0 || new_content.length>4*1024*1024 || new_content.chunks.len()!=1
        || new_content.chunks[0].content_id!=new_content.content_id
        || u64::from(new_content.chunks[0].length)!=new_content.length {
        return Err(JournalError::Invariant("Android native observation bounded old/new actual prior differs"));
    }
    let mut new_file_key=None;let mut new_parent_key=None;
    let prefix=format!("{}{}.",super::phase_evidence::PREFIX,attempt);
    let mut query=connection.prepare("SELECT value FROM main.local_state WHERE instr(key,?1)=1 ORDER BY key LIMIT 5")?;
    let mut rows=query.query([prefix])?;let mut seen=0;
    while let Some(row)=rows.next()? {
        if seen==4{return Err(JournalError::Invariant("Android native observation fifth phase"));}
        let exact:String=row.get(0)?;let phase:super::phase_evidence::Phase=serde_json::from_str(&exact)?;
        // Whole canonical chain and cursor were validated by the original
        // reader. Legacy Phase1 CREATE keys MUST NOT bind REPLACE new files.
        if phase.version==2 && phase.sequence>=2 {
            if phase.payload_digest.as_ref()!=Some(&new_content.content_id) || phase.payload_bytes!=new_content.length {
                return Err(JournalError::Invariant("Android native observation staged payload differs"));
            }
            new_file_key=phase.original_file_key;new_parent_key=phase.original_parent_key;
            if new_file_key.is_none() || new_parent_key.is_none() {
                return Err(JournalError::Invariant("Android native observation actual staged key absent"));
            }
        }
        seen+=1;
    }
    if seen!=snapshot.phase_count{return Err(JournalError::Invariant("Android native observation phase projection differs"));}
    Ok(Some(NativeObservationPlan{attempt:attempt.clone(),path:path.clone(),record_digest:digest.clone(),
        baseline:baseline.to_string(),planned:stored.planned.root()?.to_string(),
        old_digest:old_content.content_id.to_string(),old_length:old_content.length,
        new_digest:new_content.content_id.to_string(),new_length:new_content.length,
        old_physical:observed.observed.physical_identity.clone(),root_identity:prior.scope.local_root_identity,
        namespace_epoch:prior.scope.platform_epoch,new_file_key,new_parent_key,
        phase_count:snapshot.phase_count,phase_version:snapshot.phase_version}))
}

/// Preserve the complete audited rows and both connection generations across
/// the native interval. Capture precedes explicit terminal/tail operations.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_native_observation_pair(primary:&Connection,cas:&Connection,
    space:&sync_extend_core_model::SpaceId,attempt:&sync_extend_core_model::EntryId,digest:&ContentId,
    path:&PortablePath,maximum:usize,deadline:std::time::Instant,
    captured:&mut Option<NativeObservationSnapshot>)->Result<()> {
    use rusqlite::{Transaction,TransactionBehavior,DropBehavior};
    if !primary.is_autocommit() || !cas.is_autocommit() || std::time::Instant::now()>=deadline {
        return Err(JournalError::Invariant("Android native observation actual pair/deadline"));
    }
    let generations=[primary.pragma_query_value(Some("main"),"data_version",|r|r.get::<_,i64>(0))?,
        cas.pragma_query_value(Some("main"),"data_version",|r|r.get::<_,i64>(0))?];
    let mut first=Transaction::new_unchecked(primary,TransactionBehavior::Deferred)?;first.set_drop_behavior(DropBehavior::Ignore);
    let second=match Transaction::new_unchecked(cas,TransactionBehavior::Deferred) {
        Ok(mut tx)=>{tx.set_drop_behavior(DropBehavior::Ignore);tx},
        Err(error)=>{let original:JournalError=error.into();return match first.rollback(){Ok(())=>Err(original),
            Err(later)=>Err(JournalError::Terminal{first:Box::new(original),later:vec![later.into()]})};}
    };
    let work=(||->Result<()> {
        let _:i64=first.query_row("SELECT count(*) FROM main.sqlite_schema",[],|r|r.get(0))?;
        let _:i64=second.query_row("SELECT count(*) FROM main.sqlite_schema",[],|r|r.get(0))?;
        let a=inspect_reentry_snapshot(&first,space,attempt,digest,path,maximum)?;
        let b=inspect_reentry_snapshot(&second,space,attempt,digest,path,maximum)?;
        let a_plan=native_observation_plan(&first,&a,space,attempt,digest,path,maximum)?;
        let b_plan=native_observation_plan(&second,&b,space,attempt,digest,path,maximum)?;
        if a.rows!=b.rows || a.phase_count!=b.phase_count || a.phase_version!=b.phase_version || a_plan!=b_plan
            || std::time::Instant::now()>=deadline {
            return Err(JournalError::Invariant("Android native observation actual paired rows/plan differ"));
        }
        *captured=Some(NativeObservationSnapshot{snapshot:a,plan:a_plan,generations});Ok(())
    })();
    let end_first=first.rollback().map_err(JournalError::from);
    let end_second=second.rollback().map_err(JournalError::from);
    let mut first_error=work.err();let mut later=Vec::new();
    for terminal in [end_first,end_second] {if let Err(error)=terminal {
        if first_error.is_some(){later.push(error)}else{first_error=Some(error)}
    }}
    let tail=(||->Result<()> {
        if !primary.is_autocommit() || !cas.is_autocommit() || std::time::Instant::now()>=deadline
            || primary.pragma_query_value(Some("main"),"data_version",|r|r.get::<_,i64>(0))?!=generations[0]
            || cas.pragma_query_value(Some("main"),"data_version",|r|r.get::<_,i64>(0))?!=generations[1] {
            return Err(JournalError::Invariant("Android native observation actual SQL terminal changed"));
        }Ok(())
    })();
    if let Err(error)=tail {if first_error.is_some(){later.push(error)}else{first_error=Some(error)}}
    match first_error {Some(first) if !later.is_empty()=>Err(JournalError::Terminal{first:Box::new(first),later}),
        Some(first)=>Err(first),None=>Ok(())}
}
