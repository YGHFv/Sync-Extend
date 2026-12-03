//! Worktree-free Storage admission over the existing sealed source and writer.
//! The request supplies bindings to validate, never a native execution issuer.
use super::{ImmutableNativeHistorySourceProof, NativeHistorySourceBinding};
use super::fresh_writer::{NativeHistoryFreshWriter, NativeHistoryFreshWriterAdmissionRequest, NativeHistoryFreshWriterState};
use crate::{Journal, JournalError, JournalStorageColumnValue, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::Serialize;
use sync_extend_core_model::{ContentId, DeviceId, EntryId, storage_node::StorageNodeConfig};

/// Exact verified capsule and independently validated target policy. The actual
/// native target remains owned by the reconcile creator, outside this request.
pub struct StorageFreshWriterAdmissionRequest {
    pub source_digest: ContentId,
    pub capsule_digest: ContentId,
    pub target: StorageNodeConfig,
    pub device: DeviceId,
}
impl StorageFreshWriterAdmissionRequest {
    fn placement(&self)->Result<&str> {
        self.target.data_dir.to_str().ok_or(JournalError::Invariant("Storage target path encoding"))
    }
    fn creator(&self)->Result<EntryId> {
        self.target.validate()?;
        let encoded=serde_json::to_vec(&(
            "sync-extend.storage-capsule-target-creator.v1",&self.source_digest,
            &self.capsule_digest,self.target.fingerprint()?,&self.device,
        ))?;
        ContentId::hash(&encoded).as_str()[..32].parse().map_err(Into::into)
    }
}

/// This fresh writer's creator placement is a Storage data root. The legacy
/// writer table's placement cell never becomes local_state.worktree.
pub struct StorageFreshWriter {
    original: NativeHistoryFreshWriter,
    request: StorageFreshWriterAdmissionRequest,
}

#[derive(Serialize)]
pub struct StorageHistoryRestoreReceipt {
    source: NativeHistorySourceBinding,
    writer_id: EntryId,
    capsule: ContentId,
    target_policy: ContentId,
    initial_target_snapshot: ContentId,
}
impl StorageHistoryRestoreReceipt {
    pub fn source(&self)->&NativeHistorySourceBinding {&self.source}
    pub fn writer_id(&self)->&EntryId {&self.writer_id}
    pub fn initial_target_snapshot(&self)->&ContentId {&self.initial_target_snapshot}
}

pub(super) fn require_fresh_storage_table(connection: &Connection, table: &str) -> Result<()> {
    // Migration 008 installs exactly this singleton in every fresh Journal.
    let fresh: bool = if table == "read_lease_clock" {
        connection.query_row(
            "SELECT count(*) = 1 AND count(CASE WHEN singleton=1 AND observed_at_ms=0 THEN 1 END) = 1 FROM main.read_lease_clock",
            [], |row| row.get(0),
        )?
    } else {
        !super::fresh_writer::table_has_rows(connection, table)?
    };
    if !fresh { return Err(JournalError::Invariant("Storage history requires a fresh Journal")); }
    Ok(())
}

fn source_state<'a>(proof:&'a ImmutableNativeHistorySourceProof,key:&str)->Result<Option<&'a str>> {
    let rows=proof.rows().iter().filter(|row|row.table()=="local_state"&&row.primary_key()==[key])
        .collect::<Vec<_>>();
    if rows.len()>1{return Err(JournalError::Invariant("Storage history duplicate source identity"));}
    rows.first().map(|row|row.columns().iter().find(|column|column.name=="value")
        .and_then(|column|match &column.value {JournalStorageColumnValue::Text(value)=>Some(value.as_str()),_=>None})
        .ok_or(JournalError::Invariant("Storage history source identity type"))).transpose()
}

impl Journal {
    /// Pure effect-free validation used before any fresh protected target is
    /// acquired. Complete source family auditing has already sealed `proof`.
    pub fn validate_fresh_storage_history_source(
        proof:&ImmutableNativeHistorySourceProof,request:&StorageFreshWriterAdmissionRequest,
    )->Result<()> {
        request.target.validate()?;
        let placement=request.placement()?;
        if !request.target.data_dir.is_absolute()||placement.contains('\0')
            ||request.target.data_dir.components().any(|part|matches!(part,std::path::Component::ParentDir))
            ||proof.source_digest()!=&request.source_digest||proof.space()!=&request.target.space_id
            ||source_state(proof,"space_id")?!=Some(request.target.space_id.as_str())
            ||source_state(proof,"device_id")?!=Some(request.device.as_str())
            ||source_state(proof,"storage_role")?!=Some("storage-v1")
            ||source_state(proof,"worktree")?.is_some()||!proof.projection().root_columns().is_empty() {
            return Err(JournalError::Invariant("Storage history exact capsule/source/target identity binding"));
        }
        // Old generation/pending/native/GC cells remain in the immutable source.
        // Only the existing audited safe projection can enter this target.
        request.creator()?;
        Ok(())
    }

    pub fn admit_storage_history_fresh_writer(
        &mut self,request:StorageFreshWriterAdmissionRequest,
    )->Result<StorageFreshWriter> {
        let source=self.inspect_native_history_source(request.source_digest.clone())?;
        if source.space()!=&request.target.space_id||self.max_storage_entries!=request.target.max_metadata_entries {
            return Err(JournalError::Invariant("Storage history actual target capacity/space differs"));
        }
        let creator=request.creator()?;
        let placement=request.placement()?.to_owned();
        let original=self.admit_native_history_fresh_writer_inner(NativeHistoryFreshWriterAdmissionRequest {
            source_digest:request.source_digest.clone(),creator,device:request.device.clone(),
            worktree:placement,nonce:EntryId::random()?,
        },true)?;
        Ok(StorageFreshWriter{original,request})
    }

    /// All original rows and source bytes are persisted by the sealed source
    /// producer. Registered safe rows use the existing provenance and retention
    /// issuance gates. No caller-provided SQL or historical execution is run.
    pub fn restore_fresh_storage_history(
        &mut self,proof:ImmutableNativeHistorySourceProof,request:StorageFreshWriterAdmissionRequest,
    )->Result<StorageHistoryRestoreReceipt> {
        Self::validate_fresh_storage_history_source(&proof,&request)?;
        if self.max_storage_entries!=request.target.max_metadata_entries {
            return Err(JournalError::Invariant("Storage restore actual Journal policy differs"));
        }
        // Refuse occupied targets before the first persistence effect. Admission
        // repeats the active-table test under its IMMEDIATE writer transaction.
        let registry=super::NativeHistoryFamilyRegistry::for_schema(crate::SCHEMA_VERSION)?;
        let tx=Transaction::new_unchecked(&self.connection,TransactionBehavior::Immediate)?;
        for table in registry.tables() {
            require_fresh_storage_table(&tx, table.table)?;
        }
        tx.rollback()?;
        let source=self.persist_native_history_source(proof)?;
        let mut writer=self.admit_storage_history_fresh_writer(request)?;
        let initial_target_snapshot=self.create_native_history_fresh_writer(&mut writer.original)?;
        self.close_native_history_fresh_writer(&mut writer.original)?;
        self.verify_fresh_storage_history(&writer.request,&initial_target_snapshot)?;
        Ok(StorageHistoryRestoreReceipt {
            source,writer_id:writer.original.writer_id().clone(),capsule:writer.request.capsule_digest,
            target_policy:writer.request.target.fingerprint()?,initial_target_snapshot,
        })
    }

    pub fn inspect_storage_history_target(
        &self,request:&StorageFreshWriterAdmissionRequest,
    )->Result<StorageHistoryRestoreReceipt> {
        let creator=request.creator()?;
        let id:Option<String>=self.connection.query_row(
            "SELECT writer_id FROM native_history_fresh_writers WHERE source_digest=?1 AND creator_id=?2 AND worktree=?3",
            rusqlite::params![request.source_digest.as_str(),creator.as_str(),request.placement()?],|row|row.get(0)).optional()?;
        let id:EntryId=id.ok_or(JournalError::Invariant("Storage installed history writer absent"))?.parse()?;
        let writer=self.inspect_native_history_fresh_writer(&id)?;
        let initial=writer.created_snapshot().ok_or(JournalError::Invariant("Storage initial target snapshot absent"))?.clone();
        self.verify_fresh_storage_history(request,&initial)?;
        let source=self.inspect_native_history_source(request.source_digest.clone())?;
        Ok(StorageHistoryRestoreReceipt {source:source.binding(),writer_id:id,capsule:request.capsule_digest.clone(),
            target_policy:request.target.fingerprint()?,initial_target_snapshot:initial})
    }

    /// Compare the complete current writable target with the writer's audited
    /// initial snapshot and validate all inert source rows/holds/event chains.
    pub fn verify_fresh_storage_history(
        &self,request:&StorageFreshWriterAdmissionRequest,expected_snapshot:&ContentId,
    )->Result<()> {
        let creator=request.creator()?;
        let id:Option<String>=self.connection.query_row(
            "SELECT writer_id FROM native_history_fresh_writers WHERE source_digest=?1 AND creator_id=?2 AND worktree=?3",
            rusqlite::params![request.source_digest.as_str(),creator.as_str(),request.placement()?],|row|row.get(0)).optional()?;
        let id:EntryId=id.ok_or(JournalError::Invariant("Storage installed history writer absent"))?.parse()?;
        let writer=self.inspect_native_history_fresh_writer(&id)?;
        if writer.state()!=NativeHistoryFreshWriterState::Closed||writer.space()!=&request.target.space_id
            ||writer.device()!=&request.device||writer.created_snapshot()!=Some(expected_snapshot)
            ||writer.replaced_snapshot().is_some()
            ||self.native_history_fresh_writer_target_snapshot(&id)?!=*expected_snapshot {
            return Err(JournalError::Invariant("Storage installed complete safe projection differs"));
        }
        super::validate_storage_role_owners(&self.connection,&request.target.space_id,&request.device)?;
        if !self.observe_native_history_authority(request.source_digest.clone())?.all_refused()
            ||!self.observe_native_history_fresh_writer_authority(&id)?.all_old_refused() {
            return Err(JournalError::Invariant("Storage installed source exposed historical authority"));
        }
        Ok(())
    }
}
