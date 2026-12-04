//! Fresh immutable traffic projection; no native file, owner, or writer is issued.
use super::*;
use crate::{JournalStorageColumnValue as V, NodeInspectionBounds};
use crate::backup_image::{inspection_deadline, storage_capture::copy_connection};
use rusqlite::{Connection, MAIN_DB, types::Value};

fn schema(db: &Connection) -> Result<Vec<(String,String,String,Option<String>)>> {
    Ok(db.prepare("SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name")?
        .query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?)
}
fn parameter(value:&V)->Result<Value>{
    Ok(match value {
        V::Null=>Value::Null,
        V::Text(value)=>Value::Text(value.clone()),
        V::Bytes(value)=>Value::Blob(value.clone()),
        V::Integer(value)=>Value::Integer(crate::sql_integer(*value)?),
    })
}
impl VerifiedStorageTrafficImage {
    /// Reconstruct into a separate fresh memory database. The historical owner
    /// remains untouched in `self`; the target owner is a legitimate new INSERT.
    /// Only data_dir and bind may map. Every other value and schema object stays
    /// exact, and both historical and projected semantics are fully audited.
    pub fn project_fresh_target(
        &self, source:&StorageNodeConfig, target:&StorageNodeConfig,
        device:&DeviceId, bounds:NodeInspectionBounds,
    )->Result<Self>{
        source.validate()?;target.validate()?;bounds.validate()?;
        let mut mapped=source.clone();
        mapped.data_dir.clone_from(&target.data_dir);mapped.bind=target.bind;
        if &mapped!=target {
            return Err(JournalError::Invariant("Storage traffic target changed non-location historical policy"));
        }
        let maximum=usize::try_from(guard::max_file_bytes(target)?)
            .map_err(|_|JournalError::Invariant("Storage target traffic image size conversion"))?;
        let deadline=std::time::Instant::now().checked_add(bounds.max_query_time)
            .ok_or(JournalError::Invariant("Storage target traffic projection deadline overflow"))?;
        let budget=crate::OriginalStorageControlBudget::new(deadline,bounds.max_vm_instructions.min(100_000_000))?;
        budget.with_scope(||->Result<Self>{
            let checked=Self::verify(self.bytes().to_vec(),self.digest(),maximum,source,device,bounds)?;
            if checked.rows_digest()!=self.rows_digest() || checked.charged_bytes()!=self.charged_bytes(){
                return Err(JournalError::Invariant("Storage historical traffic image changed"));
            }
            let mut original=Connection::open_in_memory()?;
            inspection_deadline::install_memory(&mut original)?;
            original.deserialize_read_exact(MAIN_DB,std::io::Cursor::new(self.bytes()),self.bytes().len(),true)?;
            bounds.configure_planning_connection(&mut original)?;
            let rows=capture::values(&original,source.max_metadata_entries)?;
            let mut projected=Connection::open_in_memory()?;
            bounds.configure_planning_connection(&mut projected)?;
            // This is a new private memory creator with trusted canonical SQL.
            // Source remains query-only; no source trigger or value is altered.
            projected.pragma_update(None,"query_only",false)?;
            let page_size:i64=projected.pragma_query_value(None,"page_size",|r|r.get(0))?;
            if page_size<512 || page_size>65536 || !(page_size as u64).is_power_of_two(){
                return Err(JournalError::Invariant("Storage target traffic page geometry"));
            }
            projected.pragma_update(None,"max_page_count",crate::sql_integer(maximum as u64/page_size as u64)?)?;
            let (traffic_gate,page_gate)=issuance::install(&projected)?;
            let reference_gate=reference::install(&projected)?;
            let source_version=reference::schema_version(&original)?;
            let tx=projected.unchecked_transaction()?;
            tx.execute_batch(journal_sql!("storage-traffic-schema.sql"))?;
            if source_version==2 {tx.execute_batch(journal_sql!("storage-coverage-reference.sql"))?;}
            tx.execute("INSERT INTO owner VALUES(?1,?2,?3,?4,?5)",params![target.space_id.as_str(),
                device.as_str(),target.fingerprint()?.as_str(),crate::sql_integer(target.max_traffic_bytes)?,
                crate::sql_integer(target.expires_at_ms)?])?;
            for (table,entries) in &rows {
                let sql=match table.as_str(){
                    "owner"=>continue,
                    "traffic"=>"INSERT INTO traffic VALUES(?1,?2,?3,?4,?5)",
                    "pages"=>"INSERT INTO pages VALUES(?1,?2,?3,?4)",
                    "snapshots"=>"INSERT INTO snapshots VALUES(?1,?2,?3,?4)",
                    "coverage_reference"=>"INSERT INTO coverage_reference VALUES(?1,?2,?3,?4)",
                    _=>return Err(JournalError::Invariant("unknown Storage target traffic table")),
                };
                for row in entries {
                    budget.check()?;
                    match (table.as_str(),row.as_slice()){
                        ("traffic",[V::Text(request),V::Text(content),V::Text(direction),V::Integer(bytes),V::Integer(at)])=>{
                            *traffic_gate.lock().map_err(|_|JournalError::Invariant("Storage target traffic permit poisoned"))?=
                                Some((request.clone(),content.clone(),direction.clone(),*bytes,*at));
                        }
                        ("pages"|"snapshots",[V::Text(id),V::Text(_),V::Text(hash),V::Integer(at)])=>{
                            *page_gate.lock().map_err(|_|JournalError::Invariant("Storage target page permit poisoned"))?=
                                Some((id.clone(),hash.clone(),*at));
                        }
                        ("coverage_reference",[V::Integer(1),V::Text(space),V::Text(device),V::Integer(value)])=>{
                            reference::arm(&reference_gate,space,device,*value)?;
                        }
                        _=>return Err(JournalError::Invariant("Storage target traffic exact columns")),
                    }
                    let values=row.iter().map(parameter).collect::<Result<Vec<_>>>()?;
                    if tx.execute(sql,rusqlite::params_from_iter(values))?!=1
                        || traffic_gate.lock().map_err(|_|JournalError::Invariant("Storage target permit poisoned"))?.is_some()
                        || page_gate.lock().map_err(|_|JournalError::Invariant("Storage target permit poisoned"))?.is_some(){
                        return Err(JournalError::Invariant("Storage target exact one-use insertion absent"));
                    }
                    reference::consumed(&reference_gate)?;
                }
            }
            tx.commit()?;
            if schema(&projected)?!=schema(&original)? {
                return Err(JournalError::Invariant("Storage target complete canonical schema differs"));
            }
            let after=capture::values(&projected,target.max_metadata_entries)?;
            if rows.iter().filter(|(table,_)|table!="owner").ne(after.iter().filter(|(table,_)|table!="owner")){
                return Err(JournalError::Invariant("Storage target changed historical traffic/pages/snapshots"));
            }
            let bytes=copy_connection(&projected,maximum)?;
            let digest=ContentId::hash(&bytes);
            let result=Self::verify(bytes,&digest,maximum,target,device,bounds)?;
            let mut sealed=Connection::open_in_memory()?;
            inspection_deadline::install_memory(&mut sealed)?;
            sealed.deserialize_read_exact(MAIN_DB,std::io::Cursor::new(result.bytes()),result.bytes().len(),true)?;
            bounds.configure_planning_connection(&mut sealed)?;
            if capture::values(&sealed,target.max_metadata_entries)?!=after || schema(&sealed)?!=schema(&original)?{
                return Err(JournalError::Invariant("Storage target standalone full rows/schema differ"));
            }
            if result.charged_bytes()!=self.charged_bytes(){
                return Err(JournalError::Invariant("Storage target changed cumulative historical charges"));
            }
            budget.check()?;Ok(result)
        })
    }
}
