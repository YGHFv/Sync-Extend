//! Read the actual held traffic Connection; no pathname or replacement live DB.
use super::*;
use crate::backup_image::{inspection_deadline, storage_capture::copy_connection};
use rusqlite::{Connection,MAIN_DB,types::ValueRef};

/// Immutable standalone traffic image, never a live/native writer.
pub struct StorageTrafficCapture {
    bytes:Vec<u8>, digest:ContentId, rows_digest:ContentId,
}
impl StorageTrafficCapture {
    pub fn bytes(&self)->&[u8]{&self.bytes}
    pub fn digest(&self)->&ContentId{&self.digest}
    pub fn rows_digest(&self)->&ContentId{&self.rows_digest}
    pub fn into_bytes(self)->Vec<u8>{self.bytes}
}
pub(super) fn values(connection:&Connection,maximum:usize)->Result<Vec<(String,Vec<Vec<crate::JournalStorageColumnValue>>)>> {
    use crate::JournalStorageColumnValue as V;
    let mut total=0usize;
    let mut output=Vec::new();
    for (table,query) in [
        ("owner","SELECT space,device,policy,max_bytes,expires FROM main.owner ORDER BY space"),
        ("traffic","SELECT request,content,direction,bytes,at_ms FROM main.traffic ORDER BY request,content,direction"),
        ("pages","SELECT storage_id,envelope,envelope_hash,retained_at_ms FROM main.pages ORDER BY storage_id"),
        ("snapshots","SELECT storage_id,envelope,envelope_hash,retained_at_ms FROM main.snapshots ORDER BY storage_id"),
    ] {
        inspection_deadline::check()?;
        let mut statement=connection.prepare(query)?;
        let columns=statement.column_count();let mut rows=statement.query([])?;let mut entries=Vec::new();
        while let Some(row)=rows.next()? {
            inspection_deadline::check()?;
            total=total.checked_add(1).filter(|n|*n<=maximum.saturating_add(1))
                .ok_or(JournalError::Invariant("Storage traffic capture row bound"))?;
            let mut entry=Vec::with_capacity(columns);
            for column in 0..columns {
                entry.push(match row.get_ref(column)? {
                    ValueRef::Null=>V::Null,
                    ValueRef::Integer(value)=>V::Integer(u64::try_from(value).map_err(|_|JournalError::Invariant("Storage traffic capture negative value"))?),
                    ValueRef::Text(value)=>V::Text(std::str::from_utf8(value).map_err(|_|JournalError::Invariant("Storage traffic capture UTF8"))?.to_owned()),
                    ValueRef::Blob(value)=>V::Bytes(value.to_vec()),
                    _=>return Err(JournalError::Invariant("Storage traffic capture noncanonical value")),
                });
            }
            entries.push(entry);
        }
        output.push((table.into(),entries));
    }
    if super::reference::schema_version(connection)?==2 {
        inspection_deadline::check()?;
        let mut query=connection.prepare("SELECT singleton,space,device,reference_ms FROM coverage_reference LIMIT 2")?;
        let rows=query.query_map([],|r|Ok(vec![V::Integer(super::sql_nonnegative(r.get::<_,i64>(0)?,0)?),
            V::Text(r.get(1)?),V::Text(r.get(2)?),V::Integer(super::sql_nonnegative(r.get::<_,i64>(3)?,3)?)]))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if rows.len()!=1 {return Err(JournalError::Invariant("storage reference capture singleton"));}
        output.push(("coverage_reference".into(),rows));
    }
    Ok(output)
}
impl StorageTrafficLedger {
    pub fn capture_storage_image(&self,config:&StorageNodeConfig,device:&DeviceId,maximum:usize)->Result<StorageTrafficCapture> {
        inspection_deadline::check()?;
        self.audit(config,device)?;
        if !self.connection.is_autocommit(){return Err(JournalError::Invariant("Storage traffic caller transaction live"));}
        let tx=self.connection.unchecked_transaction()?;
        let rows=values(&tx,config.max_metadata_entries)?;
        let bytes=copy_connection(&tx,maximum)?;
        let mut copy=Connection::open_in_memory()?;
        inspection_deadline::install_memory(&mut copy)?;
        copy.deserialize_read_exact(MAIN_DB,std::io::Cursor::new(&bytes),bytes.len(),true)?;
        copy.pragma_update(None,"query_only",true)?;
        if values(&copy,config.max_metadata_entries)?!=rows {
            return Err(JournalError::Invariant("Storage traffic complete copied values differ"));
        }
        let schema=|db:&Connection|->Result<Vec<(String,String,String,Option<String>)>>{
            Ok(db.prepare("SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name")?
                .query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?.collect::<rusqlite::Result<_>>()?)
        };
        if schema(&copy)?!=schema(&tx)? {return Err(JournalError::Invariant("Storage traffic captured schema differs"));}
        tx.rollback()?;
        self.audit(config,device)?;
        if values(&self.connection,config.max_metadata_entries)?!=rows {
            return Err(JournalError::Invariant("Storage traffic source changed after capture"));
        }
        self.verify_native()?;inspection_deadline::check()?;
        let digest=ContentId::hash(&bytes);let rows_digest=ContentId::hash(&serde_json::to_vec(&rows)?);
        Ok(StorageTrafficCapture{bytes,digest,rows_digest})
    }
    #[cfg(target_os="linux")]
    pub fn capture_permissions(&self)->Result<Vec<(String,(u32,u32,u32,Vec<(Vec<u8>,Vec<u8>)>))>>{
        self.verify_native()?;
        self.connection.capture_permissions().map_err(Into::into)
    }
}
