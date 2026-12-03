//! Actual Storage Journal snapshot; immutable bytes grant no native issuer.
use super::{inspection_deadline, JournalBackupImage};
use crate::{Journal, JournalError, JournalStoredRow, NodeInspectionBounds, Result};
use rusqlite::{backup::{Backup, StepResult}, Connection, MAIN_DB};
use sync_extend_core_model::{DeviceId, SpaceId};

/// Full original values remain in image; rows are independently re-read from it.
pub struct StorageJournalCapture {
    image: JournalBackupImage,
    rows: Vec<JournalStoredRow>,
}
impl StorageJournalCapture {
    pub fn image(&self) -> &JournalBackupImage { &self.image }
    pub fn rows(&self) -> &[JournalStoredRow] { &self.rows }
    pub fn into_image(self) -> JournalBackupImage { self.image }
}

/// Copy the caller's same pinned read transaction. No named path is opened.
pub(crate) fn copy_connection(connection: &Connection, maximum: usize) -> Result<Vec<u8>> {
    super::limit(maximum)?;
    inspection_deadline::check()?;
    let page_size = u64::try_from(connection.pragma_query_value(None,"page_size",|row|row.get::<_,i64>(0))?)
        .map_err(|_|JournalError::Invariant("Storage snapshot negative page size"))?;
    let pages = u64::try_from(connection.pragma_query_value(None,"page_count",|row|row.get::<_,i64>(0))?)
        .map_err(|_|JournalError::Invariant("Storage snapshot negative page count"))?;
    let size = pages.checked_mul(page_size).ok_or(JournalError::Invariant("Storage snapshot page overflow"))?;
    if size < 512 || size > maximum as u64 { return Err(JournalError::Invariant("Storage snapshot physical bound")); }
    let mut copy = Connection::open_in_memory()?;
    inspection_deadline::install_memory(&mut copy)?;
    {
        let backup = Backup::new(connection,&mut copy)?;
        let mut done = false;
        for _ in 0..pages.div_ceil(64).saturating_add(1) {
            inspection_deadline::check()?;
            match backup.step(64)? {
                StepResult::Done => { done=true;break; },
                StepResult::More => {},
                _ => return Err(JournalError::Invariant("Storage original snapshot busy")),
            }
        }
        if !done { return Err(JournalError::Invariant("Storage snapshot copy step bound")); }
    }
    let mode:String=copy.query_row("PRAGMA journal_mode=MEMORY",[],|r|r.get(0))?;
    if mode!="memory" { return Err(JournalError::Invariant("Storage snapshot memory journal refused")); }
    let mut bytes=copy.serialize(MAIN_DB)?.to_vec();
    if bytes.len()!=size as usize || bytes.get(..16)!=Some(b"SQLite format 3\0")
        || !matches!(bytes.get(18..20),Some([1,1]|[2,2])) {
        return Err(JournalError::Invariant("Storage snapshot standalone copy differs"));
    }
    bytes[18..20].copy_from_slice(&[1,1]);
    inspection_deadline::check()?;
    Ok(bytes)
}

pub(crate) fn image_rows(connection:&Connection,bounds:NodeInspectionBounds)->Result<Vec<JournalStoredRow>> {
    use crate::storage_inventory::reader::{Namespace,preflight,read_table,validate_schema};
    let specs=crate::storage_inventory::tables();
    validate_schema(connection,&specs,Namespace::All)?;
    let counts=preflight(connection,&specs,bounds.capacity.inventory.max_rows,bounds.capacity.inventory.max_logical_bytes)?;
    let mut rows=Vec::new();
    for (spec,count) in specs.iter().zip(&counts) {
        inspection_deadline::check()?;
        rows.extend(read_table(connection,spec,count)?);
    }
    Ok(rows)
}

impl JournalBackupImage {
    /// Registered all-table values + exact catalog, preserving every original row.
    pub fn inspect_storage_image<T>(bytes:&[u8],expected:&str,maximum:usize,space:&SpaceId,
        device:&DeviceId,bounds:NodeInspectionBounds,
        inspect:impl FnOnce(&Connection,&[JournalStoredRow])->Result<T>) -> Result<(u32,T)> {
        Self::inspect_storage_image_with_references(bytes, expected, maximum, space, device, bounds,
            |connection, rows, _| inspect(connection, rows))
    }

    /// Full existing registered typed Journal audit, not only matching row hashes.
    /// The callback receives the same snapshot's validated reservation owners.
    pub fn inspect_storage_image_with_references<T>(bytes: &[u8], expected: &str,
        maximum: usize, space: &SpaceId, device: &DeviceId, bounds: NodeInspectionBounds,
        inspect: impl FnOnce(&Connection, &[JournalStoredRow], &[crate::ReferenceReservation]) -> Result<T>) -> Result<(u32,T)> {
        Self::inspect_current_node_image_with_audit_rows(bytes, expected, maximum, space, bounds,
            |connection, rows, references| {
                let state = rows.iter().filter(|row| row.table() == "local_state").collect::<Vec<_>>();
                if state.len() != 3 { return Err(JournalError::Invariant("Storage image exact three identity rows")); }
                let lookup = |name: &str| state.iter().find(|row| row.primary_key().len() == 1 && row.primary_key()[0] == name)
                    .and_then(|row| row.columns().iter().find(|column| column.name == "value")).map(|column| &column.value);
                use crate::JournalStorageColumnValue::Text;
                if lookup("space_id") != Some(&Text(space.to_string()))
                    || lookup("device_id") != Some(&Text(device.to_string()))
                    || lookup("storage_role") != Some(&Text("storage-v1".into())) {
                    return Err(JournalError::Invariant("Storage image original role/device/space differs"));
                }
                inspect(connection, rows, references)
            })
    }
}
impl Journal {
    /// The original owned Connection stays alive; the resulting image is data.
    pub fn capture_storage_image(&self,space:&SpaceId,device:&DeviceId,maximum:usize,
        bounds:NodeInspectionBounds)->Result<StorageJournalCapture> {
        bounds.validate()?;inspection_deadline::check()?;
        if !self.connection.is_autocommit() { return Err(JournalError::Invariant("Storage capture caller transaction live")); }
        let tx=self.connection.unchecked_transaction()?;
        let inventory=self.storage_inventory(space,bounds.max_entries,bounds.capacity.inventory)?;
        let bytes=copy_connection(&tx,maximum)?;
        let digest=blake3::hash(&bytes).to_hex().to_string();
        let (version,())=JournalBackupImage::inspect_storage_image(&bytes,&digest,maximum,space,device,bounds,
            |_,rows| if rows==inventory.rows(){Ok(())}else{Err(JournalError::Invariant("Storage captured complete rows differ"))})?;
        tx.rollback()?;inspection_deadline::check()?;
        Ok(StorageJournalCapture {image:JournalBackupImage {bytes,schema_version:version,digest},rows:inventory.rows().to_vec()})
    }
}
