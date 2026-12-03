use super::*;
use std::io::Read;
impl ReacquiredOriginalUnixNode<'_, '_> {
    pub(super) fn import_stream_chunk(&mut self, reference: &sync_extend_core_model::ChunkRef, bytes: &[u8]) -> Result<()> {
        let id = reference.content_id.as_str();
        let prefix = Slot::new(true, &["cas", "objects", &id[..2]]);
        if !self.directories.contains_key(&prefix) {
            let directory = self.directories.get(&prefix.parent()).ok_or(ReconcileError::Invariant("original CAS parent absent"))?
                .acquire_new_child(prefix.name()).map_err(|mut failure| {
                    let error = share_native_io(&mut failure.error); self.directory_failures.push(failure); error
                })?;
            let described = budget::Object { role: "data_directory".into(), path: prefix.parts.join("/"),
                original: budget::Key::observed(directory.key()?), parent: budget::Key::observed(directory.parent_key()?),
                bytes: 0, digest: None, projected_metadata: None };
            self.directories.insert(prefix, directory); self.record.objects.push(described);
        }
        let slot = Slot::new(true, &["cas", "objects", &id[..2], id]);
        if let Some(object) = self.record.objects.iter().find(|o| o.role == "data_file" && o.path == slot.parts.join("/")) {
            if object.bytes != bytes.len() as u64 || object.digest.as_ref() != Some(&reference.content_id) {
                return Err(ReconcileError::Invariant("original CAS dedup observation differs"));
            }
            let verify = |reader: &mut dyn Read| -> Result<()> {
                let mut buffer = [0u8; 65536]; let mut offset = 0;
                while offset < bytes.len() {
                    let count = (bytes.len() - offset).min(buffer.len()); reader.read_exact(&mut buffer[..count])?;
                    if buffer[..count] != bytes[offset..offset + count] { return Err(ReconcileError::Unstable); }
                    offset += count;
                }
                Ok(())
            };
            if let Some(file) = self.observed.get(&slot) { file.with_scoped_reader(0, object.bytes, verify)?; }
            else if let Some(file) = self.created.get(&slot) { file.with_scoped_reader(0, object.bytes, verify)?; }
            else { return Err(ReconcileError::Invariant("original CAS dedup owner absent")); }
            return Ok(());
        }
        self.create(&slot, bytes)?;
        self.record.objects.push(self.describe_created(&slot, "data_file", bytes)?);
        Ok(())
    }
}
