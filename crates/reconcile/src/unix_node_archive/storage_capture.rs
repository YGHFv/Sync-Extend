//! Storage uses shared bounded framing and complete content hash validation.
use super::{layout::{ArchiveBounds,ArchiveRole,FramedNodeArchive,SourceSection},file_content::FileClosure};
use crate::{ReconcileError,Result};
use sync_extend_core_model::{ContentId,DeviceId,FileManifest,SpaceId};
use std::collections::BTreeSet;
pub(crate) fn assemble(space:SpaceId,device:DeviceId,schema:u32,sources:&[SourceSection],bounds:ArchiveBounds,
    max_visits:usize,max_hash_bytes:u64,files:&[FileManifest],protected:&BTreeSet<ContentId>)->Result<FramedNodeArchive>{
    let mut closure=FileClosure::new(max_visits,max_hash_bytes)?;let mut required=BTreeSet::new();
    for file in files{closure.add(file)?;required.extend(file.chunks.iter().map(|chunk|chunk.content_id.clone()));}
    if !protected.is_subset(&required){return Err(ReconcileError::Invariant("Storage protected source family has no complete file producer"));}
    let archive=FramedNodeArchive::assemble_ref(space,device,None,schema,sources,bounds)?;
    if archive.section(&ArchiveRole::StorageDescriptor).is_none()||archive.section(&ArchiveRole::StorageTraffic).is_none(){
        return Err(ReconcileError::Invariant("actual Storage role sections absent"));
    }
    closure.verify(&archive,&required)?;Ok(archive)
}
