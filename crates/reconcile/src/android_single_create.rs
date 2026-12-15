//! Single authenticated CREATE core. Original FD ownership, not HTTP authority.
use crate::{ReconcileError, Result, WebDavCommit};
use std::{io::{self,Read}, time::{Instant,Duration}};
use sync_extend_core_model::{ContentId,SpaceId,PortablePath,Manifest,EntryId,Entry,EntryKind,
    FileManifest,ChunkRef,Change,Operation,OperationPayload,FORMAT_VERSION,
    persisted_rename::{RenameObservationMap,RenameObservationScope,PriorRenameObservation,RenamePathObservation}};
use sync_extend_journal::{AndroidOriginalJournal,AndroidOriginalJournalFailure,AndroidHistoryTransactionProgress};
use sync_extend_platform_fs::{AndroidNativeResourcePrefix,AndroidNativeResourceCloseFailure,
    AndroidJournalOriginals,AndroidJournalSqlite,AndroidJournalSqliteFailure,AndroidJournalSqliteClosed,
    AndroidRequestTree,AndroidCasPublicationFacts,ClosedUnixOriginalResources,UnixOriginalCloseAttempt};

#[derive(Debug,Default)]
pub struct AndroidSingleCreateFacts {
    pub body_verified: bool,
    pub existing_cas_verified: bool,
    pub cas_stage_attempted: bool,
    pub cas_stage_completed: bool,
    pub cas_publication: AndroidCasPublicationFacts,
    pub history: Option<AndroidHistoryTransactionProgress>,
}
/// Failed live owners are retained and never retried/adopted/rolled back. A
/// Closed value is an actual explicit terminal even when earlier work failed.
#[derive(Debug)]
pub enum AndroidSingleCreateCustody {
    PrefixClosed(ClosedUnixOriginalResources),
    PrefixFailed(AndroidNativeResourceCloseFailure),
    SqliteFailed(AndroidJournalSqliteFailure),
    JournalFailed(AndroidOriginalJournalFailure),
    JournalClosed(AndroidJournalSqliteClosed),
}
#[derive(Debug)]
#[must_use = "retain partial effects and actual original close custody"]
pub struct AndroidSingleCreateFailure {
    pub status: u16,
    pub phase: &'static str,
    pub error: ReconcileError,
    pub facts: AndroidSingleCreateFacts,
    pub committed: Option<WebDavCommit>,
    pub custody: AndroidSingleCreateCustody,
}
impl AndroidSingleCreateFailure {
    pub fn actual_originals_closed(&self)->bool {
        match &self.custody {
            AndroidSingleCreateCustody::PrefixClosed(_)|AndroidSingleCreateCustody::JournalClosed(_)=>true,
            AndroidSingleCreateCustody::JournalFailed(failure)=>failure.actual_closed_originals().is_some(),
            _=>false,
        }
    }
}
#[derive(Debug)]
pub struct AndroidSingleCreateClosed {
    pub committed: WebDavCommit,
    pub facts: AndroidSingleCreateFacts,
    pub originals: AndroidJournalSqliteClosed,
}

fn prefix_failure(prefix: AndroidNativeResourcePrefix,error: ReconcileError,phase:&'static str,
    status:u16,facts:AndroidSingleCreateFacts)->AndroidSingleCreateFailure {
    let (status,custody)=match prefix.close_retaining(){
        Ok(closed)=>(status,AndroidSingleCreateCustody::PrefixClosed(closed)),
        Err(failure)=>(503,AndroidSingleCreateCustody::PrefixFailed(failure)),
    };
    AndroidSingleCreateFailure{status,phase,error,facts,committed:None,custody}
}

fn observations(manifest:&Manifest,tree:&AndroidRequestTree,path:&PortablePath,content:&FileManifest,
    id:&EntryId,planned:&Manifest)->Result<RenameObservationMap> {
    if manifest.entries.len()!=tree.entries.len()||tree.entries.len()>=128 {
        return Err(ReconcileError::Unstable);
    }
    let mut entries=Vec::new();
    for entry in manifest.entries.values(){
        // This bounded owner supports no unobserved portable ACL/timestamp
        // projection. Existing logical metadata is refused, never discarded.
        if entry.metadata.is_some(){return Err(ReconcileError::Invariant("Android CREATE metadata projection unavailable"));}
        let actual=tree.entries.iter().find(|actual|actual.path==entry.path.as_str()).ok_or(ReconcileError::Unstable)?;
        if (entry.kind==EntryKind::Directory)!=actual.directory||match &entry.content {
            Some(content)=>actual.content.as_deref()!=Some(content.content_id.as_str())||actual.length!=content.length,
            None=>actual.content.is_some(),
        } {return Err(ReconcileError::Unstable);}
        entries.push(PriorRenameObservation{entry_id:entry.entry_id.clone(),observed:RenamePathObservation{
            path:entry.path.clone(),kind:entry.kind,content:entry.content.clone(),
            physical_identity:ContentId::hash(format!("inode:{}:{}",actual.identity.0,actual.identity.1).as_bytes()),
            single_link:true,local_metadata:None}});
    }
    entries.push(PriorRenameObservation{entry_id:id.clone(),observed:RenamePathObservation{
        path:path.clone(),kind:EntryKind::File,content:Some(content.clone()),
        // Only a planned placeholder: the original history bridge replaces it
        // with the actual published original inode before committing evidence.
        physical_identity:ContentId::hash(b"unpublished Android CREATE planned placeholder"),
        single_link:true,local_metadata:None}});
    let map=RenameObservationMap{scope:RenameObservationScope{
        format_version:FORMAT_VERSION,space_id:manifest.space_id.clone(),prior_snapshot:planned.root()?,
        local_root_identity:ContentId::hash(format!("inode:{}:{}",tree.root.0,tree.root.1).as_bytes()),
        platform_epoch:ContentId::hash(format!("android-original-request-namespace:{}:{}",tree.namespace.0,tree.namespace.1).as_bytes()),
    },entries};map.validate(planned,128)?;Ok(map)
}

/// Caller authenticates/authorizes the exact request BEFORE giving this real
/// same-thread prefix. `admit` checks HTTP conditions/locks on the actual SQL
/// baseline immediately before CAS/namespace/history effects. The caller must
/// establish native request qualification separately; this core grants neither
/// Ready nor network support. Exact1..4MiB, one absent file, no replace/parents.
/// A10-second network body bound is supplied by the actual Connection; this
/// single original deadline (6..600s) includes reception, SQL, IO and close.
#[allow(clippy::too_many_arguments)]
pub fn create_android_single_file(mut prefix:AndroidNativeResourcePrefix,reader:&mut impl Read,
    space:&SpaceId,path:&PortablePath,length:u32,limits:&sync_extend_core_model::limits::LocalLimits,deadline:Instant,
    mut admit:impl FnMut(&Manifest)->std::result::Result<(),u16>)
    ->std::result::Result<AndroidSingleCreateClosed,AndroidSingleCreateFailure> {
    let mut facts=AndroidSingleCreateFacts::default();
    let maximum=limits.max_storage_entries;
    let remaining=deadline.checked_duration_since(Instant::now()).unwrap_or_default();
    if limits.validate().is_err()||!(1..=4*1024*1024).contains(&length)||
        u64::from(length)>limits.max_file_bytes||u64::from(length)>limits.max_staging_bytes||
        u64::from(length).saturating_mul(17).saturating_add(32)>limits.max_internal_worktree_bytes||
        prefix.request_target_parent()!=path.parent().as_ref().map_or("",|parent|parent.as_str())||
        maximum==0||maximum>sync_extend_core_model::limits::MAX_ENTRIES||
        remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600) {
        return Err(prefix_failure(prefix,ReconcileError::Invariant("Android CREATE original budget"),"admission",413,facts));
    }
    let work_end=deadline.checked_sub(Duration::from_secs(5)).expect("admitted reserve");
    let before=match prefix.capture_request_tree(work_end){Ok(value)=>value,Err(error)=>
        return Err(prefix_failure(prefix,error.into(),"native_baseline",503,facts))};
    if before.entries.len()>=limits.max_scan_entries||before.entries.len()>=maximum||
        before.entries.iter().map(|entry|entry.length).sum::<u64>().saturating_add(u64::from(length))>limits.max_scan_bytes||
        before.entries.iter().filter(|entry|!entry.directory).count().saturating_add(1)>limits.max_scan_chunks {
        return Err(prefix_failure(prefix,ReconcileError::ResourceLimit("Android CREATE configured native inventory"),"native_limits",507,facts));
    }
    let upload=match prefix.receive_upload(reader,length,work_end){Ok(value)=>value,Err(error)=>
        return Err(prefix_failure(prefix,error.into(),"body",400,facts))};
    facts.body_verified=true;
    match prefix.capture_request_tree(work_end){
        Ok(after) if after==before=>{},
        Ok(_)=>return Err(prefix_failure(prefix,ReconcileError::Unstable,"native_baseline_after_body",409,facts)),
        Err(error)=>return Err(prefix_failure(prefix,error.into(),"native_baseline_after_body",503,facts)),
    }
    let component=path.as_str().rsplit('/').next().expect("portable nonempty path");
    let graph=match AndroidJournalOriginals::acquire_with_target_creator(prefix,upload.content_id(),length,component){
        Ok(graph)=>graph,Err(mut failure)=>{
            let (first,retained)=UnixOriginalCloseAttempt::share_error(std::mem::replace(&mut failure.error,io::Error::other("retained Android acquire error")));
            failure.error=retained;
            let custody=match failure.close_retaining(){Ok(closed)=>AndroidSingleCreateCustody::PrefixClosed(closed),
                Err(failure)=>AndroidSingleCreateCustody::PrefixFailed(failure)};
            return Err(AndroidSingleCreateFailure{status:503,phase:"original_graph",error:first.into(),facts,committed:None,custody});
        }
    };
    let sqlite=match AndroidJournalSqlite::open(graph){Ok(sqlite)=>sqlite,Err(failure)=>
        return Err(AndroidSingleCreateFailure{status:503,phase:"original_sqlite",error:ReconcileError::Invariant("Android original SQLite open failed"),
            facts,committed:None,custody:AndroidSingleCreateCustody::SqliteFailed(failure.close_children_retaining())})};
    let mut owner=match AndroidOriginalJournal::prepare(sqlite,maximum,deadline){Ok(owner)=>owner,Err(failure)=>
        return Err(AndroidSingleCreateFailure{status:503,phase:"original_business",error:ReconcileError::Invariant("Android original Journal prepare failed"),
            facts,committed:None,custody:AndroidSingleCreateCustody::JournalFailed(failure.close_children_retaining())})};
    let mut phase="baseline";let mut status=503;let mut committed=None;
    let work=(|| -> Result<WebDavCommit> {
        let (baseline,device)=owner.read_create_baseline(space)?;
        phase="http_preconditions";
        if let Err(code)=admit(&baseline){status=code;return Err(ReconcileError::Invariant("Android CREATE request precondition refused"));}
        // Collision semantics are portable/casefolded, not just byte spelling.
        if baseline.entries.values().any(|entry|entry.path.collision_key()==path.collision_key()) {
            status=409;return Err(ReconcileError::Invariant("Android single CREATE refuses existing destination"));
        }
        if let Some(parent)=path.parent(){if !baseline.entries.values().any(|entry|entry.path==parent&&entry.kind==EntryKind::Directory){
            status=409;return Err(ReconcileError::Invariant("Android CREATE parent must already exist"));}}
        let content_id:ContentId=upload.content_id().parse()?;
        let content=FileManifest{format_version:FORMAT_VERSION,chunking:"fastcdc-2020-v1".into(),hash_algorithm:"blake3".into(),
            compression:"none".into(),content_id:content_id.clone(),length:u64::from(length),
            chunks:vec![ChunkRef{content_id:content_id.clone(),length}]};content.validate()?;
        let id=EntryId::random()?;let entry=Entry{entry_id:id.clone(),path:path.clone(),kind:EntryKind::File,content:Some(content.clone()),metadata:None};
        let sequence=baseline.version_vector.get(&device).checked_add(1).ok_or(ReconcileError::Invariant("Android CREATE sequence overflow"))?;
        let timestamp=crate::now_ms()?;
        let operation=Operation::new(OperationPayload{format_version:FORMAT_VERSION,space_id:space.clone(),origin_device_id:device.clone(),
            origin_seq:sequence,causal:baseline.version_vector.clone(),change:Change::Put{entry:entry.clone()},created_at_ms:timestamp})?;
        let mut planned=baseline.clone();planned.entries.insert(id.clone(),entry);planned.version_vector.observe(device,sequence);planned.validate()?;
        let observed=observations(&baseline,&before,path,&content,&id,&planned)?;
        // Repeat HTTP lock expiry/conditions on the unchanged SQL generation
        // after bounded planning, still before first CAS/target/history effect.
        if owner.read_create_baseline(space)?.0!=baseline{return Err(ReconcileError::Unstable);}
        if let Err(code)=admit(&baseline){status=code;return Err(ReconcileError::Invariant("Android CREATE final request precondition refused"));}
        phase="cas";status=503;
        match owner.read_cas_object(&content_id)? {
            Some(bytes)=>{if bytes!=upload.bytes(){return Err(ReconcileError::Unstable);}facts.existing_cas_verified=true;},
            None=>{
                facts.cas_stage_attempted=true;
                match owner.stage_cas_object(&content_id,upload.bytes()){
                    Ok(_)=>facts.cas_stage_completed=true,
                    Err(failure)=>{facts.cas_stage_completed=failure.completed_stage.is_some();return Err(failure.error.into());}
                }
                match owner.publish_cas_object(&content_id){
                    Ok(_)=>facts.cas_publication=AndroidCasPublicationFacts{link_call_attempted:true,link_call_succeeded:true,
                        slot_verified:true,parent_synced:true,content_verified:true},
                    Err(failure)=>{facts.cas_publication=failure.facts;return Err(failure.error.into());}
                }
            }
        }
        phase="history";
        let result=owner.create_target_with_history(&baseline,&planned,&[operation],timestamp,&observed,path);
        facts.history=owner.history_transaction_progress().cloned();
        let receipt=result.map_err(|failure|ReconcileError::from(failure.error))?;
        let result=WebDavCommit{transaction_id:receipt.generation().clone(),snapshot_id:receipt.snapshot().clone(),
            local_committed:true,remote_backup_complete:false};committed=Some(result.clone());
        if Instant::now()>=work_end{return Err(ReconcileError::Invariant("Android CREATE committed beyond work budget"));}
        Ok(result)
    })();
    let closed=owner.close_retaining();
    match (work,closed){
        (Ok(result),Ok(originals)) if Instant::now()<deadline=>Ok(AndroidSingleCreateClosed{committed:result,facts,originals}),
        (work,terminal)=>{
            let error=match work{Err(error)=>error,Ok(_)=>ReconcileError::Invariant("Android CREATE actual close or original deadline failed")};
            let custody=match terminal{Ok(closed)=>AndroidSingleCreateCustody::JournalClosed(closed),
                Err(failure)=>{status=503;AndroidSingleCreateCustody::JournalFailed(failure)}};
            if committed.is_some()||Instant::now()>=deadline{status=503;}
            Err(AndroidSingleCreateFailure{status,phase,error,facts,committed,custody})
        }
    }
}
