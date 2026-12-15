//! Callable authenticated original-owner seam. Current ordinary dispatch keeps
//! Android unqualified writes501 before native acquisition/mutation. This seam
//! is consumed only by an independently qualified same-thread gateway owner;
//! source delivery is not that qualification and installs no global flag.
use super::{Runtime,Locks,Request,Connection,http,webdav,find_manifest,evaluate_manifest_conditions};
use std::{io::{self,Read,Write},time::Instant,path::Path};
use sync_extend_core_model::{Manifest,limits::LocalLimits};
use sync_extend_reconcile::{create_android_single_file,AndroidSingleCreateClosed,AndroidSingleCreateFailure};
use sync_extend_reconcile::{replace_android_single_file,AndroidSingleReplaceClosed,AndroidSingleReplaceFailure};
use sync_extend_platform_fs::{AndroidNativeResourcePrefix,AndroidNativeResourceCloseFailure,ClosedUnixOriginalResources};

/// Original live/failed custody is returned to the gateway owner, never reduced
/// to a status integer or automatically retried. A response transport failure
/// after a real local commit still retains Created and its explicit FD terminal.
#[must_use = "the same gateway owner must retain the original terminal and stop on uncertainty"]
pub(crate) struct AndroidCreateHttpTerminal {
    pub response: Result<(),u16>,
    pub response_error: Option<io::Error>,
    pub created: Option<AndroidSingleCreateClosed>,
    pub failed: Option<AndroidSingleCreateFailure>,
    pub refused_close: Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
}
fn refused(prefix:AndroidNativeResourcePrefix,status:u16)->AndroidCreateHttpTerminal {
    let close=prefix.close_retaining();let status=if close.is_ok(){status}else{503};
    AndroidCreateHttpTerminal{response:Err(status),response_error:None,created:None,failed:None,refused_close:Some(close)}
}
struct OriginalBody<'a>{stream:&'a mut Connection,expect:bool,started:bool}
impl Read for OriginalBody<'_>{
    fn read(&mut self,bytes:&mut [u8])->io::Result<usize>{
        if !self.started{
            // Keep native baseline work outside the original ten-second BODY
            // phase. Start it once, at the first actual bounded network read.
            self.started=true;self.stream.begin_body()?;
            if self.expect{self.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;}
        }
        self.stream.read(bytes)
    }
}

/// Business completion and transport observations are independent. A real
/// commit and its original terminal remain owned after a partial response.
#[must_use = "retain the actual replacement and response failure terminals"]
pub(crate) struct AndroidReplaceHttpTerminal {
    pub response: Result<(),u16>,
    pub response_error: Option<io::Error>,
    /// Some only after ALL response writes returned Ok; response_started alone
    /// is never proof that even the complete status line reached the socket.
    pub response_status_written: Option<u16>,
    pub response_completed: bool,
    pub replaced: Option<AndroidSingleReplaceClosed>,
    pub failed: Option<AndroidSingleReplaceFailure>,
    pub refused_close: Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
}
fn refused_replace(prefix:AndroidNativeResourcePrefix,status:u16)->AndroidReplaceHttpTerminal {
    let terminal=prefix.close_retaining();let status=if terminal.is_ok(){status}else{503};
    AndroidReplaceHttpTerminal {response:Err(status),response_error:None,response_status_written:None,
        response_completed:false,replaced:None,failed:None,refused_close:Some(terminal)}
}

/// Exact authenticated existing-file continuation of the finite original
/// gateway. It does not change ordinary Android dispatch or CREATE admission.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_original_replace(runtime:&Runtime,limits:&LocalLimits,locks:&mut Locks,
    account:&str,request:&Request,stream:&mut Connection,prefix:AndroidNativeResourcePrefix,
    deadline:Instant,expected_snapshot:&sync_extend_core_model::SnapshotId)->AndroidReplaceHttpTerminal {
    let admission=(|| {
        if request.method!="PUT"{return Err(501u16);}
        let authorized=runtime.listener.authorize(account,&request.target,true).map_err(|_|403u16)?;
        if authorized.export_root||authorized.path.is_none(){return Err(405u16);}
        if runtime.spaces.get(&authorized.space_id).map(|p|p.as_path())!=Some(Path::new("/data/adb/sync-extend-native/state"))||
            runtime.uploads!=Path::new("/data/adb/sync-extend-native/uploads"){return Err(501u16);}
        if !request.headers.contains_key("content-length"){return Err(411u16);}
        if request.header("content-range").is_some(){return Err(400u16);}
        if request.content_length==0||request.content_length>authorized.max_upload_bytes||request.content_length>4*1024*1024{return Err(413u16);}
        if limits.validate().is_err()||Instant::now()>=deadline{return Err(503u16);}
        if request.header("expect").is_some_and(|value|!value.eq_ignore_ascii_case("100-continue")){return Err(417u16);}
        Ok(authorized)
    })();
    let authorized=match admission{Ok(value)=>value,Err(status)=>return refused_replace(prefix,status)};
    let path=authorized.path.as_ref().expect("authorized existing file scope");
    let result=replace_android_single_file(prefix,&mut OriginalBody {stream,expect:request.header("expect").is_some(),started:false},
        &authorized.space_id,path,request.content_length as u32,limits,deadline,|manifest:&Manifest| {
            if manifest.root().map_err(|_|503u16)?!=*expected_snapshot{return Err(409u16);}
            let entry=find_manifest(manifest,Some(path));
            let tag=entry.map(webdav::resource_etag).transpose().map_err(|_|500u16)?;
            if !webdav::if_match(request.header("if-match"),tag.as_deref()).map_err(|_|400u16)?||
                !webdav::if_none_match(request.header("if-none-match"),tag.as_deref()).map_err(|_|400u16)?{return Err(412u16);}
            let tokens=evaluate_manifest_conditions(runtime,locks,account,&authorized,manifest,request.header("if"))?;
            let collection=entry.is_some_and(|entry|entry.kind==sync_extend_core_model::EntryKind::Directory);
            if !locks.allowed(account,&authorized,&tokens,collection){return Err(423u16);}
            match entry {
                Some(entry) if entry.kind==sync_extend_core_model::EntryKind::File=>Ok(()),
                Some(_)=>Err(405u16),None=>Err(409u16),
            }
        });
    let mut terminal=AndroidReplaceHttpTerminal {response:Err(503),response_error:None,response_status_written:None,
        response_completed:false,replaced:None,failed:None,refused_close:None};
    match result {
        Ok(replaced)=>{
            // Original native/SQL close is already complete. Keep the entire
            // receipt owner while writing, flushing and later closing sockets.
            let written=if !replaced.committed.local_committed||replaced.committed.remote_backup_complete {
                Err(io::Error::other("Android REPLACE committed flags differ"))
            }else{http::response(stream,204,b"",&[
                ("X-SyncExtend-Transaction",replaced.committed.transaction_id.to_string()),
                ("X-SyncExtend-Snapshot",replaced.committed.snapshot_id.to_string()),
                ("X-SyncExtend-Local-Committed","true".into()),
                ("X-SyncExtend-Remote-Backup-Complete","false".into())],false)};
            let written=written.and_then(|()| {terminal.response_status_written=Some(204);stream.flush()});
            terminal.response=match written {Ok(())=>{terminal.response_completed=true;Ok(())},
                Err(error)=>{terminal.response_error=Some(error);Err(500)}};
            terminal.replaced=Some(replaced);
        }
        Err(failure)=>{
            let progress=failure.facts.progress.as_ref();
            let confirmed=progress.is_some_and(|p|p.history==sync_extend_journal::AndroidHistorySqlOutcome::Confirmed);
            let called=progress.is_some_and(|p|p.history!=sync_extend_journal::AndroidHistorySqlOutcome::NotCalled);
            let pending_called=progress.is_some_and(|p|p.reservation!=sync_extend_journal::AndroidHistorySqlOutcome::NotCalled);
            let partial=pending_called||failure.facts.cas_stage_attempted||failure.facts.cas_publication.link_call_attempted;
            let status=if partial||!failure.actual_originals_closed(){503}else{failure.status};
            if status==503 {
                let body=serde_json::to_vec(&serde_json::json!({"format_version":1,"phase":failure.phase,
                    "local_committed":confirmed||failure.committed.is_some(),"may_have_committed":called,
                    "reservation_may_have_committed":pending_called,
                    "namespace_switch_attempted":progress.is_some_and(|p|p.exchange_attempted),
                    "namespace_switch_confirmed":progress.is_some_and(|p|p.exchange_succeeded),
                    "original_resources_closed":failure.actual_originals_closed(),"need_explicit_recovery":true,
                    "remote_backup_complete":false})).map_err(io::Error::other);
                let written=body.and_then(|body|http::response(stream,503,&body,&[("Content-Type","application/json".into())],false))
                    .and_then(|()|{terminal.response_status_written=Some(503);stream.flush()});
                terminal.response=match written {Ok(())=>{terminal.response_completed=true;Ok(())},
                    Err(error)=>{terminal.response_error=Some(error);Err(500)}};
            }else{terminal.response=Err(status);}
            terminal.failed=Some(failure);
        }
    }
    terminal
}

/// This is an internal continuation of an ALREADY Basic-authenticated request
/// under a live qualified original owner. It reauthorizes the exact account,
/// export and path against the current listener; no serialized AuthorizedPath
/// or caller status is trusted. The prefix must be acquired for this path's
/// existing parent on this very worker and remain on it through explicit close.
/// This function is callable now; ordinary serve does not yet issue its owner.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_original_create(runtime:&Runtime,limits:&LocalLimits,locks:&mut Locks,
    account:&str,request:&Request,stream:&mut Connection,prefix:AndroidNativeResourcePrefix,
    deadline:Instant,expected_snapshot:&sync_extend_core_model::SnapshotId)->AndroidCreateHttpTerminal {
    let admission=(|| {
        if request.method!="PUT"{return Err(501u16);}
        let authorized=runtime.listener.authorize(account,&request.target,true).map_err(|_|403u16)?;
        if authorized.export_root||authorized.path.is_none(){return Err(405u16);}
        if runtime.spaces.get(&authorized.space_id).map(|p|p.as_path())!=Some(Path::new("/data/adb/sync-extend-native/state"))||
            runtime.uploads!=Path::new("/data/adb/sync-extend-native/uploads") {return Err(501u16);}
        if !request.headers.contains_key("content-length"){return Err(411u16);}
        if request.header("content-range").is_some(){return Err(400u16);}
        if request.content_length==0||request.content_length>authorized.max_upload_bytes||request.content_length>4*1024*1024{
            return Err(413u16);
        }
        if limits.validate().is_err()||Instant::now()>=deadline{return Err(503u16);}
        if request.header("expect").is_some_and(|value|!value.eq_ignore_ascii_case("100-continue")){return Err(417u16);}
        Ok(authorized)
    })();
    let authorized=match admission{Ok(value)=>value,Err(status)=>return refused(prefix,status)};
    let path=authorized.path.as_ref().expect("admitted file path");
    let result=create_android_single_file(prefix,&mut OriginalBody{stream,expect:request.header("expect").is_some(),started:false},
        &authorized.space_id,path,request.content_length as u32,limits,deadline,
        |manifest:&Manifest|{
            if manifest.root().map_err(|_|503u16)?!=*expected_snapshot{return Err(409u16);}
            // Same If/ETag and listener-local lock evaluator as ordinary PUT;
            // mutation-only form cannot borrow/write the active body stream.
            let entry=find_manifest(manifest,Some(path));
            let tag=entry.map(webdav::resource_etag).transpose().map_err(|_|500u16)?;
            if !webdav::if_match(request.header("if-match"),tag.as_deref()).map_err(|_|400u16)?||
                !webdav::if_none_match(request.header("if-none-match"),tag.as_deref()).map_err(|_|400u16)?{return Err(412u16);}
            let tokens=evaluate_manifest_conditions(runtime,locks,account,&authorized,manifest,request.header("if"))?;
            let collection=entry.is_some_and(|entry|entry.kind==sync_extend_core_model::EntryKind::Directory);
            if !locks.allowed(account,&authorized,&tokens,collection){return Err(423u16);}
            if entry.is_some(){return Err(409u16);}
            Ok(())
        });
    match result{
        Ok(created)=>{
            let written=if !created.committed.local_committed||created.committed.remote_backup_complete{
                Err(io::Error::other("Android original committed flags differ"))
            }else{http::response(stream,201,b"",&[
                ("X-SyncExtend-Transaction",created.committed.transaction_id.to_string()),
                ("X-SyncExtend-Snapshot",created.committed.snapshot_id.to_string()),
                ("X-SyncExtend-Local-Committed","true".into()),
                ("X-SyncExtend-Remote-Backup-Complete","false".into()),
            ],false)};
            let (response,response_error)=match written{Ok(())=>(Ok(()),None),Err(error)=>(Err(500u16),Some(error))};
            AndroidCreateHttpTerminal{response,response_error,created:Some(created),failed:None,refused_close:None}
        },
        Err(failure)=>{
            let history=failure.facts.history.as_ref();
            let confirmed=history.is_some_and(|h|h.history==sync_extend_journal::AndroidHistorySqlOutcome::Confirmed);
            let called=history.is_some_and(|h|h.history!=sync_extend_journal::AndroidHistorySqlOutcome::NotCalled);
            let linked=history.is_some_and(|h|h.creator.link_call_succeeded);
            let partial=called||linked||failure.facts.cas_publication.link_call_succeeded||failure.facts.cas_stage_attempted;
            let status=if partial||!failure.actual_originals_closed(){503}else{failure.status};
            let mut response_error=None;
            let response=if status==503 {
                // Fixed facts only: no credential, exception/path, SQL intent,
                // serialized live issuer, body or raw FD is returned/logged.
                let body=serde_json::to_vec(&serde_json::json!({"format_version":1,"phase":failure.phase,
                    "local_committed":confirmed||failure.committed.is_some(),"may_have_committed":called,
                    "target_link_succeeded":linked,"original_resources_closed":failure.actual_originals_closed(),
                    "need_explicit_recovery":true,"remote_backup_complete":false}));
                match body{Ok(body)=>match http::response(stream,503,&body,&[("Content-Type","application/json".into())],false){
                    Ok(())=>Ok(()),Err(error)=>{response_error=Some(error);Err(500u16)}
                },Err(_)=>Err(500u16)}
            }else{Err(status)};
            AndroidCreateHttpTerminal{response,response_error,created:None,failed:Some(failure),refused_close:None}
        }
    }
}

// Directory continuation: independent typed custody, no changes to file PUT.
struct DirectoryHttpCustody {
    created: Option<sync_extend_reconcile::AndroidSingleDirectoryClosed>,
    failed: Option<sync_extend_reconcile::AndroidSingleDirectoryFailure>,
    refused_close: Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
    refused_prefix: Option<AndroidNativeResourcePrefix>,
    response: Result<(),u16>,
    response_error: Option<io::Error>,
    response_status_written: Option<u16>,
    response_completed: bool,
}
/// Whole-root retention includes receipt/closed witness after ordinary Drop.
/// No callback or error projection can turn a partial effect into success.
pub(crate) struct AndroidDirectoryHttpTerminal(std::mem::ManuallyDrop<Box<DirectoryHttpCustody>>);
impl AndroidDirectoryHttpTerminal {
    fn new(prefix:AndroidNativeResourcePrefix)->Self {
        Self(std::mem::ManuallyDrop::new(Box::new(DirectoryHttpCustody {
            created:None,failed:None,refused_close:None,refused_prefix:Some(prefix),
            response:Err(503),response_error:None,response_status_written:None,response_completed:false })))
    }
    pub(crate) fn created(&self)->Option<&sync_extend_reconcile::AndroidSingleDirectoryClosed>{self.0.created.as_ref()}
    pub(crate) fn failed(&self)->Option<&sync_extend_reconcile::AndroidSingleDirectoryFailure>{self.0.failed.as_ref()}
    pub(crate) fn response_completed(&self)->bool{self.0.response_completed}
    pub(crate) fn response_status_written(&self)->Option<u16>{self.0.response_status_written}
    pub(crate) fn response_error(&self)->Option<&io::Error>{self.0.response_error.as_ref()}
    pub(crate) fn response(&self)->Result<(),u16>{self.0.response}
    pub(crate) fn refused_closed(&self)->bool{self.0.refused_close.as_ref().is_some_and(Result::is_ok)}
    fn refuse(mut self,status:u16,deadline:Instant)->Self {
        // An expired close admission retains the exact live prefix in this root.
        if Instant::now()<deadline {
            if let Some(prefix)=self.0.refused_prefix.take(){
                self.0.refused_close=Some(prefix.close_directory_retaining(deadline));
            }
        }
        self.0.response=Err(if self.refused_closed(){status}else{503});self
    }
}
fn directory_http_fence(deadline:Instant)->io::Result<()> {
    if Instant::now()>=deadline{Err(io::Error::new(io::ErrorKind::TimedOut,"directory HTTP original deadline"))}else{Ok(())}
}
fn directory_request_admission(request:&Request)->Result<(),u16>{
    if request.method!="MKCOL"{return Err(501);}
    if request.content_length!=0||request.header("expect").is_some()||request.header("content-range").is_some(){return Err(400);}
    Ok(())
}
fn directory_manifest_admission(runtime:&Runtime,locks:&mut Locks,account:&str,
    authorized:&sync_extend_core_model::webdav::AuthorizedWebDavPath,request:&Request,
    manifest:&Manifest,expected:&sync_extend_core_model::SnapshotId)->Result<(),u16>{
    let again=runtime.listener.authorize(account,&request.target,true).map_err(|_|403u16)?;
    if again!=*authorized||manifest.space_id!=authorized.space_id{return Err(403);}
    if manifest.root().map_err(|_|503u16)?!=*expected{return Err(412);}
    let path=authorized.path.as_ref().ok_or(405u16)?;
    let entry=find_manifest(manifest,Some(path));
    let tag=entry.map(webdav::resource_etag).transpose().map_err(|_|500u16)?;
    if !webdav::if_match(request.header("if-match"),tag.as_deref()).map_err(|_|400u16)?||
        !webdav::if_none_match(request.header("if-none-match"),tag.as_deref()).map_err(|_|400u16)?{return Err(412);}
    let tokens=evaluate_manifest_conditions(runtime,locks,account,authorized,manifest,request.header("if"))?;
    if !locks.allowed(account,authorized,&tokens,true){return Err(423);}
    if entry.is_some(){return Err(405);}
    if let Some(parent)=path.parent(){
        if !manifest.entries.values().any(|entry|entry.path==parent&&entry.kind==sync_extend_core_model::EntryKind::Directory){return Err(409);}
    }
    Ok(())
}
fn directory_write_response(terminal:&mut AndroidDirectoryHttpTerminal,stream:&mut Connection,
    deadline:Instant,status:u16,body:&[u8],headers:&[(&str,String)]){
    let written=(||->io::Result<()>{
        directory_http_fence(deadline)?;
        http::response(stream,status,body,headers,false)?;
        // Complete status/header/body writes, independently of flush success.
        terminal.0.response_status_written=Some(status);
        directory_http_fence(deadline)?;stream.flush()?;directory_http_fence(deadline)
    })();
    match written {Ok(())=>{terminal.0.response=Ok(());terminal.0.response_completed=true;},
        Err(error)=>{terminal.0.response_error=Some(error);terminal.0.response=Err(500);}}
}
/// Invoked only by the separately authenticated finite directory gateway.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_original_directory(runtime:&Runtime,limits:&LocalLimits,locks:&mut Locks,
    account:&str,request:&Request,stream:&mut Connection,prefix:AndroidNativeResourcePrefix,
    deadline:Instant,expected:&sync_extend_core_model::SnapshotId)->AndroidDirectoryHttpTerminal{
    let mut terminal=AndroidDirectoryHttpTerminal::new(prefix);
    let admission=(||->Result<sync_extend_core_model::webdav::AuthorizedWebDavPath,u16>{
        directory_request_admission(request)?;
        let authorized=runtime.listener.authorize(account,&request.target,true).map_err(|_|403u16)?;
        if authorized.export_root||authorized.path.is_none(){return Err(405);}
        if runtime.spaces.get(&authorized.space_id).map(|path|path.as_path())!=Some(Path::new("/data/adb/sync-extend-native/state"))||
            runtime.uploads!=Path::new("/data/adb/sync-extend-native/uploads"){return Err(501);}
        if limits.validate().is_err()||Instant::now()>=deadline{return Err(503);}
        Ok(authorized)
    })();
    let authorized=match admission{Ok(value)=>value,Err(status)=>return terminal.refuse(status,deadline)};
    let path=authorized.path.as_ref().expect("authorized directory component");
    let result=sync_extend_reconcile::create_android_single_directory_checked(
        terminal.0.refused_prefix.take().expect("same once prefix"),&authorized.space_id,path,expected,limits,deadline,
        |manifest|directory_manifest_admission(runtime,locks,account,&authorized,request,manifest,expected));
    match result{
        Ok(created)=>{
            // Put the actual success in the whole-root BEFORE any fallible
            // response projection; generic Drop never destroys the receipt.
            terminal.0.created=Some(created);
            let created=terminal.created().expect("rooted success");
            let Some(commit)=created.committed() else{return terminal;};
            if !commit.local_committed||commit.remote_backup_complete||!created.actual_originals_closed()||created.status()!=201{return terminal;}
            let headers=[("X-SyncExtend-Transaction",commit.transaction_id.to_string()),
                ("X-SyncExtend-Snapshot",commit.snapshot_id.to_string()),
                ("X-SyncExtend-Local-Committed","true".into()),("X-SyncExtend-Remote-Backup-Complete","false".into())];
            directory_write_response(&mut terminal,stream,deadline,201,b"",&headers);
        }
        Err(failure)=>{
            terminal.0.failed=Some(failure);
            let failure=terminal.failed().expect("rooted original failure");
            let progress=failure.journal_terminal().map(|owner|owner.progress());
            let called=progress.is_some_and(|p|p.reservation!=sync_extend_journal::AndroidDirectorySqlOutcome::NotCalled||
                p.phase_outcomes.iter().any(|outcome|*outcome!=sync_extend_journal::AndroidDirectorySqlOutcome::NotCalled)||
                p.history!=sync_extend_journal::AndroidDirectorySqlOutcome::NotCalled||
                p.native.as_ref().is_some_and(|n|n.mkdir_attempted||n.publish_attempted));
            let status=if called||!failure.actual_originals_closed(){503}else{failure.status()};
            let body=if status==503 {Some(serde_json::to_vec(&failure.summary()).map_err(io::Error::other))}else{None};
            terminal.0.response=Err(status);
            if let Some(body)=body {
                match body {
                    Ok(body) if body.len()<=2048=>directory_write_response(&mut terminal,stream,deadline,503,&body,&[("Content-Type","application/json".into())]),
                    Ok(_)=>terminal.0.response_error=Some(io::Error::new(io::ErrorKind::InvalidData,"directory summary bound")),
                    Err(error)=>terminal.0.response_error=Some(error),
                }
            }
        }
    }
    terminal
}

// File DELETE continuation: independent typed custody, all prior purposes retained.
struct DeleteHttpCustody {
    deleted: Option<sync_extend_reconcile::AndroidSingleDeleteClosed>,
    failed: Option<sync_extend_reconcile::AndroidSingleDeleteFailure>,
    refused_close: Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
    refused_prefix: Option<AndroidNativeResourcePrefix>,
    response: Result<(),u16>,
    response_error: Option<io::Error>,
    response_status_written: Option<u16>,
    response_completed: bool,
}
/// Whole-root retention includes receipt/closed witness after ordinary Drop.
/// No callback or error projection can turn a partial effect into success.
pub(crate) struct AndroidFileDeleteHttpTerminal(std::mem::ManuallyDrop<Box<DeleteHttpCustody>>);
impl AndroidFileDeleteHttpTerminal {
    fn new(prefix:AndroidNativeResourcePrefix)->Self {
        Self(std::mem::ManuallyDrop::new(Box::new(DeleteHttpCustody {
            deleted:None,failed:None,refused_close:None,refused_prefix:Some(prefix),
            response:Err(503),response_error:None,response_status_written:None,response_completed:false })))
    }
    pub(crate) fn deleted(&self)->Option<&sync_extend_reconcile::AndroidSingleDeleteClosed>{self.0.deleted.as_ref()}
    pub(crate) fn failed(&self)->Option<&sync_extend_reconcile::AndroidSingleDeleteFailure>{self.0.failed.as_ref()}
    pub(crate) fn response_completed(&self)->bool{self.0.response_completed}
    pub(crate) fn response_status_written(&self)->Option<u16>{self.0.response_status_written}
    pub(crate) fn response_error(&self)->Option<&io::Error>{self.0.response_error.as_ref()}
    pub(crate) fn response(&self)->Result<(),u16>{self.0.response}
    pub(crate) fn refused_closed(&self)->bool{self.0.refused_close.as_ref().is_some_and(Result::is_ok)}
    fn refuse(mut self,status:u16,deadline:Instant)->Self {
        // An expired close admission retains the exact live prefix in this root.
        if Instant::now()<deadline {
            if let Some(prefix)=self.0.refused_prefix.take(){
                self.0.refused_close=Some(prefix.close_file_delete_retaining(deadline));
            }
        }
        self.0.response=Err(if self.refused_closed(){status}else{503});self
    }
}
fn delete_http_fence(deadline:Instant)->io::Result<()> {
    if Instant::now()>=deadline{Err(io::Error::new(io::ErrorKind::TimedOut,"delete HTTP original deadline"))}else{Ok(())}
}
fn delete_request_admission(request:&Request)->Result<(),u16>{
    if request.method!="DELETE"{return Err(501);}
    if request.content_length!=0||request.header("expect").is_some()||request.header("content-range").is_some(){return Err(400);}
    Ok(())
}
fn delete_parent_admission(manifest:&Manifest,path:&sync_extend_core_model::PortablePath)->Result<(),u16>{
    if let Some(parent)=path.parent(){
        if !manifest.entries.values().any(|entry|entry.path==parent&&entry.kind==sync_extend_core_model::EntryKind::Directory){return Err(409);}
    }
    Ok(())
}
fn delete_manifest_admission(runtime:&Runtime,locks:&mut Locks,account:&str,
    authorized:&sync_extend_core_model::webdav::AuthorizedWebDavPath,request:&Request,
    manifest:&Manifest,expected:&sync_extend_core_model::SnapshotId,entry_id:&sync_extend_core_model::EntryId)->Result<(),u16>{
    let again=runtime.listener.authorize(account,&request.target,true).map_err(|_|403u16)?;
    if again!=*authorized||manifest.space_id!=authorized.space_id{return Err(403);}
    if manifest.root().map_err(|_|503u16)?!=*expected{return Err(412);}
    let path=authorized.path.as_ref().ok_or(405u16)?;
    let entry=find_manifest(manifest,Some(path));
    let entry=entry.ok_or(404u16)?;
    if entry.entry_id!=*entry_id{return Err(412);}
    if entry.kind!=sync_extend_core_model::EntryKind::File||entry.content.is_none(){return Err(405);}
    delete_parent_admission(manifest,path)?;
    let tag=Some(webdav::resource_etag(entry).map_err(|_|500u16)?);
    if !webdav::if_match(request.header("if-match"),tag.as_deref()).map_err(|_|400u16)?||
        !webdav::if_none_match(request.header("if-none-match"),tag.as_deref()).map_err(|_|400u16)?{return Err(412);}
    let tokens=evaluate_manifest_conditions(runtime,locks,account,authorized,manifest,request.header("if"))?;
    if !locks.allowed(account,authorized,&tokens,true){return Err(423);}
    Ok(())
}
fn delete_write_response(terminal:&mut AndroidFileDeleteHttpTerminal,stream:&mut Connection,
    deadline:Instant,status:u16,body:&[u8],headers:&[(&str,String)]){
    let written=(||->io::Result<()>{
        delete_http_fence(deadline)?;
        http::response(stream,status,body,headers,false)?;
        // Complete status/header/body writes, independently of flush success.
        terminal.0.response_status_written=Some(status);
        delete_http_fence(deadline)?;stream.flush()?;delete_http_fence(deadline)
    })();
    match written {Ok(())=>{terminal.0.response=Ok(());terminal.0.response_completed=true;},
        Err(error)=>{terminal.0.response_error=Some(error);terminal.0.response=Err(500);}}
}
/// Invoked only by the separately authenticated finite file DELETE gateway.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_original_delete(runtime:&Runtime,limits:&LocalLimits,locks:&mut Locks,
    account:&str,request:&Request,stream:&mut Connection,prefix:AndroidNativeResourcePrefix,
    deadline:Instant,expected:&sync_extend_core_model::SnapshotId,entry_id:&sync_extend_core_model::EntryId)->AndroidFileDeleteHttpTerminal{
    let mut terminal=AndroidFileDeleteHttpTerminal::new(prefix);
    let admission=(||->Result<sync_extend_core_model::webdav::AuthorizedWebDavPath,u16>{
        delete_request_admission(request)?;
        let authorized=runtime.listener.authorize(account,&request.target,true).map_err(|_|403u16)?;
        if authorized.export_root||authorized.path.is_none(){return Err(405);}
        if runtime.spaces.get(&authorized.space_id).map(|path|path.as_path())!=Some(Path::new("/data/adb/sync-extend-native/state"))||
            runtime.uploads!=Path::new("/data/adb/sync-extend-native/uploads"){return Err(501);}
        if limits.validate().is_err()||Instant::now()>=deadline{return Err(503);}
        Ok(authorized)
    })();
    let authorized=match admission{Ok(value)=>value,Err(status)=>return terminal.refuse(status,deadline)};
    let path=authorized.path.as_ref().expect("authorized delete component");
    let result=sync_extend_reconcile::delete_android_single_file_checked(
        terminal.0.refused_prefix.take().expect("same once prefix"),&authorized.space_id,entry_id,path,expected,limits,deadline,
        |manifest|delete_manifest_admission(runtime,locks,account,&authorized,request,manifest,expected,entry_id));
    match result{
        Ok(deleted)=>{
            // Put the actual success in the whole-root BEFORE any fallible
            // response projection; generic Drop never destroys the receipt.
            terminal.0.deleted=Some(deleted);
            let deleted=terminal.deleted().expect("rooted success");
            let Some(commit)=deleted.committed() else{return terminal;};
            if !commit.local_committed||commit.remote_backup_complete||!deleted.actual_originals_closed()||deleted.status()!=204{return terminal;}
            let headers=[("X-SyncExtend-Transaction",commit.transaction_id.to_string()),
                ("X-SyncExtend-Snapshot",commit.snapshot_id.to_string()),
                ("X-SyncExtend-Local-Committed","true".into()),("X-SyncExtend-Remote-Backup-Complete","false".into())];
            delete_write_response(&mut terminal,stream,deadline,204,b"",&headers);
        }
        Err(failure)=>{
            terminal.0.failed=Some(failure);
            let failure=terminal.failed().expect("rooted original failure");
            let progress=failure.journal_terminal().map(|owner|owner.progress());
            let called=failure.native_terminal().and_then(|t|t.facts()).is_some_and(|n|n.link_attempted||n.rename_attempted)||progress.is_some_and(|p|p.reservation!=sync_extend_journal::AndroidFileDeleteSqlOutcome::NotCalled||
                p.phase_outcomes.iter().any(|outcome|*outcome!=sync_extend_journal::AndroidFileDeleteSqlOutcome::NotCalled)||
                p.history!=sync_extend_journal::AndroidFileDeleteSqlOutcome::NotCalled||
                p.native.as_ref().is_some_and(|n|n.link_attempted||n.rename_attempted));
            let status=if called||!failure.actual_originals_closed(){503}else{failure.status()};
            let body=if status==503 {Some(serde_json::to_vec(&failure.summary()).map_err(io::Error::other))}else{None};
            terminal.0.response=Err(status);
            if let Some(body)=body {
                match body {
                    Ok(body) if body.len()<=2048=>delete_write_response(&mut terminal,stream,deadline,503,&body,&[("Content-Type","application/json".into())]),
                    Ok(_)=>terminal.0.response_error=Some(io::Error::new(io::ErrorKind::InvalidData,"delete summary bound")),
                    Err(error)=>terminal.0.response_error=Some(error),
                }
            }
        }
    }
    terminal
}

// Explicit COPY: the source is read-authorized and the absent destination is
// write-authorized against one canonical export and the same original graph.
struct CopyHttpCustody {
    copied:Option<sync_extend_reconcile::AndroidSingleCopyClosed>,
    failed:Option<sync_extend_reconcile::AndroidSingleCopyFailure>,
    refused_prefix:Option<AndroidNativeResourcePrefix>,
    refused_close:Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
    response:Result<(),u16>,response_error:Option<io::Error>,
    response_attempted:bool,response_status_written:Option<u16>,response_completed:bool,
}
pub(crate) struct AndroidFileCopyHttpTerminal(std::mem::ManuallyDrop<Box<CopyHttpCustody>>);
impl AndroidFileCopyHttpTerminal {
    fn new(prefix:AndroidNativeResourcePrefix)->Self {
        Self(std::mem::ManuallyDrop::new(Box::new(CopyHttpCustody{copied:None,failed:None,
            refused_prefix:Some(prefix),refused_close:None,response:Err(503),response_error:None,
            response_attempted:false,response_status_written:None,response_completed:false})))
    }
    pub(crate) fn copied(&self)->Option<&sync_extend_reconcile::AndroidSingleCopyClosed>{self.0.copied.as_ref()}
    pub(crate) fn failed(&self)->Option<&sync_extend_reconcile::AndroidSingleCopyFailure>{self.0.failed.as_ref()}
    pub(crate) fn response(&self)->Result<(),u16>{self.0.response}
    pub(crate) fn response_attempted(&self)->bool{self.0.response_attempted}
    pub(crate) fn response_error(&self)->Option<&io::Error>{self.0.response_error.as_ref()}
    pub(crate) fn response_status_written(&self)->Option<u16>{self.0.response_status_written}
    pub(crate) fn response_completed(&self)->bool{self.0.response_completed}
    fn refuse(mut self,status:u16,deadline:Instant)->Self {
        if Instant::now()<deadline {
            if let Some(prefix)=self.0.refused_prefix.take(){self.0.refused_close=Some(prefix.close_file_copy_retaining(deadline));}
        }
        self.0.response=Err(if self.0.refused_close.as_ref().is_some_and(Result::is_ok){status}else{503});self
    }
}
fn copy_http_fence(deadline:Instant)->io::Result<()> {
    if Instant::now()>=deadline{Err(io::Error::new(io::ErrorKind::TimedOut,"COPY HTTP original deadline"))}else{Ok(())}
}
pub(super) fn copy_request_admission(request:&Request)->Result<(),u16>{
    if request.method!="COPY"{return Err(501);}
    if request.header("overwrite")!=Some("F")||request.header("depth")!=Some("0")||
        request.header("content-length")!=Some("0")||request.content_length!=0||
        request.header("expect").is_some()||request.header("content-range").is_some()||request.header("transfer-encoding").is_some(){return Err(400);}
    if request.header("destination").is_none(){return Err(400);}Ok(())
}
fn copy_authorized_paths(runtime:&Runtime,account:&str,request:&Request)
    ->Result<(sync_extend_core_model::webdav::AuthorizedWebDavPath,sync_extend_core_model::webdav::AuthorizedWebDavPath),u16>{
    let source=runtime.listener.authorize(account,&request.target,false).map_err(|_|403u16)?;
    let target=super::resource(runtime,account,request.header("destination").ok_or(400u16)?,true)?;
    if source.export_root||target.export_root{return Err(405);}
    if source.space_id!=target.space_id||source.export_name!=target.export_name{return Err(403);}
    let source_path=source.path.as_ref().ok_or(405u16)?;let target_path=target.path.as_ref().ok_or(405u16)?;
    if source_path.collision_key()==target_path.collision_key(){return Err(403);}Ok((source,target))
}
#[allow(clippy::too_many_arguments)]
fn copy_manifest_admission(runtime:&Runtime,locks:&mut Locks,account:&str,request:&Request,
    authorized:&(sync_extend_core_model::webdav::AuthorizedWebDavPath,sync_extend_core_model::webdav::AuthorizedWebDavPath),
    manifest:&Manifest,expected:&sync_extend_core_model::SnapshotId,entry_id:&sync_extend_core_model::EntryId)->Result<(),u16>{
    if copy_authorized_paths(runtime,account,request)?!=*authorized||manifest.space_id!=authorized.0.space_id{return Err(403);}
    if manifest.root().map_err(|_|503u16)?!=*expected{return Err(412);}
    let source=authorized.0.path.as_ref().ok_or(405u16)?;let target=authorized.1.path.as_ref().ok_or(405u16)?;
    let entry=find_manifest(manifest,Some(source)).ok_or(404u16)?;
    if entry.entry_id!=*entry_id{return Err(412);}
    if entry.kind!=sync_extend_core_model::EntryKind::File||entry.content.is_none(){return Err(405);}
    if manifest.entries.values().any(|entry|entry.path.collision_key()==target.collision_key()){return Err(412);}
    delete_parent_admission(manifest,source)?;delete_parent_admission(manifest,target)?;
    let tag=webdav::resource_etag(entry).map_err(|_|500u16)?;
    if !webdav::if_match(request.header("if-match"),Some(&tag)).map_err(|_|400u16)?||
        !webdav::if_none_match(request.header("if-none-match"),Some(&tag)).map_err(|_|400u16)?{return Err(412);}
    let tokens=evaluate_manifest_conditions(runtime,locks,account,&authorized.0,manifest,request.header("if"))?;
    if !locks.allowed(account,&authorized.0,&tokens,true)||!locks.allowed(account,&authorized.1,&tokens,true){return Err(423);}
    Ok(())
}
fn copy_write_response(terminal:&mut AndroidFileCopyHttpTerminal,stream:&mut Connection,deadline:Instant,
    status:u16,body:&[u8],headers:&[(&str,String)]){
    if terminal.0.response_attempted||stream.response_started{return;}
    terminal.0.response_attempted=true;
    let actual=(||->io::Result<()>{copy_http_fence(deadline)?;http::response(stream,status,body,headers,false)?;
        terminal.0.response_status_written=Some(status);copy_http_fence(deadline)?;stream.flush()?;copy_http_fence(deadline)})();
    match actual{Ok(())=>{terminal.0.response=Ok(());terminal.0.response_completed=true;},
        Err(error)=>{terminal.0.response_error=Some(error);terminal.0.response=Err(500);}}
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_original_copy(runtime:&Runtime,limits:&LocalLimits,locks:&mut Locks,
    account:&str,request:&Request,stream:&mut Connection,prefix:AndroidNativeResourcePrefix,
    deadline:Instant,expected:&sync_extend_core_model::SnapshotId,entry_id:&sync_extend_core_model::EntryId,
    source:&sync_extend_core_model::PortablePath,destination:&sync_extend_core_model::PortablePath)->AndroidFileCopyHttpTerminal{
    let mut terminal=AndroidFileCopyHttpTerminal::new(prefix);
    let admission=(||{
        copy_request_admission(request)?;
        let authorized=copy_authorized_paths(runtime,account,request)?;
        if authorized.0.path.as_ref()!=Some(source)||authorized.1.path.as_ref()!=Some(destination){return Err(403);}
        if runtime.spaces.get(&authorized.0.space_id).map(|p|p.as_path())!=Some(Path::new("/data/adb/sync-extend-native/state"))||
            runtime.uploads!=Path::new("/data/adb/sync-extend-native/uploads"){return Err(501);}
        if limits.validate().is_err()||Instant::now()>=deadline{return Err(503);}Ok(authorized)
    })();
    let authorized=match admission{Ok(value)=>value,Err(status)=>return terminal.refuse(status,deadline)};
    let result=sync_extend_reconcile::copy_android_single_file_checked(
        terminal.0.refused_prefix.take().expect("one original COPY handoff"),&authorized.0.space_id,entry_id,source,destination,expected,limits,deadline,
        |manifest|copy_manifest_admission(runtime,locks,account,request,&authorized,manifest,expected,entry_id));
    match result{
        Ok(copied)=>{
            terminal.0.copied=Some(copied);
            let copied=terminal.copied().expect("rooted actual COPY success");
            let Some(commit)=copied.committed() else{return terminal;};
            if !commit.local_committed||commit.remote_backup_complete||!copied.actual_originals_closed()||copied.status()!=201{return terminal;}
            let headers=[("X-SyncExtend-Transaction",commit.transaction_id.to_string()),("X-SyncExtend-Snapshot",commit.snapshot_id.to_string()),
                ("X-SyncExtend-Local-Committed","true".into()),("X-SyncExtend-Remote-Backup-Complete","false".into())];
            copy_write_response(&mut terminal,stream,deadline,201,b"",&headers);
        }
        Err(failure)=>{
            terminal.0.failed=Some(failure);
            let failure=terminal.failed().expect("rooted actual COPY failure");
            let progress=failure.journal_terminal().map(|owner|owner.progress());
            let called=progress.is_some_and(|p|p.reservation!=sync_extend_journal::AndroidFileCopySqlOutcome::NotCalled||
                p.phase_outcomes.iter().any(|v|*v!=sync_extend_journal::AndroidFileCopySqlOutcome::NotCalled)||
                p.history!=sync_extend_journal::AndroidFileCopySqlOutcome::NotCalled)||
                failure.native_terminal().and_then(|t|t.facts()).is_some_and(|n|n.open_attempted||n.link_attempted);
            let status=if called||!failure.actual_originals_closed(){503}else{failure.status()};
            terminal.0.response=Err(status);
            if status==503 {
                // Fixed SDK summary contains no paths, credentials, raw errors or memberships.
                let mut body=super::CopyJsonBuffer::<2048>::new();
                let encoded=serde_json::to_writer(&mut body,&terminal.failed().expect("rooted failure").summary()).map_err(io::Error::other);
                match encoded{Ok(())=>copy_write_response(&mut terminal,stream,deadline,503,body.as_bytes(),&[("Content-Type","application/json".into())]),
                    Err(error)=>terminal.0.response_error=Some(error)}
            }
        }
    }
    terminal
}
