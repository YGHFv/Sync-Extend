//! Explicit single-CREATE owner with opt-in finite method negotiation.
use super::{Runtime,Credentials,Connection,Request,Locks,http,
    dispatch_original_create,AndroidCreateHttpTerminal,dispatch_original_replace,AndroidReplaceHttpTerminal};
use std::{io,time::{Instant,Duration},path::Path,net::TcpListener};
use sync_extend_core_model::{SpaceId,SnapshotId,PortablePath,limits::LocalLimits};
use sync_extend_platform_fs::{AndroidNativeResourcePrefix,AndroidNativeResourceCloseFailure,
    ClosedUnixOriginalResources,UnixOriginalResourceCloseFailure,
    close_android_original_tcp_stream,close_android_original_tcp_listener};

/// Actual CREATE history/input and transport close witnesses remain owned
/// through the sole fallible CLI output. A summary alone is not that custody.
#[must_use = "keep actual CREATE request and socket terminals until final output"]
pub(crate) struct AndroidSingleCreateGatewayClosed {
    summary:serde_json::Value,
    request_terminal:AndroidCreateHttpTerminal,
    socket_terminals:Vec<Result<ClosedUnixOriginalResources,UnixOriginalResourceCloseFailure>>,
    prefix_terminal:Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
}
impl AndroidSingleCreateGatewayClosed {
    pub(crate) fn write_summary(&self,writer:&mut impl io::Write,deadline:Instant)->io::Result<()> {
        write_create_gateway_summary(&self.summary,writer,deadline)
    }
    pub(crate) fn retain_output_failure(self,error:io::Error) {
        // Retain the COMPLETE original success plus the actual output failure;
        // never replace the committed/closed witnesses with descriptive flags.
        let _=Box::leak(Box::new((self,error)));
    }
}
fn create_gateway_output_fence(deadline:Instant)->io::Result<()> {
    if Instant::now()>=deadline {
        Err(io::Error::new(io::ErrorKind::TimedOut,"CREATE gateway output original deadline"))
    }else{Ok(())}
}
fn write_create_gateway_summary(summary:&serde_json::Value,writer:&mut impl io::Write,
    deadline:Instant)->io::Result<()> {
    use std::io::Write as _;
    create_gateway_output_fence(deadline)?;
    let mut bytes=super::CopyJsonBuffer::<8192>::new();
    serde_json::to_writer(&mut bytes,summary).map_err(io::Error::other)?;
    let mut line=super::CopyJsonBuffer::<8193>::new();
    line.write_all(bytes.as_bytes())?;line.write_all(b"\n")?;
    create_gateway_output_fence(deadline)?;
    writer.write_all(line.as_bytes())?;
    create_gateway_output_fence(deadline)?;
    writer.flush()?;
    create_gateway_output_fence(deadline)
}

/// Typed original failure remains owned until caller's explicit process end.
/// Summary never serializes errors, configuration, credentials, body or paths.
#[must_use = "retain the original first failure and all actual close custody"]
pub(crate) struct AndroidSingleCreateGatewayFailure {
    pub phase:&'static str,
    pub first:Box<dyn std::error::Error>,
    pub prefix_terminal:Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
    pub request_terminal:Option<AndroidCreateHttpTerminal>,
    pub socket_terminals:Vec<Result<ClosedUnixOriginalResources,UnixOriginalResourceCloseFailure>>,
    pub request_consumed:bool,
    pub accepted_connections:u8,
    pub options_response_sent:bool,
    pub options_completed:bool,
}
impl AndroidSingleCreateGatewayFailure{
    pub(crate) fn write_summary(&self,writer:&mut impl io::Write,deadline:Instant)->io::Result<()> {
        // Refuse expired serialization before projecting the safe summary.
        create_gateway_output_fence(deadline)?;
        write_create_gateway_summary(&self.summary(),writer,deadline)
    }
    pub(crate) fn retain_output_failure(self,error:io::Error) {
        // self.first remains the actual first error; output is later custody.
        let _=Box::leak(Box::new((self,error)));
    }
    pub(crate) fn summary(&self)->serde_json::Value{
        serde_json::json!({"format_version":1,"operation":"android_single_create_gateway","completed":false,
            "phase":self.phase,"request_consumed":self.request_consumed,"accepted_connections":self.accepted_connections,
            "options_response_sent":self.options_response_sent,"options_completed":self.options_completed,
            "core_called":self.request_terminal.is_some(),"local_commit_observed":self.request_terminal.as_ref()
                .is_some_and(|terminal|terminal.created.is_some()||terminal.failed.as_ref().is_some_and(|failure|failure.committed.is_some()||
                    failure.facts.history.as_ref().is_some_and(|history|history.history==sync_extend_journal::AndroidHistorySqlOutcome::Confirmed))),
            "history_commit_may_have_been_called":self.request_terminal.as_ref().is_some_and(|terminal|
                terminal.created.is_some()||terminal.failed.as_ref().is_some_and(|failure|failure.facts.history.as_ref()
                    .is_some_and(|history|history.history!=sync_extend_journal::AndroidHistorySqlOutcome::NotCalled))),
            "prefix_explicit_close_attempted":self.prefix_terminal.is_some(),
            "socket_close_attempts":self.socket_terminals.len(),
            "socket_close_failures":self.socket_terminals.iter().filter(|result|result.is_err()).count(),
            "need_explicit_recovery":true,"automatic_retry":false,"native_Ready":false})
    }
}
fn refused(message:&'static str)->Box<dyn std::error::Error>{io::Error::other(message).into()}

struct DispatchRefusal{status:u16,first:Option<Box<dyn std::error::Error>>}
impl DispatchRefusal{fn status(status:u16)->Self{Self{status,first:None}}}
/// This new owner retains original protocol failures; ordinary serve's existing
/// protocol intentionally stays unchanged. No drain timeout becomes an error.
struct ProtocolFailure{first:Box<dyn std::error::Error>,later:Vec<io::Error>,status:u16}
impl std::fmt::Debug for ProtocolFailure{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
    f.debug_struct("AndroidOriginalProtocolFailure").field("first",&self.first).field("later",&self.later).field("status",&self.status).finish()}}
impl std::fmt::Display for ProtocolFailure{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("Android original protocol failure with retained first and later errors")}}
impl std::error::Error for ProtocolFailure{fn source(&self)->Option<&(dyn std::error::Error+'static)>{Some(self.first.as_ref())}}
fn protocol_refusal(connection:&mut Connection,status:u16,first:Option<Box<dyn std::error::Error>>,
    body:&[u8],headers:&[(&str,String)],head:bool)->ProtocolFailure{
    let first=first.unwrap_or_else(||refused("Android original request admission refused"));
    let mut later=Vec::new();
    if !connection.response_started{if let Err(error)=http::response(connection,status,body,headers,head){later.push(error);}}
    ProtocolFailure{first,later,status}
}
fn original_protocol(runtime:&Runtime,credentials:&Credentials,connection:&mut Connection,
    dispatch:impl FnOnce(&str,&Request,&mut Connection)->Result<(),DispatchRefusal>)->Result<(),ProtocolFailure>{
    let request=match Request::read(connection,runtime.listener.max_header_bytes){
        Ok(value)=>value,Err(first)=>return Err(protocol_refusal(connection,400,Some(Box::new(first)),b"invalid request",&[],false)),
    };
    let Some(account)=request.header("authorization").and_then(|header|credentials.authenticate(header)) else{
        return Err(protocol_refusal(connection,401,None,b"authentication required",
            &[("WWW-Authenticate",format!("Basic realm=\"SyncExtend {}\"",runtime.listener.listener_id))],request.method=="HEAD"));
    };
    if request.header("host")!=Some(runtime.listener.address.to_string().as_str()){
        return Err(protocol_refusal(connection,400,None,b"listener authority differs",&[],false));
    }
    match dispatch(account,&request,connection){
        Ok(())=>Ok(()),Err(failure)=>Err(protocol_refusal(connection,failure.status,failure.first,
            b"request refused; recheck resource state",&[],request.method=="HEAD")),
    }
}

/// Real main-command entry: one PUT connection, optionally preceded by exactly
/// one successful authenticated empty OPTIONS on the same restricted resource.
/// Every refusal (including401/framing/Host/path) consumes the remaining scope;
/// only actual successful OPTIONS response AND original close allow another accept.
/// All root/private input/namespace/TID/exclusion originals stay with the same
/// prefix through waiting and core; no probe or persisted row creates authority.
/// The caller starts the SINGLE deadline before invoking this function.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_android_original_create(config:&Path,space:&SpaceId,path:&PortablePath,
    expected:&SnapshotId,max_bytes:u32,allow_options:bool,deadline:Instant,limits:&LocalLimits)
    ->Result<AndroidSingleCreateGatewayClosed,AndroidSingleCreateGatewayFailure>{
    let mut phase="admission";let mut prefix=None;let mut listener=None;let mut connection=None;
    let mut request_terminal=None;let mut socket_terminals=Vec::new();let mut consumed=false;let mut acquisition_terminal=None;
    let mut core_first=None;let mut accepted_connections=0u8;
    let mut options_response_sent=false;let mut options_completed=false;
    let work=(|| ->Result<serde_json::Value,Box<dyn std::error::Error>>{
        let remaining=deadline.checked_duration_since(Instant::now()).unwrap_or_default();
        if config!=Path::new("/data/adb/sync-extend-native/state/webdav.json")||
            !(1..=4*1024*1024).contains(&max_bytes)||remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600){
            return Err(refused("explicit fixed Android single CREATE scope refused"));
        }
        limits.validate()?;phase="original_prefix";
        prefix=Some(match AndroidNativeResourcePrefix::acquire(Path::new(path.parent().as_ref().map_or("",|p|p.as_str()))){
            Ok(value)=>value,Err(mut failure)=>{
                let first=std::mem::replace(&mut failure.error,io::Error::other("retained Android acquisition error"));
                // Record the actual attempted terminal in the same explicit
                // result field used for a later prefix refusal/timeout.
                acquisition_terminal=Some(failure.close_retaining());
                return Err(first.into());
            }
        });
        phase="private_original_inputs";
        let original=prefix.as_mut().expect("acquired actual prefix");
        let config_bytes=original.read_gateway_input("webdav.json")?;
        let runtime=super::parse_original_bytes(&config_bytes)?;
        runtime.listener.validate()?;
        if !runtime.listener.enabled||!runtime.listener.address.ip().is_loopback()||
            runtime.host_loopback_tls.is_some()||runtime.listener_tls.is_some()||
            runtime.listener.request_timeout_secs!=10||runtime.credentials!=Path::new("/data/adb/sync-extend-native/state/webdav-credentials.json")||
            runtime.uploads!=Path::new("/data/adb/sync-extend-native/uploads")||runtime.spaces.len()!=1||
            runtime.spaces.get(space).map(|p|p.as_path())!=Some(Path::new("/data/adb/sync-extend-native/state")){
            return Err(refused("Android single CREATE exact loopback product configuration refused"));
        }
        // A CLI path is a restriction, never a grant. Require an actual writable
        // configured account/export that contains this exact physical path;
        // authenticate and reauthorize the eventual URL/account again below.
        let granted=runtime.listener.exports.iter().any(|export|export.space_id==*space&&export.writable&&
            export.max_upload_bytes>=u64::from(max_bytes)&&export.subtree.as_ref().is_none_or(|subtree|
                path.as_str().strip_prefix(subtree.as_str()).is_some_and(|tail|tail.starts_with('/')))&&
            runtime.listener.accounts.iter().any(|account|account.exports.contains(&export.name)&&account.writable_exports.contains(&export.name)));
        if !granted{return Err(refused("Android single CREATE has no real configured writable grant"));}
        let credentials=Credentials::from_android_original_bytes(&original.read_gateway_input("webdav-credentials.json")?,&runtime.listener)?;
        original.revalidate()?;
        if Instant::now()>=deadline{return Err(refused("Android single CREATE original deadline"));}
        phase="listener";
        listener=Some(TcpListener::bind(runtime.listener.address)?);
        listener.as_ref().expect("owned listener").set_nonblocking(true)?;
        // At most two connections, no retry budget and no deadline refresh.
        // A PUT may arrive directly even when negotiation was explicitly allowed.
        for _ in 0..(if allow_options{2}else{1}){
        phase=if options_completed{"put_connection_wait"}else{"single_connection_wait"};
        let (stream,peer)=loop{
            if deadline.checked_duration_since(Instant::now()).unwrap_or_default()<=Duration::from_secs(5){
                return Err(refused("Android single CREATE original wait budget exhausted"));
            }
            prefix.as_mut().expect("same prefix while waiting").revalidate()?;
            match listener.as_ref().expect("same listener").accept(){
                Ok(value)=>break value,
                Err(error) if error.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(20)),
                Err(error)=>return Err(error.into()),
            }
        };
        consumed=true;accepted_connections+=1;phase="authenticated_request";
        if !peer.ip().is_loopback(){socket_terminals.push(close_android_original_tcp_stream(stream));return Err(refused("Android nonloopback peer refused"));}
        if let Err(error)=stream.set_nonblocking(false){socket_terminals.push(close_android_original_tcp_stream(stream));return Err(error.into());}
        connection=Some(match Connection::new_retaining(stream,10,None){
            Ok(value)=>value,Err(failure)=>{socket_terminals.push(close_android_original_tcp_stream(failure.original_stream));return Err(failure.error.into());}
        });
        let stream=connection.as_mut().expect("original connection");
        stream.bind_android_original_deadline(deadline)?;
        let mut locks=Locks::default();let mut completed_options=false;
        original_protocol(&runtime,&credentials,stream,|account,request,stream|{
            let preflight=request.method=="OPTIONS"&&allow_options&&!options_completed;
            if request.method!="PUT"&&!preflight{return Err(DispatchRefusal::status(501));}
            // OPTIONS never borrows authority for the subsequent request: both
            // connections authenticate and authorize the same exact URL anew.
            let authorized=runtime.listener.authorize(account,&request.target,true).map_err(|_|DispatchRefusal::status(403))?;
            if authorized.space_id!=*space||authorized.path.as_ref()!=Some(path)||authorized.export_root{return Err(DispatchRefusal::status(403));}
            if preflight{
                // Request::read already rejects TE/chunked, CE, duplicate or
                // malformed CL. Missing CL and exact CL0 both mean no body.
                if request.content_length!=0||request.header("expect").is_some()||request.header("content-range").is_some(){
                    return Err(DispatchRefusal::status(400));
                }
                prefix.as_mut().expect("same original prefix for OPTIONS").revalidate()
                    .map_err(|first|DispatchRefusal{status:503,first:Some(Box::new(first))})?;
                if Instant::now()>=deadline{return Err(DispatchRefusal::status(503));}
                http::response(stream,200,b"",&[("Allow","OPTIONS, PUT".into()),
                    ("Cache-Control","no-store".into())],false)
                    .map_err(|first|DispatchRefusal{status:500,first:Some(Box::new(first))})?;
                options_response_sent=true;completed_options=true;return Ok(());
            }
            if !request.headers.contains_key("content-length"){return Err(DispatchRefusal::status(411));}
            if request.content_length==0||request.content_length>u64::from(max_bytes){return Err(DispatchRefusal::status(413));}
            prefix.as_mut().expect("same original prefix before handoff").revalidate().map_err(|first|DispatchRefusal{status:503,first:Some(Box::new(first))})?;
            let actual=prefix.take().expect("single original handoff, no reopen");
            let mut terminal=dispatch_original_create(&runtime,limits,&mut locks,account,request,stream,actual,deadline,expected);
            let response=terminal.response;
            if let Some(failure)=terminal.failed.as_mut(){
                core_first=Some(Box::new(std::mem::replace(&mut failure.error,
                    sync_extend_reconcile::ReconcileError::Invariant("original first error retained by gateway owner"))) as Box<dyn std::error::Error>);
            }
            let first=if response.is_err(){
                core_first.take().or_else(||terminal.response_error.take().map(|error|{
                    let (reported,retained)=sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(error);
                    terminal.response_error=Some(retained);Box::new(reported) as Box<dyn std::error::Error>
                }))
            }else{None};
            request_terminal=Some(terminal);
            response.map_err(|status|DispatchRefusal{status,first})
        })?;
        if completed_options{
            // No body read/drain/EOF: consume the exact original socket once.
            // Keep its typed terminal even when close fails; no second accept
            // is allowed on uncertainty, a revoked prefix or an expired budget.
            phase="options_original_close";
            let mut closed=connection.take().expect("original OPTIONS connection")
                .close_android_original_without_drain();
            let close_error=if let Err(failure)=&mut closed{
                let (first,retained)=sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(
                    std::mem::replace(&mut failure.error,io::Error::other("retained OPTIONS close error")));
                failure.error=retained;Some(first)
            }else{None};
            socket_terminals.push(closed);
            if let Some(first)=close_error{return Err(first.into());}
            options_completed=true;
            prefix.as_mut().expect("same original prefix after OPTIONS").revalidate()?;
            if deadline.checked_duration_since(Instant::now()).unwrap_or_default()<=Duration::from_secs(5){
                return Err(refused("Android OPTIONS exhausted original work budget"));
            }
            continue;
        }
        break;
        }
        if let Some(first)=core_first.take(){return Err(first);}
        let terminal=request_terminal.as_ref().ok_or_else(||refused("Android single accepted request did not qualify"))?;
        let created=terminal.created.as_ref().ok_or_else(||refused("Android original CREATE retained refusal or partial"))?;
        if terminal.response.is_err(){return Err(refused("Android original CREATE committed but response uncertain"));}
        Ok(serde_json::json!({"format_version":1,"operation":"android_single_create_gateway","completed":true,
            "request_consumed":true,"accepted_connections":accepted_connections,"options_response_sent":options_response_sent,
            "options_completed":options_completed,"local_committed":true,"remote_backup_complete":false,
            "transaction_id":created.committed.transaction_id,"snapshot_id":created.committed.snapshot_id,
            "original_journal_connections_closed":created.originals.actual_closed_connections(),
            "original_graph_descriptors_closed":created.originals.actual_closed_descriptors(),
            "ordinary_Android_native_write_supported_unchanged":true,"native_Ready":false}))
    })();
    // Independently record every actual transport terminal, including failed
    // constructor and refused/authentication paths. Never reopen a consumed FD.
    if let Some(stream)=connection.take(){socket_terminals.push(stream.close_android_original());}
    if let Some(original)=listener.take(){socket_terminals.push(close_android_original_tcp_listener(original));}
    let prefix_terminal=prefix.take().map(AndroidNativeResourcePrefix::close_retaining).or(acquisition_terminal);
    let close_failed=socket_terminals.iter().any(Result::is_err)||prefix_terminal.as_ref().is_some_and(Result::is_err);
    match work{
        Ok(mut summary) if !close_failed&&Instant::now()<deadline=>{
            summary["actual_socket_close_attempts"]=serde_json::json!(socket_terminals.len());
            summary["all_original_resource_terminals_succeeded"]=serde_json::json!(true);
            Ok(AndroidSingleCreateGatewayClosed { summary,
                request_terminal:request_terminal.take().expect("qualified original CREATE terminal"),
                socket_terminals,prefix_terminal })
        }
        work=>Err(AndroidSingleCreateGatewayFailure{phase,first:match work{Err(first)=>first,
            Ok(_)=>refused("Android original owner close or original deadline failed")},prefix_terminal,
            request_terminal,socket_terminals,request_consumed:consumed,accepted_connections,options_response_sent,options_completed}),
    }
}


/// Successful transport custody remains alive through fallible CLI output.
#[must_use = "keep actual history and socket terminals until final output"]
pub(crate) struct AndroidSingleReplaceGatewayClosed {
    pub(crate) summary:serde_json::Value,
    request_terminal:AndroidReplaceHttpTerminal,
    socket_terminals:Vec<Result<ClosedUnixOriginalResources,UnixOriginalResourceCloseFailure>>,
    prefix_terminal:Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
}
impl AndroidSingleReplaceGatewayClosed {
    pub(crate) fn retain_output_failure(self,error:Box<dyn std::error::Error>){
        // Original receipt and real closed results survive output failure until
        // this finite process exits. No second serialization/write is attempted.
        let _=Box::leak(Box::new((self,error)));
    }
}
#[must_use = "retain all actual first/later replacement and transport custody"]
pub(crate) struct AndroidSingleReplaceGatewayFailure {
    pub phase:&'static str,
    pub first:Box<dyn std::error::Error>,
    pub prefix_terminal:Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
    pub request_terminal:Option<AndroidReplaceHttpTerminal>,
    pub socket_terminals:Vec<Result<ClosedUnixOriginalResources,UnixOriginalResourceCloseFailure>>,
    pub request_consumed:bool,
    pub accepted_connections:u8,
    pub options_response_sent:bool,
    pub options_completed:bool,
}
impl AndroidSingleReplaceGatewayFailure {
    pub(crate) fn summary(&self)->serde_json::Value {
        let terminal=self.request_terminal.as_ref();
        let progress=terminal.and_then(|t|t.failed.as_ref()).and_then(|f|f.facts.progress.as_ref());
        serde_json::json!({"format_version":1,"operation":"android_single_replace_gateway","completed":false,
            "phase":self.phase,"request_consumed":self.request_consumed,"accepted_connections":self.accepted_connections,
            "options_response_sent":self.options_response_sent,"options_completed":self.options_completed,
            "request_terminal_retained":terminal.is_some(),
            "local_commit_observed":terminal.is_some_and(|t|t.replaced.is_some()||t.failed.as_ref().is_some_and(|f|f.committed.is_some()))||
                progress.is_some_and(|p|p.history==sync_extend_journal::AndroidHistorySqlOutcome::Confirmed),
            "history_commit_may_have_been_called":terminal.is_some_and(|t|t.replaced.is_some())||
                progress.is_some_and(|p|p.history!=sync_extend_journal::AndroidHistorySqlOutcome::NotCalled),
            "namespace_switch_confirmed":terminal.is_some_and(|t|t.replaced.is_some())||progress.is_some_and(|p|p.exchange_succeeded),
            "response_status_written":terminal.and_then(|t|t.response_status_written),
            "response_completed":terminal.is_some_and(|t|t.response_completed),
            "response_error_retained":terminal.is_some_and(|t|t.response_error.is_some()),
            "prefix_explicit_close_attempted":self.prefix_terminal.is_some(),
            "socket_close_attempts":self.socket_terminals.len(),
            "socket_close_failures":self.socket_terminals.iter().filter(|result|result.is_err()).count(),
            "need_explicit_recovery":true,"automatic_retry":false,"remote_backup_complete":false,"native_Ready":false})
    }
}

/// Explicit existing-file REPLACE owner. The original CREATE entry above is
/// unchanged. This is still at most one PUT and optional successful OPTIONS,
/// on one actual same-thread graph and one original absolute deadline.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_android_original_replace(config:&Path,space:&SpaceId,path:&PortablePath,
    expected:&SnapshotId,max_bytes:u32,allow_options:bool,deadline:Instant,limits:&LocalLimits)
    ->Result<AndroidSingleReplaceGatewayClosed,AndroidSingleReplaceGatewayFailure>{
    let mut phase="admission";let mut prefix=None;let mut listener=None;let mut connection=None;
    let mut request_terminal=None;let mut socket_terminals=Vec::new();let mut consumed=false;let mut acquisition_terminal=None;
    let mut core_first=None;let mut accepted_connections=0u8;
    let mut options_response_sent=false;let mut options_completed=false;
    let work=(|| ->Result<serde_json::Value,Box<dyn std::error::Error>>{
        let remaining=deadline.checked_duration_since(Instant::now()).unwrap_or_default();
        if config!=Path::new("/data/adb/sync-extend-native/state/webdav.json")||
            !(1..=4*1024*1024).contains(&max_bytes)||remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600){
            return Err(refused("explicit fixed Android single REPLACE scope refused"));
        }
        limits.validate()?;phase="original_prefix";
        prefix=Some(match AndroidNativeResourcePrefix::acquire(Path::new(path.parent().as_ref().map_or("",|p|p.as_str()))){
            Ok(value)=>value,Err(mut failure)=>{
                let first=std::mem::replace(&mut failure.error,io::Error::other("retained Android acquisition error"));
                // Record the actual attempted terminal in the same explicit
                // result field used for a later prefix refusal/timeout.
                acquisition_terminal=Some(failure.close_retaining());
                return Err(first.into());
            }
        });
        phase="private_original_inputs";
        let original=prefix.as_mut().expect("acquired actual prefix");
        let config_bytes=original.read_gateway_input("webdav.json")?;
        let runtime=super::parse_original_bytes(&config_bytes)?;
        runtime.listener.validate()?;
        if !runtime.listener.enabled||!runtime.listener.address.ip().is_loopback()||
            runtime.host_loopback_tls.is_some()||runtime.listener_tls.is_some()||
            runtime.listener.request_timeout_secs!=10||runtime.credentials!=Path::new("/data/adb/sync-extend-native/state/webdav-credentials.json")||
            runtime.uploads!=Path::new("/data/adb/sync-extend-native/uploads")||runtime.spaces.len()!=1||
            runtime.spaces.get(space).map(|p|p.as_path())!=Some(Path::new("/data/adb/sync-extend-native/state")){
            return Err(refused("Android single REPLACE exact loopback product configuration refused"));
        }
        // A CLI path is a restriction, never a grant. Require an actual writable
        // configured account/export that contains this exact physical path;
        // authenticate and reauthorize the eventual URL/account again below.
        let granted=runtime.listener.exports.iter().any(|export|export.space_id==*space&&export.writable&&
            export.max_upload_bytes>=u64::from(max_bytes)&&export.subtree.as_ref().is_none_or(|subtree|
                path.as_str().strip_prefix(subtree.as_str()).is_some_and(|tail|tail.starts_with('/')))&&
            runtime.listener.accounts.iter().any(|account|account.exports.contains(&export.name)&&account.writable_exports.contains(&export.name)));
        if !granted{return Err(refused("Android single REPLACE has no real configured writable grant"));}
        let credentials=Credentials::from_android_original_bytes(&original.read_gateway_input("webdav-credentials.json")?,&runtime.listener)?;
        original.revalidate()?;
        if Instant::now()>=deadline{return Err(refused("Android single REPLACE original deadline"));}
        phase="listener";
        listener=Some(TcpListener::bind(runtime.listener.address)?);
        listener.as_ref().expect("owned listener").set_nonblocking(true)?;
        // At most two connections, no retry budget and no deadline refresh.
        // A PUT may arrive directly even when negotiation was explicitly allowed.
        for _ in 0..(if allow_options{2}else{1}){
        phase=if options_completed{"put_connection_wait"}else{"single_connection_wait"};
        let (stream,peer)=loop{
            if deadline.checked_duration_since(Instant::now()).unwrap_or_default()<=Duration::from_secs(5){
                return Err(refused("Android single REPLACE original wait budget exhausted"));
            }
            prefix.as_mut().expect("same prefix while waiting").revalidate()?;
            match listener.as_ref().expect("same listener").accept(){
                Ok(value)=>break value,
                Err(error) if error.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(20)),
                Err(error)=>return Err(error.into()),
            }
        };
        consumed=true;accepted_connections+=1;phase="authenticated_request";
        if !peer.ip().is_loopback(){socket_terminals.push(close_android_original_tcp_stream(stream));return Err(refused("Android nonloopback peer refused"));}
        if let Err(error)=stream.set_nonblocking(false){socket_terminals.push(close_android_original_tcp_stream(stream));return Err(error.into());}
        connection=Some(match Connection::new_retaining(stream,10,None){
            Ok(value)=>value,Err(failure)=>{socket_terminals.push(close_android_original_tcp_stream(failure.original_stream));return Err(failure.error.into());}
        });
        let stream=connection.as_mut().expect("original connection");
        stream.bind_android_original_deadline(deadline)?;
        let mut locks=Locks::default();let mut completed_options=false;
        original_protocol(&runtime,&credentials,stream,|account,request,stream|{
            let preflight=request.method=="OPTIONS"&&allow_options&&!options_completed;
            if request.method!="PUT"&&!preflight{return Err(DispatchRefusal::status(501));}
            // OPTIONS never borrows authority for the subsequent request: both
            // connections authenticate and authorize the same exact URL anew.
            let authorized=runtime.listener.authorize(account,&request.target,true).map_err(|_|DispatchRefusal::status(403))?;
            if authorized.space_id!=*space||authorized.path.as_ref()!=Some(path)||authorized.export_root{return Err(DispatchRefusal::status(403));}
            if preflight{
                // Request::read already rejects TE/chunked, CE, duplicate or
                // malformed CL. Missing CL and exact CL0 both mean no body.
                if request.content_length!=0||request.header("expect").is_some()||request.header("content-range").is_some(){
                    return Err(DispatchRefusal::status(400));
                }
                prefix.as_mut().expect("same original prefix for OPTIONS").revalidate()
                    .map_err(|first|DispatchRefusal{status:503,first:Some(Box::new(first))})?;
                if Instant::now()>=deadline{return Err(DispatchRefusal::status(503));}
                http::response(stream,200,b"",&[("Allow","OPTIONS, PUT".into()),
                    ("Cache-Control","no-store".into())],false)
                    .map_err(|first|DispatchRefusal{status:500,first:Some(Box::new(first))})?;
                options_response_sent=true;completed_options=true;return Ok(());
            }
            if !request.headers.contains_key("content-length"){return Err(DispatchRefusal::status(411));}
            if request.content_length==0||request.content_length>u64::from(max_bytes){return Err(DispatchRefusal::status(413));}
            prefix.as_mut().expect("same original prefix before handoff").revalidate().map_err(|first|DispatchRefusal{status:503,first:Some(Box::new(first))})?;
            let actual=prefix.take().expect("single original handoff, no reopen");
            let mut terminal=dispatch_original_replace(&runtime,limits,&mut locks,account,request,stream,actual,deadline,expected);
            let response=terminal.response;
            if let Some(failure)=terminal.failed.as_mut(){
                core_first=Some(Box::new(std::mem::replace(&mut failure.error,
                    sync_extend_reconcile::ReconcileError::Invariant("original first error retained by gateway owner"))) as Box<dyn std::error::Error>);
            }
            let first=if response.is_err(){
                core_first.take().or_else(||terminal.response_error.take().map(|error|{
                    let (reported,retained)=sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(error);
                    terminal.response_error=Some(retained);Box::new(reported) as Box<dyn std::error::Error>
                }))
            }else{None};
            request_terminal=Some(terminal);
            response.map_err(|status|DispatchRefusal{status,first})
        })?;
        if completed_options{
            // No body read/drain/EOF: consume the exact original socket once.
            // Keep its typed terminal even when close fails; no second accept
            // is allowed on uncertainty, a revoked prefix or an expired budget.
            phase="options_original_close";
            let mut closed=connection.take().expect("original OPTIONS connection")
                .close_android_original_without_drain();
            let close_error=if let Err(failure)=&mut closed{
                let (first,retained)=sync_extend_platform_fs::UnixOriginalCloseAttempt::share_error(
                    std::mem::replace(&mut failure.error,io::Error::other("retained OPTIONS close error")));
                failure.error=retained;Some(first)
            }else{None};
            socket_terminals.push(closed);
            if let Some(first)=close_error{return Err(first.into());}
            options_completed=true;
            prefix.as_mut().expect("same original prefix after OPTIONS").revalidate()?;
            if deadline.checked_duration_since(Instant::now()).unwrap_or_default()<=Duration::from_secs(5){
                return Err(refused("Android OPTIONS exhausted original work budget"));
            }
            continue;
        }
        break;
        }
        if let Some(first)=core_first.take(){return Err(first);}
        let terminal=request_terminal.as_ref().ok_or_else(||refused("Android single accepted request did not qualify"))?;
        let replaced=terminal.replaced.as_ref().ok_or_else(||refused("Android original REPLACE retained refusal or partial"))?;
        if terminal.response.is_err()||!terminal.response_completed||terminal.response_status_written!=Some(204){
            return Err(refused("Android original REPLACE committed but response uncertain"));
        }
        Ok(serde_json::json!({"format_version":1,"operation":"android_single_replace_gateway","completed":true,
            "request_consumed":true,"accepted_connections":accepted_connections,"options_response_sent":options_response_sent,
            "options_completed":options_completed,"local_committed":true,"remote_backup_complete":false,
            "response_status_written":terminal.response_status_written,"response_completed":terminal.response_completed,
            "transaction_id":replaced.committed.transaction_id,"snapshot_id":replaced.committed.snapshot_id,
            "original_journal_connections_closed":replaced.originals.actual_closed_originals().expect("SDK original graph closed").actual_closed_connections(),
            "original_graph_descriptors_closed":replaced.originals.actual_closed_originals().expect("SDK original graph closed").actual_closed_descriptors(),
            "ordinary_Android_native_write_supported_unchanged":true,"native_Ready":false}))
    })();
    // Independently record every actual transport terminal, including failed
    // constructor and refused/authentication paths. Never reopen a consumed FD.
    if let Some(stream)=connection.take(){socket_terminals.push(stream.close_android_original());}
    if let Some(original)=listener.take(){socket_terminals.push(close_android_original_tcp_listener(original));}
    let prefix_terminal=prefix.take().map(AndroidNativeResourcePrefix::close_retaining).or(acquisition_terminal);
    let close_failed=socket_terminals.iter().any(Result::is_err)||prefix_terminal.as_ref().is_some_and(Result::is_err);
    match work{
        Ok(mut summary) if !close_failed&&Instant::now()<deadline=>{
            summary["actual_socket_close_attempts"]=serde_json::json!(socket_terminals.len());
            summary["all_original_resource_terminals_succeeded"]=serde_json::json!(true);Ok(AndroidSingleReplaceGatewayClosed{summary,request_terminal:request_terminal.take().expect("qualified original terminal"),socket_terminals,prefix_terminal})
        }
        work=>Err(AndroidSingleReplaceGatewayFailure{phase,first:match work{Err(first)=>first,
            Ok(_)=>refused("Android original owner close or original deadline failed")},prefix_terminal,
            request_terminal,socket_terminals,request_consumed:consumed,accepted_connections,options_response_sent,options_completed}),
    }
}



// Directory gateway: an explicitly bounded owner, separate from both PUTs.
#[derive(Default)]
struct DirectoryProtocolResponse { attempted:bool,status_written:Option<u16>,completed:bool }
fn directory_response_facts(terminal:Option<(Option<u16>,bool)>,protocol:&DirectoryProtocolResponse)->(Option<u16>,bool){
    match terminal {
        Some((Some(status),completed))=>(Some(status),completed),
        _=>(protocol.status_written,protocol.completed),
    }
}
struct DirectoryGatewayCustody {
    prefix:Option<AndroidNativeResourcePrefix>,
    prefix_terminal:Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
    listener:Option<TcpListener>,connection:Option<Connection>,
    unwrapped_stream:Option<std::net::TcpStream>,
    terminal:Option<super::AndroidDirectoryHttpTerminal>,
    sockets:Vec<Result<ClosedUnixOriginalResources,UnixOriginalResourceCloseFailure>>,
    first:Option<Box<dyn std::error::Error>>,secondary:Vec<Box<dyn std::error::Error>>,later:Vec<io::Error>,omitted:usize,
    phase:&'static str,accepted:u8,request_consumed:bool,options_written:bool,options_completed:bool,
    protocol_response:DirectoryProtocolResponse,
}
struct DirectoryGatewayRoot(std::mem::ManuallyDrop<Box<DirectoryGatewayCustody>>);
impl DirectoryGatewayRoot {
    fn new()->Self{Self(std::mem::ManuallyDrop::new(Box::new(DirectoryGatewayCustody {
        prefix:None,prefix_terminal:None,listener:None,connection:None,unwrapped_stream:None,terminal:None,sockets:Vec::with_capacity(3),
        first:None,secondary:Vec::with_capacity(8),later:Vec::with_capacity(8),omitted:0,phase:"admission",accepted:0,request_consumed:false,
        options_written:false,options_completed:false,protocol_response:DirectoryProtocolResponse::default() })))}
    fn first(&mut self,error:Box<dyn std::error::Error>){
        if self.0.first.is_none(){self.0.first=Some(error);}
        else if self.0.secondary.len()<8{self.0.secondary.push(error);}
        else{std::mem::forget(error);self.0.omitted=self.0.omitted.saturating_add(1);}
    }
    fn later(&mut self,error:io::Error){if self.0.later.len()<8{self.0.later.push(error);}else{std::mem::forget(error);self.0.omitted=self.0.omitted.saturating_add(1);}}
    fn close_connection(&mut self,deadline:Instant)->io::Result<()>{
        directory_gateway_cap(deadline)?;
        if let Some(connection)=self.0.connection.take(){
            self.0.sockets.push(connection.close_android_original_without_drain());
        }
        directory_gateway_cap(deadline)?;
        if self.0.sockets.last().is_some_and(Result::is_err){return Err(io::Error::other("directory original socket close uncertain"));}Ok(())
    }
    fn close_all(&mut self,deadline:Instant){
        if self.0.connection.is_some(){if let Err(error)=self.close_connection(deadline){self.later(error);}}
        if Instant::now()<deadline {
            if let Some(stream)=self.0.unwrapped_stream.take(){self.0.sockets.push(close_android_original_tcp_stream(stream));}
            if let Err(error)=directory_gateway_cap(deadline){self.later(error);}
        }
        if Instant::now()<deadline {
            if let Some(listener)=self.0.listener.take(){self.0.sockets.push(close_android_original_tcp_listener(listener));}
            if let Err(error)=directory_gateway_cap(deadline){self.later(error);}
        }
        if Instant::now()<deadline {
            if let Some(prefix)=self.0.prefix.take(){self.0.prefix_terminal=Some(prefix.close_directory_retaining(deadline));}
        }
    }
    fn all_closed(&self)->bool{
        self.0.prefix.is_none()&&self.0.listener.is_none()&&self.0.connection.is_none()&&self.0.unwrapped_stream.is_none()&&
            self.0.sockets.iter().all(Result::is_ok)&&self.0.prefix_terminal.as_ref().is_none_or(Result::is_ok)
    }
    fn summary(&self,success:bool)->serde_json::Value{
        let terminal=self.0.terminal.as_ref();
        let sdk=terminal.and_then(|t|t.created().map(|value|value.summary()).or_else(||t.failed().map(|value|value.summary())));
        let response=directory_response_facts(terminal.map(|t|(t.response_status_written(),t.response_completed())),&self.0.protocol_response);
        serde_json::json!({"schema":"sync-extend-android-directory-gateway/v1",
            "status":if success{"COMPLETE"}else{"PARTIAL_OR_UNKNOWN"},"phase":self.0.phase,
            "request_consumed":self.0.request_consumed,"accepted_connections":self.0.accepted,
            "options_response_written":self.0.options_written,"options_completed":self.0.options_completed,
            "request_terminal_retained":terminal.is_some(),"sdk":sdk,
            "local_commit_observed":terminal.is_some_and(|t|t.created().is_some_and(|v|v.committed().is_some())||t.failed().is_some_and(|v|v.committed().is_some())),
            "response_status_written":response.0,
            "response_completed":response.1,
            "response_error_retained":terminal.is_some_and(|t|t.response_error().is_some()),
            "original_transport_closed":self.all_closed(),"socket_close_attempts":self.0.sockets.len(),
            "socket_close_failures":self.0.sockets.iter().filter(|r|r.is_err()).count(),
            "sdk_first_error_retained":terminal.is_some_and(|t|t.failed().is_some_and(|v|v.first_error().is_some())),
            "first_error_retained":self.0.first.is_some(),"later_errors":self.0.later.len()+self.0.secondary.len(),"omitted_errors":self.0.omitted,
            "need_explicit_recovery":!success,"automatic_retry":false,"remote_backup_complete":false})
    }
}
#[must_use="retain actual directory/response/socket terminals through stdout"]
pub(crate) struct AndroidDirectoryGatewayClosed{root:DirectoryGatewayRoot}
#[must_use="retain the complete directory/protocol/original-close failure owner"]
pub(crate) struct AndroidDirectoryGatewayFailure{root:DirectoryGatewayRoot}
macro_rules! directory_gateway_output {
    ($owner:ty,$success:expr)=>{impl $owner {
        pub(crate) fn summary(&self)->serde_json::Value{self.root.summary($success)}
        pub(crate) fn write_summary(&self,writer:&mut impl std::io::Write,deadline:Instant)->io::Result<()>{
            directory_gateway_cap(deadline)?;
            let mut bytes=serde_json::to_vec(&self.summary()).map_err(io::Error::other)?;
            if bytes.len()>8192{return Err(io::Error::new(io::ErrorKind::InvalidData,"directory gateway summary bound"));}
            bytes.push(b'\n');directory_gateway_cap(deadline)?;writer.write_all(&bytes)?;
            directory_gateway_cap(deadline)?;writer.flush()?;directory_gateway_cap(deadline)
        }
        pub(crate) fn retain_output_failure(mut self,error:io::Error)->Self{self.root.later(error);self}
    }};
}
directory_gateway_output!(AndroidDirectoryGatewayClosed,true);
directory_gateway_output!(AndroidDirectoryGatewayFailure,false);
fn directory_gateway_cap(deadline:Instant)->io::Result<()>{
    if Instant::now()>=deadline{Err(io::Error::new(io::ErrorKind::TimedOut,"directory gateway original deadline"))}else{Ok(())}
}
fn directory_refusal_headers(listener_id:&sync_extend_core_model::EntryId,status:u16)->Vec<(&'static str,String)>{
    if status==401{vec![("WWW-Authenticate",format!("Basic realm=\"SyncExtend {}\"",listener_id))]}else{Vec::new()}
}
fn directory_protocol_refusal(runtime:&Runtime,connection:&mut Connection,status:u16,deadline:Instant,
    later:&mut Vec<io::Error>,facts:&mut DirectoryProtocolResponse){
    // A started response never gets a second status. Deadline failure is also
    // retained, rather than silently becoming an unobserved output attempt.
    if connection.response_started||facts.attempted{return;}
    facts.attempted=true;
    let write=(||->io::Result<()>{
        directory_gateway_cap(deadline)?;
        use std::io::Write as _;
        http::response(connection,status,b"request refused; recheck resource state",&directory_refusal_headers(&runtime.listener.listener_id,status),false)?;
        facts.status_written=Some(status);
        directory_gateway_cap(deadline)?;connection.flush()?;directory_gateway_cap(deadline)?;
        facts.completed=true;Ok(())
    })();
    if let Err(error)=write{later.push(error);}
}
#[allow(clippy::too_many_arguments)]
fn directory_protocol_request(runtime:&Runtime,credentials:&Credentials,connection:&mut Connection,
    prefix:&mut Option<AndroidNativeResourcePrefix>,terminal:&mut Option<super::AndroidDirectoryHttpTerminal>,
    later:&mut Vec<io::Error>,protocol:&mut DirectoryProtocolResponse,space:&SpaceId,path:&PortablePath,expected:&SnapshotId,
    options:bool,options_written:&mut bool,work_end:Instant,deadline:Instant,limits:&LocalLimits)
    ->Result<bool,Box<dyn std::error::Error>>{
    directory_gateway_cap(work_end)?;
    let request=match Request::read(connection,runtime.listener.max_header_bytes){
        Ok(request)=>request,Err(error)=>{directory_protocol_refusal(runtime,connection,400,deadline,later,protocol);return Err(error.into());}
    };
    directory_gateway_cap(work_end)?;
    let admission=(||->Result<(&str,bool),u16>{
        let account=request.header("authorization").and_then(|header|credentials.authenticate(header)).ok_or(401u16)?;
        if request.header("host")!=Some(runtime.listener.address.to_string().as_str()){return Err(400);}
        let is_options=options&&request.method=="OPTIONS";
        if request.method!="MKCOL"&&!is_options{return Err(501);}
        let authorized=runtime.listener.authorize(account,&request.target,true).map_err(|_|403u16)?;
        if authorized.space_id!=*space||authorized.path.as_ref()!=Some(path)||authorized.export_root{return Err(403);}
        if request.content_length!=0||request.header("expect").is_some()||request.header("content-range").is_some(){return Err(400);}
        Ok((account,is_options))
    })();
    let(account,is_options)=match admission{Ok(value)=>value,Err(status)=>{
        directory_protocol_refusal(runtime,connection,status,deadline,later,protocol);return Err(refused("directory authenticated request refused"));
    }};
    if is_options {
        directory_gateway_cap(work_end)?;prefix.as_mut().expect("held prefix for OPTIONS").revalidate()?;
        directory_gateway_cap(work_end)?;
        protocol.attempted=true;
        http::response(connection,200,b"",&[("Allow","OPTIONS, MKCOL".into())],false)?;
        protocol.status_written=Some(200);*options_written=true;
        use std::io::Write as _;directory_gateway_cap(deadline)?;connection.flush()?;directory_gateway_cap(work_end)?;
        protocol.completed=true;return Ok(true);
    }
    prefix.as_mut().expect("same prehandoff prefix").revalidate()?;directory_gateway_cap(work_end)?;
    let mut locks=Locks::default();
    *terminal=Some(super::dispatch_original_directory(runtime,limits,&mut locks,account,&request,connection,
        prefix.take().expect("one directory prefix handoff"),deadline,expected));
    let actual=terminal.as_ref().expect("rooted HTTP terminal");
    if let Some(status)=actual.response().err(){
        if actual.response_error().is_none(){directory_protocol_refusal(runtime,connection,status,deadline,later,protocol);}
        return Err(refused("directory request retained refusal or response failure"));
    }
    if actual.created().is_none(){return Err(refused("directory partial terminal retained"));}
    Ok(false)
}
/// Exactly one authenticated MKCOL; optional single successful empty OPTIONS.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_android_original_directory(config:&Path,space:&SpaceId,path:&PortablePath,
    expected:&SnapshotId,allow_options:bool,deadline:Instant,limits:&LocalLimits)
    ->Result<AndroidDirectoryGatewayClosed,AndroidDirectoryGatewayFailure>{
    let mut root=DirectoryGatewayRoot::new();
    let work=(||->Result<(),Box<dyn std::error::Error>>{
        let remaining=deadline.checked_duration_since(Instant::now()).unwrap_or_default();
        if config!=Path::new("/data/adb/sync-extend-native/state/webdav.json")||remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600){
            return Err(refused("directory explicit fixed scope refused"));}
        limits.validate()?;let work_end=deadline.checked_sub(Duration::from_secs(5)).expect("admitted reserve");
        directory_gateway_cap(work_end)?;root.0.phase="prefix";
        match AndroidNativeResourcePrefix::acquire(Path::new(path.parent().as_ref().map_or("",|p|p.as_str()))){
            Ok(prefix)=>root.0.prefix=Some(prefix),
            Err(mut failure)=>{
                let actual=std::mem::replace(&mut failure.error,io::Error::other("directory acquisition original retained"));
                root.first(Box::new(actual));
                if Instant::now()<deadline{root.0.prefix_terminal=Some(failure.close_directory_retaining(deadline));}
                else{let _=Box::leak(Box::new(failure));}
                return Err(refused("directory original acquisition refused"));
            }
        }
        root.0.phase="configuration";directory_gateway_cap(work_end)?;
        let original=root.0.prefix.as_mut().expect("rooted prefix");
        let runtime=super::parse_original_bytes(&original.read_gateway_input("webdav.json")?)?;
        directory_gateway_cap(work_end)?;runtime.listener.validate()?;
        if !runtime.listener.enabled||!runtime.listener.address.ip().is_loopback()||runtime.host_loopback_tls.is_some()||runtime.listener_tls.is_some()||
            runtime.listener.request_timeout_secs!=10||runtime.credentials!=Path::new("/data/adb/sync-extend-native/state/webdav-credentials.json")||
            runtime.uploads!=Path::new("/data/adb/sync-extend-native/uploads")||runtime.spaces.len()!=1||
            runtime.spaces.get(space).map(|p|p.as_path())!=Some(Path::new("/data/adb/sync-extend-native/state")){
            return Err(refused("directory exact configured loopback scope refused"));}
        let granted=runtime.listener.exports.iter().any(|export|export.space_id==*space&&export.writable&&
            export.subtree.as_ref().is_none_or(|subtree|path.as_str().strip_prefix(subtree.as_str()).is_some_and(|tail|tail.starts_with('/')))&&
            runtime.listener.accounts.iter().any(|account|account.exports.contains(&export.name)&&account.writable_exports.contains(&export.name)));
        if !granted{return Err(refused("directory no configured writable account/export"));}
        directory_gateway_cap(work_end)?;
        let credentials=Credentials::from_android_original_bytes(&original.read_gateway_input("webdav-credentials.json")?,&runtime.listener)?;
        original.revalidate()?;directory_gateway_cap(work_end)?;
        root.0.phase="listener";root.0.listener=Some(TcpListener::bind(runtime.listener.address)?);
        root.0.listener.as_ref().expect("rooted listener").set_nonblocking(true)?;
        for _ in 0..(if allow_options{2}else{1}){
            root.0.phase="request_wait";
            let(stream,peer)=loop{
                directory_gateway_cap(work_end)?;root.0.prefix.as_mut().expect("prefix held while waiting").revalidate()?;
                directory_gateway_cap(work_end)?;
                match root.0.listener.as_ref().expect("same listener").accept(){
                    Ok(pair)=>break pair,
                    Err(error) if error.kind()==io::ErrorKind::WouldBlock=>{
                        let left=work_end.checked_duration_since(Instant::now()).ok_or_else(||io::Error::new(io::ErrorKind::TimedOut,"directory accept deadline"))?;
                        std::thread::sleep(left.min(Duration::from_millis(20)));
                    }
                    Err(error)=>return Err(error.into()),
                }
            };
            root.0.request_consumed=true;root.0.accepted+=1;root.0.phase="request";
            root.0.protocol_response=DirectoryProtocolResponse::default();
            // Register every returned socket in the whole root before fallible setup.
            root.0.unwrapped_stream=Some(stream);
            directory_gateway_cap(work_end)?;
            root.0.unwrapped_stream.as_ref().expect("registered socket").set_nonblocking(false)?;
            directory_gateway_cap(work_end)?;
            match Connection::new_retaining(root.0.unwrapped_stream.take().expect("same registered socket"),10,None){
                Ok(connection)=>root.0.connection=Some(connection),
                Err(failure)=>{
                    root.first(Box::new(failure.error));
                    root.0.unwrapped_stream=Some(failure.original_stream);
                    return Err(refused("directory original connection setup failed"));
                }
            }
            if !peer.ip().is_loopback(){return Err(refused("directory nonloopback peer refused"));}
            directory_gateway_cap(work_end)?;
            root.0.connection.as_mut().expect("rooted connection").bind_android_original_deadline(deadline)?;
            let options_allowed=allow_options&&!root.0.options_completed;
            let state=&mut **root.0;
            let was_options=directory_protocol_request(&runtime,&credentials,state.connection.as_mut().expect("rooted connection"),
                &mut state.prefix,&mut state.terminal,&mut state.later,&mut state.protocol_response,space,path,expected,options_allowed,
                &mut state.options_written,work_end,deadline,limits)?;
            if was_options{
                root.0.phase="options_close";root.close_connection(deadline)?;root.0.options_completed=true;
                directory_gateway_cap(work_end)?;continue;
            }
            break;
        }
        let terminal=root.0.terminal.as_ref().ok_or_else(||refused("directory no mutation terminal"))?;
        if terminal.created().is_none()||terminal.response_status_written()!=Some(201)||!terminal.response_completed(){
            return Err(refused("directory original 201 response incomplete"));}
        Ok(())
    })();
    if let Err(error)=work{root.first(error);}
    root.0.phase="original_close";root.close_all(deadline);
    if root.0.first.is_none()&&root.0.later.is_empty()&&root.0.omitted==0&&root.all_closed()&&Instant::now()<deadline{
        root.0.phase="complete";Ok(AndroidDirectoryGatewayClosed{root})
    }else{Err(AndroidDirectoryGatewayFailure{root})}
}

// File DELETE gateway: an explicitly bounded owner, separate from all prior routes.
#[derive(Default)]
struct DeleteProtocolResponse { attempted:bool,status_written:Option<u16>,completed:bool }
fn delete_response_facts(terminal:Option<(Option<u16>,bool)>,protocol:&DeleteProtocolResponse)->(Option<u16>,bool){
    match terminal {
        Some((Some(status),completed))=>(Some(status),completed),
        _=>(protocol.status_written,protocol.completed),
    }
}
struct DeleteGatewayCustody {
    prefix:Option<AndroidNativeResourcePrefix>,
    retained_acquire_failure:Option<sync_extend_platform_fs::AndroidNativeResourceAcquireFailure>,
    prefix_terminal:Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
    listener:Option<TcpListener>,connection:Option<Connection>,
    unwrapped_stream:Option<std::net::TcpStream>,
    terminal:Option<super::AndroidFileDeleteHttpTerminal>,
    sockets:Vec<Result<ClosedUnixOriginalResources,UnixOriginalResourceCloseFailure>>,
    first:Option<Box<dyn std::error::Error>>,secondary:Vec<Box<dyn std::error::Error>>,later:Vec<io::Error>,omitted:usize,
    phase:&'static str,accepted:u8,request_consumed:bool,options_written:bool,options_completed:bool,
    protocol_response:DeleteProtocolResponse,
}
struct DeleteGatewayRoot(std::mem::ManuallyDrop<Box<DeleteGatewayCustody>>);
impl DeleteGatewayRoot {
    fn new()->Self{Self(std::mem::ManuallyDrop::new(Box::new(DeleteGatewayCustody {
        prefix:None,retained_acquire_failure:None,prefix_terminal:None,listener:None,connection:None,unwrapped_stream:None,terminal:None,sockets:Vec::with_capacity(3),
        first:None,secondary:Vec::with_capacity(8),later:Vec::with_capacity(8),omitted:0,phase:"admission",accepted:0,request_consumed:false,
        options_written:false,options_completed:false,protocol_response:DeleteProtocolResponse::default() })))}
    fn first(&mut self,error:Box<dyn std::error::Error>){
        if self.0.first.is_none(){self.0.first=Some(error);}
        else if self.0.secondary.len()<8{self.0.secondary.push(error);}
        else{std::mem::forget(error);self.0.omitted=self.0.omitted.saturating_add(1);}
    }
    fn later(&mut self,error:io::Error){if self.0.later.len()<8{self.0.later.push(error);}else{std::mem::forget(error);self.0.omitted=self.0.omitted.saturating_add(1);}}
    fn close_connection(&mut self,deadline:Instant)->io::Result<()>{
        delete_gateway_cap(deadline)?;
        if let Some(connection)=self.0.connection.take(){
            self.0.sockets.push(connection.close_android_original_without_drain());
        }
        delete_gateway_cap(deadline)?;
        if self.0.sockets.last().is_some_and(Result::is_err){return Err(io::Error::other("delete original socket close uncertain"));}Ok(())
    }
    fn close_all(&mut self,deadline:Instant){
        if self.0.connection.is_some(){if let Err(error)=self.close_connection(deadline){self.later(error);}}
        if Instant::now()<deadline {
            if let Some(stream)=self.0.unwrapped_stream.take(){self.0.sockets.push(close_android_original_tcp_stream(stream));}
            if let Err(error)=delete_gateway_cap(deadline){self.later(error);}
        }
        if Instant::now()<deadline {
            if let Some(listener)=self.0.listener.take(){self.0.sockets.push(close_android_original_tcp_listener(listener));}
            if let Err(error)=delete_gateway_cap(deadline){self.later(error);}
        }
        if Instant::now()<deadline {
            if let Some(prefix)=self.0.prefix.take(){self.0.prefix_terminal=Some(prefix.close_file_delete_retaining(deadline));}
        }
    }
    fn all_closed(&self)->bool{
        self.0.retained_acquire_failure.is_none()&&self.0.prefix.is_none()&&self.0.listener.is_none()&&self.0.connection.is_none()&&self.0.unwrapped_stream.is_none()&&
            self.0.sockets.iter().all(Result::is_ok)&&self.0.prefix_terminal.as_ref().is_none_or(Result::is_ok)
    }
    fn summary(&self,success:bool)->serde_json::Value{
        let terminal=self.0.terminal.as_ref();
        let sdk=terminal.and_then(|t|t.deleted().map(|value|value.summary()).or_else(||t.failed().map(|value|value.summary())));
        let response=delete_response_facts(terminal.map(|t|(t.response_status_written(),t.response_completed())),&self.0.protocol_response);
        serde_json::json!({"schema":"sync-extend-android-file-delete-gateway/v1",
            "status":if success{"COMPLETE"}else{"PARTIAL_OR_UNKNOWN"},"phase":self.0.phase,
            "request_consumed":self.0.request_consumed,"accepted_connections":self.0.accepted,
            "options_response_written":self.0.options_written,"options_completed":self.0.options_completed,
            "request_terminal_retained":terminal.is_some(),"sdk":sdk,
            "local_commit_observed":terminal.is_some_and(|t|t.deleted().is_some_and(|v|v.committed().is_some())||t.failed().is_some_and(|v|v.committed().is_some())),
            "response_status_written":response.0,
            "response_completed":response.1,
            "response_error_retained":terminal.is_some_and(|t|t.response_error().is_some()),
            "original_transport_closed":self.all_closed(),"socket_close_attempts":self.0.sockets.len(),
            "socket_close_failures":self.0.sockets.iter().filter(|r|r.is_err()).count(),
            "sdk_first_error_retained":terminal.is_some_and(|t|t.failed().is_some_and(|v|v.first_error().is_some())),
            "first_error_retained":self.0.first.is_some(),"later_errors":self.0.later.len()+self.0.secondary.len(),"omitted_errors":self.0.omitted,
            "need_explicit_recovery":!success,"automatic_retry":false,"remote_backup_complete":false})
    }
}
#[must_use="retain actual delete/response/socket terminals through stdout"]
pub(crate) struct AndroidFileDeleteGatewayClosed{root:DeleteGatewayRoot}
#[must_use="retain the complete delete/protocol/original-close failure owner"]
pub(crate) struct AndroidFileDeleteGatewayFailure{root:DeleteGatewayRoot}
macro_rules! delete_gateway_output {
    ($owner:ty,$success:expr)=>{impl $owner {
        pub(crate) fn summary(&self)->serde_json::Value{self.root.summary($success)}
        pub(crate) fn write_summary(&self,writer:&mut impl std::io::Write,deadline:Instant)->io::Result<()>{
            delete_gateway_cap(deadline)?;
            let mut bytes=serde_json::to_vec(&self.summary()).map_err(io::Error::other)?;
            if bytes.len()>8192{return Err(io::Error::new(io::ErrorKind::InvalidData,"delete gateway summary bound"));}
            bytes.push(b'\n');delete_gateway_cap(deadline)?;writer.write_all(&bytes)?;
            delete_gateway_cap(deadline)?;writer.flush()?;delete_gateway_cap(deadline)
        }
        pub(crate) fn retain_output_failure(mut self,error:io::Error)->Self{self.root.later(error);self}
    }};
}
delete_gateway_output!(AndroidFileDeleteGatewayClosed,true);
delete_gateway_output!(AndroidFileDeleteGatewayFailure,false);
fn delete_gateway_cap(deadline:Instant)->io::Result<()>{
    if Instant::now()>=deadline{Err(io::Error::new(io::ErrorKind::TimedOut,"delete gateway original deadline"))}else{Ok(())}
}
fn delete_refusal_headers(listener_id:&sync_extend_core_model::EntryId,status:u16)->Vec<(&'static str,String)>{
    if status==401{vec![("WWW-Authenticate",format!("Basic realm=\"SyncExtend {}\"",listener_id))]}else{Vec::new()}
}
fn delete_protocol_refusal(runtime:&Runtime,connection:&mut Connection,status:u16,deadline:Instant,
    later:&mut Vec<io::Error>,facts:&mut DeleteProtocolResponse){
    // A started response never gets a second status. Deadline failure is also
    // retained, rather than silently becoming an unobserved output attempt.
    if connection.response_started||facts.attempted{return;}
    facts.attempted=true;
    let write=(||->io::Result<()>{
        delete_gateway_cap(deadline)?;
        use std::io::Write as _;
        http::response(connection,status,b"request refused; recheck resource state",&delete_refusal_headers(&runtime.listener.listener_id,status),false)?;
        facts.status_written=Some(status);
        delete_gateway_cap(deadline)?;connection.flush()?;delete_gateway_cap(deadline)?;
        facts.completed=true;Ok(())
    })();
    if let Err(error)=write{later.push(error);}
}
#[allow(clippy::too_many_arguments)]
fn delete_protocol_request(runtime:&Runtime,credentials:&Credentials,connection:&mut Connection,
    prefix:&mut Option<AndroidNativeResourcePrefix>,terminal:&mut Option<super::AndroidFileDeleteHttpTerminal>,
    later:&mut Vec<io::Error>,protocol:&mut DeleteProtocolResponse,space:&SpaceId,entry_id:&sync_extend_core_model::EntryId,path:&PortablePath,expected:&SnapshotId,
    options:bool,options_written:&mut bool,work_end:Instant,deadline:Instant,limits:&LocalLimits)
    ->Result<bool,Box<dyn std::error::Error>>{
    delete_gateway_cap(work_end)?;
    let request=match Request::read(connection,runtime.listener.max_header_bytes){
        Ok(request)=>request,Err(error)=>{delete_protocol_refusal(runtime,connection,400,deadline,later,protocol);return Err(error.into());}
    };
    delete_gateway_cap(work_end)?;
    let admission=(||->Result<(&str,bool),u16>{
        let account=request.header("authorization").and_then(|header|credentials.authenticate(header)).ok_or(401u16)?;
        if request.header("host")!=Some(runtime.listener.address.to_string().as_str()){return Err(400);}
        let is_options=options&&request.method=="OPTIONS";
        if request.method!="DELETE"&&!is_options{return Err(501);}
        let authorized=runtime.listener.authorize(account,&request.target,true).map_err(|_|403u16)?;
        if authorized.space_id!=*space||authorized.path.as_ref()!=Some(path)||authorized.export_root{return Err(403);}
        if request.content_length!=0||request.header("expect").is_some()||request.header("content-range").is_some(){return Err(400);}
        Ok((account,is_options))
    })();
    let(account,is_options)=match admission{Ok(value)=>value,Err(status)=>{
        delete_protocol_refusal(runtime,connection,status,deadline,later,protocol);return Err(refused("delete authenticated request refused"));
    }};
    if is_options {
        delete_gateway_cap(work_end)?;prefix.as_mut().expect("held prefix for OPTIONS").revalidate()?;
        delete_gateway_cap(work_end)?;
        protocol.attempted=true;
        http::response(connection,200,b"",&[("Allow","OPTIONS, DELETE".into())],false)?;
        protocol.status_written=Some(200);*options_written=true;
        use std::io::Write as _;delete_gateway_cap(deadline)?;connection.flush()?;delete_gateway_cap(work_end)?;
        protocol.completed=true;return Ok(true);
    }
    prefix.as_mut().expect("same prehandoff prefix").revalidate()?;delete_gateway_cap(work_end)?;
    let mut locks=Locks::default();
    *terminal=Some(super::dispatch_original_delete(runtime,limits,&mut locks,account,&request,connection,
        prefix.take().expect("one delete prefix handoff"),deadline,expected,entry_id));
    let actual=terminal.as_ref().expect("rooted HTTP terminal");
    if let Some(status)=actual.response().err(){
        if actual.response_error().is_none(){delete_protocol_refusal(runtime,connection,status,deadline,later,protocol);}
        return Err(refused("delete request retained refusal or response failure"));
    }
    if actual.deleted().is_none(){return Err(refused("delete partial terminal retained"));}
    Ok(false)
}
/// Exactly one authenticated DELETE; optional single successful empty OPTIONS.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_android_original_delete(config:&Path,space:&SpaceId,entry_id:&sync_extend_core_model::EntryId,path:&PortablePath,
    expected:&SnapshotId,allow_options:bool,deadline:Instant,limits:&LocalLimits)
    ->Result<AndroidFileDeleteGatewayClosed,AndroidFileDeleteGatewayFailure>{
    let mut root=DeleteGatewayRoot::new();
    let work=(||->Result<(),Box<dyn std::error::Error>>{
        let remaining=deadline.checked_duration_since(Instant::now()).unwrap_or_default();
        if config!=Path::new("/data/adb/sync-extend-native/state/webdav.json")||remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600){
            return Err(refused("delete explicit fixed scope refused"));}
        limits.validate()?;let work_end=deadline.checked_sub(Duration::from_secs(5)).expect("admitted reserve");
        delete_gateway_cap(work_end)?;root.0.phase="prefix";
        match AndroidNativeResourcePrefix::acquire(Path::new(path.parent().as_ref().map_or("",|p|p.as_str()))){
            Ok(prefix)=>root.0.prefix=Some(prefix),
            Err(mut failure)=>{
                let actual=std::mem::replace(&mut failure.error,io::Error::other("delete acquisition original retained"));
                root.first(Box::new(actual));
                if Instant::now()<deadline{root.0.prefix_terminal=Some(failure.close_file_delete_retaining(deadline));}
                else{root.0.retained_acquire_failure=Some(failure);}
                return Err(refused("delete original acquisition refused"));
            }
        }
        root.0.phase="configuration";delete_gateway_cap(work_end)?;
        let original=root.0.prefix.as_mut().expect("rooted prefix");
        let runtime=super::parse_original_bytes(&original.read_gateway_input("webdav.json")?)?;
        delete_gateway_cap(work_end)?;runtime.listener.validate()?;
        if !runtime.listener.enabled||!runtime.listener.address.ip().is_loopback()||runtime.host_loopback_tls.is_some()||runtime.listener_tls.is_some()||
            runtime.listener.request_timeout_secs!=10||runtime.credentials!=Path::new("/data/adb/sync-extend-native/state/webdav-credentials.json")||
            runtime.uploads!=Path::new("/data/adb/sync-extend-native/uploads")||runtime.spaces.len()!=1||
            runtime.spaces.get(space).map(|p|p.as_path())!=Some(Path::new("/data/adb/sync-extend-native/state")){
            return Err(refused("delete exact configured loopback scope refused"));}
        let granted=runtime.listener.exports.iter().any(|export|export.space_id==*space&&export.writable&&
            export.subtree.as_ref().is_none_or(|subtree|path.as_str().strip_prefix(subtree.as_str()).is_some_and(|tail|tail.starts_with('/')))&&
            runtime.listener.accounts.iter().any(|account|account.exports.contains(&export.name)&&account.writable_exports.contains(&export.name)));
        if !granted{return Err(refused("delete no configured writable account/export"));}
        delete_gateway_cap(work_end)?;
        let credentials=Credentials::from_android_original_bytes(&original.read_gateway_input("webdav-credentials.json")?,&runtime.listener)?;
        original.revalidate()?;delete_gateway_cap(work_end)?;
        root.0.phase="listener";root.0.listener=Some(TcpListener::bind(runtime.listener.address)?);
        root.0.listener.as_ref().expect("rooted listener").set_nonblocking(true)?;
        for _ in 0..(if allow_options{2}else{1}){
            root.0.phase="request_wait";
            let(stream,peer)=loop{
                delete_gateway_cap(work_end)?;root.0.prefix.as_mut().expect("prefix held while waiting").revalidate()?;
                delete_gateway_cap(work_end)?;
                match root.0.listener.as_ref().expect("same listener").accept(){
                    Ok(pair)=>break pair,
                    Err(error) if error.kind()==io::ErrorKind::WouldBlock=>{
                        let left=work_end.checked_duration_since(Instant::now()).ok_or_else(||io::Error::new(io::ErrorKind::TimedOut,"delete accept deadline"))?;
                        std::thread::sleep(left.min(Duration::from_millis(20)));
                    }
                    Err(error)=>return Err(error.into()),
                }
            };
            root.0.request_consumed=true;root.0.accepted+=1;root.0.phase="request";
            root.0.protocol_response=DeleteProtocolResponse::default();
            // Register every returned socket in the whole root before fallible setup.
            root.0.unwrapped_stream=Some(stream);
            delete_gateway_cap(work_end)?;
            root.0.unwrapped_stream.as_ref().expect("registered socket").set_nonblocking(false)?;
            delete_gateway_cap(work_end)?;
            match Connection::new_retaining(root.0.unwrapped_stream.take().expect("same registered socket"),10,None){
                Ok(connection)=>root.0.connection=Some(connection),
                Err(failure)=>{
                    root.first(Box::new(failure.error));
                    root.0.unwrapped_stream=Some(failure.original_stream);
                    return Err(refused("delete original connection setup failed"));
                }
            }
            if !peer.ip().is_loopback(){return Err(refused("delete nonloopback peer refused"));}
            delete_gateway_cap(work_end)?;
            root.0.connection.as_mut().expect("rooted connection").bind_android_original_deadline(deadline)?;
            let options_allowed=allow_options&&!root.0.options_completed;
            let state=&mut **root.0;
            let was_options=delete_protocol_request(&runtime,&credentials,state.connection.as_mut().expect("rooted connection"),
                &mut state.prefix,&mut state.terminal,&mut state.later,&mut state.protocol_response,space,entry_id,path,expected,options_allowed,
                &mut state.options_written,work_end,deadline,limits)?;
            if was_options{
                root.0.phase="options_close";root.close_connection(deadline)?;root.0.options_completed=true;
                delete_gateway_cap(work_end)?;continue;
            }
            break;
        }
        let terminal=root.0.terminal.as_ref().ok_or_else(||refused("delete no mutation terminal"))?;
        if terminal.deleted().is_none()||terminal.response_status_written()!=Some(204)||!terminal.response_completed(){
            return Err(refused("delete original 204 response incomplete"));}
        Ok(())
    })();
    if let Err(error)=work{root.first(error);}
    root.0.phase="original_close";root.close_all(deadline);
    if root.0.first.is_none()&&root.0.later.is_empty()&&root.0.omitted==0&&root.all_closed()&&Instant::now()<deadline{
        root.0.phase="complete";Ok(AndroidFileDeleteGatewayClosed{root})
    }else{Err(AndroidFileDeleteGatewayFailure{root})}
}

// File COPY gateway: an explicitly bounded owner, separate from all prior routes.
#[derive(Default)]
struct CopyProtocolResponse { attempted:bool,status_written:Option<u16>,completed:bool }
fn copy_response_facts(terminal:Option<(Option<u16>,bool)>,protocol:&CopyProtocolResponse)->(Option<u16>,bool){
    match terminal {
        Some((Some(status),completed))=>(Some(status),completed),
        _=>(protocol.status_written,protocol.completed),
    }
}
struct CopyGatewayCustody {
    prefix:Option<AndroidNativeResourcePrefix>,
    retained_acquire_failure:Option<sync_extend_platform_fs::AndroidNativeResourceAcquireFailure>,
    prefix_terminal:Option<Result<ClosedUnixOriginalResources,AndroidNativeResourceCloseFailure>>,
    listener:Option<TcpListener>,connection:Option<Connection>,
    unwrapped_stream:Option<std::net::TcpStream>,
    terminal:Option<super::AndroidFileCopyHttpTerminal>,
    sockets:Vec<Result<ClosedUnixOriginalResources,UnixOriginalResourceCloseFailure>>,
    first:Option<Box<dyn std::error::Error>>,secondary:Vec<Box<dyn std::error::Error>>,later:Vec<io::Error>,omitted:usize,
    phase:&'static str,accepted:u8,request_consumed:bool,options_written:bool,options_completed:bool,
    protocol_response:CopyProtocolResponse,
}
struct CopyGatewayRoot(std::mem::ManuallyDrop<Box<CopyGatewayCustody>>);
impl CopyGatewayRoot {
    fn new()->Self{Self(std::mem::ManuallyDrop::new(Box::new(CopyGatewayCustody {
        prefix:None,retained_acquire_failure:None,prefix_terminal:None,listener:None,connection:None,unwrapped_stream:None,terminal:None,sockets:Vec::with_capacity(3),
        first:None,secondary:Vec::with_capacity(8),later:Vec::with_capacity(8),omitted:0,phase:"admission",accepted:0,request_consumed:false,
        options_written:false,options_completed:false,protocol_response:CopyProtocolResponse::default() })))}
    fn first(&mut self,error:Box<dyn std::error::Error>){
        if self.0.first.is_none(){self.0.first=Some(error);}
        else if self.0.secondary.len()<8{self.0.secondary.push(error);}
        else{std::mem::forget(error);self.0.omitted=self.0.omitted.saturating_add(1);}
    }
    fn later(&mut self,error:io::Error){if self.0.later.len()<8{self.0.later.push(error);}else{std::mem::forget(error);self.0.omitted=self.0.omitted.saturating_add(1);}}
    fn close_connection(&mut self,deadline:Instant)->io::Result<()>{
        copy_gateway_cap(deadline)?;
        if let Some(connection)=self.0.connection.take(){
            self.0.sockets.push(connection.close_android_original_without_drain());
        }
        copy_gateway_cap(deadline)?;
        if self.0.sockets.last().is_some_and(Result::is_err){return Err(io::Error::other("copy original socket close uncertain"));}Ok(())
    }
    fn close_all(&mut self,deadline:Instant){
        if self.0.connection.is_some(){if let Err(error)=self.close_connection(deadline){self.later(error);}}
        if Instant::now()<deadline {
            if let Some(stream)=self.0.unwrapped_stream.take(){self.0.sockets.push(close_android_original_tcp_stream(stream));}
            if let Err(error)=copy_gateway_cap(deadline){self.later(error);}
        }
        if Instant::now()<deadline {
            if let Some(listener)=self.0.listener.take(){self.0.sockets.push(close_android_original_tcp_listener(listener));}
            if let Err(error)=copy_gateway_cap(deadline){self.later(error);}
        }
        if Instant::now()<deadline {
            if let Some(prefix)=self.0.prefix.take(){self.0.prefix_terminal=Some(prefix.close_file_copy_retaining(deadline));}
        }
    }
    fn all_closed(&self)->bool{
        self.0.retained_acquire_failure.is_none()&&self.0.prefix.is_none()&&self.0.listener.is_none()&&self.0.connection.is_none()&&self.0.unwrapped_stream.is_none()&&
            self.0.sockets.iter().all(Result::is_ok)&&self.0.prefix_terminal.as_ref().is_none_or(Result::is_ok)
    }
    fn summary(&self,success:bool)->serde_json::Value{
        let terminal=self.0.terminal.as_ref();
        let sdk=terminal.and_then(|t|t.copied().map(|value|value.summary()).or_else(||t.failed().map(|value|value.summary())));
        let response=copy_response_facts(terminal.map(|t|(t.response_status_written(),t.response_completed())),&self.0.protocol_response);
        serde_json::json!({"schema":"sync-extend-android-file-copy-gateway/v1",
            "status":if success{"COMPLETE"}else{"PARTIAL_OR_UNKNOWN"},"phase":self.0.phase,
            "request_consumed":self.0.request_consumed,"accepted_connections":self.0.accepted,
            "options_response_written":self.0.options_written,"options_completed":self.0.options_completed,
            "request_terminal_retained":terminal.is_some(),"sdk":sdk,
            "local_commit_observed":terminal.is_some_and(|t|t.copied().is_some_and(|v|v.committed().is_some())||t.failed().is_some_and(|v|v.committed().is_some())),
            "response_status_written":response.0,
            "response_completed":response.1,
            "response_error_retained":terminal.is_some_and(|t|t.response_error().is_some()),
            "original_transport_closed":self.all_closed(),"socket_close_attempts":self.0.sockets.len(),
            "socket_close_failures":self.0.sockets.iter().filter(|r|r.is_err()).count(),
            "sdk_first_error_retained":terminal.is_some_and(|t|t.failed().is_some_and(|v|v.first_error().is_some())),
            "first_error_retained":self.0.first.is_some(),"later_errors":self.0.later.len()+self.0.secondary.len(),"omitted_errors":self.0.omitted,
            "need_explicit_recovery":!success,"automatic_retry":false,"remote_backup_complete":false})
    }
}
#[must_use="retain actual copy/response/socket terminals through stdout"]
pub(crate) struct AndroidFileCopyGatewayClosed{root:CopyGatewayRoot}
#[must_use="retain the complete copy/protocol/original-close failure owner"]
pub(crate) struct AndroidFileCopyGatewayFailure{root:CopyGatewayRoot}
macro_rules! copy_gateway_output {
    ($owner:ty,$success:expr)=>{impl $owner {
        pub(crate) fn summary(&self)->serde_json::Value{self.root.summary($success)}
        pub(crate) fn write_summary(&self,writer:&mut impl std::io::Write,deadline:Instant)->io::Result<()>{
            copy_gateway_cap(deadline)?;
            let mut bytes=super::CopyJsonBuffer::<8192>::new();
            serde_json::to_writer(&mut bytes,&self.summary()).map_err(io::Error::other)?;
            let mut line=super::CopyJsonBuffer::<8193>::new();
            use std::io::Write as _;line.write_all(bytes.as_bytes())?;line.write_all(b"\n")?;
            copy_gateway_cap(deadline)?;writer.write_all(line.as_bytes())?;
            copy_gateway_cap(deadline)?;writer.flush()?;copy_gateway_cap(deadline)
        }
        pub(crate) fn retain_output_failure(mut self,error:io::Error)->Self{self.root.later(error);self}
    }};
}
copy_gateway_output!(AndroidFileCopyGatewayClosed,true);
copy_gateway_output!(AndroidFileCopyGatewayFailure,false);
fn copy_gateway_cap(deadline:Instant)->io::Result<()>{
    if Instant::now()>=deadline{Err(io::Error::new(io::ErrorKind::TimedOut,"copy gateway original deadline"))}else{Ok(())}
}
fn copy_refusal_headers(listener_id:&sync_extend_core_model::EntryId,status:u16)->Vec<(&'static str,String)>{
    if status==401{vec![("WWW-Authenticate",format!("Basic realm=\"SyncExtend {}\"",listener_id))]}else{Vec::new()}
}
fn copy_protocol_refusal(runtime:&Runtime,connection:&mut Connection,status:u16,deadline:Instant,
    later:&mut Vec<io::Error>,facts:&mut CopyProtocolResponse){
    // A started response never gets a second status. Deadline failure is also
    // retained, rather than silently becoming an unobserved output attempt.
    if connection.response_started||facts.attempted{return;}
    facts.attempted=true;
    let write=(||->io::Result<()>{
        copy_gateway_cap(deadline)?;
        use std::io::Write as _;
        http::response(connection,status,b"request refused; recheck resource state",&copy_refusal_headers(&runtime.listener.listener_id,status),false)?;
        facts.status_written=Some(status);
        copy_gateway_cap(deadline)?;connection.flush()?;copy_gateway_cap(deadline)?;
        facts.completed=true;Ok(())
    })();
    if let Err(error)=write{later.push(error);}
}
#[allow(clippy::too_many_arguments)]
fn copy_protocol_request(runtime:&Runtime,credentials:&Credentials,connection:&mut Connection,
    prefix:&mut Option<AndroidNativeResourcePrefix>,terminal:&mut Option<super::AndroidFileCopyHttpTerminal>,
    later:&mut Vec<io::Error>,protocol:&mut CopyProtocolResponse,space:&SpaceId,entry_id:&sync_extend_core_model::EntryId,path:&PortablePath,destination:&PortablePath,expected:&SnapshotId,
    options:bool,options_written:&mut bool,work_end:Instant,deadline:Instant,limits:&LocalLimits)
    ->Result<bool,Box<dyn std::error::Error>>{
    copy_gateway_cap(work_end)?;
    let request=match Request::read(connection,runtime.listener.max_header_bytes){
        Ok(request)=>request,Err(error)=>{copy_protocol_refusal(runtime,connection,400,deadline,later,protocol);return Err(error.into());}
    };
    copy_gateway_cap(work_end)?;
    let admission=(||->Result<(&str,bool),u16>{
        let account=request.header("authorization").and_then(|header|credentials.authenticate(header)).ok_or(401u16)?;
        if request.header("host")!=Some(runtime.listener.address.to_string().as_str()){return Err(400);}
        let is_options=options&&request.method=="OPTIONS";
        if request.method!="COPY"&&!is_options{return Err(501);}
        let authorized=runtime.listener.authorize(account,&request.target,false).map_err(|_|403u16)?;
        if authorized.space_id!=*space||authorized.path.as_ref()!=Some(path)||authorized.export_root{return Err(403);}
        if request.content_length!=0||request.header("expect").is_some()||request.header("content-range").is_some(){return Err(400);}
        if !is_options {
            super::android_create::copy_request_admission(&request)?;
            let target=super::resource(runtime,account,request.header("destination").ok_or(400u16)?,true)?;
            if target.export_name!=authorized.export_name||target.space_id!=*space||target.export_root||target.path.as_ref()!=Some(destination){return Err(403);}
        }
        Ok((account,is_options))
    })();
    let(account,is_options)=match admission{Ok(value)=>value,Err(status)=>{
        copy_protocol_refusal(runtime,connection,status,deadline,later,protocol);return Err(refused("copy authenticated request refused"));
    }};
    if is_options {
        copy_gateway_cap(work_end)?;prefix.as_mut().expect("held prefix for OPTIONS").revalidate()?;
        copy_gateway_cap(work_end)?;
        protocol.attempted=true;
        http::response(connection,200,b"",&[("Allow","OPTIONS, COPY".into())],false)?;
        protocol.status_written=Some(200);*options_written=true;
        use std::io::Write as _;copy_gateway_cap(deadline)?;connection.flush()?;copy_gateway_cap(work_end)?;
        protocol.completed=true;return Ok(true);
    }
    prefix.as_mut().expect("same prehandoff prefix").revalidate()?;copy_gateway_cap(work_end)?;
    let mut locks=Locks::default();
    *terminal=Some(super::dispatch_original_copy(runtime,limits,&mut locks,account,&request,connection,
        prefix.take().expect("one copy prefix handoff"),deadline,expected,entry_id,path,destination));
    let actual=terminal.as_ref().expect("rooted HTTP terminal");
    if let Some(status)=actual.response().err(){
        if actual.response_error().is_none()&&!actual.response_attempted(){copy_protocol_refusal(runtime,connection,status,deadline,later,protocol);}
        return Err(refused("copy request retained refusal or response failure"));
    }
    if actual.copied().is_none(){return Err(refused("copy partial terminal retained"));}
    Ok(false)
}
/// Exactly one authenticated COPY; optional single successful empty OPTIONS.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_android_original_copy(config:&Path,space:&SpaceId,entry_id:&sync_extend_core_model::EntryId,path:&PortablePath,
    destination:&PortablePath,expected:&SnapshotId,allow_options:bool,deadline:Instant,limits:&LocalLimits)
    ->Result<AndroidFileCopyGatewayClosed,AndroidFileCopyGatewayFailure>{
    let mut root=CopyGatewayRoot::new();
    let work=(||->Result<(),Box<dyn std::error::Error>>{
        let remaining=deadline.checked_duration_since(Instant::now()).unwrap_or_default();
        if config!=Path::new("/data/adb/sync-extend-native/state/webdav.json")||remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600){
            return Err(refused("copy explicit fixed scope refused"));}
        limits.validate()?;let work_end=deadline.checked_sub(Duration::from_secs(5)).expect("admitted reserve");
        copy_gateway_cap(work_end)?;root.0.phase="prefix";
        match AndroidNativeResourcePrefix::acquire(Path::new(destination.parent().as_ref().map_or("",|p|p.as_str()))){
            Ok(prefix)=>root.0.prefix=Some(prefix),
            Err(mut failure)=>{
                let actual=std::mem::replace(&mut failure.error,io::Error::other("copy acquisition original retained"));
                root.first(Box::new(actual));
                if Instant::now()<deadline{root.0.prefix_terminal=Some(failure.close_file_copy_retaining(deadline));}
                else{root.0.retained_acquire_failure=Some(failure);}
                return Err(refused("copy original acquisition refused"));
            }
        }
        root.0.phase="configuration";copy_gateway_cap(work_end)?;
        let original=root.0.prefix.as_mut().expect("rooted prefix");
        let runtime=super::parse_original_bytes(&original.read_gateway_input("webdav.json")?)?;
        copy_gateway_cap(work_end)?;runtime.listener.validate()?;
        if !runtime.listener.enabled||!runtime.listener.address.ip().is_loopback()||runtime.host_loopback_tls.is_some()||runtime.listener_tls.is_some()||
            runtime.listener.request_timeout_secs!=10||runtime.credentials!=Path::new("/data/adb/sync-extend-native/state/webdav-credentials.json")||
            runtime.uploads!=Path::new("/data/adb/sync-extend-native/uploads")||runtime.spaces.len()!=1||
            runtime.spaces.get(space).map(|p|p.as_path())!=Some(Path::new("/data/adb/sync-extend-native/state")){
            return Err(refused("copy exact configured loopback scope refused"));}
        let granted=runtime.listener.exports.iter().any(|export|export.space_id==*space&&export.writable&&
            [path,destination].iter().all(|path|export.subtree.as_ref().is_none_or(|subtree|path.as_str().strip_prefix(subtree.as_str()).is_some_and(|tail|tail.starts_with('/'))))&&
            runtime.listener.accounts.iter().any(|account|account.exports.contains(&export.name)&&account.writable_exports.contains(&export.name)));
        if !granted{return Err(refused("copy no configured writable account/export"));}
        copy_gateway_cap(work_end)?;
        let credentials=Credentials::from_android_original_bytes(&original.read_gateway_input("webdav-credentials.json")?,&runtime.listener)?;
        original.revalidate()?;copy_gateway_cap(work_end)?;
        root.0.phase="listener";root.0.listener=Some(TcpListener::bind(runtime.listener.address)?);
        root.0.listener.as_ref().expect("rooted listener").set_nonblocking(true)?;
        for _ in 0..(if allow_options{2}else{1}){
            root.0.phase="request_wait";
            let(stream,peer)=loop{
                copy_gateway_cap(work_end)?;root.0.prefix.as_mut().expect("prefix held while waiting").revalidate()?;
                copy_gateway_cap(work_end)?;
                match root.0.listener.as_ref().expect("same listener").accept(){
                    Ok(pair)=>break pair,
                    Err(error) if error.kind()==io::ErrorKind::WouldBlock=>{
                        let left=work_end.checked_duration_since(Instant::now()).ok_or_else(||io::Error::new(io::ErrorKind::TimedOut,"copy accept deadline"))?;
                        std::thread::sleep(left.min(Duration::from_millis(20)));
                    }
                    Err(error)=>return Err(error.into()),
                }
            };
            root.0.request_consumed=true;root.0.accepted+=1;root.0.phase="request";
            root.0.protocol_response=CopyProtocolResponse::default();
            // Register every returned socket in the whole root before fallible setup.
            root.0.unwrapped_stream=Some(stream);
            copy_gateway_cap(work_end)?;
            root.0.unwrapped_stream.as_ref().expect("registered socket").set_nonblocking(false)?;
            copy_gateway_cap(work_end)?;
            match Connection::new_retaining(root.0.unwrapped_stream.take().expect("same registered socket"),10,None){
                Ok(connection)=>root.0.connection=Some(connection),
                Err(failure)=>{
                    root.first(Box::new(failure.error));
                    root.0.unwrapped_stream=Some(failure.original_stream);
                    return Err(refused("copy original connection setup failed"));
                }
            }
            if !peer.ip().is_loopback(){return Err(refused("copy nonloopback peer refused"));}
            copy_gateway_cap(work_end)?;
            root.0.connection.as_mut().expect("rooted connection").bind_android_original_deadline(deadline)?;
            let options_allowed=allow_options&&!root.0.options_completed;
            let state=&mut **root.0;
            let was_options=copy_protocol_request(&runtime,&credentials,state.connection.as_mut().expect("rooted connection"),
                &mut state.prefix,&mut state.terminal,&mut state.later,&mut state.protocol_response,space,entry_id,path,destination,expected,options_allowed,
                &mut state.options_written,work_end,deadline,limits)?;
            if was_options{
                root.0.phase="options_close";root.close_connection(deadline)?;root.0.options_completed=true;
                copy_gateway_cap(work_end)?;continue;
            }
            break;
        }
        let terminal=root.0.terminal.as_ref().ok_or_else(||refused("copy no mutation terminal"))?;
        if terminal.copied().is_none()||terminal.response_status_written()!=Some(201)||!terminal.response_completed(){
            return Err(refused("copy original 201 response incomplete"));}
        Ok(())
    })();
    if let Err(error)=work{root.first(error);}
    root.0.phase="original_close";root.close_all(deadline);
    if root.0.first.is_none()&&root.0.later.is_empty()&&root.0.omitted==0&&root.all_closed()&&Instant::now()<deadline{
        root.0.phase="complete";Ok(AndroidFileCopyGatewayClosed{root})
    }else{Err(AndroidFileCopyGatewayFailure{root})}
}
