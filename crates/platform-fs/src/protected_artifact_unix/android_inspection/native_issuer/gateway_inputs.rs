//! Original private gateway inputs and explicit actual socket terminals.
use super::{AndroidNativeResourcePrefix,Kind,component,open_child,Slot,refuse,UnixOriginalCloseAttempt,
    UnixOriginalResourceCloseFailure,ClosedUnixOriginalResources};
use std::{io,fs::File,os::{fd::{AsRawFd,IntoRawFd,FromRawFd},unix::fs::{FileExt,MetadataExt}}};

pub(super) fn read_original_input(file:&File)->io::Result<Vec<u8>>{
    let before=file.metadata()?;
    if !before.is_file()||before.len()>65536{return Err(refuse("Android gateway input finite regular file required"));}
    let mut bytes=vec![0;before.len() as usize];let mut offset=0;let mut interrupted=0;
    while offset<bytes.len(){
        match file.read_at(&mut bytes[offset..],offset as u64){
            Ok(0)=>return Err(refuse("Android gateway original input short EOF")),
            Ok(count)=>offset+=count,
            Err(error) if error.kind()==io::ErrorKind::Interrupted&&interrupted<16=>{interrupted+=1;},
            Err(error)=>return Err(error),
        }
    }
    let mut extra=[0];if file.read_at(&mut extra,before.len())?!=0{return Err(refuse("Android gateway original input extra EOF"));}
    let after=file.metadata()?;
    if before.dev()!=after.dev()||before.ino()!=after.ino()||before.mode()!=after.mode()||before.uid()!=after.uid()||
        before.gid()!=after.gid()||before.nlink()!=after.nlink()||before.len()!=after.len()||before.blocks()!=after.blocks()||
        before.mtime()!=after.mtime()||before.mtime_nsec()!=after.mtime_nsec()||before.ctime()!=after.ctime()||before.ctime_nsec()!=after.ctime_nsec(){
        return Err(refuse("Android gateway original input changed during read"));
    }
    Ok(bytes)
}
impl AndroidNativeResourcePrefix{
    /// Only the two fixed product configuration inputs below the held state
    /// directory. Their original bytes are registered in this same FD ledger
    /// and reread by every later prefix verification through actual history IO.
    pub fn read_gateway_input(&mut self,name:&str)->io::Result<Vec<u8>>{
        let result=(||{
            self.revalidate()?;
            if !matches!(name,"webdav.json"|"webdav-credentials.json"){return Err(refuse("fixed Android gateway input name required"));}
            let parent=self.state.ok_or_else(||refuse("Android gateway original state absent"))?;
            let name=component(std::ffi::OsStr::new(name))?;
            if self.originals.iter().any(|entry|entry.slot.as_ref().is_some_and(|slot|slot.parent==parent&&slot.name==name)){
                return Err(refuse("Android gateway input acquisition is once only"));
            }
            let file=open_child(self.originals[parent].file.as_raw_fd(),&name,libc::O_RDONLY|libc::O_NONBLOCK)?;
            let index=self.add(file,Kind::GatewayInput,Some(Slot{parent,name}))?;
            self.verify_one(index)?;
            let bytes=read_original_input(&self.originals[index].file)?;
            self.gateway_inputs.push((index,bytes.clone()));
            self.revalidate()?;Ok(bytes)
        })();
        result.map_err(|error|{
            let (reported,retained)=UnixOriginalCloseAttempt::share_error(error);
            if self.first_error.is_none(){self.first_error=Some(retained);}reported
        })
    }
}

/// Transfer the actual owned descriptor once; no path or duplicate is opened.
/// EINTR/uncertain close follows the existing retain-without-retry ledger.
pub fn close_android_original_tcp_stream(stream:std::net::TcpStream)->Result<ClosedUnixOriginalResources,UnixOriginalResourceCloseFailure>{
    let raw=stream.into_raw_fd();
    // SAFETY: into_raw_fd transferred this exact uniquely owned descriptor.
    let file=unsafe{File::from_raw_fd(raw)};
    let mut close=UnixOriginalCloseAttempt::new();close.close_file(file);close.finish()
}
pub fn close_android_original_tcp_listener(listener:std::net::TcpListener)->Result<ClosedUnixOriginalResources,UnixOriginalResourceCloseFailure>{
    let raw=listener.into_raw_fd();
    // SAFETY: into_raw_fd transferred this exact uniquely owned descriptor.
    let file=unsafe{File::from_raw_fd(raw)};
    let mut close=UnixOriginalCloseAttempt::new();close.close_file(file);close.finish()
}
