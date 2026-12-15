//! HTTP body bytes behind this prefix's original anonymous upload descriptor.
use super::{AndroidNativeResourcePrefix, Kind, refuse, UnixOriginalCloseAttempt};
use std::{io::{self, Read, Write}, os::{fd::AsRawFd, unix::fs::{FileExt, MetadataExt}}, time::Instant};

/// Verified bytes, not publication or HTTP authority. The original upload FD
/// remains in the prefix ledger and closes with the original Journal graph.
pub struct AndroidReceivedUpload { bytes: Vec<u8>, content: String }
impl AndroidReceivedUpload {
    pub fn bytes(&self) -> &[u8] { &self.bytes }
    pub fn content_id(&self) -> &str { &self.content }
    pub fn length(&self) -> u32 { self.bytes.len() as u32 }
}
impl AndroidNativeResourcePrefix {
    /// One exact nonempty1..4MiB body, bounded by caller's original deadline.
    /// No extra network EOF read: subsequent HTTP bytes are not this body.
    /// The anonymous FILE itself is read through EOF/snapshot/hash before return.
    pub fn receive_upload(&mut self, stream: &mut impl Read, length: u32, deadline: Instant)
        -> io::Result<AndroidReceivedUpload> {
        let result = self.receive_upload_inner(stream, length, deadline);
        result.map_err(|error| {
            let (reported, retained) = UnixOriginalCloseAttempt::share_error(error);
            if self.first_error.is_none() { self.first_error=Some(retained); }
            reported
        })
    }
    fn receive_upload_inner(&mut self, stream: &mut impl Read, length: u32, deadline: Instant)
        -> io::Result<AndroidReceivedUpload> {
        self.revalidate()?;
        if !(1..=4*1024*1024).contains(&length) || Instant::now()>=deadline ||
            self.originals.iter().any(|file| matches!(file.kind,Kind::RequestUpload)) {
            return Err(refuse("one bounded original Android upload required"));
        }
        let index=self.originals.iter().position(|file|matches!(file.kind,Kind::Anonymous))
            .ok_or_else(||refuse("original anonymous upload absent"))?;
        // Register the changed lifetime before the first write/reservation can
        // fail. A poisoned prefix cannot retry or lose this original descriptor.
        self.originals[index].kind=Kind::RequestUpload;
        let file=&self.originals[index].file;
        let mut usage=std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: retained actual original descriptor and writable output.
        if unsafe{libc::fstatvfs(file.as_raw_fd(),usage.as_mut_ptr())}!=0{return Err(io::Error::last_os_error());}
        // SAFETY: successful fstatvfs initialized usage.
        let usage=unsafe{usage.assume_init()};
        let available=(usage.f_bavail as u64).checked_mul(usage.f_frsize as u64)
            .ok_or_else(||refuse("Android upload free-space overflow"))?;
        if available<u64::from(length)+64*1024*1024{return Err(refuse("Android upload finite free-space floor"));}
        let mut bytes=vec![0;length as usize];let mut offset=0;let mut interrupted=0;
        while offset<bytes.len(){
            if Instant::now()>=deadline{return Err(io::Error::new(io::ErrorKind::TimedOut,"Android upload original deadline"));}
            self.verify_all()?;
            let end=(offset+65536).min(bytes.len());
            let count=match stream.read(&mut bytes[offset..end]){
                Ok(0)=>return Err(io::Error::new(io::ErrorKind::UnexpectedEof,"Android upload body EOF")),
                Ok(count)=>count,
                Err(error) if error.kind()==io::ErrorKind::Interrupted && interrupted<16=>{interrupted+=1;continue;},
                Err(error)=>return Err(error),
            };
            let mut writer=file;writer.write_all(&bytes[offset..offset+count])?;offset+=count;
        }
        file.sync_all()?;
        let before=file.metadata()?;
        if before.len()!=u64::from(length)||before.blocks().saturating_mul(512)>5*1024*1024{
            return Err(refuse("Android upload logical physical bound"));
        }
        let mut observed=vec![0;length as usize];let mut at=0;
        while at<observed.len(){
            if Instant::now()>=deadline{return Err(io::Error::new(io::ErrorKind::TimedOut,"Android upload readback deadline"));}
            let end=(at+65536).min(observed.len());let count=file.read_at(&mut observed[at..end],at as u64)?;
            if count==0{return Err(refuse("Android upload original readback EOF"));}at+=count;
        }
        let after=file.metadata()?;let mut extra=[0];
        if file.read_at(&mut extra,u64::from(length))?!=0 || observed!=bytes ||
            before.dev()!=after.dev()||before.ino()!=after.ino()||before.mode()!=after.mode()||before.uid()!=after.uid()||
            before.gid()!=after.gid()||before.nlink()!=after.nlink()||before.len()!=after.len()||before.blocks()!=after.blocks()||
            before.mtime()!=after.mtime()||before.mtime_nsec()!=after.mtime_nsec()||
            before.ctime()!=after.ctime()||before.ctime_nsec()!=after.ctime_nsec(){return Err(refuse("Android original upload changed"));}
        self.verify_all()?;
        if Instant::now()>=deadline{return Err(io::Error::new(io::ErrorKind::TimedOut,"Android upload terminal deadline"));}
        Ok(AndroidReceivedUpload{content:blake3::hash(&observed).to_hex().to_string(),bytes:observed})
    }
}
