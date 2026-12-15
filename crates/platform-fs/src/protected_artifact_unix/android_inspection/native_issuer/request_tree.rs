//! Finite request baseline through retained originals, never a path scanner.
use super::{AndroidNativeResourcePrefix, Kind, Slot, component, open_child, refuse};
use std::{ffi::OsStr, io, os::{fd::AsRawFd, unix::fs::{FileExt, MetadataExt}}, time::Instant};

pub(super) mod replacement_read;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidRequestTreeEntry {
    pub path: String,
    pub directory: bool,
    pub identity: (u64,u64),
    pub content: Option<String>,
    pub length: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidRequestTree {
    pub root: (u64,u64),
    pub namespace: (u64,u64),
    pub entries: Vec<AndroidRequestTreeEntry>,
}
impl AndroidNativeResourcePrefix {
    /// Read the complete old content for a future single-file replacement.
    /// The original must already belong to this prefix's captured tree. Public
    /// observations never create authority, reopen a path or replace a slot.
    /// Success returns bytes only; the actual FD remains in this same ledger.
    pub fn read_replacement_preimage(&mut self, name: &str,
        expected: &AndroidRequestTreeEntry, deadline: Instant) -> io::Result<Vec<u8>> {
        let result = (|| {
            self.revalidate()?;
            if Instant::now() >= deadline || matches!(name, ".sync-extend" | ".git" | ".sync-tmp") {
                return Err(refuse("Android replacement preimage deadline or reserved name"));
            }
            let component = component(OsStr::new(name))?;
            let parent = self.target_parent.ok_or_else(|| refuse("original target parent absent"))?;
            if !self.originals[parent].locked {
                return Err(refuse("Android replacement original parent exclusion absent"));
            }
            let path = if self.target_relative.is_empty() { name.to_owned() }
                else { format!("{}/{name}", self.target_relative) };
            if expected.directory || expected.path != path {
                return Err(refuse("Android replacement exact file observation required"));
            }
            let index = self.originals.iter().position(|original| {
                matches!(original.kind, Kind::WorktreeFile) && original.slot.as_ref()
                    .is_some_and(|slot| slot.parent == parent && slot.name == component)
            }).ok_or_else(|| refuse("Android replacement requires an already retained tree original"))?;
            // Bind to the full snapshot at the original acquisition, not merely
            // same inode/mode/link. An intervening same-length edit is refused.
            let observed = self.originals[index].observed
                .ok_or_else(|| refuse("Android replacement original snapshot absent"))?;
            if super::observe_fd(self.originals[index].file.as_raw_fd())? != observed {
                return Err(refuse("Android replacement original preimage changed since capture"));
            }
            let digest = expected.content.as_deref()
                .ok_or_else(|| refuse("Android replacement expected content absent"))?;
            let bytes = replacement_read::read_preimage(&self.originals[index].file,
                expected.identity, expected.length, digest, deadline)?;
            self.revalidate()?;
            if super::observe_fd(self.originals[index].file.as_raw_fd())? != observed ||
                Instant::now() >= deadline {
                return Err(refuse("Android replacement original terminal changed"));
            }
            Ok(bytes)
        })();
        result.map_err(|error| {
            let (reported, retained) = super::UnixOriginalCloseAttempt::share_error(error);
            if self.first_error.is_none() { self.first_error = Some(retained); }
            reported
        })
    }

    /// At most128 private entries/32 components/64MiB total file bytes, each
    /// file<=4MiB, root-owned0700/0600 and one link. Symlinks, special objects,
    /// nested reserved names and mount changes refuse. Root's already-retained
    /// .sync-extend marker is excluded. Every opened child joins this ledger.
    /// Repeating the sample reuses exact held originals and enumerates names
    /// afresh; it never uses persisted inference as fresh native evidence.
    pub fn capture_request_tree(&mut self, deadline: Instant) -> io::Result<AndroidRequestTree> {
        let result=self.capture_request_tree_inner(deadline);
        result.map_err(|error| {
            let (reported,retained)=super::UnixOriginalCloseAttempt::share_error(error);
            if self.first_error.is_none(){self.first_error=Some(retained);}reported
        })
    }
    fn capture_request_tree_inner(&mut self, deadline: Instant) -> io::Result<AndroidRequestTree> {
        self.revalidate()?;
        let root=self.worktree.ok_or_else(||refuse("original worktree absent"))?;
        let observed=self.originals[root].file.metadata()?;
        let ns=self.originals[self.namespace.ok_or_else(||refuse("original namespace absent"))?].file.metadata()?;
        let mut tree=AndroidRequestTree {root:(observed.dev(),observed.ino()),namespace:(ns.dev(),ns.ino()),entries:Vec::new()};
        let mut stack=vec![(root,String::new(),0usize)];let mut total=0u64;
        while let Some((parent,relative,depth))=stack.pop(){
            if depth>32||Instant::now()>=deadline{return Err(refuse("Android request tree depth deadline"));}
            self.verify_all()?;
            let fd=self.originals[parent].file.as_raw_fd();
            // SAFETY: retained readable directory; offset is private to this
            // original owner, no libc DIR/duplicated descriptor is introduced.
            if unsafe{libc::lseek(fd,0,libc::SEEK_SET)}<0{return Err(io::Error::last_os_error());}
            let mut names=Vec::new();let mut calls=0;
            loop{
                calls+=1;if calls>130||Instant::now()>=deadline{return Err(refuse("Android request directory finite bound"));}
                let mut buffer=[0u8;32768];
                // SAFETY: live original FD and writable byte buffer. Android
                // ARM64 linux_dirent64 uses fixed19-byte header before name.
                let count=unsafe{libc::syscall(libc::SYS_getdents64,fd,buffer.as_mut_ptr(),buffer.len())};
                if count<0{return Err(io::Error::last_os_error());}if count==0{break;}
                let count=count as usize;let mut at=0;
                while at<count{
                    if at+19>count{return Err(refuse("Android directory record header"));}
                    let length=u16::from_ne_bytes([buffer[at+16],buffer[at+17]]) as usize;
                    if length<20||at+length>count{return Err(refuse("Android directory record length"));}
                    let bytes=&buffer[at+19..at+length];
                    let end=bytes.iter().position(|b|*b==0).ok_or_else(||refuse("Android directory name terminator"))?;
                    let name=std::str::from_utf8(&bytes[..end]).map_err(|_|refuse("Android UTF8 request tree required"))?;
                    if name!="."&&name!=".." {
                        if parent==root&&name==".sync-extend" {at+=length;continue;}
                        if matches!(name,".sync-extend"|".git"|".sync-tmp")||names.len()>=128 {
                            return Err(refuse("Android request tree reserved name or entry bound"));
                        }
                        component(OsStr::new(name))?;names.push(name.to_owned());
                    }
                    at+=length;
                }
            }
            names.sort();if names.windows(2).any(|p|p[0]==p[1]){return Err(refuse("Android directory changed during enumeration"));}
            for name in names {
                if tree.entries.len()>=128||Instant::now()>=deadline{return Err(refuse("Android request tree finite entry deadline"));}
                let cname=component(OsStr::new(&name))?;
                let named=super::observe_slot(fd,&cname)?;
                let directory=named.mode&libc::S_IFMT==libc::S_IFDIR;
                if !directory&&named.mode&libc::S_IFMT!=libc::S_IFREG{return Err(refuse("Android request special object refused"));}
                let kind=if directory{Kind::PrivateDirectory}else{Kind::WorktreeFile};
                let index=if let Some(index)=self.originals.iter().position(|entry|entry.slot.as_ref()
                    .is_some_and(|slot|slot.parent==parent&&slot.name==cname)) { index } else {
                    let flags=libc::O_RDONLY|libc::O_NONBLOCK|if directory{libc::O_DIRECTORY}else{0};
                    let file=open_child(fd,&cname,flags)?;
                    self.add(file,kind,Some(Slot{parent,name:cname}))?
                };
                self.verify_one(index)?;
                let file=&self.originals[index].file;let before=file.metadata()?;
                let path=if relative.is_empty(){name}else{format!("{relative}/{name}")};
                let content=if directory{stack.push((index,path.clone(),depth+1));None}else{
                    total=total.checked_add(before.len()).ok_or_else(||refuse("Android request tree byte overflow"))?;
                    if total>64*1024*1024||before.len()>4*1024*1024{return Err(refuse("Android request tree finite bytes"));}
                    let mut hash=blake3::Hasher::new();let mut offset=0u64;let mut bytes=[0u8;65536];
                    while offset<before.len(){
                        if Instant::now()>=deadline{return Err(refuse("Android request file deadline"));}
                        let end=(before.len()-offset).min(bytes.len() as u64) as usize;
                        let count=file.read_at(&mut bytes[..end],offset)?;
                        if count==0{return Err(refuse("Android request file short EOF"));}
                        hash.update(&bytes[..count]);offset+=count as u64;
                    }
                    let mut extra=[0];if file.read_at(&mut extra,before.len())?!=0{
                        return Err(refuse("Android request file extra EOF"));
                    }
                    Some(hash.finalize().to_hex().to_string())
                };
                let after=file.metadata()?;
                if before.dev()!=after.dev()||before.ino()!=after.ino()||before.mode()!=after.mode()||
                    before.uid()!=after.uid()||before.gid()!=after.gid()||before.nlink()!=after.nlink()||
                    before.len()!=after.len()||before.blocks()!=after.blocks()||
                    before.mtime()!=after.mtime()||before.mtime_nsec()!=after.mtime_nsec()||
                    before.ctime()!=after.ctime()||before.ctime_nsec()!=after.ctime_nsec(){
                    return Err(refuse("Android request original changed"));}
                tree.entries.push(AndroidRequestTreeEntry{path,directory,identity:(before.dev(),before.ino()),
                    content,length:if directory{0}else{before.len()}});
            }
        }
        tree.entries.sort_by(|a,b|a.path.cmp(&b.path));self.revalidate()?;
        if Instant::now()>=deadline{return Err(refuse("Android request tree terminal deadline"));}
        Ok(tree)
    }
}
