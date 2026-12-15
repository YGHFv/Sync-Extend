//! One same-original regular-file COPY. No source link/rename or CAS publication.
use super::super::AndroidRequestTreeEntry;
use super::{AndroidNativeResourcePrefix, ReplacementMetadata, Kind, Slot, component, refuse};
use std::{collections::{BTreeMap,BTreeSet}, ffi::{CString,OsStr}, fs::File, io,
    os::{fd::{AsRawFd,FromRawFd},unix::fs::FileExt},time::{Duration,Instant}};
const MAX_FILE:u64=4*1024*1024;
const MAX_PARENT:u64=1024*1024;
const MAX_DEST:u64=5*1024*1024;
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct AndroidFileCopyBinding {
    pub root:(u64,u64),pub namespace:(u64,u64),pub source_parent:(u64,u64),pub target_parent:(u64,u64),
    pub source:AndroidRequestTreeEntry,pub target_parent_relative:String,pub target_component:String,
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct AndroidFileCopyObservation {
    pub identity:(u64,u64),pub parent:(u64,u64),pub mount:Option<u64>,pub mode:u32,pub uid:u32,pub gid:u32,
    pub links:u64,pub logical_bytes:u64,pub allocated_blocks:u64,pub allocated_bytes:Option<u64>,
    pub modified_seconds:i64,pub modified_nanoseconds:i64,pub changed_seconds:i64,pub changed_nanoseconds:i64,
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct AndroidFileCopyLineage {
    pub binding:AndroidFileCopyBinding,pub source_before:AndroidFileCopyObservation,pub destination_absent:bool,
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum AndroidFileCopyTransition{Bound,StageAttempted,StagedObserved,PublishAttempted,PublishedObserved,Failed}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct AndroidFileCopyContentRead{pub bytes_read:u64,pub eof_observed:bool,pub digest:Option<String>,pub verified:bool}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct AndroidFileCopyMembership{pub parent:(u64,u64),pub entries:Vec<(Vec<u8>,u64,u8)>,pub eof_observed:bool,pub stable:bool}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct AndroidFileCopyFacts {
    pub binding:AndroidFileCopyBinding,pub transition:AndroidFileCopyTransition,pub attempt:Option<String>,
    pub source_before:AndroidFileCopyObservation,pub destination_absent:bool,
    pub source_lock_attempted:bool,pub source_lock_succeeded:bool,
    pub creator_opened_identity:Option<(u64,u64)>,pub raw_postopen:Option<AndroidFileCopyObservation>,
    pub raw_postlink:Option<AndroidFileCopyObservation>,pub staged:Option<AndroidFileCopyObservation>,pub published:Option<AndroidFileCopyObservation>,
    pub source_reads:Vec<AndroidFileCopyContentRead>,pub destination_reads:Vec<AndroidFileCopyContentRead>,
    pub cas_required:bool,pub cas_open_attempted:bool,pub cas_open_succeeded:bool,pub cas_identity:Option<(u64,u64)>,
    pub cas_raw:Option<AndroidFileCopyObservation>,pub cas_reads:Vec<AndroidFileCopyContentRead>,pub cas_verified:bool,
    pub stage_memberships_after:Vec<AndroidFileCopyMembership>,pub publish_memberships_after:Vec<AndroidFileCopyMembership>,
    pub stage_parent_before:Option<AndroidFileCopyObservation>,pub stage_parent_raw:Option<AndroidFileCopyObservation>,pub stage_parent_after:Option<AndroidFileCopyObservation>,
    pub publish_parent_before:Option<AndroidFileCopyObservation>,pub publish_parent_raw:Option<AndroidFileCopyObservation>,pub publish_parent_after:Option<AndroidFileCopyObservation>,
    pub open_attempted:bool,pub open_succeeded:bool,pub reservation_attempted:bool,pub reservation_succeeded:bool,pub bytes_written:u64,
    pub stage_sync_attempted:bool,pub stage_synced:bool,pub stage_content_verified:bool,pub stage_source_verified:bool,
    pub link_attempted:bool,pub link_succeeded:bool,pub slot_verified:bool,
    pub final_file_sync_attempted:bool,pub final_file_synced:bool,pub parent_sync_attempted:bool,pub parent_synced:bool,
    pub final_source_verified:bool,pub final_destination_verified:bool,pub final_membership_verified:bool,pub final_verified:bool,
}
// Keep original error objects/facts alive even if raw acquisition/open Err is abandoned.
pub(super) struct FailureCustody{facts:Option<AndroidFileCopyFacts>,errors:Vec<io::Error>}
impl FailureCustody{
    pub(super) fn capture(first:&mut io::Error,later:&mut [io::Error],facts:Option<AndroidFileCopyFacts>)->Self{
        let mut errors=Vec::with_capacity(later.len()+1);
        for error in std::iter::once(first).chain(later.iter_mut()){
            let original=std::mem::replace(error,refuse("copy shared error transfer"));
            let(view,actual)=super::UnixOriginalCloseAttempt::share_error(original);*error=view;errors.push(actual);
        }Self{facts,errors}
    }
}
impl Drop for FailureCustody{fn drop(&mut self){let _=Box::leak(Box::new((self.facts.take(),std::mem::take(&mut self.errors))));}}
#[derive(Clone, PartialEq, Eq)]
struct Snapshot { metadata: ReplacementMetadata, mount: u64, label: String }
impl Snapshot {
    fn capture(prefix:&AndroidNativeResourcePrefix,index:usize)->io::Result<Self>{
        let file=&prefix.originals[index].file;
        let before=ReplacementMetadata::original(file)?;
        let mount=super::super::mount_identity::mount_id(file.as_raw_fd())?;
        let label=super::super::file_context(file)?;
        super::super::filesystem(file,super::super::EXT4)?;
        if before!=ReplacementMetadata::original(file)? || before.file.key.uid!=0 || before.gid!=0 ||
            label!=super::super::LABEL || prefix.private_mount!=Some(mount) || prefix.private_device!=Some(before.file.key.device) {
            return Err(refuse("copy full original metadata/security/mount changed"));
        }
        Ok(Self{metadata:before,mount,label})
    }
    fn key(&self)->(u64,u64){(self.metadata.file.key.device,self.metadata.file.key.inode)}
    fn observation(&self,parent:(u64,u64))->AndroidFileCopyObservation{
        let m=self.metadata;
        AndroidFileCopyObservation{identity:self.key(),parent,mount:Some(self.mount),mode:m.file.mode,uid:m.file.key.uid,
            gid:m.gid,links:m.file.links,logical_bytes:m.file.bytes,allocated_blocks:m.blocks,allocated_bytes:m.blocks.checked_mul(512),
            modified_seconds:m.file.modified_seconds,modified_nanoseconds:m.file.modified_nanoseconds,
            changed_seconds:m.file.changed_seconds,changed_nanoseconds:m.file.changed_nanoseconds}
    }
    fn named(&self,prefix:&AndroidNativeResourcePrefix,parent:usize,name:&CString)->io::Result<()> {
        let file=&prefix.originals[parent].file;
        let before=ReplacementMetadata::named(file,name)?;
        if before!=self.metadata || super::super::mount_identity::slot_mount_id(file.as_raw_fd(),name)?!=self.mount ||
            ReplacementMetadata::named(file,name)?!=before {return Err(refuse("copy exact named slot changed"));} Ok(())
    }
}
fn raw_observation(metadata:ReplacementMetadata,parent:(u64,u64))->AndroidFileCopyObservation {
    let mut value=Snapshot{metadata,mount:0,label:String::new()}.observation(parent);
    value.mount=None;value
}

// linux_dirent64 on Android ARM64: no DIR allocation, duplicate FD or pathname
// reopen. The original owner alone changes this directory's enumeration offset.
type Membership=BTreeMap<Vec<u8>,(u64,u8)>;
fn parse_entries(bytes:&[u8],names:&mut Membership)->io::Result<()> {
    let mut at=0usize;
    while at<bytes.len() {
        if bytes.len()-at<19{return Err(refuse("copy directory header"));}
        let length=usize::from(u16::from_ne_bytes([bytes[at+16],bytes[at+17]]));
        if length<24||length%8!=0||length>bytes.len()-at{return Err(refuse("copy directory record length"));}
        let inode=u64::from_ne_bytes(bytes[at..at+8].try_into().expect("fixed inode"));
        let kind=bytes[at+18];let raw=&bytes[at+19..at+length];
        let end=raw.iter().position(|b|*b==0).ok_or_else(||refuse("copy directory unterminated name"))?;
        let name=&raw[..end];
        if name.is_empty()||name.len()>255||name.contains(&b'/')||inode==0{return Err(refuse("copy directory invalid entry"));}
        if name!=b"."&&name!=b".." {
            if names.len()>=512||names.insert(name.to_vec(),(inode,kind)).is_some(){return Err(refuse("copy directory duplicate or count bound"));}
        }
        at+=length;
    }Ok(())
}
fn membership(prefix:&AndroidNativeResourcePrefix,index:usize,deadline:Instant)->io::Result<Membership> {
    membership_observed(prefix,index,deadline,|_,_,_|{})
}
fn membership_observed(prefix:&AndroidNativeResourcePrefix,index:usize,deadline:Instant,
    mut observed:impl FnMut(&Membership,bool,bool))->io::Result<Membership> {
    terminal_cap(deadline)?;let before=Snapshot::capture(prefix,index)?;parent_bound(&before)?;
    let fd=prefix.originals[index].file.as_raw_fd();
    // SAFETY: this is the same retained readable directory, never a new open.
    if unsafe{libc::lseek(fd,0,libc::SEEK_SET)}<0{return Err(io::Error::last_os_error());}
    let mut names=Membership::new();let mut total=0usize;let mut eof=false;
    for _ in 0..130 {
        terminal_cap(deadline)?;let mut bytes=[0u8;32768];
        // SAFETY: live original FD and writable bounded buffer.
        let count=unsafe{libc::syscall(libc::SYS_getdents64,fd,bytes.as_mut_ptr(),bytes.len())};
        if count<0{return Err(io::Error::last_os_error());}
        if count==0{eof=true;observed(&names,true,false);break;}
        let count=usize::try_from(count).map_err(|_|refuse("copy directory count"))?;
        if count>bytes.len(){return Err(refuse("copy directory buffer bound"));}
        total=total.checked_add(count).ok_or_else(||refuse("copy directory byte overflow"))?;
        if total>MAX_PARENT as usize{return Err(refuse("copy directory enumeration byte bound"));}
        let parsed=parse_entries(&bytes[..count],&mut names);observed(&names,false,false);parsed?;
    }
    if !eof||Snapshot::capture(prefix,index)?!=before{return Err(refuse("copy directory incomplete or changed enumeration"));}
    observed(&names,true,true);
    terminal_cap(deadline)?;Ok(names)
}

fn expected_membership(before:&Membership,removed:Option<&CString>,added:Option<(&CString,u64)>)->io::Result<Membership> {
    let mut result=before.clone();
    if let Some(name)=removed {if result.remove(name.as_bytes()).is_none(){return Err(refuse("copy source membership missing"));}}
    if let Some((name,inode))=added {if result.insert(name.as_bytes().to_vec(),(inode,libc::DT_REG)).is_some(){return Err(refuse("copy destination membership occupied"));}}
    Ok(result)
}
fn file_bound(snapshot:&Snapshot,links:u64)->io::Result<()> {
    let m=snapshot.metadata;
    if m.file.mode&libc::S_IFMT!=libc::S_IFREG || m.file.mode&0o7777!=0o600 || m.file.links!=links ||
        m.file.bytes>MAX_FILE || m.blocks.checked_mul(512).is_none_or(|n|n>MAX_FILE) {
        return Err(refuse("copy exact private regular-file link/size/allocation bound"));
    }Ok(())
}
fn parent_bound(snapshot:&Snapshot)->io::Result<()> {
    let m=snapshot.metadata;
    if m.file.mode&libc::S_IFMT!=libc::S_IFDIR || m.file.mode&0o7777!=0o700 || m.file.links<2 ||
        m.file.bytes>MAX_PARENT || m.blocks.checked_mul(512).is_none_or(|n|n>MAX_PARENT){
        return Err(refuse("copy bounded private parent directory required"));}Ok(())
}
fn absent(prefix:&AndroidNativeResourcePrefix,parent:usize,name:&CString)->io::Result<()> {
    match ReplacementMetadata::named(&prefix.originals[parent].file,name){
        Err(error) if error.raw_os_error()==Some(libc::ENOENT)=>Ok(()),
        Err(error)=>Err(error),Ok(_)=>Err(refuse("copy destination must be previously absent")),
    }
}
pub(super) fn terminal_cap(deadline:Instant)->io::Result<()> {super::directory::terminal_cap(deadline)}
pub(super) fn close_prefix(prefix:AndroidNativeResourcePrefix,deadline:Instant)
    ->Result<super::ClosedUnixOriginalResources,super::AndroidNativeResourceCloseFailure>{super::directory::close_prefix(prefix,deadline)}


fn target_name(name:&str)->io::Result<CString>{
    if matches!(name,".sync-extend"|".sync-tmp"|".git"){return Err(refuse("copy reserved destination"));}
    component(OsStr::new(name))
}
fn source_parts(expected:&AndroidRequestTreeEntry)->io::Result<Vec<&str>>{
    if expected.directory||expected.length>MAX_FILE||expected.path.len()>4096||expected.path.is_empty()||expected.path.starts_with('/')||expected.path.ends_with('/')||
        expected.content.as_ref().is_none_or(|s|s.len()!=64||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))){return Err(refuse("copy exact bounded source description"));}
    let parts:Vec<_>=expected.path.split('/').collect();if parts.len()>32{return Err(refuse("copy source depth"));}
    for name in &parts{target_name(name)?;}Ok(parts)
}
fn source_slot(prefix:&AndroidNativeResourcePrefix,expected:&AndroidRequestTreeEntry)->io::Result<(usize,usize)>{
    let parts=source_parts(expected)?;
    let mut parent=prefix.worktree.ok_or_else(||refuse("copy root missing"))?;
    for (position,name) in parts.iter().enumerate(){
        let name=target_name(name)?;
        let mut found=prefix.originals.iter().enumerate().filter(|(_,o)|o.slot.as_ref().is_some_and(|s|s.parent==parent&&s.name==name));
        let(index,original)=found.next().ok_or_else(||refuse("copy source requires captured slot chain"))?;
        if found.next().is_some(){return Err(refuse("copy ambiguous original slot"));}
        if position+1==parts.len(){
            if !matches!(original.kind,Kind::WorktreeFile)||original.observed.is_none_or(|o|(o.key.device,o.key.inode)!=expected.identity){return Err(refuse("copy captured regular source identity"));}
            return Ok((index,parent));
        }
        if !matches!(original.kind,Kind::PrivateDirectory){return Err(refuse("copy captured directory chain"));}parent=index;
    }Err(refuse("copy source absent"))
}
fn same_source(before:&Snapshot,after:&Snapshot)->io::Result<()>{file_bound(after,1)?;if before!=after{return Err(refuse("copy source full snapshot changed"));}Ok(())}
fn dest_bound(snapshot:&Snapshot,links:u64,length:u64)->io::Result<()>{
    let m=snapshot.metadata;if m.file.mode&libc::S_IFMT!=libc::S_IFREG||m.file.mode&0o7777!=0o600||m.file.links!=links||m.file.bytes>length||
        m.blocks.checked_mul(512).is_none_or(|n|n>MAX_DEST){return Err(refuse("copy new destination bounds"));}Ok(())
}
fn parent_delta(before:&Snapshot,after:&Snapshot,changed:bool)->io::Result<()>{
    parent_bound(after)?;let mut allowed=before.clone();if changed{
        allowed.metadata.file.bytes=after.metadata.file.bytes;allowed.metadata.blocks=after.metadata.blocks;
        allowed.metadata.file.modified_seconds=after.metadata.file.modified_seconds;allowed.metadata.file.modified_nanoseconds=after.metadata.file.modified_nanoseconds;
        allowed.metadata.file.changed_seconds=after.metadata.file.changed_seconds;allowed.metadata.file.changed_nanoseconds=after.metadata.file.changed_nanoseconds;
    }if allowed!=*after{return Err(refuse("copy exact affected parent delta"));}Ok(())
}
fn link_delta(before:&Snapshot,after:&Snapshot,length:u64)->io::Result<()>{
    dest_bound(after,1,length)?;let mut allowed=before.clone();allowed.metadata.file.links=1;
    allowed.metadata.file.changed_seconds=after.metadata.file.changed_seconds;allowed.metadata.file.changed_nanoseconds=after.metadata.file.changed_nanoseconds;
    if allowed!=*after{return Err(refuse("copy only actual zero to one link transition"));}Ok(())
}
fn normal_attempt(attempt:&str)->bool{attempt.len()==32&&attempt.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn free_floor(length:u64)->io::Result<u64>{
    if length>MAX_FILE{return Err(refuse("copy finite source footprint"));}
    length.checked_add(64*1024*1024).ok_or_else(||refuse("copy free floor overflow"))
}
fn require_once(state:AndroidFileCopyTransition,attempted:bool,expected:AndroidFileCopyTransition)->io::Result<()>{
    if state!=expected||attempted{return Err(refuse("copy exact once state"));}Ok(())
}
pub(super) struct CopyOriginal {
    source:usize,source_parent:usize,parent:usize,namespace:(usize,Option<ReplacementMetadata>),
    fixed_locks:BTreeSet<usize>,extra_lock:Option<usize>,originals:Vec<(usize,Snapshot)>,memberships:Vec<(usize,Membership)>,
    source_snapshot:Snapshot,cas:Option<(usize,Snapshot)>,stage:Option<usize>,stage_snapshot:Option<Snapshot>,name:CString,
    pub(super) closing:bool,pub(super) deadline:Instant,pub(super) work_end:Instant,pub(super) facts:AndroidFileCopyFacts,
}
impl CopyOriginal {
    // Install the partial owner before fallible full source/security/namespace work.
    pub(super) fn install(prefix:&mut AndroidNativeResourcePrefix,expected:&AndroidRequestTreeEntry,name:&str,
        deadline:Instant,pending:&mut Option<Self>)->io::Result<()>{
        let remaining=deadline.checked_duration_since(Instant::now()).ok_or_else(||refuse("copy expired original deadline"))?;
        if remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600){return Err(refuse("copy original work plus close reserve"));}
        let work_end=deadline.checked_sub(Duration::from_secs(5)).ok_or_else(||refuse("copy reserve"))?;
        prefix.revalidate()?;let name=target_name(name)?;let(source,source_parent)=source_slot(prefix,expected)?;
        let parent=prefix.target_parent.ok_or_else(||refuse("copy destination parent absent"))?;
        let root=prefix.worktree.ok_or_else(||refuse("copy root absent"))?;let ns=prefix.namespace.ok_or_else(||refuse("copy namespace absent"))?;
        if !prefix.originals[parent].locked{return Err(refuse("copy target parent exclusion absent"));}
        let meta=ReplacementMetadata::original(&prefix.originals[source].file)?;
        // These keys were captured by the actual prefix/tree. Install source raw facts before any NEW fallible parent/namespace/security observation.
        let key=|index:usize|{let m=prefix.originals[index].observed.expect("revalidated captured original");(m.key.device,m.key.inode)};
        let binding=AndroidFileCopyBinding{root:key(root),namespace:key(ns),source_parent:key(source_parent),target_parent:key(parent),
            source:expected.clone(),target_parent_relative:prefix.target_relative.clone(),target_component:name.to_str().map_err(|_|refuse("copy target UTF8"))?.into()};
        let facts=AndroidFileCopyFacts{source_before:raw_observation(meta,binding.source_parent),binding,transition:AndroidFileCopyTransition::Bound,attempt:None,
            destination_absent:false,source_lock_attempted:false,source_lock_succeeded:false,creator_opened_identity:None,raw_postopen:None,raw_postlink:None,staged:None,published:None,
            source_reads:Vec::new(),destination_reads:Vec::new(),cas_required:expected.length>0,cas_open_attempted:false,cas_open_succeeded:false,cas_identity:None,cas_raw:None,cas_reads:Vec::new(),cas_verified:false,stage_memberships_after:Vec::new(),publish_memberships_after:Vec::new(),
            stage_parent_before:None,stage_parent_raw:None,stage_parent_after:None,publish_parent_before:None,publish_parent_raw:None,publish_parent_after:None,
            open_attempted:false,open_succeeded:false,reservation_attempted:false,reservation_succeeded:false,bytes_written:0,
            stage_sync_attempted:false,stage_synced:false,stage_content_verified:false,stage_source_verified:false,link_attempted:false,link_succeeded:false,slot_verified:false,
            final_file_sync_attempted:false,final_file_synced:false,parent_sync_attempted:false,parent_synced:false,
            final_source_verified:false,final_destination_verified:false,final_membership_verified:false,final_verified:false};
        let fixed_locks=prefix.originals.iter().enumerate().filter(|(_,o)|o.locked&&!matches!(o.kind,Kind::Journal)).map(|(i,_)|i).collect();
        *pending=Some(Self{source,source_parent,parent,namespace:(ns,None),fixed_locks,extra_lock:None,originals:Vec::new(),memberships:Vec::new(),
            closing:false,cas:None,source_snapshot:Snapshot{metadata:meta,mount:0,label:String::new()},stage:None,stage_snapshot:None,name,deadline,work_end,facts});
        let value=pending.as_mut().expect("installed original copy");
        value.namespace.1=Some(ReplacementMetadata::original(&prefix.originals[ns].file)?);
        value.source_snapshot=Snapshot::capture(prefix,source)?;file_bound(&value.source_snapshot,1)?;
        value.facts.source_before=value.source_snapshot.observation(value.facts.binding.source_parent);
        if prefix.originals[source].observed!=Some(value.source_snapshot.metadata.file){return Err(refuse("copy source changed since tree capture"));}
        for(index,o)in prefix.originals.iter().enumerate(){if matches!(o.kind,Kind::PrivateDirectory|Kind::WorktreeFile){
            let snapshot=Snapshot::capture(prefix,index)?;
            if matches!(o.kind,Kind::PrivateDirectory){parent_bound(&snapshot)?;}else{file_bound(&snapshot,1)?;}
            value.originals.push((index,snapshot));}}
        if value.originals.iter().filter(|(_,s)|s.key()==expected.identity).count()!=1{return Err(refuse("copy source inode alias"));}
        if source_parent!=parent&&!prefix.originals[source_parent].locked{
            value.cap(work_end)?;value.facts.source_lock_attempted=true;
            prefix.lock(source_parent)?;value.extra_lock=Some(source_parent);value.facts.source_lock_succeeded=true;
        }
        prefix.verify_copy_coordination(&value.fixed_locks,value.extra_lock)?;
        for(index,snapshot)in &value.originals{if snapshot.metadata.file.mode&libc::S_IFMT==libc::S_IFDIR{
            value.memberships.push((*index,membership(prefix,*index,work_end)?));}}
        absent(prefix,parent,&value.name)?;value.facts.destination_absent=true;
        value.read_content(prefix,source,true)?;
        value.bind_existing_cas(prefix)?;value.verify_existing_cas(prefix)?;
        value.verify(prefix)?;value.cap(work_end)
    }
    pub(super) fn cap(&self,deadline:Instant)->io::Result<()>{
        if deadline>self.work_end||Instant::now()>=deadline{return Err(io::Error::new(io::ErrorKind::TimedOut,"original COPY work deadline"));}Ok(())
    }
    pub(super) fn lineage(&self)->AndroidFileCopyLineage{AndroidFileCopyLineage{binding:self.facts.binding.clone(),source_before:self.facts.source_before.clone(),destination_absent:self.facts.destination_absent}}
    pub(super) fn verify(&self,prefix:&AndroidNativeResourcePrefix)->io::Result<()>{
        self.verify_observed(prefix)?;terminal_cap(if self.closing{self.deadline}else{self.work_end})
    }
    // The successful observed bracket is separate from its final clock tail so
    // already known content/final facts can be latched even if that tail fails.
    fn verify_observed(&self,prefix:&AndroidNativeResourcePrefix)->io::Result<()>{
        let verification_deadline=if self.closing{self.deadline}else{self.work_end};terminal_cap(verification_deadline)?;
        if self.facts.transition==AndroidFileCopyTransition::Failed||prefix.first_error.is_some(){return Err(refuse("copy graph permanently failed"));}
        prefix.verify_copy_coordination(&self.fixed_locks,self.extra_lock)?;
        if Some(ReplacementMetadata::original(&prefix.originals[self.namespace.0].file)?)!=self.namespace.1{return Err(refuse("copy namespace changed"));}
        for(index,snapshot)in &self.originals{if Snapshot::capture(prefix,*index)?!=*snapshot{return Err(refuse("copy full original snapshot changed"));}}
        for(index,names)in &self.memberships{if membership(prefix,*index,verification_deadline)?!=*names{return Err(refuse("copy full original membership changed"));}}
        self.source_snapshot.named(prefix,self.source_parent,&source_slot_name(prefix,self.source)?)?;
        if self.facts.link_attempted&&!self.facts.link_succeeded{return Err(refuse("copy attempted publication unknown"));}
        if self.facts.link_succeeded{
            let snapshot=self.stage_snapshot.as_ref().ok_or_else(||refuse("copy linked stage snapshot absent"))?;
            snapshot.named(prefix,self.parent,&self.name)?;
        }else{absent(prefix,self.parent,&self.name)?;}
        if let Some(stage)=self.stage{
            let now=Snapshot::capture(prefix,stage)?;dest_bound(&now,if self.facts.link_succeeded{1}else{0},self.facts.binding.source.length)?;
            if self.facts.creator_opened_identity!=Some(now.key()){return Err(refuse("copy held new inode identity differs"));}
            if let Some(expected)=&self.stage_snapshot{if *expected!=now{return Err(refuse("copy completed stage snapshot changed"));}}
        }
        if let Some((index,before))=&self.cas{
            let now=Snapshot::capture(prefix,*index)?;dest_bound(&now,1,self.facts.binding.source.length)?;
            if *before!=now{return Err(refuse("copy existing CAS full snapshot changed"));}
            let slot=prefix.originals[*index].slot.as_ref().ok_or_else(||refuse("copy CAS original slot missing"))?;
            now.named(prefix,slot.parent,&slot.name)?;
        }
        prefix.security()
    }
    fn bind_existing_cas(&mut self,prefix:&mut AndroidNativeResourcePrefix)->io::Result<()>{
        if !self.facts.cas_required{return Ok(());}
        self.cap(self.work_end)?;self.verify(prefix)?;
        let state=prefix.state.ok_or_else(||refuse("copy original CAS state absent"))?;
        let base=prefix.originals[state].slot.as_ref().ok_or_else(||refuse("copy original CAS base absent"))?.parent;
        // child opens existing components read-only/nonblocking/nofollow and
        // registers each returned File before fstat/MNT inspection. No tmp/stage.
        let mut parent=base;let content=self.facts.binding.source.content.clone().ok_or_else(||refuse("copy source digest absent"))?;
        for name in ["cas","objects",&content[..2]]{
            self.cap(self.work_end)?;let index=prefix.child(parent,name,Kind::PrivateDirectory,true)?;
            let snapshot=Snapshot::capture(prefix,index)?;parent_bound(&snapshot)?;
            self.originals.push((index,snapshot));parent=index;
        }
        let name=target_name(&content)?;self.cap(self.work_end)?;self.facts.cas_open_attempted=true;
        let file=super::open_child(prefix.originals[parent].file.as_raw_fd(),&name,libc::O_RDONLY|libc::O_NONBLOCK)?;
        self.facts.cas_open_succeeded=true;let index=prefix.originals.len();
        let added=prefix.add(file,Kind::CasObject,Some(Slot{parent,name}));
        if let Ok(raw)=ReplacementMetadata::original(&prefix.originals[index].file){
            self.facts.cas_identity=Some((raw.file.key.device,raw.file.key.inode));
            let parent_key=prefix.originals[parent].observed.expect("captured CAS parent").key;
            self.facts.cas_raw=Some(raw_observation(raw,(parent_key.device,parent_key.inode)));
        }
        added?;let snapshot=Snapshot::capture(prefix,index)?;dest_bound(&snapshot,1,self.facts.binding.source.length)?;
        if snapshot.metadata.file.bytes!=self.facts.binding.source.length||snapshot.key()==self.source_snapshot.key(){return Err(refuse("copy existing CAS exact content length/distinct original"));}
        self.facts.cas_identity=Some(snapshot.key());self.facts.cas_raw=Some(snapshot.observation(Snapshot::capture(prefix,parent)?.key()));
        self.cas=Some((index,snapshot));self.verify(prefix)
    }
    pub(super) fn verify_existing_cas(&mut self,prefix:&AndroidNativeResourcePrefix)->io::Result<()>{
        self.cap(self.work_end)?;self.verify(prefix)?;
        // Empty manifest has no chunks and requires no fabricated empty CAS leaf.
        if !self.facts.cas_required{return Ok(());}
        let(index,before)=self.cas.as_ref().ok_or_else(||refuse("copy existing CAS original missing"))?;
        let index=*index;let before=before.clone();
        if self.facts.cas_reads.len()>=4{return Err(refuse("copy finite existing CAS pass bound"));}
        let pass=self.facts.cas_reads.len();self.facts.cas_reads.push(AndroidFileCopyContentRead{bytes_read:0,eof_observed:false,digest:None,verified:false});
        let length=self.facts.binding.source.length;let mut bytes=vec![0u8;length as usize];let mut at=0;let mut interrupted=0;
        while at<bytes.len(){
            self.cap(self.work_end)?;prefix.security()?;let end=(at+65536).min(bytes.len());
            match prefix.originals[index].file.read_at(&mut bytes[at..end],at as u64){
                Ok(0)=>return Err(io::Error::new(io::ErrorKind::UnexpectedEof,"copy CAS original short EOF")),
                Ok(n)=>{at+=n;self.facts.cas_reads[pass].bytes_read=at as u64;},
                Err(e)if e.kind()==io::ErrorKind::Interrupted&&interrupted<16=>interrupted+=1,
                Err(e)=>return Err(e),
            }
        }
        self.cap(self.work_end)?;let mut extra=[0u8;1];
        if prefix.originals[index].file.read_at(&mut extra,length)?!=0{return Err(refuse("copy CAS original extra EOF"));}
        self.facts.cas_reads[pass].eof_observed=true;
        let digest=blake3::hash(&bytes).to_hex().to_string();self.facts.cas_reads[pass].digest=Some(digest.clone());
        if Some(digest.as_str())!=self.facts.binding.source.content.as_deref()||Snapshot::capture(prefix,index)?!=before{return Err(refuse("copy CAS original digest/full snapshot differs"));}
        self.verify_observed(prefix)?;self.facts.cas_reads[pass].verified=true;self.facts.cas_verified=true;self.cap(self.work_end)
    }

    fn read_content(&mut self,prefix:&AndroidNativeResourcePrefix,index:usize,source:bool)->io::Result<Vec<u8>>{
        self.cap(self.work_end)?;self.verify(prefix)?;
        let expected=self.facts.binding.source.clone();let before=Snapshot::capture(prefix,index)?;
        if source{same_source(&self.source_snapshot,&before)?;}else{dest_bound(&before,if self.facts.link_succeeded{1}else{0},expected.length)?;}
        let reads=if source{&mut self.facts.source_reads}else{&mut self.facts.destination_reads};
        if reads.len()>=if source{4}else{3}{return Err(refuse("copy finite content pass bound"));}
        reads.push(AndroidFileCopyContentRead{bytes_read:0,eof_observed:false,digest:None,verified:false});let pass=reads.len()-1;
        let file=&prefix.originals[index].file;let mut bytes=vec![0u8;expected.length as usize];let mut at=0usize;let mut interrupted=0;
        while at<bytes.len(){
            self.cap(self.work_end)?;prefix.security()?;let end=(at+65536).min(bytes.len());
            match file.read_at(&mut bytes[at..end],at as u64){
                Ok(0)=>return Err(io::Error::new(io::ErrorKind::UnexpectedEof,"copy original short EOF")),
                Ok(n)=>{at+=n;let reads=if source{&mut self.facts.source_reads}else{&mut self.facts.destination_reads};reads[pass].bytes_read=at as u64;},
                Err(e)if e.kind()==io::ErrorKind::Interrupted&&interrupted<16=>interrupted+=1,
                Err(e)=>return Err(e),
            }
        }
        self.cap(self.work_end)?;let mut extra=[0u8;1];if file.read_at(&mut extra,expected.length)?!=0{return Err(refuse("copy original extra EOF"));}
        let digest=blake3::hash(&bytes).to_hex().to_string();
        let reads=if source{&mut self.facts.source_reads}else{&mut self.facts.destination_reads};reads[pass].eof_observed=true;reads[pass].digest=Some(digest.clone());
        if Some(digest.as_str())!=expected.content.as_deref()||before!=Snapshot::capture(prefix,index)?{return Err(refuse("copy original content/full snapshot changed"));}
        self.verify_observed(prefix)?;let reads=if source{&mut self.facts.source_reads}else{&mut self.facts.destination_reads};reads[pass].verified=true;
        if source&&pass==3{self.facts.final_source_verified=true;}
        if !source&&pass==0{self.facts.stage_content_verified=true;}
        if !source&&pass==2{self.facts.final_destination_verified=true;}
        self.cap(self.work_end)?;Ok(bytes)
    }
    pub(super) fn stage_from_source(&mut self,prefix:&mut AndroidNativeResourcePrefix,attempt:&str,deadline:Instant)->io::Result<AndroidFileCopyObservation>{
        let result=self.stage_inner(prefix,attempt,deadline);if result.is_err(){self.facts.transition=AndroidFileCopyTransition::Failed;}result
    }
    fn stage_inner(&mut self,prefix:&mut AndroidNativeResourcePrefix,attempt:&str,deadline:Instant)->io::Result<AndroidFileCopyObservation>{
        self.cap(deadline)?;require_once(self.facts.transition,self.facts.open_attempted,AndroidFileCopyTransition::Bound)?;
        if !normal_attempt(attempt){return Err(refuse("copy canonical attempt"));}
        self.facts.attempt=Some(attempt.into());self.verify_existing_cas(prefix)?;let bytes=self.read_content(prefix,self.source,true)?;
        self.facts.stage_parent_before=Some(Snapshot::capture(prefix,self.parent)?.observation(self.facts.binding.target_parent));
        self.cap(deadline)?;self.facts.open_attempted=true;self.facts.transition=AndroidFileCopyTransition::StageAttempted;
        // SAFETY: held original destination directory, fixed dot, one newly owned result.
        let fd=unsafe{libc::openat(prefix.originals[self.parent].file.as_raw_fd(),c".".as_ptr(),libc::O_TMPFILE|libc::O_RDWR|libc::O_CLOEXEC,0o600 as libc::mode_t)};
        if fd<0{return Err(io::Error::last_os_error());}self.facts.open_succeeded=true;
        // Register BEFORE add's fallible fstat/MNT. The predicted next index is a private same-owner ledger position, not an inode prediction.
        let index=prefix.originals.len();self.stage=Some(index);
        // SAFETY: openat returned a new nonnegative descriptor, transferred once to File.
        let added=prefix.add(unsafe{File::from_raw_fd(fd)},Kind::CopyCreator,None);
        if let Ok(raw)=ReplacementMetadata::original(&prefix.originals[index].file){
            self.facts.creator_opened_identity=Some((raw.file.key.device,raw.file.key.inode));
            self.facts.raw_postopen=Some(raw_observation(raw,self.facts.binding.target_parent));
        }
        added?;let before=Snapshot::capture(prefix,index)?;dest_bound(&before,0,0)?;
        if before.metadata.file.bytes!=0||before.metadata.blocks!=0||prefix.originals.iter().enumerate().any(|(i,o)|i!=index&&o.observed.is_some_and(|m|(m.key.device,m.key.inode)==before.key())){
            return Err(refuse("copy requires a distinct empty new inode"));}
        self.facts.creator_opened_identity=Some(before.key());self.facts.raw_postopen=Some(before.observation(self.facts.binding.target_parent));
        self.verify(prefix)?;let length=self.facts.binding.source.length;
        self.cap(deadline)?;let mut fs=std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: actual retained destination FD and writable statvfs buffer.
        if unsafe{libc::fstatvfs(prefix.originals[index].file.as_raw_fd(),fs.as_mut_ptr())}!=0{return Err(io::Error::last_os_error());}
        // SAFETY: the successful fstatvfs call initialized the entire result.
        let fs=unsafe{fs.assume_init()};let free=(fs.f_bavail as u64).checked_mul(fs.f_frsize as u64).ok_or_else(||refuse("copy free byte overflow"))?;
        if free<free_floor(length)?{return Err(refuse("copy finite free-space floor"));}
        if length>0{
            self.cap(deadline)?;self.facts.reservation_attempted=true;
            // SAFETY: same anonymous inode, positive <=4MiB bounded extent; no retry.
            if unsafe{libc::fallocate(prefix.originals[index].file.as_raw_fd(),libc::FALLOC_FL_KEEP_SIZE,0,length as libc::off_t)}!=0{return Err(io::Error::last_os_error());}
            self.facts.reservation_succeeded=true;
        }
        let file=&prefix.originals[index].file;let mut at=0;let mut interrupted=0;
        while at<bytes.len(){
            self.cap(deadline)?;prefix.security()?;let end=(at+65536).min(bytes.len());
            match file.write_at(&bytes[at..end],at as u64){
                Ok(0)=>return Err(io::Error::new(io::ErrorKind::WriteZero,"copy short destination write")),
                Ok(n)=>{at+=n;self.facts.bytes_written=at as u64;},
                Err(e)if e.kind()==io::ErrorKind::Interrupted&&interrupted<16=>interrupted+=1,
                Err(e)=>return Err(e),
            }
        }
        self.cap(deadline)?;self.facts.stage_sync_attempted=true;file.sync_all()?;self.facts.stage_synced=true;
        self.read_content(prefix,index,false)?;self.facts.stage_content_verified=true;
        same_source(&self.source_snapshot,&Snapshot::capture(prefix,self.source)?)?;self.facts.stage_source_verified=true;self.verify(prefix)?;
        let now=Snapshot::capture(prefix,index)?;dest_bound(&now,0,length)?;
        self.facts.stage_parent_raw=Some(raw_observation(ReplacementMetadata::original(&prefix.originals[self.parent].file)?,self.facts.binding.target_parent));
        self.capture_memberships(prefix,false,false)?;
        self.facts.stage_parent_after=Some(Snapshot::capture(prefix,self.parent)?.observation(self.facts.binding.target_parent));
        self.stage_snapshot=Some(now.clone());self.facts.staged=Some(now.observation(self.facts.binding.target_parent));self.facts.transition=AndroidFileCopyTransition::StagedObserved;
        self.cap(deadline)?;Ok(self.facts.staged.as_ref().expect("actual staged original").clone())
    }
    // Gather and validate ALL names before adopting any changed expected state.
    fn capture_memberships(&mut self,prefix:&AndroidNativeResourcePrefix,published:bool,adopt:bool)->io::Result<()>{
        let mut verified=Vec::new();
        for(index,before)in &self.memberships{
            let records=if published{&mut self.facts.publish_memberships_after}else{&mut self.facts.stage_memberships_after};
            let key=Snapshot::capture(prefix,*index)?.key();let record=records.len();
            records.push(AndroidFileCopyMembership{parent:key,entries:Vec::new(),eof_observed:false,stable:false});
            let now=membership_observed(prefix,*index,self.work_end,|names,eof,stable|{
                records[record].entries=names.iter().map(|(name,(inode,kind))|(name.clone(),*inode,*kind)).collect();records[record].eof_observed=eof;records[record].stable=stable;
            })?;
            let expected=if published&&*index==self.parent{expected_membership(before,None,Some((&self.name,self.facts.creator_opened_identity.ok_or_else(||refuse("copy creator missing"))?.1)))?}else{before.clone()};
            if now!=expected{return Err(refuse("copy unexpected full namespace membership delta"));}verified.push((*index,now));
        }
        if adopt{self.memberships=verified;}Ok(())
    }
    pub(super) fn publish(&mut self,prefix:&mut AndroidNativeResourcePrefix,deadline:Instant)->io::Result<AndroidFileCopyObservation>{
        let result=self.publish_inner(prefix,deadline);if result.is_err(){self.facts.transition=AndroidFileCopyTransition::Failed;}result
    }
    fn publish_inner(&mut self,prefix:&mut AndroidNativeResourcePrefix,deadline:Instant)->io::Result<AndroidFileCopyObservation>{
        self.cap(deadline)?;require_once(self.facts.transition,self.facts.link_attempted,AndroidFileCopyTransition::StagedObserved)?;
        if !self.facts.stage_synced||!self.facts.stage_content_verified||!self.facts.stage_source_verified{return Err(refuse("copy completed stage required"));}
        self.verify_existing_cas(prefix)?;self.read_content(prefix,self.source,true)?;let index=self.stage.ok_or_else(||refuse("copy original stage missing"))?;
        self.read_content(prefix,index,false)?;self.verify(prefix)?;let before=self.stage_snapshot.as_ref().ok_or_else(||refuse("copy verified stage snapshot absent"))?.clone();
        self.facts.publish_parent_before=Some(Snapshot::capture(prefix,self.parent)?.observation(self.facts.binding.target_parent));
        absent(prefix,self.parent,&self.name)?;self.cap(deadline)?;self.facts.link_attempted=true;self.facts.transition=AndroidFileCopyTransition::PublishAttempted;
        // SAFETY: same graph's new anonymous inode, retained destination parent; AT_EMPTY_PATH cannot replace an existing name.
        if unsafe{libc::linkat(prefix.originals[index].file.as_raw_fd(),c"".as_ptr(),prefix.originals[self.parent].file.as_raw_fd(),self.name.as_ptr(),libc::AT_EMPTY_PATH)}!=0{return Err(io::Error::last_os_error());}
        self.facts.link_succeeded=true;
        let raw=ReplacementMetadata::original(&prefix.originals[index].file)?;self.facts.raw_postlink=Some(raw_observation(raw,self.facts.binding.target_parent));
        let after=Snapshot::capture(prefix,index)?;self.facts.raw_postlink=Some(after.observation(self.facts.binding.target_parent));
        link_delta(&before,&after,self.facts.binding.source.length)?;after.named(prefix,self.parent,&self.name)?;
        same_source(&self.source_snapshot,&Snapshot::capture(prefix,self.source)?)?;
        let parent_raw=ReplacementMetadata::original(&prefix.originals[self.parent].file)?;
        self.facts.publish_parent_raw=Some(raw_observation(parent_raw,self.facts.binding.target_parent));
        let mut new_originals=Vec::new();
        for(held,old)in &self.originals{let now=Snapshot::capture(prefix,*held)?;
            if *held==self.parent{parent_delta(old,&now,true)?;}else if *old!=now{return Err(refuse("copy unrelated snapshot changed during publication"));}
            new_originals.push((*held,now));}
        self.capture_memberships(prefix,true,true)?;
        // Only exact named/security/membership/full-snapshot success admits expected-state adoption.
        let original=&mut prefix.originals[index];original.kind=Kind::CopyPublished;original.slot=Some(Slot{parent:self.parent,name:self.name.clone()});original.observed=Some(after.metadata.file);
        for(held,snapshot)in &new_originals{if *held==self.parent{prefix.originals[*held].observed=Some(snapshot.metadata.file);}}
        self.originals=new_originals;self.stage_snapshot=Some(after.clone());self.facts.slot_verified=true;self.facts.destination_absent=false;
        self.facts.publish_parent_after=Some(Snapshot::capture(prefix,self.parent)?.observation(self.facts.binding.target_parent));
        self.cap(deadline)?;self.facts.final_file_sync_attempted=true;prefix.originals[index].file.sync_all()?;self.facts.final_file_synced=true;
        self.cap(deadline)?;self.facts.parent_sync_attempted=true;prefix.originals[self.parent].file.sync_all()?;self.facts.parent_synced=true;
        self.read_content(prefix,index,false)?;self.facts.final_destination_verified=true;
        self.read_content(prefix,self.source,true)?;self.facts.final_source_verified=true;
        self.verify_observed(prefix)?;self.facts.final_membership_verified=true;self.facts.final_verified=true;
        self.facts.published=Some(after.observation(self.facts.binding.target_parent));self.facts.transition=AndroidFileCopyTransition::PublishedObserved;
        self.cap(deadline)?;Ok(self.facts.published.as_ref().expect("actual published copy").clone())
    }
}
fn source_slot_name(prefix:&AndroidNativeResourcePrefix,index:usize)->io::Result<CString>{
    prefix.originals[index].slot.as_ref().map(|s|s.name.clone()).ok_or_else(||refuse("copy original source slot missing"))
}
