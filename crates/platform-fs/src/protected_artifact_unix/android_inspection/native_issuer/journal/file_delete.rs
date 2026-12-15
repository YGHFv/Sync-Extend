//! Single regular-file removal from the user namespace; both old names survive.
//! Neither these descriptions nor the native loan issue a durable SQL token.
use super::super::AndroidRequestTreeEntry;
use super::{AndroidNativeResourcePrefix, ReplacementMetadata,
    Kind, Slot, component, refuse};
use std::{collections::BTreeMap, ffi::{CString, OsStr}, io, os::{fd::AsRawFd, unix::fs::FileExt}, time::{Duration, Instant}};

const MAX_FILE: u64 = 4 * 1024 * 1024;
const MAX_PARENT: u64 = 1024 * 1024;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidFileDeleteBinding {
    pub root: (u64,u64), pub namespace: (u64,u64), pub target_parent: (u64,u64),
    pub marker: (u64,u64), pub original: AndroidRequestTreeEntry,
    pub target_component: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidFileDeleteObservation {
    pub identity: (u64,u64), pub parent: (u64,u64), pub mount: Option<u64>,
    pub mode: u32, pub uid: u32, pub gid: u32, pub links: u64,
    pub logical_bytes: u64, pub allocated_bytes: u64,
    pub modified_seconds: i64, pub modified_nanoseconds: i64,
    pub changed_seconds: i64, pub changed_nanoseconds: i64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AndroidFileDeleteTransition { Bound, PreserveAttempted, PreservedObserved, RenameAttempted, RemovedObserved, Failed }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidFileDeleteContentRead {
    pub bytes_read:u64, pub eof_observed:bool, pub digest:Option<String>, pub verified:bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidFileDeleteMembership {
    pub parent:(u64,u64), pub entries:Vec<(Vec<u8>,u64,u8)>,
    pub eof_observed:bool, pub stable:bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidFileDeleteFacts {
    pub binding: AndroidFileDeleteBinding, pub transition: AndroidFileDeleteTransition,
    pub attempt: Option<String>, pub preimage_component: Option<String>, pub retained_component: Option<String>,
    pub before: AndroidFileDeleteObservation,
    pub preserved: Option<AndroidFileDeleteObservation>, pub removed: Option<AndroidFileDeleteObservation>,
    pub post_link_raw: Option<AndroidFileDeleteObservation>, pub post_rename_raw: Option<AndroidFileDeleteObservation>,
    pub content_reads: Vec<AndroidFileDeleteContentRead>,
    pub preserve_memberships_after:Vec<AndroidFileDeleteMembership>, pub remove_memberships_after:Vec<AndroidFileDeleteMembership>,
    pub preserve_marker_before: Option<AndroidFileDeleteObservation>, pub preserve_parent_before: Option<AndroidFileDeleteObservation>,
    pub preserve_marker_after: Option<AndroidFileDeleteObservation>, pub preserve_parent_after: Option<AndroidFileDeleteObservation>,
    pub preserve_marker_raw: Option<AndroidFileDeleteObservation>, pub preserve_parent_raw: Option<AndroidFileDeleteObservation>,
    pub remove_marker_before: Option<AndroidFileDeleteObservation>, pub remove_parent_before: Option<AndroidFileDeleteObservation>,
    pub remove_marker_after: Option<AndroidFileDeleteObservation>, pub remove_parent_after: Option<AndroidFileDeleteObservation>,
    pub remove_marker_raw: Option<AndroidFileDeleteObservation>, pub remove_parent_raw: Option<AndroidFileDeleteObservation>,
    pub link_attempted: bool, pub link_succeeded: bool, pub preserve_slots_verified: bool,
    pub preserve_parents_verified: bool, pub preserve_content_verified: bool,
    pub preserve_file_sync_attempted: bool, pub preserve_file_synced: bool,
    pub preserve_marker_sync_attempted: bool, pub preserve_marker_synced: bool,
    pub rename_attempted: bool, pub rename_succeeded: bool, pub user_absent: bool,
    pub retained_slots_verified: bool, pub remove_parents_verified: bool, pub final_content_verified: bool,
    pub final_file_sync_attempted: bool, pub final_file_synced: bool,
    pub target_sync_attempted: bool, pub target_synced: bool,
    pub final_marker_sync_attempted: bool, pub final_marker_synced: bool, pub final_verified: bool,
    pub preserve_membership_verified:bool, pub remove_membership_verified:bool,
}

// Actual first/later errors are shared without losing their errno/source. This
// guard is only installed for DELETE. Its Drop performs no IO or second close.
pub(super) struct FailureCustody { facts: Option<AndroidFileDeleteFacts>, errors: Vec<io::Error> }
impl FailureCustody {
    pub(super) fn capture(first:&mut io::Error,later:&mut [io::Error],facts:Option<AndroidFileDeleteFacts>)->Self {
        let mut errors=Vec::with_capacity(later.len()+1);
        for value in std::iter::once(first).chain(later.iter_mut()) {
            let original=std::mem::replace(value,refuse("delete original shared error transfer"));
            let(reported,actual)=super::UnixOriginalCloseAttempt::share_error(original);
            *value=reported;errors.push(actual);
        }
        Self{facts,errors}
    }
}
impl Drop for FailureCustody {
    fn drop(&mut self){let _=Box::leak(Box::new((self.facts.take(),std::mem::take(&mut self.errors))));}
}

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
            return Err(refuse("delete full original metadata/security/mount changed"));
        }
        Ok(Self{metadata:before,mount,label})
    }
    fn key(&self)->(u64,u64){(self.metadata.file.key.device,self.metadata.file.key.inode)}
    fn observation(&self,parent:(u64,u64))->AndroidFileDeleteObservation{
        let m=self.metadata;
        AndroidFileDeleteObservation{identity:self.key(),parent,mount:Some(self.mount),mode:m.file.mode,uid:m.file.key.uid,
            gid:m.gid,links:m.file.links,logical_bytes:m.file.bytes,allocated_bytes:m.blocks*512,
            modified_seconds:m.file.modified_seconds,modified_nanoseconds:m.file.modified_nanoseconds,
            changed_seconds:m.file.changed_seconds,changed_nanoseconds:m.file.changed_nanoseconds}
    }
    fn named(&self,prefix:&AndroidNativeResourcePrefix,parent:usize,name:&CString)->io::Result<()> {
        let file=&prefix.originals[parent].file;
        let before=ReplacementMetadata::named(file,name)?;
        if before!=self.metadata || super::super::mount_identity::slot_mount_id(file.as_raw_fd(),name)?!=self.mount ||
            ReplacementMetadata::named(file,name)?!=before {return Err(refuse("delete exact named slot changed"));} Ok(())
    }
}
fn raw_observation(metadata:ReplacementMetadata,parent:(u64,u64))->AndroidFileDeleteObservation {
    let mut value=Snapshot{metadata,mount:0,label:String::new()}.observation(parent);
    value.mount=None;value
}

// linux_dirent64 on Android ARM64: no DIR allocation, duplicate FD or pathname
// reopen. The original owner alone changes this directory's enumeration offset.
type Membership=BTreeMap<Vec<u8>,(u64,u8)>;
fn parse_entries(bytes:&[u8],names:&mut Membership)->io::Result<()> {
    let mut at=0usize;
    while at<bytes.len() {
        if bytes.len()-at<19{return Err(refuse("delete directory header"));}
        let length=usize::from(u16::from_ne_bytes([bytes[at+16],bytes[at+17]]));
        if length<24||length%8!=0||length>bytes.len()-at{return Err(refuse("delete directory record length"));}
        let inode=u64::from_ne_bytes(bytes[at..at+8].try_into().expect("fixed inode"));
        let kind=bytes[at+18];let raw=&bytes[at+19..at+length];
        let end=raw.iter().position(|b|*b==0).ok_or_else(||refuse("delete directory unterminated name"))?;
        let name=&raw[..end];
        if name.is_empty()||name.len()>255||name.contains(&b'/')||inode==0{return Err(refuse("delete directory invalid entry"));}
        if name!=b"."&&name!=b".." {
            if names.len()>=512||names.insert(name.to_vec(),(inode,kind)).is_some(){return Err(refuse("delete directory duplicate or count bound"));}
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
        let count=usize::try_from(count).map_err(|_|refuse("delete directory count"))?;
        if count>bytes.len(){return Err(refuse("delete directory buffer bound"));}
        total=total.checked_add(count).ok_or_else(||refuse("delete directory byte overflow"))?;
        if total>MAX_PARENT as usize{return Err(refuse("delete directory enumeration byte bound"));}
        let parsed=parse_entries(&bytes[..count],&mut names);observed(&names,false,false);parsed?;
    }
    if !eof||Snapshot::capture(prefix,index)?!=before{return Err(refuse("delete directory incomplete or changed enumeration"));}
    observed(&names,true,true);
    terminal_cap(deadline)?;Ok(names)
}

fn expected_membership(before:&Membership,removed:Option<&CString>,added:Option<(&CString,u64)>)->io::Result<Membership> {
    let mut result=before.clone();
    if let Some(name)=removed {if result.remove(name.as_bytes()).is_none(){return Err(refuse("delete source membership missing"));}}
    if let Some((name,inode))=added {if result.insert(name.as_bytes().to_vec(),(inode,libc::DT_REG)).is_some(){return Err(refuse("delete destination membership occupied"));}}
    Ok(result)
}
fn file_bound(snapshot:&Snapshot,links:u64)->io::Result<()> {
    let m=snapshot.metadata;
    if m.file.mode&libc::S_IFMT!=libc::S_IFREG || m.file.mode&0o7777!=0o600 || m.file.links!=links ||
        m.file.bytes>MAX_FILE || m.blocks.checked_mul(512).is_none_or(|n|n>MAX_FILE) {
        return Err(refuse("delete exact private regular-file link/size/allocation bound"));
    }Ok(())
}
fn parent_bound(snapshot:&Snapshot)->io::Result<()> {
    let m=snapshot.metadata;
    if m.file.mode&libc::S_IFMT!=libc::S_IFDIR || m.file.mode&0o7777!=0o700 || m.file.links<2 ||
        m.file.bytes>MAX_PARENT || m.blocks.checked_mul(512).is_none_or(|n|n>MAX_PARENT){
        return Err(refuse("delete bounded private parent directory required"));}Ok(())
}
fn absent(prefix:&AndroidNativeResourcePrefix,parent:usize,name:&CString)->io::Result<()> {
    match ReplacementMetadata::named(&prefix.originals[parent].file,name){
        Err(error) if error.raw_os_error()==Some(libc::ENOENT)=>Ok(()),
        Err(error)=>Err(error),Ok(_)=>Err(refuse("delete destination must be previously absent")),
    }
}
fn names(attempt:&str,user:&CString)->io::Result<(CString,CString)> {
    if attempt.len()!=32 || !attempt.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){
        return Err(refuse("delete one canonical lowerhex attempt required"));}
    let backup=component(OsStr::new(&format!("delete-preimage-{attempt}")))?;
    let retained=component(OsStr::new(&format!("delete-retained-{attempt}")))?;
    if backup==retained || &backup==user || &retained==user{return Err(refuse("delete names must be pairwise distinct"));}
    Ok((backup,retained))
}
fn require_once(transition:AndroidFileDeleteTransition,attempted:bool,expected:AndroidFileDeleteTransition)->io::Result<()> {
    if transition!=expected||attempted{return Err(refuse("delete exact once transition required"));}Ok(())
}
fn file_transition(before:&Snapshot,after:&Snapshot,links:u64)->io::Result<()> {
    file_bound(after,links)?;
    let mut allowed=before.clone();allowed.metadata.file.links=links;
    allowed.metadata.file.changed_seconds=after.metadata.file.changed_seconds;
    allowed.metadata.file.changed_nanoseconds=after.metadata.file.changed_nanoseconds;
    if allowed!=*after{return Err(refuse("delete unexpected original full snapshot transition"));}Ok(())
}
fn parent_transition(before:&Snapshot,after:&Snapshot,changed:bool)->io::Result<()> {
    parent_bound(after)?;let mut allowed=before.clone();
    if changed {
        allowed.metadata.file.bytes=after.metadata.file.bytes;allowed.metadata.blocks=after.metadata.blocks;
        allowed.metadata.file.modified_seconds=after.metadata.file.modified_seconds;
        allowed.metadata.file.modified_nanoseconds=after.metadata.file.modified_nanoseconds;
        allowed.metadata.file.changed_seconds=after.metadata.file.changed_seconds;
        allowed.metadata.file.changed_nanoseconds=after.metadata.file.changed_nanoseconds;
    }
    if allowed!=*after{return Err(refuse("delete unexpected held-parent transition"));}Ok(())
}
pub(super) fn terminal_cap(deadline:Instant)->io::Result<()> {super::directory::terminal_cap(deadline)}
pub(super) fn close_prefix(prefix:AndroidNativeResourcePrefix,deadline:Instant)
    ->Result<super::ClosedUnixOriginalResources,super::AndroidNativeResourceCloseFailure>{super::directory::close_prefix(prefix,deadline)}

pub(super) struct FileDeleteOriginal {
    original:usize,parent:usize,marker:usize,namespace:(usize,ReplacementMetadata),
    originals:Vec<(usize,Snapshot)>, memberships:Vec<(usize,Membership)>, snapshot:Snapshot,target:CString,
    backup:Option<CString>,retained:Option<CString>,
    pub(super) deadline:Instant,pub(super) work_end:Instant,pub(super) facts:AndroidFileDeleteFacts,
}
impl FileDeleteOriginal {
    pub(super) fn acquire(prefix:&mut AndroidNativeResourcePrefix,name:&str,expected:&AndroidRequestTreeEntry,deadline:Instant)->io::Result<Self>{
        let remaining=deadline.checked_duration_since(Instant::now()).ok_or_else(||refuse("delete expired original deadline"))?;
        if remaining<=Duration::from_secs(5)||remaining>Duration::from_secs(600)||expected.directory||expected.length>MAX_FILE||
            matches!(name,".sync-extend"|".sync-tmp"|".git") {return Err(refuse("delete exact file/original reserve required"));}
        let work_end=deadline.checked_sub(Duration::from_secs(5)).ok_or_else(||refuse("delete reserve"))?;
        let _=prefix.read_replacement_preimage(name,expected,work_end)?;
        let parent=prefix.target_parent.ok_or_else(||refuse("delete original target parent missing"))?;
        let root=prefix.worktree.ok_or_else(||refuse("delete original root missing"))?;
        let ns=prefix.namespace.ok_or_else(||refuse("delete original namespace missing"))?;
        let target=component(OsStr::new(name))?;
        let original=prefix.originals.iter().position(|o|matches!(o.kind,Kind::WorktreeFile)&&o.slot.as_ref()
            .is_some_and(|s|s.parent==parent&&s.name==target)).ok_or_else(||refuse("delete must select actual captured original"))?;
        let marker=prefix.originals.iter().position(|o|matches!(o.kind,Kind::PrivateDirectory)&&o.slot.as_ref()
            .is_some_and(|s|s.parent==root&&s.name.as_bytes()==b".sync-extend")).ok_or_else(||refuse("delete original marker missing"))?;
        let source=Snapshot::capture(prefix,original)?;file_bound(&source,1)?;
        let parent_before=Snapshot::capture(prefix,parent)?;parent_bound(&parent_before)?;
        let marker_before=Snapshot::capture(prefix,marker)?;parent_bound(&marker_before)?;
        if parent_before.key()==marker_before.key()||!prefix.originals[parent].locked||source.key()!=expected.identity{
            return Err(refuse("delete distinct excluded original parents and selected identity required"));}
        let namespace=ReplacementMetadata::original(&prefix.originals[ns].file)?;
        let root_snapshot=Snapshot::capture(prefix,root)?;
        let binding=AndroidFileDeleteBinding{root:root_snapshot.key(),namespace:(namespace.file.key.device,namespace.file.key.inode),
            target_parent:parent_before.key(),marker:marker_before.key(),original:expected.clone(),target_component:name.into()};
        let mut originals=Vec::new();
        for(index,o)in prefix.originals.iter().enumerate(){
            if matches!(o.kind,Kind::PrivateDirectory|Kind::WorktreeFile){
                originals.push((index,Snapshot::capture(prefix,index)?));
            }
        }
        let mut memberships=Vec::new();
        for(index,_)in &originals {if matches!(prefix.originals[*index].kind,Kind::PrivateDirectory){memberships.push((*index,membership(prefix,*index,work_end)?));}}
        let facts=AndroidFileDeleteFacts{before:source.observation(binding.target_parent),binding,
            transition:AndroidFileDeleteTransition::Bound,attempt:None,preimage_component:None,retained_component:None,
            preserved:None,removed:None,post_link_raw:None,post_rename_raw:None,content_reads:Vec::new(),
            preserve_memberships_after:Vec::new(),remove_memberships_after:Vec::new(),
            preserve_membership_verified:false,remove_membership_verified:false,
            preserve_marker_before:None,preserve_parent_before:None,preserve_marker_after:None,preserve_parent_after:None,
            preserve_marker_raw:None,preserve_parent_raw:None,remove_marker_raw:None,remove_parent_raw:None,
            remove_marker_before:None,remove_parent_before:None,remove_marker_after:None,remove_parent_after:None,
            link_attempted:false,link_succeeded:false,preserve_slots_verified:false,preserve_parents_verified:false,preserve_content_verified:false,
            preserve_file_sync_attempted:false,preserve_file_synced:false,preserve_marker_sync_attempted:false,preserve_marker_synced:false,
            rename_attempted:false,rename_succeeded:false,user_absent:false,retained_slots_verified:false,remove_parents_verified:false,
            final_content_verified:false,final_file_sync_attempted:false,final_file_synced:false,target_sync_attempted:false,target_synced:false,
            final_marker_sync_attempted:false,final_marker_synced:false,final_verified:false};
        let value=Self{original,parent,marker,namespace:(ns,namespace),originals,memberships,snapshot:source,target,backup:None,retained:None,deadline,work_end,facts};
        value.verify(prefix)?;value.cap(work_end)?;
        // Only this selected ledger item gets the independent links1|2 kind.
        prefix.originals[original].kind=Kind::FileDeleteOwned;
        Ok(value)
    }
    pub(super) fn cap(&self,deadline:Instant)->io::Result<()> {
        if deadline>self.work_end||Instant::now()>=deadline{return Err(io::Error::new(io::ErrorKind::TimedOut,"delete original work deadline"));}Ok(())
    }
    pub(super) fn verify(&self,prefix:&AndroidNativeResourcePrefix)->io::Result<()> {
        terminal_cap(self.deadline)?;
        if self.facts.transition==AndroidFileDeleteTransition::Failed||prefix.first_error.is_some(){return Err(refuse("delete graph permanently failed"));}
        prefix.security()?;
        for(index,snapshot)in &self.originals {
            if Snapshot::capture(prefix,*index)?!=*snapshot{return Err(refuse("delete original full baseline changed"));}
        }
        for(index,before)in &self.memberships {if membership(prefix,*index,self.deadline)?!=*before{return Err(refuse("delete unrelated directory membership changed"));}}
        if Snapshot::capture(prefix,self.original)?!=self.snapshot||ReplacementMetadata::original(&prefix.originals[self.namespace.0].file)?!=self.namespace.1{
            return Err(refuse("delete selected original or namespace changed"));}
        for index in 0..prefix.originals.len(){prefix.verify_one(index)?;}
        if self.facts.link_attempted&&!self.facts.link_succeeded||self.facts.rename_attempted&&!self.facts.rename_succeeded{
            return Err(refuse("delete unconfirmed syscall remains unknown"));}
        if self.facts.rename_succeeded{
            absent(prefix,self.parent,&self.target)?;
            self.snapshot.named(prefix,self.marker,self.retained.as_ref().ok_or_else(||refuse("delete retained name missing"))?)?;
        }else{self.snapshot.named(prefix,self.parent,&self.target)?;}
        if let Some(backup)=&self.backup {
            if self.facts.link_succeeded{self.snapshot.named(prefix,self.marker,backup)?;}else{absent(prefix,self.marker,backup)?;}
        }
        if !self.facts.rename_succeeded{if let Some(retained)=&self.retained{absent(prefix,self.marker,retained)?;}}
        prefix.security()?;terminal_cap(self.deadline)
    }
    fn content(&mut self,prefix:&AndroidNativeResourcePrefix)->io::Result<()> {
        self.cap(self.work_end)?;self.verify(prefix)?;
        if self.facts.content_reads.len()>=4{return Err(refuse("delete four bounded content observations only"));}
        self.facts.content_reads.push(AndroidFileDeleteContentRead{bytes_read:0,eof_observed:false,digest:None,verified:false});
        let index=self.facts.content_reads.len()-1;
        let expected=self.facts.binding.original.clone();
        let file=&prefix.originals[self.original].file;let before=Snapshot::capture(prefix,self.original)?;
        file_bound(&before,if self.facts.link_succeeded{2}else{1})?;
        let mut hash=blake3::Hasher::new();let mut bytes=[0u8;65536];let mut offset=0u64;let mut interrupts=0;
        while offset<expected.length {
            self.cap(self.work_end)?;let end=(expected.length-offset).min(bytes.len() as u64) as usize;
            match file.read_at(&mut bytes[..end],offset){
                Ok(0)=>return Err(refuse("delete original short EOF")),
                Ok(count)=>{hash.update(&bytes[..count]);offset+=count as u64;self.facts.content_reads[index].bytes_read=offset;},
                Err(error)if error.kind()==io::ErrorKind::Interrupted&&interrupts<16=>interrupts+=1,
                Err(error)=>return Err(error),
            }
        }
        self.cap(self.work_end)?;let mut extra=[0u8;1];
        if file.read_at(&mut extra,expected.length)?!=0{return Err(refuse("delete original extra EOF"));}
        self.facts.content_reads[index].eof_observed=true;
        let digest=hash.finalize().to_hex().to_string();self.facts.content_reads[index].digest=Some(digest.clone());
        if Some(digest.as_str())!=expected.content.as_deref()||Snapshot::capture(prefix,self.original)?!=before{
            return Err(refuse("delete original content or full snapshot changed"));}
        self.verify(prefix)?;self.facts.content_reads[index].verified=true;self.cap(self.work_end)
    }
    fn update(&mut self,prefix:&mut AndroidNativeResourcePrefix,after:Snapshot,renamed:bool)->io::Result<()> {
        // Capture every known post-syscall observation before later guards.
        let observation=after.observation(if renamed{self.facts.binding.marker}else{self.facts.binding.target_parent});
        if renamed{self.facts.removed=Some(observation);}else{self.facts.preserved=Some(observation);}
        file_transition(&self.snapshot,&after,2)?;
        let raw=raw_observation(ReplacementMetadata::original(&prefix.originals[self.marker].file)?,self.facts.binding.marker);
        if renamed{self.facts.remove_marker_raw=Some(raw);}else{self.facts.preserve_marker_raw=Some(raw);}
        let marker=Snapshot::capture(prefix,self.marker)?;
        if renamed{self.facts.remove_marker_after=Some(marker.observation(self.facts.binding.marker));}
        else{self.facts.preserve_marker_after=Some(marker.observation(self.facts.binding.marker));}
        let raw=raw_observation(ReplacementMetadata::original(&prefix.originals[self.parent].file)?,self.facts.binding.target_parent);
        if renamed{self.facts.remove_parent_raw=Some(raw);}else{self.facts.preserve_parent_raw=Some(raw);}
        let parent=Snapshot::capture(prefix,self.parent)?;
        if renamed{self.facts.remove_parent_after=Some(parent.observation(self.facts.binding.target_parent));}
        else{self.facts.preserve_parent_after=Some(parent.observation(self.facts.binding.target_parent));}
        for(index,now,changed)in [(self.marker,&marker,true),(self.parent,&parent,renamed)]{
            let before=&self.originals.iter().find(|(i,_)|*i==index).ok_or_else(||refuse("delete original parent baseline missing"))?.1;
            parent_transition(before,now,changed)?;
        }
        // Validate actual names/mounts/absence using the independent post-FD
        // snapshot BEFORE any expected original snapshot or slot is adopted.
        after.named(prefix,self.marker,self.backup.as_ref().expect("actual backup"))?;
        if renamed {
            absent(prefix,self.parent,&self.target)?;self.facts.user_absent=true;
            after.named(prefix,self.marker,self.retained.as_ref().expect("distinct retained"))?;
            self.facts.retained_slots_verified=true;
        }else{
            after.named(prefix,self.parent,&self.target)?;
            absent(prefix,self.marker,self.retained.as_ref().expect("unused retained"))?;
            self.facts.preserve_slots_verified=true;
        }
        let mut new_memberships=Vec::new();
        for(index,before)in &self.memberships {
            let expected=if *index==self.marker {
                expected_membership(before,None,Some(((if renamed{self.retained.as_ref()}else{self.backup.as_ref()}).expect("actual destination"),after.key().1)))?
            }else if *index==self.parent&&renamed {expected_membership(before,Some(&self.target),None)?}else{before.clone()};
            let key=self.originals.iter().find(|(i,_)|i==index).expect("captured parent").1.key();
            let records=if renamed{&mut self.facts.remove_memberships_after}else{&mut self.facts.preserve_memberships_after};
            records.push(AndroidFileDeleteMembership{parent:key,entries:Vec::new(),eof_observed:false,stable:false});
            let record=records.last_mut().expect("new original membership observation");
            let observed=membership_observed(prefix,*index,self.work_end,|names,eof,stable|{
                record.entries=names.iter().map(|(name,(inode,kind))|(name.clone(),*inode,*kind)).collect();
                record.eof_observed=eof;record.stable=stable;
            })?;
            if observed!=expected{return Err(refuse("delete namespace changed beyond exact authorized names"));}
            new_memberships.push((*index,observed));
        }
        self.memberships=new_memberships;
        if renamed{self.facts.remove_membership_verified=true;}else{self.facts.preserve_membership_verified=true;}
        self.snapshot=after;
        for(index,now)in [(self.marker,marker),(self.parent,parent),(self.original,self.snapshot.clone())]{
            self.originals.iter_mut().find(|(i,_)|*i==index).expect("captured baseline").1=now.clone();
            prefix.originals[index].observed=Some(now.metadata.file);
        }
        if renamed{prefix.originals[self.original].slot=Some(Slot{parent:self.marker,name:self.retained.as_ref().expect("actual verified name").clone()});}
        if renamed{self.facts.remove_parents_verified=true;}else{self.facts.preserve_parents_verified=true;}
        Ok(())
    }
    pub(super) fn preserve(&mut self,prefix:&mut AndroidNativeResourcePrefix,attempt:&str,deadline:Instant)->io::Result<AndroidFileDeleteObservation>{
        let result=self.preserve_inner(prefix,attempt,deadline);
        if result.is_err(){self.facts.transition=AndroidFileDeleteTransition::Failed;}result
    }
    fn preserve_inner(&mut self,prefix:&mut AndroidNativeResourcePrefix,attempt:&str,deadline:Instant)->io::Result<AndroidFileDeleteObservation>{
        self.cap(deadline)?;
        require_once(self.facts.transition,self.facts.link_attempted,AndroidFileDeleteTransition::Bound)?;
        let(backup,retained)=names(attempt,&self.target)?;
        self.backup=Some(backup);self.retained=Some(retained);self.facts.attempt=Some(attempt.into());
        self.facts.preimage_component=Some(self.backup.as_ref().expect("name").to_str().map_err(|_|refuse("delete UTF8 name"))?.into());
        self.facts.retained_component=Some(self.retained.as_ref().expect("name").to_str().map_err(|_|refuse("delete UTF8 name"))?.into());
        self.content(prefix)?;
        self.facts.preserve_marker_before=Some(Snapshot::capture(prefix,self.marker)?.observation(self.facts.binding.marker));
        self.facts.preserve_parent_before=Some(Snapshot::capture(prefix,self.parent)?.observation(self.facts.binding.target_parent));
        self.cap(deadline)?;self.facts.link_attempted=true;self.facts.transition=AndroidFileDeleteTransition::PreserveAttempted;
        // SAFETY: the selected original FD and held private marker never escape.
        if unsafe{libc::linkat(prefix.originals[self.original].file.as_raw_fd(),c"".as_ptr(),
            prefix.originals[self.marker].file.as_raw_fd(),self.backup.as_ref().expect("backup").as_ptr(),libc::AT_EMPTY_PATH)}!=0{
            return Err(io::Error::last_os_error());}
        self.facts.link_succeeded=true;
        self.facts.post_link_raw=Some(raw_observation(ReplacementMetadata::original(&prefix.originals[self.original].file)?,self.facts.binding.target_parent));
        let after=Snapshot::capture(prefix,self.original)?;self.update(prefix,after,false)?;
        self.verify(prefix)?;self.facts.preserve_slots_verified=true;
        self.cap(deadline)?;self.facts.preserve_file_sync_attempted=true;
        prefix.originals[self.original].file.sync_all()?;self.facts.preserve_file_synced=true;
        self.cap(deadline)?;self.facts.preserve_marker_sync_attempted=true;
        prefix.originals[self.marker].file.sync_all()?;self.facts.preserve_marker_synced=true;
        self.cap(deadline)?;self.content(prefix)?;self.facts.preserve_content_verified=true;
        self.facts.transition=AndroidFileDeleteTransition::PreservedObserved;
        self.cap(deadline)?;Ok(self.facts.preserved.as_ref().expect("actual snapshot").clone())
    }
    pub(super) fn remove_user_name(&mut self,prefix:&mut AndroidNativeResourcePrefix,deadline:Instant)->io::Result<AndroidFileDeleteObservation>{
        let result=self.remove_inner(prefix,deadline);
        if result.is_err(){self.facts.transition=AndroidFileDeleteTransition::Failed;}result
    }
    fn remove_inner(&mut self,prefix:&mut AndroidNativeResourcePrefix,deadline:Instant)->io::Result<AndroidFileDeleteObservation>{
        self.cap(deadline)?;
        require_once(self.facts.transition,self.facts.rename_attempted,AndroidFileDeleteTransition::PreservedObserved)?;
        if !self.facts.preserve_slots_verified||!self.facts.preserve_membership_verified||!self.facts.preserve_parents_verified||
            !self.facts.preserve_content_verified||!self.facts.preserve_file_synced||!self.facts.preserve_marker_synced{
            return Err(refuse("delete removal requires actual preserved preimage once"));}
        self.content(prefix)?;
        let retained=self.retained.as_ref().ok_or_else(||refuse("delete distinct retained name absent"))?;
        if Some(retained)==self.backup.as_ref()||retained==&self.target{return Err(refuse("delete same-inode backup rename forbidden"));}
        absent(prefix,self.marker,retained)?;
        self.facts.remove_marker_before=Some(Snapshot::capture(prefix,self.marker)?.observation(self.facts.binding.marker));
        self.facts.remove_parent_before=Some(Snapshot::capture(prefix,self.parent)?.observation(self.facts.binding.target_parent));
        self.cap(deadline)?;self.facts.rename_attempted=true;self.facts.transition=AndroidFileDeleteTransition::RenameAttempted;
        // SAFETY: both original parents and pairwise distinct normal names are
        // held; NOREPLACE cannot overwrite or adopt an occupied retained slot.
        if unsafe{libc::syscall(libc::SYS_renameat2,prefix.originals[self.parent].file.as_raw_fd(),self.target.as_ptr(),
            prefix.originals[self.marker].file.as_raw_fd(),retained.as_ptr(),libc::RENAME_NOREPLACE)}!=0{return Err(io::Error::last_os_error());}
        self.facts.rename_succeeded=true;
        self.facts.post_rename_raw=Some(raw_observation(ReplacementMetadata::original(&prefix.originals[self.original].file)?,self.facts.binding.marker));
        let after=Snapshot::capture(prefix,self.original)?;self.update(prefix,after,true)?;
        // update adopted the selected ledger only after both exact names,
        // source absence, parent transitions and complete membership checks.
        self.cap(deadline)?;self.facts.final_file_sync_attempted=true;
        prefix.originals[self.original].file.sync_all()?;self.facts.final_file_synced=true;
        self.cap(deadline)?;self.facts.target_sync_attempted=true;
        prefix.originals[self.parent].file.sync_all()?;self.facts.target_synced=true;
        self.cap(deadline)?;self.facts.final_marker_sync_attempted=true;
        prefix.originals[self.marker].file.sync_all()?;self.facts.final_marker_synced=true;
        self.cap(deadline)?;self.content(prefix)?;self.facts.final_content_verified=true;
        self.verify(prefix)?;self.facts.final_verified=true;self.facts.transition=AndroidFileDeleteTransition::RemovedObserved;
        self.cap(deadline)?;Ok(self.facts.removed.as_ref().expect("actual post snapshot").clone())
    }
}
