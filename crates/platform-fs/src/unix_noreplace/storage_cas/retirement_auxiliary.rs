//! Same-thread auxiliary custody for the consuming retirement invocation only.
use super::*;
use std::{cell::RefCell,rc::Rc,ptr::NonNull,ops::Deref,path::Path};
#[derive(Default)]
pub(super) struct State { budget:Option<crate::LinuxStorageCloseBudget>, originals:Vec<Original>, later:Vec<std::sync::Arc<io::Error>>, closed:Vec<(&'static str,std::os::fd::RawFd,u64,u64)>, outstanding:usize, refused:bool }
enum Original { File(File), Dir(NonNull<libc::DIR>), Unknown(CloseTarget, std::sync::Arc<io::Error>) }
enum CloseTarget { File(std::os::fd::RawFd), Dir(NonNull<libc::DIR>) }
fn reported(error:&std::sync::Arc<io::Error>)->io::Error{io::Error::new(error.kind(),std::sync::Arc::clone(error))}
impl Drop for State { fn drop(&mut self){
    // Abandonment preserves actual outstanding owners and errors. Empty
    // successful scopes do not allocate an intentional leak.
    if !self.originals.is_empty()||!self.later.is_empty(){
        let _=Box::leak(Box::new((std::mem::take(&mut self.originals),std::mem::take(&mut self.later))));
    }
}}
thread_local! {static ACTIVE:RefCell<Vec<Rc<RefCell<State>>>>=const{RefCell::new(Vec::new())};}
fn check_state(s:&Rc<RefCell<State>>)->io::Result<()>{if s.borrow().budget.is_none_or(|b|b.remaining().is_zero()){return Err(io::Error::new(io::ErrorKind::TimedOut,"original auxiliary invocation deadline"));}Ok(())}
fn budget_check()->io::Result<()>{match current(){Some(s)=>check_state(&s),None=>Err(refuse("actual auxiliary scope required"))}}
pub(super) fn active()->bool {ACTIVE.with(|s|!s.borrow().is_empty())}
fn current()->Option<Rc<RefCell<State>>>{ACTIVE.with(|s|s.borrow().last().cloned())}
fn retain_at(state:Option<&Rc<RefCell<State>>>,original:Original){if let Some(s)=state{s.borrow_mut().originals.push(original);}else{
    // No public operation may construct an auxiliary owner outside its scope.
    // Panic/unwind cannot turn missing scope into an implicit native close.
    let _=Box::leak(Box::new(original));
}}
pub(crate) struct FileOwner{original:Option<File>,state:Option<Rc<RefCell<State>>>}
impl Deref for FileOwner{type Target=File;fn deref(&self)->&File{self.original.as_ref().expect("actual auxiliary file")}}
impl Drop for FileOwner{fn drop(&mut self){if let Some(f)=self.original.take(){retain_at(self.state.as_ref(),Original::File(f));}if let Some(s)=self.state.take(){s.borrow_mut().outstanding-=1;}}}
pub(super) fn file(f:File)->FileOwner{let state=current();if let Some(s)=&state{s.borrow_mut().outstanding+=1;}FileOwner{original:Some(f),state}}
pub(super) fn read(path:impl AsRef<Path>,maximum:usize)->io::Result<String>{
    budget_check()?;let f=file(File::open(path)?);let mut bytes=Vec::new();let mut reader=&*f;let mut chunk=[0u8;4096];
    loop{budget_check()?;let limit=chunk.len().min(maximum.saturating_sub(bytes.len()).saturating_add(1));let read=reader.read(&mut chunk[..limit])?;budget_check()?;if read==0{break;}bytes.extend_from_slice(&chunk[..read]);if bytes.len()>maximum{break;}}
    if bytes.len()>maximum{return Err(refuse("retirement auxiliary kernel text bound"));}
    String::from_utf8(bytes).map_err(|_|refuse("retirement auxiliary kernel text encoding"))
}
pub(super) fn open_path(path:&Path)->io::Result<FileOwner>{
    use std::os::unix::ffi::OsStrExt;
    budget_check()?;if !path.is_absolute(){return Err(refuse("absolute auxiliary directory required"));}
    let root=CString::new("/").expect("root");
    // SAFETY: fixed terminated root; each actual descriptor is immediately owned.
    let mut current=file(owned_descriptor(unsafe{libc::open(root.as_ptr(),libc::O_RDONLY|libc::O_CLOEXEC|libc::O_DIRECTORY|libc::O_NOFOLLOW)})?);
    for component in path.components(){budget_check()?;match component{
        std::path::Component::RootDir=>{},std::path::Component::Normal(c)=>{
            let name=CString::new(c.as_bytes()).map_err(|_|refuse("auxiliary component NUL"))?;
            let next=file(open_directory_at(&current,&name)?);current=next;
        },_=>return Err(refuse("auxiliary directory component refused")),}}
    budget_check()?;Ok(current)
}
struct DirOwner{native:Option<NonNull<libc::DIR>>,state:Option<Rc<RefCell<State>>>}
impl Drop for DirOwner{fn drop(&mut self){if let Some(d)=self.native.take(){retain_at(self.state.as_ref(),Original::Dir(d));}if let Some(s)=self.state.take(){s.borrow_mut().outstanding-=1;}}}
fn dir_owner(mut opened:FileOwner)->io::Result<DirOwner>{
    budget_check()?;let descriptor=opened.original.as_ref().expect("actual unopened DIR source").as_raw_fd();
    // SAFETY: the same File remains owned on failure; success transfers its fd.
    let native=unsafe{libc::fdopendir(descriptor)};
    let native=NonNull::new(native).ok_or_else(io::Error::last_os_error)?;
    let original=opened.original.take().expect("same transferred DIR source");let _=original.into_raw_fd();
    // Transfer the one outstanding wrapper slot and its exact root, not an Rc leak.
    let state=opened.state.take();Ok(DirOwner{native:Some(native),state})
}
pub(super) fn names(directory:&File,maximum:usize,budget:Option<crate::LinuxStorageCloseBudget>)->io::Result<BTreeSet<String>>{
    budget_check()?;check_inventory_budget(budget)?;
    let opened=file(open_directory_at(directory,&name(".")?)?);
    if key(&opened)?!=key(directory)? || mount_id(&opened)?!=mount_id(directory)?{return Err(refuse("inside CAS descriptor-relative directory view differs"));}
    let owner=dir_owner(opened)?;let mut values=BTreeSet::new();
    loop{budget_check()?;check_inventory_budget(budget)?;
        // SAFETY: same-thread live exclusive DIR, errno read before any other IO.
        unsafe{*libc::__errno_location()=0};let entry=unsafe{libc::readdir(owner.native.expect("live DIR").as_ptr())};
        if entry.is_null(){let error=io::Error::last_os_error();if error.raw_os_error()!=Some(0){return Err(error);}budget_check()?;check_inventory_budget(budget)?;return Ok(values);}
        budget_check()?;check_inventory_budget(budget)?;
        // SAFETY: terminated d_name is consumed before the next readdir.
        let bytes=unsafe{std::ffi::CStr::from_ptr((*entry).d_name.as_ptr())}.to_bytes();
        if bytes==b"."||bytes==b".."{continue;}
        let component=std::str::from_utf8(bytes).map_err(|_|refuse("inside CAS directory component encoding"))?;
        if !values.insert(component.to_owned())||values.len()>maximum{return Err(refuse("inside CAS directory entry work bound"));}
    }
}
pub(super) fn close_file(original:File)->Result<(),(std::os::fd::RawFd,std::sync::Arc<io::Error>)>{
    let descriptor=original.into_raw_fd();
    // SAFETY: exactly one attempt; a failed close never reconstructs or retries the FD.
    if unsafe{libc::close(descriptor)}!=0{Err((descriptor,std::sync::Arc::new(io::Error::last_os_error())))}else{Ok(())}
}
pub(super) fn later(error:io::Error){if let Some(s)=current(){s.borrow_mut().later.push(std::sync::Arc::new(error));}}
struct Scope{state:Rc<RefCell<State>>,outer:bool,thread:std::thread::ThreadId}
impl Scope{
 fn enter(state:Rc<RefCell<State>>)->io::Result<Self>{
    if state.borrow().refused{return Err(refuse("previous auxiliary refusal cannot resume"));}
    let outer=ACTIVE.with(|stack|{let mut stack=stack.borrow_mut();if stack.last().is_some_and(|r|!Rc::ptr_eq(r,&state)){return Err(refuse("foreign retirement auxiliary reentry refused"));}let outer=stack.is_empty();stack.push(Rc::clone(&state));Ok(outer)})?;
    Ok(Self{state,outer,thread:std::thread::current().id()})
 }
 fn drain(&self,budget:crate::LinuxStorageCloseBudget)->io::Result<()>{
    if !self.outer{return check_state(&self.state);}
    let mut s=self.state.borrow_mut();
    let budget=s.budget.map_or(budget,|original|original.tighten(budget));
    if s.refused{return Err(refuse("previous auxiliary refusal cannot close again"));}
    if !s.later.is_empty(){s.refused=true;return Err(reported(&s.later[0]));}
    if s.outstanding!=0{s.refused=true;return Err(refuse("live auxiliary wrapper cannot escape successful scope"));}
    while !s.originals.is_empty(){
        if budget.remaining().is_zero(){s.refused=true;return Err(io::Error::new(io::ErrorKind::TimedOut,"original auxiliary close deadline"));}
        // Observe the actual still-owned descriptor before any irreversible close.
        let witness=match close_witness(&s.originals[0]){Ok(value)=>value,Err(first)=>{s.refused=true;return Err(first);}};
        if budget.remaining().is_zero(){s.refused=true;return Err(io::Error::new(io::ErrorKind::TimedOut,"original auxiliary identity deadline"));}
        let original=s.originals.remove(0);
        let result=match original{
            Original::File(f)=>match close_file(f){Ok(())=>Ok(()),Err((fd,error))=>Err((CloseTarget::File(fd),error))},
            Original::Dir(d)=>{
                // SAFETY: same-thread actual owned DIR, consumed exactly once.
                if unsafe{libc::closedir(d.as_ptr())}!=0{Err((CloseTarget::Dir(d),std::sync::Arc::new(io::Error::last_os_error())))}else{Ok(())}
            },
            Original::Unknown(target,error)=>Err((target,error)),
        };
        match result{Ok(())=>s.closed.push(witness),Err((target,error))=>{s.refused=true;s.originals.insert(0,Original::Unknown(target,std::sync::Arc::clone(&error)));return Err(reported(&error));}}
        if budget.remaining().is_zero(){s.refused=true;return Err(io::Error::new(io::ErrorKind::TimedOut,"original auxiliary post-close deadline"));}
    }
    if budget.remaining().is_zero(){s.refused=true;return Err(io::Error::new(io::ErrorKind::TimedOut,"original auxiliary final deadline"));}
    Ok(())
 }
}
impl Drop for Scope{fn drop(&mut self){
    // State remains owned by the exact root before the active frame is removed.
    // On panic the actual root's retaining Drop preserves this Rc and its graph.
    if std::thread::current().id()!=self.thread{let _=Box::leak(Box::new(Rc::clone(&self.state)));return;}
    ACTIVE.with(|stack|{let mut stack=stack.borrow_mut();if stack.last().is_some_and(|s|Rc::ptr_eq(s,&self.state)){stack.pop();}});
}}
impl LinuxStorageRetirementCustodyFailure{
 pub fn auxiliary_custody()->Self{Self{first:None,held:None,auxiliary:Some(Rc::new(RefCell::new(State::default())))}}
 pub fn auxiliary_handle(&self)->Self{Self{first:None,held:None,auxiliary:self.auxiliary.clone()}}
 pub fn auxiliary_take_from(&mut self,original:&mut Self)->io::Result<()>{
    if active()||self.first.is_some()||self.held.is_some(){return Err(refuse("inactive fresh auxiliary destination required"));}
    let destination=self.auxiliary.as_ref().ok_or_else(||refuse("actual auxiliary destination required"))?;
    let source=original.auxiliary.as_ref().ok_or_else(||refuse("actual acquiring auxiliary required"))?;
    if Rc::ptr_eq(destination,source)||Rc::strong_count(destination)!=1{return Err(refuse("unshared fresh auxiliary destination required"));}
    {let state=destination.borrow();if state.budget.is_some()||state.outstanding!=0||!state.originals.is_empty()||!state.later.is_empty()||!state.closed.is_empty()||state.refused{return Err(refuse("used auxiliary destination cannot be replaced"));}}
    self.auxiliary=original.auxiliary.take();Ok(())
 }
 pub fn with_auxiliary<T,E>(&self,budget:crate::LinuxStorageCloseBudget,body:impl FnOnce()->Result<T,E>)->Result<(Result<T,E>,Option<io::Error>),io::Error>{
    let state=self.auxiliary.as_ref().expect("actual root auxiliary custody");
    let scope=Scope::enter(Rc::clone(state))?;
    {let mut original=state.borrow_mut();original.budget=Some(original.budget.map_or(budget,|b|b.tighten(budget)));}
    check_state(state)?;
    let result=body();
    let closed=if result.is_ok(){scope.drain(budget).err()}else{state.borrow_mut().refused=true;None};
    Ok((result,closed))
 }
 pub fn auxiliary_active()->bool{active()}
 pub fn auxiliary_note_later(error:io::Error){later(error)}
 pub fn auxiliary_read(path:impl AsRef<Path>,maximum:usize)->io::Result<String>{read(path,maximum)}
 pub fn auxiliary_names(path:&Path,maximum:usize,budget:crate::LinuxStorageCloseBudget)->io::Result<Vec<std::ffi::OsString>>{
    let directory=open_path(path)?;Ok(names(&directory,maximum,Some(budget))?.into_iter().map(Into::into).collect())
 }
 pub fn auxiliary_with_file<T>(original:File,body:impl FnOnce(&File)->io::Result<T>)->io::Result<T>{let original=file(original);budget_check()?;let value=body(&original)?;budget_check()?;Ok(value)}
 pub fn auxiliary_names_unbounded_work(path:&Path,maximum:usize)->io::Result<Vec<std::ffi::OsString>>{
    use std::os::unix::ffi::OsStrExt;
    let directory_file=open_path(path)?;let opened=file(open_directory_at(&directory_file,&name(".")?)?);
    let owner=dir_owner(opened)?;let mut output=Vec::new();
    while output.len() < maximum {
        budget_check()?;
        // SAFETY: errno belongs to the calling thread. Clear it to distinguish EOF.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: owner holds the live DIR exclusively for this iteration.
        let entry = unsafe { libc::readdir(owner.native.expect("live DIR").as_ptr()) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(error);
            }
            budget_check()?;
            break;
        }
        budget_check()?;
        // SAFETY: d_name is NUL-terminated and copied before the next readdir.
        let bytes = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes != b"." && bytes != b".." {
            output.push(std::ffi::OsStr::from_bytes(bytes).to_owned());
        }
    }
    drop(owner);budget_check()?;Ok(output)
 }
 pub fn auxiliary_call<T,E:From<io::Error>>(&self,budget:crate::LinuxStorageCloseBudget,body:impl FnOnce()->Result<T,E>)->Result<T,E>{
    match self.with_auxiliary(budget,body){Err(first)=>Err(first.into()),Ok((Err(first),_))=>Err(first),Ok((Ok(_),Some(first)))=>Err(first.into()),Ok((Ok(value),None))=>Ok(value)}
 }
 pub fn auxiliary_later_errors(&self)->usize{self.auxiliary.as_ref().map_or(0,|s|s.borrow().later.len())}
 pub fn auxiliary_later_sources(&self)->Vec<std::sync::Arc<io::Error>>{self.auxiliary.as_ref().map_or_else(Vec::new,|s|s.borrow().later.clone())}
 pub fn auxiliary_closed_prefix(&self)->Vec<(&'static str,std::os::fd::RawFd,u64,u64)>{self.auxiliary.as_ref().map_or_else(Vec::new,|s|s.borrow().closed.clone())}
 pub fn auxiliary_take_first_later(&self)->Option<io::Error>{self.auxiliary.as_ref().and_then(|s|{let mut state=s.borrow_mut();if state.later.is_empty(){None}else{Some(reported(&state.later.remove(0)))} })}
}

fn close_witness(original:&Original)->io::Result<(&'static str,std::os::fd::RawFd,u64,u64)>{
    let (kind,descriptor)=match original{Original::File(f)=>("file",f.as_raw_fd()),Original::Dir(d)=>{
        // SAFETY: actual still-owned same-thread DIR; no close has been attempted.
        ("dir",unsafe{libc::dirfd(d.as_ptr())})},Original::Unknown(_,error)=>return Err(reported(error))};
    // SAFETY: stat is plain C data; fstat initializes it only on success.
    let mut metadata:libc::stat=unsafe{std::mem::zeroed()};
    // SAFETY: The borrowed descriptor remains live and metadata is writable stat storage.
    if unsafe{libc::fstat(descriptor,&mut metadata)}!=0{return Err(io::Error::last_os_error());}
    Ok((kind,descriptor,metadata.st_dev as u64,metadata.st_ino as u64))
}
