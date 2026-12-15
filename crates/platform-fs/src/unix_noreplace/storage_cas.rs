//! Fixed inside-image storage CAS, acquired from the actual namespace owner.
//! No arbitrary path, caller volume, observation constructor or Drop deletion.
use super::{key, name, open_directory_at, owned_descriptor, UnixFileKey};
use crate::{
    linux_write_lease::OriginalWriteLease, LinuxNamespaceCapability,
    LinuxStorageCasExclusiveCoordination, LinuxStorageCasRetirementInspection,
};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::{File, Metadata},
    io::{self, Read},
    os::{
        fd::{AsRawFd, IntoRawFd},
        unix::fs::{FileExt, MetadataExt},
    },
    sync::Arc,
};

#[path = "storage_cas/coordination_acquire.rs"]
mod coordination_acquire;
pub use coordination_acquire::{LinuxStorageCasCoordinationAcquireFailure, LinuxStorageCasCoordinationAcquireStage};

#[path = "held_volume/storage_retirement.rs"]
mod retirement;
pub use retirement::{
    LinuxStorageRetirementBoundary, LinuxStorageRetirementClosedBoundary,
    LinuxStorageRetirementClosedObservation, LinuxStorageRetirementCreatorReceipt,
    LinuxStorageRetirementMarkerObservation, LinuxStorageRetirementMarkerUnlinkObservation,
    LinuxStorageRetirementMoveObservation, LinuxStorageRetirementPayloadSlot,
    LinuxStorageRetirementUnlinkObservation,
};
#[path = "held_volume/storage_retirement_inventory.rs"]
mod retirement_inventory;
pub use retirement_inventory::{
    LinuxStorageRetirementInventoryContext, LinuxStorageRetirementInventoryPhase,
    LinuxStorageRetirementInventoryPrefix,
};

const CHUNK_BYTES: u64 = 4 * 1024 * 1024;
const BLOCK_BYTES: u64 = 4096;
const MAX_ENTRIES: usize = 10_000;
const COORDINATION: &str = "cas-access.lock";
const REALM: &str = "realm-v1";
const REALM_BYTES: usize = 64;

fn refuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxStorageCasLimits {
    pub max_payload_bytes: u64,
    pub max_entries: usize,
}

impl LinuxStorageCasLimits {
    pub fn validate(self) -> io::Result<()> {
        if self.max_payload_bytes == 0
            || self.max_payload_bytes > 16 * 1024 * 1024 * 1024
            || !(3..=MAX_ENTRIES).contains(&self.max_entries)
        {
            return Err(refuse(
                "bounded inside-image CAS byte and entry limits required",
            ));
        }
        Ok(())
    }

    /// Conservative complete-realm ext4 liability, separate from the five
    /// sealed outside Journal classes. Per-file rounding, extent tree depth <=5,
    /// one external xattr block, all bounded directory entries and one maximum
    /// chunk receive prefix are included. It grants no allocation/native right.
    pub fn physical_liability_bytes(self) -> io::Result<u64> {
        self.validate()?;
        let entries = self.max_entries as u64;
        let payload_blocks = self
            .max_payload_bytes
            .checked_add(BLOCK_BYTES - 1)
            .map(|value| value / BLOCK_BYTES)
            .and_then(|value| value.checked_add(entries + 1))
            .ok_or_else(|| refuse("inside CAS payload rounding overflow"))?;
        let directory_blocks = entries
            .checked_mul(128)
            .and_then(|value| value.checked_add(BLOCK_BYTES - 1))
            .map(|value| value / BLOCK_BYTES)
            .and_then(|value| value.checked_add(entries.min(256) + 4))
            .ok_or_else(|| refuse("inside CAS directory liability overflow"))?;
        let temporary_blocks = self
            .max_payload_bytes
            .min(CHUNK_BYTES)
            .checked_add(BLOCK_BYTES - 1)
            .map(|value| value / BLOCK_BYTES)
            .ok_or_else(|| refuse("inside CAS receive-prefix rounding overflow"))?;
        payload_blocks
            .checked_add(directory_blocks)
            .and_then(|value| value.checked_add(temporary_blocks))
            .and_then(|value| value.checked_mul(6))
            .and_then(|value| value.checked_add(entries + entries.min(256) + 5))
            .and_then(|value| value.checked_mul(BLOCK_BYTES))
            .ok_or_else(|| refuse("inside CAS complete physical liability overflow"))
    }
}

/// Only a rejection/audit expectation. This freely copyable projection owns no
/// namespace, image, descriptor, lease, payload or native action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxStorageCasExpectedLayout {
    pub format_version: u32,
    pub backing_image: UnixFileKey,
    pub image_filesystem_id: [u8; 8],
    pub mounted_root_inode: u64,
    pub cas_inode: u64,
    pub objects_inode: u64,
    pub temporary_inode: u64,
    pub realm_inode: u64,
    pub realm_fingerprint: [u8; REALM_BYTES],
    pub owner_uid: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxStorageCasObservation {
    pub expected_layout: LinuxStorageCasExpectedLayout,
    pub owner_generation: [u8; 16],
    pub namespace: UnixFileKey,
    pub runtime_mount_id: u64,
    pub mounted_root: UnixFileKey,
    pub cas: UnixFileKey,
    pub objects: UnixFileKey,
    pub temporary: UnixFileKey,
    pub realm: UnixFileKey,
    pub limits: LinuxStorageCasLimits,
    pub physical_liability_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxStorageCasInventory {
    pub object_entries: usize,
    pub shard_entries: usize,
    pub temporary_entries: usize,
    pub payload_bytes: u64,
    pub temporary_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxStorageCasFileObservation {
    pub identity: UnixFileKey,
    pub parent: UnixFileKey,
    pub length: u64,
    pub modified_seconds: i64,
    pub modified_nanoseconds: i64,
    pub single_link: bool,
    pub mandatory_original_write_lease: bool,
}

fn private(file: &File, directory: bool) -> io::Result<Metadata> {
    let metadata = file.metadata()?;
    // SAFETY: pointer-free current effective UID query.
    let uid = unsafe { libc::geteuid() };
    if metadata.uid() != uid
        || metadata.mode() & 0o7777 != if directory { 0o700 } else { 0o600 }
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file() || metadata.nlink() != 1
        }
    {
        return Err(refuse(
            "original private same-UID storage CAS object required",
        ));
    }
    Ok(metadata)
}

fn mount_id(file: &File) -> io::Result<u64> {
    if retirement_auxiliary::active(){return mount_id_auxiliary(file);}
    let mut text = String::new();
    File::open(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?
        .take(4097)
        .read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(refuse("inside CAS original descriptor info bound"));
    }
    let mut values = text.lines().filter_map(|line| line.strip_prefix("mnt_id:"));
    let result = values
        .next()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value != 0)
        .ok_or_else(|| refuse("inside CAS original runtime mount unavailable"))?;
    if values.next().is_some() {
        return Err(refuse("inside CAS original runtime mount ambiguous"));
    }
    Ok(result)
}

fn mount_id_auxiliary(file: &File) -> io::Result<u64> {
    let text=retirement_auxiliary::read(format!("/proc/self/fdinfo/{}",file.as_raw_fd()),4096)?;
    if text.len() > 4096 {
        return Err(refuse("inside CAS original descriptor info bound"));
    }
    let mut values = text.lines().filter_map(|line| line.strip_prefix("mnt_id:"));
    let result = values
        .next()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value != 0)
        .ok_or_else(|| refuse("inside CAS original runtime mount unavailable"))?;
    if values.next().is_some() {
        return Err(refuse("inside CAS original runtime mount ambiguous"));
    }
    Ok(result)
}

struct Geometry {
    filesystem_id: [u8; 8],
    available_bytes: u64,
    total_bytes: u64,
}

fn geometry(file: &File) -> io::Result<Geometry> {
    let mut result = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: retained real directory descriptor and fully sized writable output.
    if unsafe { libc::fstatfs(file.as_raw_fd(), result.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatfs initialized the full result.
    let result = unsafe { result.assume_init() };
    if result.f_type != 0xef53 || result.f_bsize != 4096 || result.f_frsize != 4096 {
        return Err(refuse(
            "inside CAS requires original 4-KiB ext4 image geometry",
        ));
    }
    if std::mem::size_of_val(&result.f_fsid) != 8 {
        return Err(refuse(
            "inside CAS kernel filesystem identity layout unsupported",
        ));
    }
    let mut filesystem_id = [0u8; 8];
    // SAFETY: f_fsid is initialized and checked to be exactly eight bytes; the
    // projection copies its opaque native representation without aliasing.
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&result.f_fsid as *const libc::fsid_t).cast::<u8>(),
            filesystem_id.as_mut_ptr(),
            filesystem_id.len(),
        );
    }
    if filesystem_id == [0; 8] {
        return Err(refuse(
            "inside CAS original ext4 filesystem identity is zero",
        ));
    }
    Ok(Geometry {
        filesystem_id,
        available_bytes: result
            .f_bavail
            .checked_mul(BLOCK_BYTES)
            .ok_or_else(|| refuse("inside CAS available image geometry overflow"))?,
        total_bytes: result
            .f_blocks
            .checked_mul(BLOCK_BYTES)
            .ok_or_else(|| refuse("inside CAS total image geometry overflow"))?,
    })
}

fn slot(parent: &File, component: &CString) -> io::Result<libc::stat> {
    let mut value = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: actual retained parent, terminated component, correctly sized
    // writable output; AT_SYMLINK_NOFOLLOW observes the original slot only.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            component.as_ptr(),
            value.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatat initialized the full output.
    Ok(unsafe { value.assume_init() })
}

fn absent(parent: &File, component: &CString) -> io::Result<()> {
    match slot(parent, component) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(refuse("inside CAS original destination slot is occupied")),
    }
}

fn same_slot(parent: &File, component: &CString, file: &File) -> io::Result<()> {
    let named = slot(parent, component)?;
    let metadata = file.metadata()?;
    if named.st_dev != metadata.dev()
        || named.st_ino != metadata.ino()
        || named.st_mode != metadata.mode()
        || named.st_uid != metadata.uid()
        || u64::from(named.st_nlink) != metadata.nlink()
        || u64::try_from(named.st_size).ok() != Some(metadata.len())
        || named.st_mode & libc::S_IFMT == libc::S_IFLNK
    {
        return Err(refuse("inside CAS original parent slot or inode changed"));
    }
    Ok(())
}

fn same_image(file: &File, owner: &LinuxNamespaceCapability, directory: bool) -> io::Result<()> {
    private(file, directory)?;
    let root = owner.volume().observation();
    if key(file)?.device != root.root_key.device
        || mount_id(file)? != root.runtime_mount_id
        || geometry(file)?.filesystem_id != geometry(owner.mount_descriptor())?.filesystem_id
    {
        return Err(refuse(
            "inside CAS crossed original image filesystem or runtime mount",
        ));
    }
    Ok(())
}

fn directory_names(directory: &File, maximum: usize) -> io::Result<BTreeSet<String>> {
    directory_names_with_budget(directory,maximum,None)
}
fn check_inventory_budget(budget:Option<crate::LinuxStorageCloseBudget>)->io::Result<()> {
    if budget.is_some_and(|budget|budget.remaining().is_zero()) {
        return Err(io::Error::new(io::ErrorKind::TimedOut,"Storage inventory original parent deadline exhausted"));
    }
    Ok(())
}
fn directory_names_with_budget(directory:&File,maximum:usize,budget:Option<crate::LinuxStorageCloseBudget>)->io::Result<BTreeSet<String>> {
    if retirement_auxiliary::active(){return retirement_auxiliary::names(directory,maximum,budget);}
    check_inventory_budget(budget)?;
    let dot = CString::new(".").expect("fixed descriptor-relative component");
    let opened = open_directory_at(directory, &dot)?;
    if key(&opened)? != key(directory)? || mount_id(&opened)? != mount_id(directory)? {
        return Err(refuse(
            "inside CAS descriptor-relative directory view differs",
        ));
    }
    let descriptor = opened.into_raw_fd();
    // SAFETY: fdopendir consumes this newly owned real directory descriptor on
    // success; errors leave ownership with the caller, which closes it below.
    let native = unsafe { libc::fdopendir(descriptor) };
    if native.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: unsuccessful fdopendir did not consume this owned descriptor.
        unsafe { libc::close(descriptor) };
        return Err(error);
    }
    let mut values = BTreeSet::new();
    let result = (|| {
        loop {
            check_inventory_budget(budget)?;
            // SAFETY: thread-local errno and a live DIR owned exclusively here.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: native is a live DIR; the result is consumed before the
            // next readdir and closedir calls.
            let entry = unsafe { libc::readdir(native) };
            if entry.is_null() {
                let error = io::Error::last_os_error();
                return if error.raw_os_error() == Some(0) {
                    Ok(values)
                } else {
                    Err(error)
                };
            }
            // SAFETY: successful readdir returns a terminated d_name in the
            // live dirent, read before another call can replace its storage.
            let bytes = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let component = std::str::from_utf8(bytes)
                .map_err(|_| refuse("inside CAS directory component encoding"))?;
            if !values.insert(component.to_owned()) || values.len() > maximum {
                return Err(refuse("inside CAS directory entry work bound"));
            }
        }
    })();
    // SAFETY: native is this invocation's single owned DIR; this closes its FD.
    let closed = unsafe { libc::closedir(native) };
    if closed != 0 {
        return Err(io::Error::last_os_error());
    }
    result
}

fn close_original(file: File) -> io::Result<()> {
    if retirement_auxiliary::active(){retirement_auxiliary::file(file);return Ok(());}
    let descriptor = file.into_raw_fd();
    // SAFETY: consume exactly this owned descriptor once. Do not retry EINTR:
    // Linux may have already closed it, and a reused FD must never be closed.
    if unsafe { libc::close(descriptor) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn create_directory_with_budget(
    parent: &File,
    component: &str,
    budget: Option<crate::LinuxStorageCloseBudget>,
) -> io::Result<File> {
    let component = name(component)?;
    absent(parent, &component)?;
    crate::linux_write_lease::check_optional_storage_budget(budget)?;
    // SAFETY: original retained parent and fixed terminated native component;
    // mkdirat creates one fresh owner-only slot and does not follow a symlink.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), component.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    parent.sync_all()?;
    crate::linux_write_lease::check_optional_storage_budget(budget)?;
    let file = open_directory_at(parent, &component)?;
    private(&file, true)?;
    same_slot(parent, &component, &file)?;
    Ok(file)
}

struct Graph {
    invocation_budget: Option<crate::LinuxStorageCloseBudget>,
    root: File,
    cas: File,
    objects: File,
    temporary: File,
    realm: File,
    realm_lease: Arc<OriginalWriteLease>,
    realm_fingerprint: [u8; REALM_BYTES],
    realm_before: Metadata,
    lost_found: Option<File>,
    filesystem_id: [u8; 8],
    mount_id: u64,
    generation: [u8; 16],
    owner: Arc<LinuxNamespaceCapability>,
}

/// Capture a lower original's first cleanup purpose from its actual namespace
/// owner, never from a caller deadline or a directory/path reconstruction.
/// Retries keep this same phase/generation even after the original graph was
/// disassembled into a truthful descriptor-close prefix.
fn begin_cas_native_close(
    purpose: &mut Option<crate::linux_storage_service_envelope::ServiceNativeClosePurpose>,
    probe: Option<crate::LinuxStorageServiceProbe>,
) -> io::Result<Option<crate::LinuxStorageServiceStamp>> {
    if purpose.is_none() {
        if let Some(probe) = probe {
            *purpose = Some(crate::linux_storage_service_envelope::ServiceNativeClosePurpose::capture(&probe)?);
        }
    }
    purpose.as_ref().map(crate::linux_storage_service_envelope::ServiceNativeClosePurpose::begin).transpose()
}

#[derive(Debug)]
struct CasAuditPostcheckFailure { first: io::Error, later: io::Error }
impl std::fmt::Display for CasAuditPostcheckFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}; later original CAS phase postcheck: {}", self.first, self.later)
    }
}
impl std::error::Error for CasAuditPostcheckFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.first) }
}
fn finish_cas_audit(result: io::Result<()>, stamp: Option<crate::LinuxStorageServiceStamp>) -> io::Result<()> {
    let post = stamp.map_or(Ok(()), |stamp| stamp.finish());
    match (result, post) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(first), Err(later)) => Err(io::Error::other(CasAuditPostcheckFailure { first, later })),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}


/// Same-thread opaque custody for failed retirement acquisition/transition.
/// No constructor accepts an identifier, path or a reconstructed descriptor.
#[path="storage_cas/retirement_auxiliary.rs"]
pub(crate) mod retirement_auxiliary;
pub struct LinuxStorageRetirementCustodyFailure {
    first: Option<io::Error>,
    held: Option<Box<RetirementOriginals>>,
    auxiliary:Option<std::rc::Rc<std::cell::RefCell<retirement_auxiliary::State>>>,
}
#[derive(Default)]
struct RetirementOriginals {
    files: Vec<File>,
    graph: Option<Graph>,
    lease: Option<OriginalWriteLease>,
    lease_acquire: Option<crate::linux_write_lease::OriginalWriteLeaseAcquireFailure>,
    coordination: Option<LinuxStorageCasCoordinationGuard>,
    inspection: Option<LinuxStorageCasRetirementInspection>,
    boundary: Option<LinuxStorageRetirementBoundary>,
    closed: Option<LinuxStorageRetirementClosedBoundary>,
    file_close: Option<LinuxStorageCasFileCloseFailure>,
    directory_close: Option<LinuxStorageCasDirectoryCloseFailure>,
    lease_close: Option<crate::linux_write_lease::OriginalWriteLeaseCloseFailure>,
    native_close: Option<crate::UnixOriginalResourceCloseFailure>,
    nested: Vec<LinuxStorageRetirementCustodyFailure>,
}
impl LinuxStorageRetirementCustodyFailure {
    fn new(first: io::Error, held: RetirementOriginals) -> Self {
        Self { first: Some(first), held: Some(Box::new(held)),auxiliary:None }
    }
    pub fn first_error(&self) -> Option<&io::Error> { self.first.as_ref() }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = self.first.take().expect("actual first retirement refusal");
        (first, self)
    }
    pub fn has_retained_originals(&self) -> bool { self.held.is_some() }
}
impl std::fmt::Debug for LinuxStorageRetirementCustodyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxStorageRetirementCustodyFailure")
            .field("first", &self.first).field("retained", &self.held.is_some()).finish()
    }
}
impl Drop for LinuxStorageRetirementCustodyFailure {
    fn drop(&mut self) {
        // The final State drop preserves actual outstanding resources/errors.
        // Temporary handle clones drop normally; never borrow State in Drop.
        drop(self.auxiliary.take());
        if let Some(held) = self.held.take() {
            // No close or retry in Drop. Keep the actual error with the graph.
            let _ = Box::leak(Box::new((held, self.first.take())));
        }
    }
}

pub(crate) fn retirement_auxiliary_read(path:impl AsRef<std::path::Path>,max:usize)->io::Result<String>{retirement_auxiliary::read(path,max)}
pub(crate) fn retirement_auxiliary_active()->bool{retirement_auxiliary::active()}
pub(crate) fn retirement_auxiliary_open_path(path:&std::path::Path)->io::Result<retirement_auxiliary::FileOwner>{retirement_auxiliary::open_path(path)}
pub(crate) fn retirement_auxiliary_note_later(error:io::Error){retirement_auxiliary::later(error)}
pub(crate) enum RetirementAuxiliaryFile{Ordinary(File),Owned(retirement_auxiliary::FileOwner)}
impl std::ops::Deref for RetirementAuxiliaryFile{type Target=File;fn deref(&self)->&File{match self{Self::Ordinary(f)=>f,Self::Owned(f)=>f}}}
pub(crate) fn retirement_auxiliary_file(file:File)->RetirementAuxiliaryFile{if retirement_auxiliary::active(){RetirementAuxiliaryFile::Owned(retirement_auxiliary::file(file))}else{RetirementAuxiliaryFile::Ordinary(file)}}
impl Graph {
    fn tighten_budget(&mut self, parent: crate::LinuxStorageCloseBudget) -> crate::LinuxStorageCloseBudget {
        let budget = self.invocation_budget.map_or(parent, |original| original.tighten(parent));
        self.invocation_budget = Some(budget);
        budget
    }
    fn verify(&self) -> io::Result<()> {
        let probe = self.owner.service_probe();
        let stamp = probe.as_ref().map(|probe| probe.begin(probe.phase()?)).transpose()?;
        let result = self.verify_original();
        finish_cas_audit(result, stamp)
    }
    fn verify_original(&self) -> io::Result<()> {
        crate::linux_write_lease::check_optional_storage_budget(self.invocation_budget)?;
        self.owner.verify()?;
        if self.owner.owner_generation() != self.generation
            || key(&self.root)? != key(self.owner.mount_descriptor())?
            || mount_id(&self.root)? != self.mount_id
            || geometry(&self.root)?.filesystem_id != self.filesystem_id
        {
            return Err(refuse(
                "inside CAS actual namespace owner or original image root changed",
            ));
        }
        for file in [&self.root, &self.cas, &self.objects, &self.temporary] {
            crate::linux_write_lease::check_optional_storage_budget(self.invocation_budget)?;
            same_image(file, &self.owner, true)?;
        }
        for (parent, component, original) in [
            (&self.root, "cas", &self.cas),
            (&self.cas, "objects", &self.objects),
            (&self.cas, "tmp", &self.temporary),
        ] {
            crate::linux_write_lease::check_optional_storage_budget(self.invocation_budget)?;
            let component = name(component)?;
            same_slot(parent, &component, original)?;
            let current = open_directory_at(parent, &component)?;
            let current=retirement_auxiliary_file(current);
            let observed = (|| {
                same_image(&current, &self.owner, true)?;
                if key(&current)? != key(original)? {
                    return Err(refuse("inside CAS original directory slot substituted"));
                }
                Ok(())
            })();
            let closed = match current{RetirementAuxiliaryFile::Ordinary(f)=>close_original(f),RetirementAuxiliaryFile::Owned(f)=>{drop(f);Ok(())}};
            if let Err(error) = observed {
                let _ = closed;
                return Err(error);
            }
            closed?;
        }
        self.realm_lease.verify()?;
        same_image(&self.realm, &self.owner, false)?;
        same_slot(&self.cas, &name(REALM)?, &self.realm)?;
        let current = private(&self.realm, false)?;
        let mut actual = [0u8; REALM_BYTES];
        if current.len() != REALM_BYTES as u64 || !stable(&self.realm_before, &current) {
            return Err(refuse("inside CAS original durable realm seal changed"));
        }
        self.realm.read_exact_at(&mut actual, 0)?;
        if actual != self.realm_fingerprint {
            return Err(refuse("inside CAS actual durable realm binding differs"));
        }
        self.realm_lease.verify()?;
        let mut expected_root = BTreeSet::from(["cas".to_owned()]);
        if let Some(lost_found) = &self.lost_found {
            expected_root.insert("lost+found".to_owned());
            same_slot(&self.root, &name("lost+found")?, lost_found)?;
            same_image(lost_found, &self.owner, true)?;
            if !directory_names_with_budget(lost_found, 1, self.invocation_budget)?.is_empty() {
                return Err(refuse("inside CAS original image lost+found is occupied"));
            }
        }
        if directory_names_with_budget(&self.root, 3, self.invocation_budget)? != expected_root
            || directory_names_with_budget(&self.cas, 4, self.invocation_budget)?
                != BTreeSet::from(["objects".to_owned(), "tmp".to_owned(), REALM.to_owned()])
        {
            return Err(refuse(
                "inside CAS original fixed scaffold contains foreign slots",
            ));
        }
        self.owner.verify()?;
        crate::linux_write_lease::check_optional_storage_budget(self.invocation_budget)
    }

    fn duplicate(&self) -> io::Result<Self> {
        self.verify()?;
        let mut originals = Vec::with_capacity(6);
        let retained = (|| {
            for original in [
                &self.root,
                &self.cas,
                &self.objects,
                &self.temporary,
                &self.realm,
            ] {
                crate::linux_write_lease::check_optional_storage_budget(self.invocation_budget)?;
                originals.push(original.try_clone()?);
            }
            if let Some(lost_found) = &self.lost_found {
                originals.push(lost_found.try_clone()?);
            }
            Ok(())
        })();
        if let Err(error) = retained {
            for file in originals {
                let _ = close_original(file);
            }
            return Err(error);
        }
        let mut originals = originals.into_iter();
        let result = Self {
            invocation_budget: self.invocation_budget,
            root: originals.next().expect("retained original root"),
            cas: originals.next().expect("retained original CAS"),
            objects: originals.next().expect("retained original objects"),
            temporary: originals.next().expect("retained original temporary"),
            // A lease belongs to the original open description. Never open the
            // leased named seal again merely to construct a guard.
            realm: originals.next().expect("retained original realm"),
            realm_lease: Arc::clone(&self.realm_lease),
            realm_fingerprint: self.realm_fingerprint,
            realm_before: self.realm_before.clone(),
            lost_found: originals.next(),
            filesystem_id: self.filesystem_id,
            mount_id: self.mount_id,
            generation: self.generation,
            owner: Arc::clone(&self.owner),
        };
        if let Err(error) = result.verify() {
            let _ = result.close(false);
            return Err(error);
        }
        Ok(result)
    }

    fn duplicate_retaining(&self) -> Result<Self, LinuxStorageRetirementCustodyFailure> {
        self.verify().map_err(|e| LinuxStorageRetirementCustodyFailure::new(e, RetirementOriginals::default()))?;
        let mut originals = Vec::with_capacity(6);
        let retained = (|| {
            for original in [
                &self.root,
                &self.cas,
                &self.objects,
                &self.temporary,
                &self.realm,
            ] {
                crate::linux_write_lease::check_optional_storage_budget(self.invocation_budget)?;
                originals.push(original.try_clone()?);
            }
            if let Some(lost_found) = &self.lost_found {
                originals.push(lost_found.try_clone()?);
            }
            Ok(())
        })();
        if let Err(error) = retained {
            return Err(LinuxStorageRetirementCustodyFailure::new(error, RetirementOriginals { files: originals, ..Default::default() }));
        }
        let mut originals = originals.into_iter();
        let result = Self {
            invocation_budget: self.invocation_budget,
            root: originals.next().expect("retained original root"),
            cas: originals.next().expect("retained original CAS"),
            objects: originals.next().expect("retained original objects"),
            temporary: originals.next().expect("retained original temporary"),
            // A lease belongs to the original open description. Never open the
            // leased named seal again merely to construct a guard.
            realm: originals.next().expect("retained original realm"),
            realm_lease: Arc::clone(&self.realm_lease),
            realm_fingerprint: self.realm_fingerprint,
            realm_before: self.realm_before.clone(),
            lost_found: originals.next(),
            filesystem_id: self.filesystem_id,
            mount_id: self.mount_id,
            generation: self.generation,
            owner: Arc::clone(&self.owner),
        };
        if let Err(error) = result.verify() {
            return Err(LinuxStorageRetirementCustodyFailure::new(error, RetirementOriginals { graph: Some(result), ..Default::default() }));
        }
        Ok(result)
    }

    fn close(self, terminal: bool) -> io::Result<()> {
        // The terminal base graph has its own lease-bearing close adapter.
        if terminal {
            let _ = Box::leak(Box::new(self));
            return Err(refuse("base graph requires its actual CAS terminal owner"));
        }
        LinuxStorageCasDirectoryGuard { graph: Some(self), service_close: None }.close()
    }
}

/// Acquired original FD layout. Neither this value nor its file guards are
/// Clone/Deserialize. The actual owner retains its original image FD and lease.
pub struct LinuxStorageCas {
    graph: Graph,
    limits: LinuxStorageCasLimits,
}

impl LinuxStorageCas {
    pub fn preflight_new(
        owner: &LinuxNamespaceCapability,
        limits: LinuxStorageCasLimits,
    ) -> io::Result<()> {
        limits.validate()?;
        owner.verify()?;
        let root = owner.mount_descriptor();
        same_image(root, owner, true)?;
        let geometry = geometry(root)?;
        if limits.physical_liability_bytes()? > geometry.available_bytes {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "complete inside CAS image geometry/budget refused before first CREATE",
            ));
        }
        let names = directory_names(root, 3)?;
        if !names.is_empty() && names != BTreeSet::from(["lost+found".to_owned()]) {
            return Err(refuse(
                "fresh inside CAS image scaffold is occupied; no CREATE",
            ));
        }
        if names.contains("lost+found") {
            let original = open_directory_at(root, &name("lost+found")?)?;
            same_image(&original, owner, true)?;
            if !directory_names(&original, 1)?.is_empty() {
                return Err(refuse("original image lost+found is occupied; no CREATE"));
            }
        }
        absent(root, &name("cas")?)?;
        owner.verify()
    }

    pub fn create_new(
        owner: Arc<LinuxNamespaceCapability>,
        limits: LinuxStorageCasLimits,
        make_binding: impl FnOnce(LinuxStorageCasExpectedLayout) -> io::Result<[u8; REALM_BYTES]>,
    ) -> io::Result<Self> {
        Self::create_new_impl(owner, limits, make_binding, None)
    }

    pub fn create_new_until(
        owner: Arc<LinuxNamespaceCapability>,
        limits: LinuxStorageCasLimits,
        make_binding: impl FnOnce(LinuxStorageCasExpectedLayout) -> io::Result<[u8; REALM_BYTES]>,
        parent: crate::LinuxStorageCloseBudget,
    ) -> io::Result<Self> {
        Self::create_new_impl(owner, limits, make_binding, Some(parent))
    }

    fn create_new_impl(
        owner: Arc<LinuxNamespaceCapability>,
        limits: LinuxStorageCasLimits,
        make_binding: impl FnOnce(LinuxStorageCasExpectedLayout) -> io::Result<[u8; REALM_BYTES]>,
        parent: Option<crate::LinuxStorageCloseBudget>,
    ) -> io::Result<Self> {
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        Self::preflight_new(&owner, limits)?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let root = owner.mount_descriptor().try_clone()?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let cas = create_directory_with_budget(&root, "cas", parent).map_err(|error| {
            io::Error::other(format!("{error}; inside CAS CREATE prefix preserved: cas"))
        })?;
        same_image(&cas, &owner, true)?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let objects = create_directory_with_budget(&cas, "objects", parent).map_err(|error| {
            io::Error::other(format!(
                "{error}; inside CAS CREATE prefix preserved: cas/objects"
            ))
        })?;
        same_image(&objects, &owner, true)?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let temporary = create_directory_with_budget(&cas, "tmp", parent).map_err(|error| {
            io::Error::other(format!(
                "{error}; inside CAS CREATE prefix preserved: cas/tmp"
            ))
        })?;
        same_image(&temporary, &owner, true)?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let realm =
            open_file_at_with_budget(&cas, &name(REALM)?, true, true, parent).map_err(|error| {
                io::Error::other(format!(
                    "{error}; inside CAS CREATE prefix preserved: cas/{REALM}"
                ))
            })?;
        same_image(&realm, &owner, false)?;
        same_slot(&cas, &name(REALM)?, &realm)?;
        let lease = Arc::new(match parent {
            Some(parent) => OriginalWriteLease::acquire_until(&realm, parent)?,
            None => OriginalWriteLease::acquire(&realm)?,
        });
        // Inner st_dev is deliberately omitted from durable identity: a later
        // acquisition can use a different actual loop device and runtime mount.
        let expectation = LinuxStorageCasExpectedLayout {
            format_version: 1,
            backing_image: owner.backing_image_key(),
            image_filesystem_id: geometry(&root)?.filesystem_id,
            mounted_root_inode: key(&root)?.inode,
            cas_inode: key(&cas)?.inode,
            objects_inode: key(&objects)?.inode,
            temporary_inode: key(&temporary)?.inode,
            realm_inode: key(&realm)?.inode,
            realm_fingerprint: [0; REALM_BYTES],
            owner_uid: private(&root, true)?.uid(),
        };
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let binding = make_binding(expectation)?;
        validate_binding(&binding)?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        crate::linux_write_lease::write_storage_original(&realm, &binding, 0, parent)?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        realm.sync_all()?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        cas.sync_all()?;
        Self::from_originals(
            owner, limits, root, cas, objects, temporary, realm, lease, binding, parent,
        )
    }

    pub fn reopen_existing(
        owner: Arc<LinuxNamespaceCapability>,
        limits: LinuxStorageCasLimits,
        expected: LinuxStorageCasExpectedLayout,
    ) -> io::Result<Self> {
        Self::reopen_with_inventory(owner, limits, expected, None, None)
    }

    /// A complete original Journal catalog may account immutable retirement
    /// residue. It cannot recover any old creator or native execution loan.
    pub fn reopen_existing_with_retirement_prefixes(
        owner: Arc<LinuxNamespaceCapability>,
        limits: LinuxStorageCasLimits,
        expected: LinuxStorageCasExpectedLayout,
        inventory: &LinuxStorageRetirementInventoryContext,
    ) -> io::Result<Self> {
        Self::reopen_with_inventory(owner, limits, expected, Some(inventory), None)
    }

    pub fn reopen_existing_with_retirement_prefixes_until(
        owner: Arc<LinuxNamespaceCapability>,
        limits: LinuxStorageCasLimits,
        expected: LinuxStorageCasExpectedLayout,
        inventory: &LinuxStorageRetirementInventoryContext,
        parent: crate::LinuxStorageCloseBudget,
    ) -> io::Result<Self> {
        Self::reopen_with_inventory(owner, limits, expected, Some(inventory), Some(parent))
    }

    fn reopen_with_inventory(
        owner: Arc<LinuxNamespaceCapability>,
        limits: LinuxStorageCasLimits,
        expected: LinuxStorageCasExpectedLayout,
        inventory: Option<&LinuxStorageRetirementInventoryContext>,
        parent: Option<crate::LinuxStorageCloseBudget>,
    ) -> io::Result<Self> {
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        limits.validate()?;
        owner.verify()?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let root = owner.mount_descriptor().try_clone()?;
        let image = geometry(&root)?;
        if expected.format_version != 1
            || expected.backing_image != owner.backing_image_key()
            || expected.owner_uid != 0
            || expected.image_filesystem_id != image.filesystem_id
            || expected.mounted_root_inode != key(&root)?.inode
            || limits.physical_liability_bytes()? > image.total_bytes
        {
            return Err(refuse(
                "inside CAS stale image/layout/geometry expectation; no CREATE",
            ));
        }
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let cas = open_directory_at(&root, &name("cas")?)?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let objects = open_directory_at(&cas, &name("objects")?)?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let temporary = open_directory_at(&cas, &name("tmp")?)?;
        // An absent/partial/foreign seal is a refusal, never a repair or adopt.
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let realm = open_file_at(&cas, &name(REALM)?, true, false)?;
        same_image(&realm, &owner, false)?;
        same_slot(&cas, &name(REALM)?, &realm)?;
        if key(&realm)?.inode != expected.realm_inode
            || private(&realm, false)?.len() != REALM_BYTES as u64
        {
            return Err(refuse(
                "inside CAS original fixed realm seal expectation differs",
            ));
        }
        validate_binding(&expected.realm_fingerprint)?;
        let lease = Arc::new(match parent {
            Some(parent) => OriginalWriteLease::acquire_until(&realm, parent)?,
            None => OriginalWriteLease::acquire(&realm)?,
        });
        let mut binding = [0; REALM_BYTES];
        realm.read_exact_at(&mut binding, 0)?;
        lease.verify()?;
        if binding != expected.realm_fingerprint {
            return Err(refuse(
                "inside CAS actual durable seal differs from reopen expectation",
            ));
        }
        let result = Self::from_originals(
            owner, limits, root, cas, objects, temporary, realm, lease, binding, parent,
        )?;
        if result.observation()?.expected_layout != expected {
            return Err(refuse(
                "inside CAS original directory inode expectation differs",
            ));
        }
        if let Some(inventory) = inventory {
            retirement_inventory::require_only_durable_temporaries(
                &result.graph,
                inventory,
                result.limits,
            )?;
        } else if result.inventory()?.temporary_entries != 0 {
            return Err(refuse(
                "inside CAS unresolved original receive prefix; never adopted or deleted",
            ));
        }
        result.verify()?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        Ok(result)
    }

    fn from_originals(
        owner: Arc<LinuxNamespaceCapability>,
        limits: LinuxStorageCasLimits,
        root: File,
        cas: File,
        objects: File,
        temporary: File,
        realm: File,
        realm_lease: Arc<OriginalWriteLease>,
        realm_fingerprint: [u8; REALM_BYTES],
        parent: Option<crate::LinuxStorageCloseBudget>,
    ) -> io::Result<Self> {
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        let lost_found = if directory_names(&root, 3)?.contains("lost+found") {
            Some(open_directory_at(&root, &name("lost+found")?)?)
        } else {
            None
        };
        let graph = Graph {
            invocation_budget: parent,
            filesystem_id: geometry(&root)?.filesystem_id,
            mount_id: owner.volume().observation().runtime_mount_id,
            generation: owner.owner_generation(),
            realm_before: realm.metadata()?,
            owner,
            root,
            cas,
            objects,
            temporary,
            realm,
            realm_lease,
            realm_fingerprint,
            lost_found,
        };
        let result = Self { graph, limits };
        result.verify()?;
        crate::linux_write_lease::check_optional_storage_budget(parent)?;
        Ok(result)
    }

    pub fn verify(&self) -> io::Result<()> {
        self.limits.validate()?;
        self.graph.verify()
    }

    /// Recomputed by the backend from its actual persistent Journal generation,
    /// original outside root/sentinel and explicit v2 config after VFS reopen.
    /// The caller bytes are rejection inputs and never reacquire this layout.
    pub fn verify_realm_binding(&self, binding: [u8; REALM_BYTES]) -> io::Result<()> {
        validate_binding(&binding)?;
        self.verify()?;
        if binding != self.graph.realm_fingerprint {
            return Err(refuse(
                "inside CAS actual metadata/config/original-key realm binding differs",
            ));
        }
        self.verify()
    }

    pub fn observation(&self) -> io::Result<LinuxStorageCasObservation> {
        self.verify()?;
        let root = key(&self.graph.root)?;
        let cas = key(&self.graph.cas)?;
        let objects = key(&self.graph.objects)?;
        let temporary = key(&self.graph.temporary)?;
        let realm = key(&self.graph.realm)?;
        Ok(LinuxStorageCasObservation {
            expected_layout: LinuxStorageCasExpectedLayout {
                format_version: 1,
                backing_image: self.graph.owner.backing_image_key(),
                image_filesystem_id: self.graph.filesystem_id,
                mounted_root_inode: root.inode,
                cas_inode: cas.inode,
                objects_inode: objects.inode,
                temporary_inode: temporary.inode,
                realm_inode: realm.inode,
                realm_fingerprint: self.graph.realm_fingerprint,
                owner_uid: private(&self.graph.root, true)?.uid(),
            },
            owner_generation: self.graph.generation,
            namespace: self.graph.owner.namespace_key(),
            runtime_mount_id: self.graph.mount_id,
            mounted_root: root,
            cas,
            objects,
            temporary,
            realm,
            limits: self.limits,
            physical_liability_bytes: self.limits.physical_liability_bytes()?,
        })
    }

    pub fn directory_guard(&self) -> io::Result<LinuxStorageCasDirectoryGuard> {
        Ok(LinuxStorageCasDirectoryGuard {
            graph: Some(self.graph.duplicate()?),
            service_close: None,
        })
    }

    pub fn inventory(&self) -> io::Result<LinuxStorageCasInventory> {
        self.verify()?;
        let result = retirement_inventory::bounded_inventory(&self.graph, self.limits, None)?;
        self.verify()?;
        Ok(result)
    }

    /// Only a complete typed durable catalog can account a retirement prefix.
    /// This reads metadata through held parents and never opens a leased file.
    pub fn inventory_with_retirement_prefixes(
        &self,
        context: &LinuxStorageRetirementInventoryContext,
    ) -> io::Result<LinuxStorageCasInventory> {
        self.verify()?;
        let result =
            retirement_inventory::bounded_inventory(&self.graph, self.limits, Some(context))?;
        self.verify()?;
        Ok(result)
    }

    /// Bounded original inventory; every directory cursor and entry shares the
    /// caller's already tightened absolute parent deadline.
    pub fn inventory_with_retirement_prefixes_with_budget(
        &self,context:&LinuxStorageRetirementInventoryContext,budget:crate::LinuxStorageCloseBudget,
    )->io::Result<LinuxStorageCasInventory> {
        check_inventory_budget(Some(budget))?;self.verify()?;
        let result=retirement_inventory::bounded_inventory_with_budget(&self.graph,self.limits,Some(context),Some(budget))?;
        self.verify()?;check_inventory_budget(Some(budget))?;Ok(result)
    }

    pub fn contains(&self, content: &str) -> io::Result<bool> {
        validate_hex(content, 64)?;
        self.verify()?;
        let shard = match open_directory_at(&self.graph.objects, &name(&content[..2])?) {
            Ok(shard) => shard,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.verify()?;
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        same_image(&shard, &self.graph.owner, true)?;
        let result = match slot(&shard, &name(content)?) {
            Ok(named) => {
                if named.st_mode & libc::S_IFMT != libc::S_IFREG {
                    return Err(refuse("inside CAS occupied original leaf is not regular"));
                }
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        same_slot(&self.graph.objects, &name(&content[..2])?, &shard)?;
        self.verify()?;
        Ok(result)
    }

    /// Full bounded descriptor-relative payload names/lengths. These are data only.
    pub fn capture_objects(&self)->io::Result<Vec<(String,u64,(u64,u64))>>{
        self.verify_closed_constraints()?;
        let expected=self.inventory()?;
        let mut objects=Vec::new();let mut bytes=0u64;
        for shard in directory_names(&self.graph.objects,self.limits.max_entries)?{
            validate_hex(&shard,2)?;
            let original=open_directory_at(&self.graph.objects,&name(&shard)?)?;
            let original=retirement_auxiliary_file(original);
            same_image(&original,&self.graph.owner,true)?;
            for component in directory_names(&original,self.limits.max_entries)?{
                validate_hex(&component,64)?;
                if !component.starts_with(&shard){return Err(refuse("captured original CAS shard differs"));}
                let length=inventory_file_length(&original,&name(&component)?,&self.graph)?;
                if !(1..=CHUNK_BYTES).contains(&length) || objects.len()>=self.limits.max_entries{
                    return Err(refuse("captured original CAS object bound"));
                }
                bytes=bytes.checked_add(length).filter(|n|*n<=self.limits.max_payload_bytes)
                    .ok_or_else(||refuse("captured original CAS aggregate bound"))?;
                let observed=slot(&original,&name(&component)?)?;
            objects.push((component,length,(observed.st_dev as u64,observed.st_ino as u64)));
            }
            same_slot(&self.graph.objects,&name(&shard)?,&original)?;
        }
        objects.sort();
        if objects.len()!=expected.object_entries || bytes!=expected.payload_bytes || self.inventory()?!=expected{
            return Err(refuse("complete captured original CAS inventory changed"));
        }
        self.verify_closed_constraints()?;Ok(objects)
    }

    pub fn capture_permissions(&self)->io::Result<Vec<(String,(u32,u32,u32,Vec<(Vec<u8>,Vec<u8>)>))>> {
        self.verify()?;
        let mut output=Vec::new();
        for (class,file) in [("mounted_root",&self.graph.root),("cas",&self.graph.cas),("objects",&self.graph.objects),("temporary",&self.graph.temporary),("realm",&self.graph.realm)] {
            output.push((class.into(),crate::LinuxMetadataBudget::capture_file_permissions(file)?));
        }
        for shard in directory_names(&self.graph.objects,self.limits.max_entries)? {
            validate_hex(&shard,2)?;
            let original=open_directory_at(&self.graph.objects,&name(&shard)?)?;
            let original=retirement_auxiliary_file(original);
            same_image(&original,&self.graph.owner,true)?;
            output.push((format!("objects/{shard}"),crate::LinuxMetadataBudget::capture_file_permissions(&original)?));
            let attribute_bytes=output.iter().try_fold(0usize,|sum,(_,(_,_,_,attributes))|{
                attributes.iter().try_fold(sum,|sum,(name,value)|sum.checked_add(name.len())?.checked_add(value.len()))
            }).ok_or_else(||refuse("captured CAS permission byte arithmetic overflow"))?;
            if attribute_bytes>16*1024*1024{return Err(refuse("captured CAS aggregate permission byte bound"));}
            same_slot(&self.graph.objects,&name(&shard)?,&original)?;
        }
        self.verify()?;Ok(output)
    }
    pub fn original(&self, content: &str, length: u64) -> io::Result<LinuxStorageCasFileGuard> {
        validate_hex(content, 64)?;
        if length == 0 || length > CHUNK_BYTES || length > self.limits.max_payload_bytes {
            return Err(refuse("inside CAS checked original payload length refused"));
        }
        self.verify()?;
        let parent = open_directory_at(&self.graph.objects, &name(&content[..2])?)?;
        same_image(&parent, &self.graph.owner, true)?;
        let file = open_file_at(&parent, &name(content)?, true, false)?;
        same_image(&file, &self.graph.owner, false)?;
        if private(&file, false)?.len() != length {
            return Err(refuse("inside CAS original checked length differs"));
        }
        same_slot(&parent, &name(content)?, &file)?;
        let lease = match self.graph.invocation_budget {
            Some(parent) => OriginalWriteLease::acquire_until(&file, parent)?,
            None => OriginalWriteLease::acquire(&file)?,
        };
        let result = LinuxStorageCasFileGuard {
            graph: Some(self.graph.duplicate()?),
            parent: Some(parent),
            file: Some(file),
            lease: Some(lease),
            component: name(content)?,
            shard: content[..2].to_owned(),
            length,
            before: None,
        };
        let mut result = result;
        result.before = Some(result.file.as_ref().expect("live original").metadata()?);
        result.verify()?;
        Ok(result)
    }

    /// No second shared acquisition or second payload lease is hidden here.
    /// The caller keeps the actual exclusive guard until the original payload
    /// lease and FD have closed.
    pub fn inspect_retirement_original(
        &self,
        exclusive: &LinuxStorageCasExclusiveCoordination<'_>,
        content: &str,
        length: u64,
    ) -> io::Result<LinuxStorageCasRetirementInspection> {
        exclusive.verify()?;
        self.verify()?;
        if !Arc::ptr_eq(&self.graph.owner, &exclusive.guard.owner) {
            return Err(refuse(
                "retirement inspection requires the same actual namespace owner",
            ));
        }
        let inspection = LinuxStorageCasRetirementInspection {
            original: self.original(content, length)?,
            possession: Arc::clone(&exclusive.guard.possession),
            layout: self.observation()?,
        };
        inspection.verify(exclusive)?;
        Ok(inspection)
    }


    pub fn inspect_retirement_original_retaining(
        &self, exclusive: &LinuxStorageCasExclusiveCoordination<'_>, content: &str, length: u64,
    ) -> Result<LinuxStorageCasRetirementInspection, LinuxStorageRetirementCustodyFailure> {
        let mut held = RetirementOriginals::default();
        let observed = (|| -> io::Result<_> {
            validate_hex(content, 64)?;
            if length == 0 || length > CHUNK_BYTES || length > self.limits.max_payload_bytes {
                return Err(refuse("inside CAS checked original payload length refused"));
            }
            exclusive.verify()?; self.verify()?;
            if !Arc::ptr_eq(&self.graph.owner, &exclusive.guard.owner) {
                return Err(refuse("retirement inspection requires the same actual namespace owner"));
            }
            let layout = self.observation()?;
            crate::linux_write_lease::check_optional_storage_budget(self.graph.invocation_budget)?;
            held.files.push(open_directory_at(&self.graph.objects, &name(&content[..2])?)?);
            same_image(&held.files[0], &self.graph.owner, true)?;
            crate::linux_write_lease::check_optional_storage_budget(self.graph.invocation_budget)?;
            held.files.push(open_file_at(&held.files[0], &name(content)?, true, false)?);
            same_image(&held.files[1], &self.graph.owner, false)?;
            if private(&held.files[1], false)?.len() != length {
                return Err(refuse("inside CAS original checked length differs"));
            }
            same_slot(&held.files[0], &name(content)?, &held.files[1])?;
            let parent=self.graph.invocation_budget.ok_or_else(||refuse("owning retirement requires the original parent deadline"))?;
            held.lease=Some(match OriginalWriteLease::acquire_retaining(&held.files[1],parent){
                Ok(lease)=>lease,Err(failure)=>{let(error,failure)=failure.into_error_pair();held.lease_acquire=Some(failure);return Err(error);}
            });
            Ok(layout)
        })();
        let layout = match observed { Ok(v) => v, Err(e) => return Err(LinuxStorageRetirementCustodyFailure::new(e, held)) };
        held.graph = Some(match self.graph.duplicate_retaining() {
            Ok(graph) => graph,
            Err(failure) => { let (error, failure) = failure.into_error_pair(); held.nested.push(failure); return Err(LinuxStorageRetirementCustodyFailure::new(error, held)); }
        });
        let original = LinuxStorageCasFileGuard {
            graph: held.graph.take(), file: held.files.pop(), parent: held.files.pop(),
            lease: held.lease.take(), component: name(content).expect("validated hex component"),
            shard: content[..2].to_owned(), length, before: None,
        };
        let mut inspection = LinuxStorageCasRetirementInspection {
            original, possession: Arc::clone(&exclusive.guard.possession), layout,
        };
        let verified = (|| { inspection.original.before = Some(inspection.original.file.as_ref().expect("actual payload").metadata()?); inspection.verify(exclusive) })();
        match verified { Ok(()) => Ok(inspection), Err(error) => Err(inspection.preserve_retirement_refusal(error)) }
    }
    pub fn stage_new(&self, content: &str, bytes: &[u8]) -> io::Result<LinuxStorageCasStaged> {
        self.stage_new_with_before_create(content, bytes, || Ok(()))
    }

    /// The acquired caller may checkpoint its existing durable receive state
    /// after every original budget gate and before any shard/prefix CREATE.
    /// A callback supplies no layout, lease, payload or deletion authority.
    pub fn stage_new_with_before_create(
        &self,
        content: &str,
        bytes: &[u8],
        before_create: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<LinuxStorageCasStaged> {
        validate_hex(content, 64)?;
        if bytes.is_empty() || bytes.len() as u64 > CHUNK_BYTES {
            return Err(refuse("inside CAS receive chunk length refused"));
        }
        self.verify()?;
        let inventory = self.inventory()?;
        if inventory.temporary_entries != 0 {
            return Err(refuse(
                "inside CAS unresolved receive prefix refuses another CREATE",
            ));
        }
        if inventory
            .payload_bytes
            .checked_add(bytes.len() as u64)
            .is_none_or(|value| value > self.limits.max_payload_bytes)
            || inventory.object_entries + inventory.shard_entries + 2 > self.limits.max_entries
        {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "inside CAS whole byte/entry budget refused before receive CREATE",
            ));
        }
        before_create().map_err(|error| {
            io::Error::other(format!(
                "{error}; original durable receive arm refused before any CREATE; target={content}"
            ))
        })?;
        self.stage_admitted(content, bytes).map_err(|error| {
            // Only the admission above may retain StorageFull. Once shard/tmp
            // CREATE can have run, every failure preserves the prefix and must
            // keep the outer owner from reporting a successful clean closure.
            io::Error::other(format!(
                "{error}; original inside receive CREATE prefix preserved; target={content}"
            ))
        })
    }

    fn stage_admitted(&self, content: &str, bytes: &[u8]) -> io::Result<LinuxStorageCasStaged> {
        let shard_name = name(&content[..2])?;
        let shard = match open_directory_at(&self.graph.objects, &shard_name) {
            Ok(original) => original,
            Err(error) if error.kind() == io::ErrorKind::NotFound => create_directory_with_budget(
                &self.graph.objects,
                &content[..2],
                self.graph.invocation_budget,
            )?,
            Err(error) => return Err(error),
        };
        same_image(&shard, &self.graph.owner, true)?;
        same_slot(&self.graph.objects, &shard_name, &shard)?;
        absent(&shard, &name(content)?)?;
        let mut random = [0u8; 16];
        getrandom::fill(&mut random)
            .map_err(|_| io::Error::other("inside CAS receive-prefix randomness unavailable"))?;
        let temporary = random
            .iter()
            .map(|value| format!("{value:02x}"))
            .collect::<String>();
        let component = name(&temporary)?;
        let file = open_file_at_with_budget(
            &self.graph.temporary,
            &component,
            true,
            true,
            self.graph.invocation_budget,
        )?;
        private(&file, false)?;
        same_image(&file, &self.graph.owner, false)?;
        same_slot(&self.graph.temporary, &component, &file)?;
        let lease = match self.graph.invocation_budget {
            Some(parent) => OriginalWriteLease::acquire_until(&file, parent)?,
            None => OriginalWriteLease::acquire(&file)?,
        };
        let written = (|| {
            crate::linux_write_lease::write_storage_original(
                &file,
                bytes,
                0,
                self.graph.invocation_budget,
            )?;
            crate::linux_write_lease::check_optional_storage_budget(self.graph.invocation_budget)?;
            file.sync_all()?;
            crate::linux_write_lease::check_optional_storage_budget(self.graph.invocation_budget)?;
            self.graph.temporary.sync_all()?;
            lease.verify()?;
            same_slot(&self.graph.temporary, &component, &file)?;
            Ok::<(), io::Error>(())
        })();
        if let Err(error) = written {
            return Err(io::Error::other(format!(
                "{error}; original inside receive prefix preserved: {temporary}; target={content}"
            )));
        }
        let result = LinuxStorageCasStaged {
            graph: self.graph.duplicate()?,
            parent: shard,
            file,
            lease,
            temporary: component,
            target: name(content)?,
            shard: content[..2].to_owned(),
            before: None,
            length: bytes.len() as u64,
        };
        let mut result = result;
        result.before = Some(result.file.metadata()?);
        result.verify()?;
        Ok(result)
    }

    /// Rejection only, before closing any original FD. Observations cannot
    /// satisfy the actual shared lease ownership or unresolved-prefix checks.
    pub fn verify_closed_constraints(&self) -> io::Result<()> {
        self.verify_close_inventory(None)
    }

    pub fn verify_closed_constraints_with_retirement_prefixes(
        &self,
        inventory: &LinuxStorageRetirementInventoryContext,
    ) -> io::Result<()> {
        self.verify_close_inventory(Some(inventory))
    }

    fn verify_close_inventory(
        &self,
        inventory: Option<&LinuxStorageRetirementInventoryContext>,
    ) -> io::Result<()> {
        self.verify()?;
        if Arc::strong_count(&self.graph.realm_lease) != 1 {
            return Err(refuse(
                "inside CAS original directory/file guards are still active",
            ));
        }
        if let Some(inventory) = inventory {
            retirement_inventory::require_only_durable_temporaries(
                &self.graph,
                inventory,
                self.limits,
            )?;
        } else if self.inventory()?.temporary_entries != 0 {
            return Err(refuse(
                "inside CAS unresolved receive prefix prevents clean closure",
            ));
        }
        self.verify()
    }

    /// Actual original directory FD closes precede the metadata checkpoint and
    /// the namespace owner's normal unmount. No persistent slot is removed.
    pub fn close_retaining(
        self,
    ) -> Result<LinuxStorageCasObservation, LinuxStorageCasCloseFailure> {
        self.close_retaining_with_budget(None, crate::LinuxStorageCloseBudget::compatibility())
    }
    pub fn close_with_retirement_prefixes_retaining(
        self,
        inventory: &LinuxStorageRetirementInventoryContext,
    ) -> Result<LinuxStorageCasObservation, LinuxStorageCasCloseFailure> {
        self.close_retaining_with_budget(
            Some(inventory.clone()),
            crate::LinuxStorageCloseBudget::compatibility(),
        )
    }
    pub fn close_retaining_with_budget(
        mut self,
        inventory: Option<LinuxStorageRetirementInventoryContext>,
        budget: crate::LinuxStorageCloseBudget,
    ) -> Result<LinuxStorageCasObservation, LinuxStorageCasCloseFailure> {
        let budget = self.graph.tighten_budget(budget);
        let mut terminal = LinuxStorageCasCloseFailure {
            budget,
            service_close: None,
            first: None,
            later: Vec::new(),
            original: Some(self),
            inventory,
            owner: None,
            observation: None,
            realm: None,
            lease: None,
            lease_failure: None,
            files: Vec::new(),
            native_failures: Vec::new(),
            actual_closed_descriptors: 0,
        };
        terminal.advance();
        if terminal.first.is_none() {
            Ok(terminal
                .observation
                .take()
                .expect("actual CAS close observation"))
        } else {
            Err(terminal)
        }
    }
    pub fn close(self) -> io::Result<LinuxStorageCasObservation> {
        self.close_retaining()
            .map_err(LinuxStorageCasCloseFailure::retain_and_report)
    }
    pub fn close_until(self, budget: crate::LinuxStorageCloseBudget) -> io::Result<LinuxStorageCasObservation> {
        self.close_retaining_with_budget(None, budget).map_err(LinuxStorageCasCloseFailure::retain_and_report)
    }
    pub fn close_with_retirement_prefixes_until(
        self,
        inventory: &LinuxStorageRetirementInventoryContext,
        budget: crate::LinuxStorageCloseBudget,
    ) -> io::Result<LinuxStorageCasObservation> {
        self.close_retaining_with_budget(Some(inventory.clone()), budget).map_err(LinuxStorageCasCloseFailure::retain_and_report)
    }
    pub fn close_with_retirement_prefixes(
        self,
        inventory: &LinuxStorageRetirementInventoryContext,
    ) -> io::Result<LinuxStorageCasObservation> {
        self.close_with_retirement_prefixes_retaining(inventory)
            .map_err(LinuxStorageCasCloseFailure::retain_and_report)
    }
}

/// Same base graph and lease, then an accumulated actual native close prefix.
pub struct LinuxStorageCasCloseFailure {
    budget: crate::LinuxStorageCloseBudget,
    service_close: Option<crate::linux_storage_service_envelope::ServiceNativeClosePurpose>,
    first: Option<io::Error>,
    later: Vec<io::Error>,
    original: Option<LinuxStorageCas>,
    inventory: Option<LinuxStorageRetirementInventoryContext>,
    owner: Option<Arc<LinuxNamespaceCapability>>,
    observation: Option<LinuxStorageCasObservation>,
    realm: Option<File>,
    lease: Option<OriginalWriteLease>,
    lease_failure: Option<crate::linux_write_lease::OriginalWriteLeaseCloseFailure>,
    files: Vec<File>,
    native_failures: Vec<crate::UnixOriginalResourceCloseFailure>,
    actual_closed_descriptors: usize,
}
impl std::fmt::Debug for LinuxStorageCasCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxStorageCasCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("native_failures", &self.native_failures)
            .field("retained", &self.has_retained_originals())
            .finish()
    }
}
impl LinuxStorageCasCloseFailure {
    fn note(&mut self, error: io::Error) {
        if self.first.is_none() {
            self.first = Some(error);
        } else {
            self.later.push(error);
        }
    }
    fn close_file(&mut self, file: File) {
        let mut attempt = crate::UnixOriginalCloseAttempt::new();
        attempt.close_file(file);
        match attempt.finish() {
            Ok(closed) => self.actual_closed_descriptors += closed.actual_closed_descriptors(),
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                self.actual_closed_descriptors += failure.actual_closed_descriptors;
                self.note(error);
                self.native_failures.push(failure);
            }
        }
    }
    fn deadline(&mut self) -> bool {
        if let Some(purpose) = &self.service_close {
            if let Err(error) = purpose.remaining() { self.note(error); return false; }
        }
        if self.budget.remaining().is_zero() {
            self.note(io::Error::new(io::ErrorKind::TimedOut,
                "original CAS close parent deadline exhausted; same graph retained"));
            false
        } else { true }
    }
    fn advance(&mut self) {
        let probe = self.original.as_ref().and_then(|original| original.graph.owner.service_probe())
            .or_else(|| self.owner.as_ref().and_then(|owner| owner.service_probe()));
        let stamp = match begin_cas_native_close(&mut self.service_close, probe) {
            Ok(stamp) => stamp, Err(error) => { self.note(error); return; }
        };
        self.advance_original();
        // Even a native failure/early prefix return completes the admitted
        // unit. Late actual closes stay counted while their error is retained.
        if let Err(error) = stamp.map_or(Ok(()), |stamp| stamp.finish()) { self.note(error); }
    }
    fn advance_original(&mut self) {
        if !self.deadline() { return; }
        if let Some(mut original) = self.original.take() {
            original.graph.tighten_budget(self.budget);
            let verify = if let Some(inventory) = &self.inventory {
                original.verify_closed_constraints_with_retirement_prefixes(inventory)
            } else {
                original.verify_closed_constraints()
            };
            if let Err(error) = verify {
                self.note(error);
            }
            if Arc::strong_count(&original.graph.realm_lease) != 1 {
                self.note(refuse("actual CAS graph guard loans remain"));
                self.original = Some(original);
                return;
            }
            if !self.deadline() { self.original = Some(original); return; }
            let observation = match original.observation() {
                Ok(observation) => Some(observation),
                Err(error) => {
                    self.note(error);
                    None
                }
            };
            for index in 0..5 {
                if !self.deadline() { self.original = Some(original); return; }
                let file=match index {
                    0=>&original.graph.realm,1=>&original.graph.temporary,2=>&original.graph.objects,
                    3=>&original.graph.cas,_=>&original.graph.root,
                };
                if let Err(error) = file.sync_all() {
                    self.note(error);
                }
            }
            if !self.deadline() { self.original = Some(original); return; }
            let Graph {
                owner,
                root,
                cas,
                objects,
                temporary,
                realm,
                realm_lease,
                lost_found,
                ..
            } = original.graph;
            // No clone/reopen can replace this sole exact original lease.
            self.lease = Some(match Arc::try_unwrap(realm_lease) {
                Ok(lease) => lease,
                Err(_) => unreachable!("exclusive terminal graph retains sole lease"),
            });
            self.owner = Some(owner);
            self.realm = Some(realm);
            self.observation = observation;
            self.files = [
                Some(temporary),
                Some(objects),
                Some(cas),
                lost_found,
                Some(root),
            ]
            .into_iter()
            .flatten()
            .collect();
        }
        if !self.deadline() { return; }
        if let Some(failure) = self.lease_failure.take() {
            let (error, failure) = failure
                .close_remaining_with_budget(self.budget)
                .into_error_pair();
            let closed = failure.actual_closed();
            self.note(error);
            if !closed {
                self.lease_failure = Some(failure);
                return;
            }
            self.actual_closed_descriptors += failure.actual_closed_descriptors();
        } else if let Some(lease) = self.lease.take() {
            match lease.close_retaining_with_budget(self.budget) {
                Ok(closed) => self.actual_closed_descriptors += closed,
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    let closed = failure.actual_closed();
                    self.note(error);
                    if !closed {
                        self.lease_failure = Some(failure);
                        return;
                    }
                    self.actual_closed_descriptors += failure.actual_closed_descriptors();
                }
            }
        }
        if !self.deadline() { return; }
        if let Some(realm) = self.realm.take() {
            self.close_file(realm);
        }
        if !self.native_failures.is_empty() {
            return;
        }
        while !self.files.is_empty() {
            if !self.deadline() { return; }
            let file = self.files.remove(0);
            self.close_file(file);
            if !self.native_failures.is_empty() {
                break;
            }
        }
        // No successful prefix is issued after an uncertain numeric close.
        if !self.native_failures.is_empty() {
            return;
        }
        if !self.deadline() { return; }
        self.owner = None;
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some()
            || self.owner.is_some()
            || self.realm.is_some()
            || self.lease.is_some()
            || !self.files.is_empty()
            || !self.native_failures.is_empty()
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
            + self
                .lease_failure
                .as_ref()
                .map_or(0, |failure| failure.actual_closed_descriptors())
    }
    pub fn close_remaining_with_budget(mut self, parent: crate::LinuxStorageCloseBudget) -> Self {
        self.budget = self.budget.tighten(parent);
        self.advance();
        self
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = self.first.take().expect("CAS graph close first error");
        let later = std::mem::take(&mut self.later);
        let error = io::Error::new(
            first.kind(),
            crate::protected_artifact_unix::UnixIoErrorChain {
                first,
                later,
                actual_closed_descriptors: self.actual_closed_descriptors(),
                uncertain_close_attempts: self
                    .native_failures
                    .iter()
                    .map(|failure| failure.uncertain_close_attempts)
                    .sum(),
                retained_parent_scopes: usize::from(self.has_retained_originals()),
            },
        );
        let (error, retained) = crate::protected_artifact_unix::share_io_error(error);
        self.first = Some(retained);
        (error, self)
    }
    pub fn retain_and_report(self) -> io::Error {
        let (error, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        error
    }
}
impl Drop for LinuxStorageCasCloseFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((
                self.original.take(),
                self.owner.take(),
                self.realm.take(),
                self.lease.take(),
                self.lease_failure.take(),
                std::mem::take(&mut self.files),
            )));
        }
    }
}

fn inventory_file_length(parent: &File, component: &CString, graph: &Graph) -> io::Result<u64> {
    let observed = slot(parent, component)?;
    // SAFETY: pointer-free current effective UID query.
    let uid = unsafe { libc::geteuid() };
    if observed.st_mode & libc::S_IFMT != libc::S_IFREG
        || observed.st_mode & 0o7777 != 0o600
        || observed.st_uid != uid
        || observed.st_nlink != 1
        || observed.st_ino == 0
        || observed.st_dev != key(&graph.root)?.device
    {
        return Err(refuse(
            "inside CAS original descriptor-relative inventory slot differs",
        ));
    }
    // Actual namespace topology verification before/after the whole inventory
    // rejects foreign/bind mounts. This stat is an observation, never payload
    // possession; payload reads separately acquire exact File FD/lease/hash.
    u64::try_from(observed.st_size)
        .map_err(|_| refuse("inside CAS original inventory has a negative file length"))
}

fn inventory_limit(
    value: LinuxStorageCasInventory,
    limits: LinuxStorageCasLimits,
) -> io::Result<()> {
    if value.object_entries + value.shard_entries + value.temporary_entries > limits.max_entries
        || value
            .payload_bytes
            .checked_add(value.temporary_bytes)
            .is_none_or(|bytes| bytes > limits.max_payload_bytes)
        || value.temporary_bytes > limits.max_payload_bytes.min(CHUNK_BYTES)
    {
        return Err(refuse(
            "inside CAS original bounded inventory exceeds realm limits",
        ));
    }
    Ok(())
}

fn validate_hex(value: &str, length: usize) -> io::Result<()> {
    if value.len() != length
        || !value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(refuse(
            "one canonical lowercase inside CAS component required",
        ));
    }
    Ok(())
}

fn validate_binding(value: &[u8; REALM_BYTES]) -> io::Result<()> {
    let text = std::str::from_utf8(value)
        .map_err(|_| refuse("inside CAS fixed durable realm binding encoding"))?;
    validate_hex(text, REALM_BYTES)
}

fn open_file_at(parent: &File, component: &CString, write: bool, create: bool) -> io::Result<File> {
    open_file_at_with_budget(parent, component, write, create, None)
}

fn open_file_at_with_budget(
    parent: &File,
    component: &CString,
    write: bool,
    create: bool,
    budget: Option<crate::LinuxStorageCloseBudget>,
) -> io::Result<File> {
    let flags = (if write { libc::O_RDWR } else { libc::O_RDONLY })
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | if create {
            libc::O_CREAT | libc::O_EXCL
        } else {
            0
        };
    crate::linux_write_lease::check_optional_storage_budget(budget)?;
    // SAFETY: original live parent and terminated single component. The optional
    // variadic owner-only mode is supplied only for an exclusive fresh CREATE.
    let descriptor = unsafe {
        if create {
            libc::openat(parent.as_raw_fd(), component.as_ptr(), flags, 0o600)
        } else {
            libc::openat(parent.as_raw_fd(), component.as_ptr(), flags)
        }
    };
    owned_descriptor(descriptor)
}

pub struct LinuxStorageCasDirectoryGuard {
    graph: Option<Graph>,
    // A directory prefix returned by an actual file terminal keeps that same
    // original cleanup phase/generation; it may not borrow a later clock.
    service_close: Option<crate::linux_storage_service_envelope::ServiceNativeClosePurpose>,
}

impl LinuxStorageCasDirectoryGuard {
    pub fn retained_descriptor_count(&self) -> usize {
        self.graph
            .as_ref()
            .map_or(0, |graph| 5 + usize::from(graph.lost_found.is_some()))
    }
    pub fn verify(&self) -> io::Result<()> {
        let stamp = self.service_close.as_ref()
            .map(crate::linux_storage_service_envelope::ServiceNativeClosePurpose::begin).transpose()?;
        let result = self.graph
            .as_ref()
            .ok_or_else(|| refuse("original directory guard ended"))
            .and_then(Graph::verify);
        finish_cas_audit(result, stamp)
    }

    pub fn close_retaining(self) -> Result<(), LinuxStorageCasDirectoryCloseFailure> {
        self.close_retaining_with_budget(crate::LinuxStorageCloseBudget::compatibility())
    }
    pub fn close_retaining_with_budget(mut self, budget: crate::LinuxStorageCloseBudget) -> Result<(), LinuxStorageCasDirectoryCloseFailure> {
        let budget = self.graph.as_mut().map_or(budget, |graph| graph.tighten_budget(budget));
        let mut failure = LinuxStorageCasDirectoryCloseFailure {
            first: None,
            budget,
            service_close: self.service_close.take(),
            later: Vec::new(),
            graph: self.graph.take(),
            owner: None,
            realm_loan: None,
            files: Vec::new(),
            native_failures: Vec::new(),
            actual_closed_descriptors: 0,
        };
        failure.advance();
        if failure.first.is_none() {
            Ok(())
        } else {
            Err(failure)
        }
    }
    pub fn close(self) -> io::Result<()> {
        self.close_retaining()
            .map_err(LinuxStorageCasDirectoryCloseFailure::retain_and_report)
    }
}

impl Drop for LinuxStorageCasDirectoryGuard {
    fn drop(&mut self) {
        if let Some(graph) = self.graph.take() {
            if let Err(failure) =
                (LinuxStorageCasDirectoryGuard { graph: Some(graph),
                    service_close: self.service_close.take() }).close_retaining()
            {
                let _ = Box::leak(Box::new(failure));
            }
        }
    }
}

pub struct LinuxStorageCasFileGuard {
    // Default error/Drop cleanup also keeps the namespace loan until the
    // payload lease, original file and original parent FDs have been released.
    lease: Option<OriginalWriteLease>,
    file: Option<File>,
    parent: Option<File>,
    graph: Option<Graph>,
    component: CString,
    shard: String,
    length: u64,
    before: Option<Metadata>,
}

fn stable(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.uid() == after.uid()
        && before.mode() == after.mode()
        && before.nlink() == after.nlink()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

impl LinuxStorageCasFileGuard {
    pub fn verify(&self) -> io::Result<()> {
        let graph = self
            .graph
            .as_ref()
            .ok_or_else(|| refuse("original inside CAS file is closed"))?;
        let parent = self
            .parent
            .as_ref()
            .ok_or_else(|| refuse("original inside CAS parent is closed"))?;
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| refuse("original inside CAS file FD is closed"))?;
        graph.verify()?;
        self.lease
            .as_ref()
            .ok_or_else(|| refuse("original inside CAS lease is closed"))?
            .verify()?;
        same_image(parent, &graph.owner, true)?;
        same_image(file, &graph.owner, false)?;
        same_slot(&graph.objects, &name(&self.shard)?, parent)?;
        same_slot(parent, &self.component, file)?;
        let current = private(file, false)?;
        if current.len() != self.length
            || self
                .before
                .as_ref()
                .is_none_or(|before| !stable(before, &current))
        {
            return Err(refuse(
                "inside CAS original payload identity/length/timestamp changed",
            ));
        }
        self.lease.as_ref().expect("live original lease").verify()?;
        graph.verify()
    }

    pub fn capture_permissions(&self)->io::Result<(u32,u32,u32,Vec<(Vec<u8>,Vec<u8>)>)>{
        self.verify()?;
        crate::LinuxMetadataBudget::capture_file_permissions(self.file.as_ref().ok_or_else(||refuse("captured original CAS file absent"))?)
    }
    pub fn restore_permissions(
        &mut self,
        expected: &(u32, u32, u32, Vec<(Vec<u8>, Vec<u8>)>),
    ) -> io::Result<()> {
        self.verify()?;
        let (uid, gid, mode, attributes) = expected;
        let file = self.file.as_ref().ok_or_else(|| refuse("original CAS payload FD absent"))?;
        let before_key = key(file)?;
        let current = crate::LinuxMetadataBudget::capture_file_permissions(file)?;
        let root = self.graph.as_ref().ok_or_else(|| refuse("original CAS graph absent"))?
            .root.metadata()?;
        // The verified Storage archive only admits root-owned private payloads.
        // A target that cannot reproduce that ownership fails before changing it.
        // SAFETY: geteuid takes no arguments and returns the effective user ID.
        let effective_uid = unsafe { libc::geteuid() };
        if *uid != 0 || *uid != effective_uid || *uid != root.uid() || mode & !0o7777 != 0 || mode & 0o7077 != 0 {
            return Err(refuse("archived CAS payload owner/mode unsupported"));
        }
        let mut names = std::collections::BTreeSet::<Vec<u8>>::new();
        let mut total = 0usize;
        for (name, value) in attributes {
            total = total.checked_add(name.len()).and_then(|n| n.checked_add(value.len()))
                .filter(|n| *n <= 65_536).ok_or_else(|| refuse("archived CAS xattrs exceed bound"))?;
            if name.is_empty() || name.len() > 255 || name.contains(&0) || !names.insert(name.clone()) {
                return Err(refuse("archived CAS xattr names invalid"));
            }
        }
        if current.0 != *uid || current.1 != *gid {
            // SAFETY: The borrowed file stays open and both IDs are passed by value.
            if unsafe { libc::fchown(file.as_raw_fd(), *uid, *gid) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if current.2 & 0o7777 != *mode {
            // SAFETY: The borrowed file stays open and mode contains only checked permission bits.
            if unsafe { libc::fchmod(file.as_raw_fd(), *mode) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for (name, _) in &current.3 {
            if !names.contains(name) {
                let name = CString::new(name.as_slice()).map_err(|_| refuse("current CAS xattr name invalid"))?;
                // SAFETY: The file and NUL-terminated name live through the call.
                if unsafe { libc::fremovexattr(file.as_raw_fd(), name.as_ptr()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        for (name, value) in attributes {
            let name = CString::new(name.as_slice()).map_err(|_| refuse("archived CAS xattr name invalid"))?;
            // SAFETY: The file, CString and the entire counted byte slice outlive the call.
            if unsafe { libc::fsetxattr(file.as_raw_fd(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if key(file)? != before_key {
            return Err(refuse("CAS payload identity changed while restoring metadata"));
        }
        let actual = crate::LinuxMetadataBudget::capture_file_permissions(file)?;
        if &actual != expected {
            return Err(refuse("restored CAS payload metadata readback differs"));
        }
        self.before = Some(file.metadata()?);
        self.verify()
    }
    pub fn read_bytes(&self) -> io::Result<Vec<u8>> {
        self.verify()?;
        let file = self.file.as_ref().expect("verified original FD");
        let mut bytes = vec![0u8; self.length as usize];
        file.read_exact_at(&mut bytes, 0)?;
        let mut excess = [0u8; 1];
        if file.read_at(&mut excess, self.length)? != 0 {
            return Err(refuse(
                "inside CAS original payload grew during bounded read",
            ));
        }
        self.verify()?;
        Ok(bytes)
    }

    pub fn observation(&self) -> io::Result<LinuxStorageCasFileObservation> {
        self.verify()?;
        let file = self.file.as_ref().expect("verified original FD");
        let metadata = file.metadata()?;
        Ok(LinuxStorageCasFileObservation {
            identity: key(file)?,
            parent: key(self.parent.as_ref().expect("verified original parent"))?,
            length: self.length,
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            single_link: metadata.nlink() == 1,
            mandatory_original_write_lease: true,
        })
    }

    /// Close the actual payload lease/file/parent first. The caller closes its
    /// original Journal guard before closing the returned inside directory loan.
    pub fn close_file_retaining(
        mut self,
        budget: crate::LinuxStorageCloseBudget,
    ) -> Result<LinuxStorageCasDirectoryGuard, LinuxStorageCasFileCloseFailure> {
        let budget = self.graph.as_mut().map_or(budget, |graph| graph.tighten_budget(budget));
        let mut failure = LinuxStorageCasFileCloseFailure {
            first: None,
            later: Vec::new(),
            budget,
            service_close: None,
            original: Some(self),
            lease_failure: None,
            native_failures: Vec::new(),
            directory: None,
            actual_closed_descriptors: 0,
            verified: false,
        };
        failure.advance();
        if failure.first.is_none() {
            Ok(failure
                .directory
                .take()
                .expect("actual payload child terminals"))
        } else {
            Err(failure)
        }
    }
    pub fn close_file(self) -> io::Result<LinuxStorageCasDirectoryGuard> {
        self.close_file_retaining(crate::LinuxStorageCloseBudget::compatibility())
            .map_err(LinuxStorageCasFileCloseFailure::retain_and_report)
    }
    pub fn close(self) -> io::Result<()> {
        self.close_file()?.close()
    }
}

impl Drop for LinuxStorageCasFileGuard {
    fn drop(&mut self) {
        if self.lease.is_none()
            && self.file.is_none()
            && self.parent.is_none()
            && self.graph.is_none()
        {
            return;
        }
        let original = Self {
            lease: self.lease.take(),
            file: self.file.take(),
            parent: self.parent.take(),
            graph: self.graph.take(),
            component: std::mem::replace(
                &mut self.component,
                CString::new("").expect("empty label"),
            ),
            shard: std::mem::take(&mut self.shard),
            length: self.length,
            before: self.before.take(),
        };
        match original.close_file_retaining(crate::LinuxStorageCloseBudget::compatibility()) {
            Ok(directory) => {
                if let Err(failure) = directory.close_retaining() {
                    let _ = Box::leak(Box::new(failure));
                }
            }
            Err(failure) => {
                let _ = Box::leak(Box::new(failure));
            }
        }
    }
}

/// Exact directory loan custody until every loan descriptor actually ends.
pub struct LinuxStorageCasDirectoryCloseFailure {
    first: Option<io::Error>,
    budget: crate::LinuxStorageCloseBudget,
    service_close: Option<crate::linux_storage_service_envelope::ServiceNativeClosePurpose>,
    later: Vec<io::Error>,
    graph: Option<Graph>,
    owner: Option<Arc<LinuxNamespaceCapability>>,
    realm_loan: Option<Arc<OriginalWriteLease>>,
    files: Vec<File>,
    native_failures: Vec<crate::UnixOriginalResourceCloseFailure>,
    actual_closed_descriptors: usize,
}
impl LinuxStorageCasDirectoryCloseFailure {
    fn note(&mut self, error: io::Error) {
        if self.first.is_none() {
            self.first = Some(error)
        } else {
            self.later.push(error)
        }
    }
    fn deadline(&mut self) -> bool {
        if let Some(purpose) = &self.service_close {
            if let Err(error) = purpose.remaining() { self.note(error); return false; }
        }
        if self.budget.remaining().is_zero() {
            self.note(io::Error::new(io::ErrorKind::TimedOut,
                "original CAS directory close parent deadline exhausted; same prefix retained"));
            false
        } else { true }
    }
    fn advance(&mut self) {
        let probe = self.graph.as_ref().and_then(|graph| graph.owner.service_probe())
            .or_else(|| self.owner.as_ref().and_then(|owner| owner.service_probe()));
        let stamp = match begin_cas_native_close(&mut self.service_close, probe) {
            Ok(stamp) => stamp, Err(error) => { self.note(error); return; }
        };
        self.advance_original();
        if let Err(error) = stamp.map_or(Ok(()), |stamp| stamp.finish()) { self.note(error); }
    }
    fn advance_original(&mut self) {
        if !self.deadline() { return; }
        if !self.native_failures.is_empty() {
            return;
        }
        if let Some(mut graph) = self.graph.take() {
            graph.tighten_budget(self.budget);
            // Verification errors remain diagnostic; closing owned FDs grants no effects.
            if let Err(error) = graph.verify() {
                self.note(error)
            }
            for index in 0..5 {
                if !self.deadline() { self.graph = Some(graph); return; }
                let file=match index {
                    0=>&graph.realm,1=>&graph.temporary,2=>&graph.objects,
                    3=>&graph.cas,_=>&graph.root,
                };
                if let Err(error) = file.sync_all() {
                    self.note(error)
                }
            }
            if !self.deadline() { self.graph = Some(graph); return; }
            let Graph {
                owner,
                root,
                cas,
                objects,
                temporary,
                realm,
                realm_lease,
                lost_found,
                ..
            } = graph;
            self.owner = Some(owner);
            self.realm_loan = Some(realm_lease);
            self.files = [
                Some(realm),
                Some(temporary),
                Some(objects),
                Some(cas),
                lost_found,
                Some(root),
            ]
            .into_iter()
            .flatten()
            .collect();
        }
        while !self.files.is_empty() {
            if !self.deadline() { return; }
            let mut attempt = crate::UnixOriginalCloseAttempt::new();
            attempt.close_file(self.files.remove(0));
            match attempt.finish() {
                Ok(closed) => self.actual_closed_descriptors += closed.actual_closed_descriptors(),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    self.actual_closed_descriptors += failure.actual_closed_descriptors;
                    self.note(error);
                    self.native_failures.push(failure);
                    return;
                }
            }
        }
        // Ending this borrowed Arc is permitted only after the actual loan FDs;
        // it never proves closure of the base graph's real lease.
        if !self.deadline() { return; }
        self.realm_loan = None;
        self.owner = None;
    }
    pub fn has_retained_originals(&self) -> bool {
        self.graph.is_some()
            || self.owner.is_some()
            || !self.files.is_empty()
            || !self.native_failures.is_empty()
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
    }
    pub fn close_remaining_with_budget(mut self, parent: crate::LinuxStorageCloseBudget) -> Self {
        self.budget = self.budget.tighten(parent);
        self.advance();
        self
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = self.first.take().expect("directory close first error");
        let later = std::mem::take(&mut self.later);
        let error = io::Error::new(
            first.kind(),
            crate::protected_artifact_unix::UnixIoErrorChain {
                first,
                later,
                actual_closed_descriptors: self.actual_closed_descriptors,
                uncertain_close_attempts: self
                    .native_failures
                    .iter()
                    .map(|f| f.uncertain_close_attempts)
                    .sum(),
                retained_parent_scopes: usize::from(self.has_retained_originals()),
            },
        );
        let (error, retained) = crate::protected_artifact_unix::share_io_error(error);
        self.first = Some(retained);
        (error, self)
    }
    pub fn retain_and_report(self) -> io::Error {
        let (error, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        error
    }
}
impl std::fmt::Debug for LinuxStorageCasDirectoryCloseFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxStorageCasDirectoryCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("retained", &self.has_retained_originals())
            .finish()
    }
}
impl Drop for LinuxStorageCasDirectoryCloseFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((
                self.graph.take(),
                self.owner.take(),
                self.realm_loan.take(),
                std::mem::take(&mut self.files),
                std::mem::take(&mut self.native_failures),
            )));
        }
    }
}

pub struct LinuxStorageCasFileCloseFailure {
    first: Option<io::Error>,
    later: Vec<io::Error>,
    budget: crate::LinuxStorageCloseBudget,
    service_close: Option<crate::linux_storage_service_envelope::ServiceNativeClosePurpose>,
    original: Option<LinuxStorageCasFileGuard>,
    lease_failure: Option<crate::linux_write_lease::OriginalWriteLeaseCloseFailure>,
    native_failures: Vec<crate::UnixOriginalResourceCloseFailure>,
    directory: Option<LinuxStorageCasDirectoryGuard>,
    actual_closed_descriptors: usize,
    verified: bool,
}
impl LinuxStorageCasFileCloseFailure {
    fn note(&mut self, error: io::Error) {
        if self.first.is_none() {
            self.first = Some(error)
        } else {
            self.later.push(error)
        }
    }
    fn close_file(&mut self, file: File) -> bool {
        let mut attempt = crate::UnixOriginalCloseAttempt::new();
        attempt.close_file(file);
        match attempt.finish() {
            Ok(closed) => {
                self.actual_closed_descriptors += closed.actual_closed_descriptors();
                true
            }
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                self.actual_closed_descriptors += failure.actual_closed_descriptors;
                self.note(error);
                self.native_failures.push(failure);
                false
            }
        }
    }
    fn advance(&mut self) {
        let probe = self.original.as_ref().and_then(|original| original.graph.as_ref())
            .and_then(|graph| graph.owner.service_probe());
        let stamp = match begin_cas_native_close(&mut self.service_close, probe) {
            Ok(stamp) => stamp, Err(error) => { self.note(error); return; }
        };
        self.advance_original();
        if let Err(error) = stamp.map_or(Ok(()), |stamp| stamp.finish()) { self.note(error); }
    }
    fn advance_original(&mut self) {
        if !self.native_failures.is_empty() {
            return;
        }
        let Some(mut original) = self.original.take() else {
            return;
        };
        macro_rules! deadline {
            () => { if !self.deadline() {
                self.original = Some(original); return;
            } };
        }
        deadline!();
        if let Some(graph) = original.graph.as_mut() {
            graph.tighten_budget(self.budget);
        }
        if !self.verified {
            if let Err(error) = original.verify() {
                self.note(error)
            }
            self.verified = true;
        }
        deadline!();
        if let Some(failure) = self.lease_failure.take() {
            let (error, failure) = failure
                .close_remaining_with_budget(self.budget)
                .into_error_pair();
            let closed = failure.actual_closed();
            self.note(error);
            if !closed {
                self.lease_failure = Some(failure);
                self.original = Some(original);
                return;
            }
            self.actual_closed_descriptors += failure.actual_closed_descriptors();
        } else if let Some(lease) = original.lease.take() {
            match lease.close_retaining_with_budget(self.budget) {
                Ok(closed) => self.actual_closed_descriptors += closed,
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    let closed = failure.actual_closed();
                    self.note(error);
                    if !closed {
                        self.lease_failure = Some(failure);
                        self.original = Some(original);
                        return;
                    }
                    self.actual_closed_descriptors += failure.actual_closed_descriptors();
                }
            }
        }
        deadline!();
        if let Some(file) = original.file.take() {
            if !self.close_file(file) {
                self.original = Some(original);
                return;
            }
        }
        deadline!();
        if let Some(parent) = original.parent.take() {
            if !self.close_file(parent) {
                self.original = Some(original);
                return;
            }
        }
        deadline!();
        self.directory = original
            .graph
            .take()
            .map(|graph| LinuxStorageCasDirectoryGuard {
                graph: Some(graph), service_close: self.service_close.clone(),
            });
    }
    fn deadline(&mut self) -> bool {
        if let Some(purpose) = &self.service_close {
            if let Err(error) = purpose.remaining() { self.note(error); return false; }
        }
        if self.budget.remaining().is_zero() {
            self.note(io::Error::new(io::ErrorKind::TimedOut,
                "original CAS file close parent deadline exhausted; same prefix retained"));
            false
        } else { true }
    }
    pub fn take_actual_directory_prefix(&mut self) -> Option<LinuxStorageCasDirectoryGuard> {
        if self.original.is_none() && self.native_failures.is_empty() {
            self.directory.take()
        } else {
            None
        }
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some() || self.directory.is_some() || !self.native_failures.is_empty()
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
            + self
                .lease_failure
                .as_ref()
                .map_or(0, |failure| failure.actual_closed_descriptors())
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub fn close_remaining_with_budget(mut self, parent: crate::LinuxStorageCloseBudget) -> Self {
        self.budget = self.budget.tighten(parent);
        self.advance();
        self
    }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = self.first.take().expect("payload close first error");
        let later = std::mem::take(&mut self.later);
        let error = io::Error::new(
            first.kind(),
            crate::protected_artifact_unix::UnixIoErrorChain {
                first,
                later,
                actual_closed_descriptors: self.actual_closed_descriptors(),
                uncertain_close_attempts: self
                    .native_failures
                    .iter()
                    .map(|f| f.uncertain_close_attempts)
                    .sum(),
                retained_parent_scopes: usize::from(self.has_retained_originals()),
            },
        );
        let (error, retained) = crate::protected_artifact_unix::share_io_error(error);
        self.first = Some(retained);
        (error, self)
    }
    pub fn retain_and_report(self) -> io::Error {
        let (error, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        error
    }
}
impl std::fmt::Debug for LinuxStorageCasFileCloseFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxStorageCasFileCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("retained", &self.has_retained_originals())
            .finish()
    }
}
impl Drop for LinuxStorageCasFileCloseFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((
                self.original.take(),
                self.directory.take(),
                self.lease_failure.take(),
                std::mem::take(&mut self.native_failures),
            )));
        }
    }
}

/// Original fresh receive prefix. Drop closes FDs/leases and preserves any
/// named prefix; it never erases a failed or unfamiliar pathname.
pub struct LinuxStorageCasStaged {
    lease: OriginalWriteLease,
    file: File,
    parent: File,
    graph: Graph,
    temporary: CString,
    target: CString,
    shard: String,
    before: Option<Metadata>,
    length: u64,
}

impl LinuxStorageCasStaged {
    fn verify(&self) -> io::Result<()> {
        self.graph.verify()?;
        self.lease.verify()?;
        same_image(&self.parent, &self.graph.owner, true)?;
        same_image(&self.file, &self.graph.owner, false)?;
        same_slot(&self.graph.objects, &name(&self.shard)?, &self.parent)?;
        same_slot(&self.graph.temporary, &self.temporary, &self.file)?;
        let current = private(&self.file, false)?;
        if self
            .before
            .as_ref()
            .is_none_or(|before| !stable(before, &current))
            || current.len() != self.length
        {
            return Err(refuse("inside CAS original receive prefix changed"));
        }
        self.lease.verify()
    }

    pub fn read_bytes(&self) -> io::Result<Vec<u8>> {
        self.verify()?;
        let mut bytes = vec![0; self.length as usize];
        self.file.read_exact_at(&mut bytes, 0)?;
        self.verify()?;
        Ok(bytes)
    }

    pub fn publish(self) -> io::Result<LinuxStorageCasFileGuard> {
        self.verify()?;
        absent(&self.parent, &self.target)?;
        // SAFETY: original retained same-mount source/destination parents and
        // terminated names. RENAME_NOREPLACE never overwrites an occupant.
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.graph.temporary.as_raw_fd(),
                self.temporary.as_ptr(),
                self.parent.as_raw_fd(),
                self.target.as_ptr(),
                1u32,
            )
        } != 0
        {
            return Err(io::Error::other(format!(
                "{}; original inside receive prefix preserved: {}; target={}",
                io::Error::last_os_error(),
                self.temporary.to_string_lossy(),
                self.target.to_string_lossy(),
            )));
        }
        self.parent.sync_all()?;
        self.graph.temporary.sync_all()?;
        absent(&self.graph.temporary, &self.temporary)?;
        same_slot(&self.parent, &self.target, &self.file)?;
        self.lease.verify()?;
        let before = self.file.metadata()?;
        let result = LinuxStorageCasFileGuard {
            graph: Some(self.graph),
            parent: Some(self.parent),
            file: Some(self.file),
            lease: Some(self.lease),
            component: self.target,
            shard: self.shard,
            length: self.length,
            before: Some(before),
        };
        result.verify()?;
        Ok(result)
    }
}

/// Fixed zero-length cooperative Journal sentinel at the original outside data
/// root. It is not a sealed SQLite physical class or native writer authority.
pub struct LinuxStorageCasCoordination {
    parent: File,
    original: File,
    parent_key: UnixFileKey,
    original_key: UnixFileKey,
    owner: Arc<LinuxNamespaceCapability>,
}

/// A consuming original regular-file close, never a serialized ownership proof.
pub struct LinuxStorageOutsideFileClosed {
    identity: UnixFileKey,
}

impl LinuxStorageOutsideFileClosed {
    pub fn identity(&self) -> UnixFileKey {
        self.identity
    }
}

impl LinuxStorageCasCoordination {
    pub fn preflight_new(parent: &File) -> io::Result<()> {
        private(parent, true)?;
        absent(parent, &name(COORDINATION)?)
    }

    pub fn preflight_existing(parent: &File, expected: UnixFileKey) -> io::Result<()> {
        private(parent, true)?;
        let original = open_file_at(parent, &name(COORDINATION)?, true, false)?;
        let metadata = private(&original, false)?;
        if metadata.len() != 0
            || key(&original)? != expected
            || key(&original)?.device != key(parent)?.device
        {
            return Err(refuse(
                "original outside CAS cooperative sentinel expectation differs",
            ));
        }
        same_slot(parent, &name(COORDINATION)?, &original)
    }

    pub fn create_new(owner: Arc<LinuxNamespaceCapability>, parent: &File) -> io::Result<Self> {
        owner.verify()?;
        Self::preflight_new(parent)?;
        let original = open_file_at(parent, &name(COORDINATION)?, true, true)?;
        original.sync_all()?;
        parent.sync_all()?;
        Self::from_original(owner, parent.try_clone()?, original)
    }

    pub fn reopen_existing(
        owner: Arc<LinuxNamespaceCapability>,
        parent: &File,
        expected: UnixFileKey,
    ) -> io::Result<Self> {
        owner.verify()?;
        Self::preflight_existing(parent, expected)?;
        let original = open_file_at(parent, &name(COORDINATION)?, true, false)?;
        if key(&original)? != expected {
            return Err(refuse(
                "original outside CAS cooperative sentinel substituted",
            ));
        }
        Self::from_original(owner, parent.try_clone()?, original)
    }

    fn from_original(
        owner: Arc<LinuxNamespaceCapability>,
        parent: File,
        original: File,
    ) -> io::Result<Self> {
        let result = Self {
            owner,
            parent_key: key(&parent)?,
            original_key: key(&original)?,
            parent,
            original,
        };
        result.verify()?;
        Ok(result)
    }

    pub fn key(&self) -> io::Result<UnixFileKey> {
        self.verify()?;
        Ok(self.original_key)
    }

    pub fn verify(&self) -> io::Result<()> {
        self.owner.verify()?;
        private(&self.parent, true)?;
        let metadata = private(&self.original, false)?;
        if key(&self.parent)? != self.parent_key
            || key(&self.original)? != self.original_key
            || self.original_key.device != self.parent_key.device
            || metadata.len() != 0
        {
            return Err(refuse(
                "original outside zero-length CAS cooperative sentinel changed",
            ));
        }
        same_slot(&self.parent, &name(COORDINATION)?, &self.original)?;
        self.owner.verify()
    }

    /// Retain actual original FDs for the Journal v2 opt-in. This is not a
    /// caller identity constructor and never opens or creates a pathname.
    pub fn loan(&self) -> io::Result<LinuxStorageCasCoordinationLoan> {
        self.verify()?;
        let result = LinuxStorageCasCoordinationLoan {
            parent: self.parent.try_clone()?,
            original: self.original.try_clone()?,
            parent_key: self.parent_key,
            original_key: self.original_key,
            owner: Arc::clone(&self.owner),
        };
        result.verify()?;
        self.verify()?;
        Ok(result)
    }

    pub fn close_retaining(self) -> Result<(), LinuxStorageCasCoordinationCloseFailure> {
        self.close_retaining_with_budget(crate::LinuxStorageCloseBudget::compatibility())
    }
    pub fn close_retaining_with_budget(self, budget: crate::LinuxStorageCloseBudget) -> Result<(), LinuxStorageCasCoordinationCloseFailure> {
        LinuxStorageCasCoordinationLoan {
            parent: self.parent,
            original: self.original,
            parent_key: self.parent_key,
            original_key: self.original_key,
            owner: self.owner,
        }
        .close_retaining_with_budget(budget)
    }
    pub fn close(self) -> io::Result<()> {
        self.close_retaining()
            .map_err(LinuxStorageCasCoordinationCloseFailure::retain_and_report)
    }

    /// Explicitly close the final original outside root after the actual
    /// metadata checkpoint. Closing a descriptor grants no native permission.
    pub fn close_outside_root(original: File) -> io::Result<()> {
        let mut failure = private(&original, true).err();
        if let Err(error) = original.sync_all() {
            failure.get_or_insert(error);
        }
        // SAFETY: release only this retained cooperative root description.
        if unsafe { libc::flock(original.as_raw_fd(), libc::LOCK_UN) } != 0 {
            failure.get_or_insert_with(io::Error::last_os_error);
        }
        if let Err(error) = close_original(original) {
            failure.get_or_insert(error);
        }
        failure.map_or(Ok(()), Err)
    }

    /// Pure conservative 4-KiB ext4 data/extent/xattr arithmetic. This grants
    /// neither allocation nor authority over a pathname or a filesystem.
    pub fn outside_control_physical_liability(capacity: u64) -> io::Result<u64> {
        let data_blocks = capacity
            .checked_add(BLOCK_BYTES - 1)
            .map(|value| value / BLOCK_BYTES)
            .ok_or_else(|| refuse("outside control capacity rounding overflow"))?;
        data_blocks
            .checked_mul(6)
            .and_then(|value| value.checked_add(1))
            .and_then(|value| value.checked_mul(BLOCK_BYTES))
            .ok_or_else(|| refuse("outside control physical liability overflow"))
    }

    /// Read-only gate on the acquired original outside root. The caller must
    /// also retain the exact metadata ext4/kernel/profile preflight.
    pub fn preflight_outside_physical_capacity(
        original_root: &File,
        complete_liability: u64,
    ) -> io::Result<()> {
        private(original_root, true)?;
        let before = key(original_root)?;
        let observed = geometry(original_root)?;
        if key(original_root)? != before || complete_liability > observed.available_bytes {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "whole original outside metadata/control future liability exceeds actual free space",
            ));
        }
        Ok(())
    }

    /// Open only the fixed original 32-byte signing-secret slot through its
    /// retained owner root. No CREATE, write, pathname fallback or authority.
    pub fn retain_outside_identity(original_root: &File) -> io::Result<File> {
        private(original_root, true)?;
        let component = name("device.secret")?;
        let original = open_file_at(original_root, &component, false, false)?;
        if private(&original, false)?.len() != 32 {
            return Err(refuse("exact original 32-byte storage identity required"));
        }
        Self::verify_outside_identity(original_root, &original)?;
        Ok(original)
    }

    pub fn verify_outside_identity(original_root: &File, original: &File) -> io::Result<()> {
        private(original_root, true)?;
        if private(original, false)?.len() != 32
            || key(original)?.device != key(original_root)?.device
        {
            return Err(refuse(
                "original private storage identity FD or parent changed",
            ));
        }
        same_slot(original_root, &name("device.secret")?, original)
    }

    /// Create the one protected identity slot beneath the retained original
    /// data-root descriptor. The returned FD is the only handle the caller
    /// should use to write the secret; no path lookup or replacement is used.
    /// Return the descriptor immediately after CREATE. Any subsequent
    /// validation must happen after the caller has placed this exact FD in its
    /// retained acquisition graph.
    pub fn create_outside_identity_file(original_root: &File) -> io::Result<File> {
        private(original_root, true)?;
        let component = name("device.secret")?;
        absent(original_root, &component)?;
        open_file_at(original_root, &component, true, true)
    }

    /// Create the storage-wide lock through the retained original data-root
    /// descriptor. This avoids following a pathname replacement between owner
    /// acquisition and lock acquisition.
    pub fn create_outside_storage_lock_file(original_root: &File) -> io::Result<File> {
        private(original_root, true)?;
        let component = name("storage.lock")?;
        absent(original_root, &component)?;
        open_file_at(original_root, &component, true, true)
    }

    /// Open an existing lock through the retained original data-root
    /// descriptor; callers still have to verify and lock this exact FD.
    pub fn open_outside_storage_lock_file(original_root: &File) -> io::Result<File> {
        private(original_root, true)?;
        let component = name("storage.lock")?;
        open_file_at(original_root, &component, true, false)
    }

    /// Verify the same private, empty regular-file slot used as the storage
    /// lock. No pathname is reopened and no metadata is changed here.
    pub fn verify_outside_storage_lock_file(
        original_root: &File,
        original: &File,
    ) -> io::Result<()> {
        private(original_root, true)?;
        let root_key = key(original_root)?;
        let root_metadata = original_root.metadata()?;
        let metadata = private(original, false)?;
        if metadata.len() != 0
            || metadata.nlink() != 1
            || metadata.uid() != root_metadata.uid()
            || metadata.mode() & 0o7777 != 0o600
            || key(original)?.device != root_key.device
        {
            return Err(refuse("fresh protected storage lock file differs"));
        }
        same_slot(original_root, &name("storage.lock")?, original)?;
        if key(original_root)? != root_key {
            return Err(refuse("fresh protected storage lock parent changed"));
        }
        Ok(())
    }

    /// Apply the archived lock tuple through its held FD. The lock has no
    /// payload, so only owner/group/mode are admitted; xattrs are rejected in
    /// restore preflight before this creator can run.
    pub fn restore_outside_storage_lock_permissions(
        original_root: &File,
        original: &File,
        expected: &crate::LinuxFilePermissions,
    ) -> io::Result<()> {
        Self::verify_outside_storage_lock_file(original_root, original)?;
        let (uid, gid, mode, attributes) = expected;
        let root_metadata = original_root.metadata()?;
        // SAFETY: pointer-free query of the current effective UID.
        let effective_uid = unsafe { libc::geteuid() };
        if *uid != root_metadata.uid()
            || *uid != effective_uid
            || *mode != 0o600
            || !attributes.is_empty()
        {
            return Err(refuse("archived protected storage lock metadata unsupported"));
        }
        let before_key = key(original)?;
        let before = original.metadata()?;
        if before.uid() != *uid || before.gid() != *gid {
            // SAFETY: `original` is the retained fresh lock descriptor.
            if unsafe { libc::fchown(original.as_raw_fd(), *uid, *gid) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if before.mode() & 0o7777 != *mode {
            // SAFETY: `original` is the same retained fresh lock descriptor.
            if unsafe { libc::fchmod(original.as_raw_fd(), *mode) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if key(original)? != before_key
            || crate::LinuxMetadataBudget::capture_file_permissions(original)? != *expected
        {
            return Err(refuse("restored protected storage lock metadata differs"));
        }
        Self::verify_outside_storage_lock_file(original_root, original)
    }

    /// Verify an actual fresh identity descriptor after its caller has
    /// retained it. This function never opens or repairs the pathname.
    pub fn verify_created_outside_identity_file(
        original_root: &File,
        original: &File,
    ) -> io::Result<()> {
        private(original_root, true)?;
        let root_key = key(original_root)?;
        let root_metadata = original_root.metadata()?;
        let metadata = private(original, false)?;
        if metadata.len() != 0
            || metadata.nlink() != 1
            || metadata.uid() != root_metadata.uid()
            || key(original)?.device != root_key.device
        {
            return Err(refuse("fresh protected storage identity file differs"));
        }
        same_slot(original_root, &name("device.secret")?, original)?;
        if key(original_root)? != root_key {
            return Err(refuse("fresh protected storage identity parent changed"));
        }
        Ok(())
    }

    /// Apply and re-read the complete archived identity metadata through the
    /// same fresh descriptor. A failure leaves the caller's descriptor and
    /// any partial metadata change available for retained cleanup/custody.
    pub fn restore_outside_identity_permissions(
        original_root: &File,
        original: &File,
        expected: &crate::LinuxFilePermissions,
    ) -> io::Result<()> {
        Self::verify_created_outside_identity_file(original_root, original)?;
        let (uid, gid, mode, attributes) = expected;
        let root_metadata = original_root.metadata()?;
        // Storage identity files are private same-UID 0600 files. Refuse a
        // source description that the target owner cannot safely reopen.
        // SAFETY: geteuid has no pointers and only queries the current UID.
        let effective_uid = unsafe { libc::geteuid() };
        if *uid != root_metadata.uid() || *uid != effective_uid || *mode != 0o600 {
            return Err(refuse("archived protected identity owner/mode unsupported"));
        }
        let mut names = BTreeSet::<Vec<u8>>::new();
        let mut attribute_bytes = 0usize;
        for (attribute, value) in attributes {
            attribute_bytes = attribute_bytes
                .checked_add(attribute.len())
                .and_then(|total| total.checked_add(value.len()))
                .filter(|total| *total <= 65_536)
                .ok_or_else(|| refuse("archived protected identity xattrs exceed bound"))?;
            if attribute.is_empty()
                || attribute.len() > 255
                || attribute.contains(&0)
                || !names.insert(attribute.clone())
            {
                return Err(refuse("archived protected identity xattr set invalid"));
            }
        }

        let before_key = key(original)?;
        let before = original.metadata()?;
        if before.uid() != *uid || before.gid() != *gid {
            // SAFETY: original is the retained fresh regular-file descriptor;
            // no pathname is consulted or replaced.
            if unsafe { libc::fchown(original.as_raw_fd(), *uid, *gid) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if before.mode() & 0o7777 != *mode {
            // SAFETY: original is the same retained fresh regular-file FD.
            if unsafe { libc::fchmod(original.as_raw_fd(), *mode) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }

        let current = crate::LinuxMetadataBudget::capture_file_permissions(original)?;
        for (attribute, _) in &current.3 {
            if !names.contains(attribute) {
                let attribute = CString::new(attribute.as_slice())
                    .map_err(|_| refuse("inherited identity xattr name invalid"))?;
                // SAFETY: remove one bounded xattr from the retained fresh FD.
                if unsafe { libc::fremovexattr(original.as_raw_fd(), attribute.as_ptr()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        for (attribute, value) in attributes {
            let attribute = CString::new(attribute.as_slice())
                .map_err(|_| refuse("archived identity xattr name invalid"))?;
            // SAFETY: the name and value slices are borrowed for this syscall;
            // the target and byte length came from the bounded verified image.
            if unsafe {
                libc::fsetxattr(
                    original.as_raw_fd(),
                    attribute.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }

        Self::verify_created_outside_identity_file(original_root, original)?;
        let actual = crate::LinuxMetadataBudget::capture_file_permissions(original)?;
        if &actual != expected || key(original)? != before_key {
            return Err(refuse("restored protected identity metadata differs"));
        }
        Ok(())
    }

    /// Persist the directory entry after the caller wrote and synced its
    /// retained identity FD. This does not close or replace that original FD.
    pub fn sync_outside_identity_directory(original_root: &File) -> io::Result<()> {
        private(original_root, true)?;
        original_root.sync_all()
    }

    pub fn close_outside_regular_file_retaining(
        original: File,
        expected: UnixFileKey,
        maximum_bytes: u64,
    ) -> Result<LinuxStorageOutsideFileClosed, crate::UnixOriginalResourceCloseFailure> {
        let mut close = crate::UnixOriginalCloseAttempt::new();
        let verified = (|| {
            let metadata = private(&original, false)?;
            if key(&original)? != expected || metadata.len() > maximum_bytes {
                return Err(refuse(
                    "original outside control identity or bound changed at close",
                ));
            }
            Ok(())
        })();
        if let Err(error) = verified {
            close.note_error(error);
        }
        if let Err(error) = original.sync_all() {
            close.note_error(error);
        }
        // SAFETY: unlock only the same consumed original description.
        if unsafe { libc::flock(original.as_raw_fd(), libc::LOCK_UN) } != 0 {
            close.note_error(io::Error::last_os_error());
        }
        close.close_file(original);
        close
            .finish()
            .map(|_| LinuxStorageOutsideFileClosed { identity: expected })
    }

    pub fn close_outside_regular_file(
        original: File,
        expected: UnixFileKey,
        maximum_bytes: u64,
    ) -> io::Result<LinuxStorageOutsideFileClosed> {
        Self::close_outside_regular_file_retaining(original, expected, maximum_bytes)
            .map_err(crate::UnixOriginalResourceCloseFailure::retain_and_report)
    }
}

/// Original sentinel/root/namespace FD possession for one Journal connection.
/// The projected key, path, or bytes cannot construct or renew this loan.
pub struct LinuxStorageCasCoordinationLoan {
    parent: File,
    original: File,
    parent_key: UnixFileKey,
    original_key: UnixFileKey,
    owner: Arc<LinuxNamespaceCapability>,
}

impl LinuxStorageCasCoordinationLoan {
    pub fn verify(&self) -> io::Result<()> {
        self.owner.verify()?;
        private(&self.parent, true)?;
        if key(&self.parent)? != self.parent_key
            || key(&self.original)? != self.original_key
            || self.original_key.device != self.parent_key.device
            || private(&self.original, false)?.len() != 0
        {
            return Err(refuse(
                "original Linux storage CAS coordination loan changed",
            ));
        }
        same_slot(&self.parent, &name(COORDINATION)?, &self.original)?;
        self.owner.verify()
    }

    pub fn parent_key(&self) -> io::Result<UnixFileKey> {
        self.verify()?;
        Ok(self.parent_key)
    }

    pub fn original_key(&self) -> io::Result<UnixFileKey> {
        self.verify()?;
        Ok(self.original_key)
    }

    pub fn owner_generation(&self) -> io::Result<[u8; 16]> {
        self.verify()?;
        Ok(self.owner.owner_generation())
    }

    /// Only openat through the retained original root, with no CREATE or
    /// fallback. A fresh description makes actual guard close release flock.

    pub fn acquire_shared_retaining(&self)->Result<LinuxStorageCasCoordinationGuard,LinuxStorageRetirementCustodyFailure>{
        let mut held=RetirementOriginals::default();
        let acquired=(||->io::Result<()>{
            self.verify()?;
            held.files.push(open_file_at(&self.parent,&name(COORDINATION)?,true,false)?);
            let original=&held.files[0];
            if key(original)?!=self.original_key{return Err(refuse("original outside CAS coordination guard opened a substitute"));}
            // SAFETY: The held file owns this descriptor throughout the nonblocking lock call.
            if unsafe{libc::flock(original.as_raw_fd(),libc::LOCK_SH|libc::LOCK_NB)}!=0{return Err(io::Error::last_os_error());}
            held.files.push(self.parent.try_clone()?);Ok(())
        })();
        if let Err(first)=acquired{return Err(LinuxStorageRetirementCustodyFailure::new(first,held));}
        let result=LinuxStorageCasCoordinationGuard{parent:held.files.pop().expect("actual parent"),original:held.files.pop().expect("actual flock description"),parent_key:self.parent_key,original_key:self.original_key,owner:Arc::clone(&self.owner),state:CoordinationLockState::Shared,possession:Arc::new(())};
        let verified=result.verify().and_then(|()|self.verify());
        match verified{Ok(())=>Ok(result),Err(first)=>Err(LinuxStorageRetirementCustodyFailure::new(first,RetirementOriginals{coordination:Some(result),..Default::default()}))}
    }
    pub fn acquire_shared(&self) -> io::Result<LinuxStorageCasCoordinationGuard> {
        self.verify()?;
        let original = open_file_at(&self.parent, &name(COORDINATION)?, true, false)?;
        if key(&original)? != self.original_key {
            return Err(refuse(
                "original outside CAS coordination guard opened a substitute",
            ));
        }
        // SAFETY: nonblocking shared flock on this newly owned original
        // description. No pathname CREATE or descriptor replacement occurs.
        if unsafe { libc::flock(original.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let result = LinuxStorageCasCoordinationGuard {
            parent: self.parent.try_clone()?,
            original,
            parent_key: self.parent_key,
            original_key: self.original_key,
            owner: Arc::clone(&self.owner),
            state: CoordinationLockState::Shared,
            possession: Arc::new(()),
        };
        result.verify()?;
        self.verify()?;
        Ok(result)
    }

    pub fn close_retaining(self) -> Result<(), LinuxStorageCasCoordinationCloseFailure> {
        self.close_retaining_with_budget(crate::LinuxStorageCloseBudget::compatibility())
    }
    pub fn close_retaining_with_budget(self, budget: crate::LinuxStorageCloseBudget) -> Result<(), LinuxStorageCasCoordinationCloseFailure> {
        let mut failure = LinuxStorageCasCoordinationCloseFailure {
            resources: None, owner: Some(self.owner), parent: Some(self.parent),
            original: Some(self.original), budget,
        };
        if budget.remaining().is_zero() {
            failure.note(io::Error::new(io::ErrorKind::TimedOut,
                "coordination close parent deadline exhausted; original sentinel retained"));
        } else {
            // Audit with the exact retained descriptors; no new loan/open is used.
            let audit = (|| {
                failure.owner.as_ref().expect("same namespace").verify()?;
                let parent = failure.parent.as_ref().expect("same parent");
                let original = failure.original.as_ref().expect("same sentinel");
                private(parent, true)?;
                if key(parent)? != self.parent_key || key(original)? != self.original_key
                    || self.original_key.device != self.parent_key.device
                    || private(original, false)?.len() != 0 {
                    return Err(refuse("original coordination close identity changed"));
                }
                same_slot(parent, &name(COORDINATION)?, original)
            })();
            if let Err(error) = audit { failure.note(error); }
            failure.advance();
        }
        if failure.resources.is_none() && !failure.has_retained_originals() { Ok(()) }
        else { Err(failure) }
    }

    pub fn close(self) -> io::Result<()> {
        self.close_retaining()
            .map_err(LinuxStorageCasCoordinationCloseFailure::retain_and_report)
    }
}

/// The namespace loan remains held after any uncertain native close. The
/// consumed FD number is never retried; the original first error survives.
pub struct LinuxStorageCasCoordinationCloseFailure {
    resources: Option<crate::UnixOriginalResourceCloseFailure>,
    owner: Option<Arc<LinuxNamespaceCapability>>,
    parent: Option<File>,
    original: Option<File>,
    budget: crate::LinuxStorageCloseBudget,
}
impl std::fmt::Debug for LinuxStorageCasCoordinationCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxStorageCasCoordinationCloseFailure")
            .field("resources", &self.resources)
            .field("holds_parent_owner", &self.owner.is_some()).finish()
    }
}
impl LinuxStorageCasCoordinationCloseFailure {
    fn note(&mut self, error: io::Error) {
        let mut close = crate::UnixOriginalCloseAttempt::new();
        if let Some(resources) = self.resources.take() { close.append_result(Err(resources)); }
        close.note_error(error);
        self.resources = Some(close.finish().expect_err("historical error retained"));
    }
    fn deadline(&mut self) -> bool {
        if self.budget.remaining().is_zero() {
            self.note(io::Error::new(io::ErrorKind::TimedOut,
                "coordination close parent deadline exhausted; same original prefix retained"));
            false
        } else { true }
    }
    fn advance(&mut self) {
        // An uncertain consumed numeric FD cannot authorize any parent release.
        if self.resources.as_ref().is_some_and(|resources| resources.uncertain_close_attempts != 0) { return; }
        for sentinel in [true, false] {
            if !self.deadline() { return; }
            let file = if sentinel { self.original.take() } else { self.parent.take() };
            if let Some(file) = file {
                let mut close = crate::UnixOriginalCloseAttempt::new();
                if let Some(resources) = self.resources.take() { close.append_result(Err(resources)); }
                close.close_file(file);
                self.resources = close.finish().err();
                if self.resources.as_ref().is_some_and(|resources| resources.uncertain_close_attempts != 0) { return; }
            }
        }
        if !self.deadline() { return; }
        if let Some(owner) = self.owner.as_ref() {
            if let Err(error) = owner.verify() { self.note(error); }
        }
        if !self.deadline() { return; }
        self.owner = None;
    }
    pub fn resources(&self) -> &crate::UnixOriginalResourceCloseFailure {
        self.resources.as_ref().expect("original coordination close failure")
    }
    pub fn has_retained_originals(&self) -> bool {
        self.owner.is_some() || self.original.is_some() || self.parent.is_some()
    }
    pub fn close_remaining_with_budget(mut self, parent: crate::LinuxStorageCloseBudget) -> Self {
        self.budget = self.budget.tighten(parent);
        self.advance(); self
    }
    pub fn close_remaining(mut self) -> Self { self.advance(); self }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let (reported, resources) = self.resources.take().expect("coordination resources").into_error_pair();
        self.resources = Some(resources); (reported, self)
    }
    pub fn retain_and_report(self) -> io::Error {
        let (reported, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained)); reported
    }
}
impl Drop for LinuxStorageCasCoordinationCloseFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((self.resources.take(), self.owner.take(), self.parent.take(), self.original.take())));
        }
    }
}

/// Real original cooperative lock possession, never a native writer capability.
#[derive(Clone, Copy, Eq, PartialEq)]
enum CoordinationLockState {
    Shared,
    Unlocked,
    Exclusive,
}

pub struct LinuxStorageCasCoordinationGuard {
    parent: File,
    original: File,
    parent_key: UnixFileKey,
    original_key: UnixFileKey,
    owner: Arc<LinuxNamespaceCapability>,
    state: CoordinationLockState,
    possession: Arc<()>,
}

impl LinuxStorageCasCoordinationGuard {
    fn verify_identity(&self) -> io::Result<()> {
        self.owner.verify()?;
        private(&self.parent, true)?;
        if key(&self.parent)? != self.parent_key
            || key(&self.original)? != self.original_key
            || self.original_key.device != self.parent_key.device
            || private(&self.original, false)?.len() != 0
        {
            return Err(refuse(
                "original outside cooperative CAS guard identity changed",
            ));
        }
        same_slot(&self.parent, &name(COORDINATION)?, &self.original)?;
        self.owner.verify()
    }

    pub fn verify(&self) -> io::Result<()> {
        self.verify_identity()?;
        if self.state == CoordinationLockState::Unlocked {
            return Err(refuse("original CAS upgrade failed; guard has no lock"));
        }
        Ok(())
    }

    /// Exclusive conversion is not atomic. A failed attempt grants no writer
    /// authority. Reacquire only the shared lock on this same original
    /// description when the kernel permits it, so a later explicit retry can
    /// follow a conflicting guard's actual close.
    pub fn try_exclusive(&mut self) -> io::Result<()> {
        self.verify()?;
        if self.state == CoordinationLockState::Exclusive {
            return Ok(());
        }
        // SAFETY: unlock only this retained original description.
        if unsafe { libc::flock(self.original.as_raw_fd(), libc::LOCK_UN) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.state = CoordinationLockState::Unlocked;
        // SAFETY: nonblocking upgrade only this retained original description.
        if unsafe { libc::flock(self.original.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let upgrade_error = io::Error::last_os_error();
            // The explicit unlock released this description's shared lock. A
            // failed conversion must not invent possession or replace its FD.
            // If another exclusive owner now wins, leave this exact guard
            // unlocked and unusable until its explicit terminal close.
            // SAFETY: nonblocking shared flock on the same retained original
            // description, with no open, CREATE or descriptor substitution.
            if unsafe { libc::flock(self.original.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0
            {
                self.state = CoordinationLockState::Shared;
            }
            return Err(upgrade_error);
        }
        self.state = CoordinationLockState::Exclusive;
        self.verify()
    }

    pub fn exclusive_borrow(&self) -> io::Result<LinuxStorageCasExclusiveCoordination<'_>> {
        let borrowed = LinuxStorageCasExclusiveCoordination { guard: self };
        borrowed.verify()?;
        Ok(borrowed)
    }

    pub fn close_retaining(self) -> Result<(), LinuxStorageCasCoordinationGuardCloseFailure> {
        let mut failure = LinuxStorageCasCoordinationGuardCloseFailure {
            first: None,
            later: Vec::new(),
            original: Some(self),
            native_failures: Vec::new(),
            actual_closed_descriptors: 0,
            parent: None,
            owner: None,
            possession: None,
        };
        failure.advance();
        if failure.first.is_none() {
            Ok(())
        } else {
            Err(failure)
        }
    }
    pub fn close(self) -> io::Result<()> {
        self.close_retaining()
            .map_err(LinuxStorageCasCoordinationGuardCloseFailure::retain_and_report)
    }
}

pub struct LinuxStorageCasCoordinationGuardCloseFailure {
    first: Option<io::Error>,
    later: Vec<io::Error>,
    original: Option<LinuxStorageCasCoordinationGuard>,
    native_failures: Vec<crate::UnixOriginalResourceCloseFailure>,
    actual_closed_descriptors: usize,
    parent: Option<File>,
    owner: Option<Arc<LinuxNamespaceCapability>>,
    possession: Option<Arc<()>>,
}
impl LinuxStorageCasCoordinationGuardCloseFailure {
    fn note(&mut self, error: io::Error) {
        if self.first.is_none() {
            self.first = Some(error)
        } else {
            self.later.push(error)
        }
    }
    fn advance(&mut self) {
        if !self.native_failures.is_empty() {
            return;
        }
        if let Some(original) = self.original.take() {
            if let Err(error) = original.verify_identity() {
                self.note(error)
            }
            let LinuxStorageCasCoordinationGuard {
                parent,
                original: file,
                owner,
                possession,
                ..
            } = original;
            self.parent = Some(parent);
            self.owner = Some(owner);
            self.possession = Some(possession);
            let mut attempt = crate::UnixOriginalCloseAttempt::new();
            attempt.close_file(file);
            match attempt.finish() {
                Ok(closed) => self.actual_closed_descriptors += closed.actual_closed_descriptors(),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    self.actual_closed_descriptors += failure.actual_closed_descriptors;
                    self.note(error);
                    self.native_failures.push(failure);
                    return;
                }
            }
        }
        if let Some(parent) = self.parent.take() {
            let mut attempt = crate::UnixOriginalCloseAttempt::new();
            attempt.close_file(parent);
            match attempt.finish() {
                Ok(closed) => self.actual_closed_descriptors += closed.actual_closed_descriptors(),
                Err(failure) => {
                    let (error, failure) = failure.into_error_pair();
                    self.actual_closed_descriptors += failure.actual_closed_descriptors;
                    self.note(error);
                    self.native_failures.push(failure);
                    return;
                }
            }
        }
        self.possession = None;
        self.owner = None;
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original.is_some()
            || self.parent.is_some()
            || self.owner.is_some()
            || !self.native_failures.is_empty()
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.actual_closed_descriptors
    }
    pub fn close_remaining(mut self) -> Self {
        self.advance();
        self
    }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = self.first.take().expect("coordination guard first error");
        let later = std::mem::take(&mut self.later);
        let error = io::Error::new(
            first.kind(),
            crate::protected_artifact_unix::UnixIoErrorChain {
                first,
                later,
                actual_closed_descriptors: self.actual_closed_descriptors,
                uncertain_close_attempts: self
                    .native_failures
                    .iter()
                    .map(|f| f.uncertain_close_attempts)
                    .sum(),
                retained_parent_scopes: usize::from(self.has_retained_originals()),
            },
        );
        let (error, retained) = crate::protected_artifact_unix::share_io_error(error);
        self.first = Some(retained);
        (error, self)
    }
    pub fn retain_and_report(self) -> io::Error {
        let (error, retained) = self.into_error_pair();
        let _ = Box::leak(Box::new(retained));
        error
    }
}
impl std::fmt::Debug for LinuxStorageCasCoordinationGuardCloseFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxStorageCasCoordinationGuardCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("retained", &self.has_retained_originals())
            .finish()
    }
}
impl Drop for LinuxStorageCasCoordinationGuardCloseFailure {
    fn drop(&mut self) {
        if self.has_retained_originals() {
            let _ = Box::leak(Box::new((
                self.original.take(),
                self.parent.take(),
                self.owner.take(),
                self.possession.take(),
                std::mem::take(&mut self.native_failures),
            )));
        }
    }
}

impl LinuxStorageCasExclusiveCoordination<'_> {
    pub fn verify(&self) -> io::Result<()> {
        self.guard.verify()?;
        if self.guard.state != CoordinationLockState::Exclusive {
            return Err(refuse("actual original exclusive CAS description required"));
        }
        Ok(())
    }

    pub fn outside_data_key(&self) -> io::Result<UnixFileKey> {
        self.verify()?;
        Ok(self.guard.parent_key)
    }

    pub fn coordination_key(&self) -> io::Result<UnixFileKey> {
        self.verify()?;
        Ok(self.guard.original_key)
    }
}

impl LinuxStorageCasRetirementInspection {
    pub fn retain_retirement_inspection(self)->LinuxStorageRetirementCustodyFailure{
        LinuxStorageRetirementCustodyFailure{first:None,held:Some(Box::new(RetirementOriginals{inspection:Some(self),..Default::default()})),auxiliary:None}
    }
    pub fn preserve_retirement_refusal(self, error: io::Error) -> LinuxStorageRetirementCustodyFailure {
        LinuxStorageRetirementCustodyFailure::new(error, RetirementOriginals { inspection: Some(self), ..Default::default() })
    }
    pub fn close_file_retaining(self, budget: crate::LinuxStorageCloseBudget)
        -> Result<LinuxStorageCasDirectoryGuard, LinuxStorageCasFileCloseFailure> {
        self.original.close_file_retaining(budget)
    }

    pub fn verify(&self, exclusive: &LinuxStorageCasExclusiveCoordination<'_>) -> io::Result<()> {
        exclusive.verify()?;
        let graph = self
            .original
            .graph
            .as_ref()
            .ok_or_else(|| refuse("original retirement inspection payload has closed"))?;
        if !Arc::ptr_eq(&self.possession, &exclusive.guard.possession)
            || !Arc::ptr_eq(&graph.owner, &exclusive.guard.owner)
        {
            return Err(refuse(
                "retirement inspection cannot adopt a reopened coordination guard",
            ));
        }
        self.original.verify()?;
        exclusive.verify()
    }

    pub fn read_bytes(
        &self,
        exclusive: &LinuxStorageCasExclusiveCoordination<'_>,
    ) -> io::Result<Vec<u8>> {
        self.verify(exclusive)?;
        let bytes = self.original.read_bytes()?;
        self.verify(exclusive)?;
        Ok(bytes)
    }

    pub fn payload_observation(
        &self,
        exclusive: &LinuxStorageCasExclusiveCoordination<'_>,
    ) -> io::Result<LinuxStorageCasFileObservation> {
        self.verify(exclusive)?;
        let observed = self.original.observation()?;
        self.verify(exclusive)?;
        Ok(observed)
    }

    pub fn layout_observation(
        &self,
        exclusive: &LinuxStorageCasExclusiveCoordination<'_>,
    ) -> io::Result<LinuxStorageCasObservation> {
        self.verify(exclusive)?;
        let graph = self
            .original
            .graph
            .as_ref()
            .expect("verified original graph");
        let root = key(&graph.root)?;
        let cas = key(&graph.cas)?;
        let objects = key(&graph.objects)?;
        let temporary = key(&graph.temporary)?;
        let realm = key(&graph.realm)?;
        let limits = self.layout.limits;
        let observed = LinuxStorageCasObservation {
            expected_layout: LinuxStorageCasExpectedLayout {
                format_version: 1,
                backing_image: graph.owner.backing_image_key(),
                image_filesystem_id: graph.filesystem_id,
                mounted_root_inode: root.inode,
                cas_inode: cas.inode,
                objects_inode: objects.inode,
                temporary_inode: temporary.inode,
                realm_inode: realm.inode,
                realm_fingerprint: graph.realm_fingerprint,
                owner_uid: private(&graph.root, true)?.uid(),
            },
            owner_generation: graph.generation,
            namespace: graph.owner.namespace_key(),
            runtime_mount_id: graph.mount_id,
            mounted_root: root,
            cas,
            objects,
            temporary,
            realm,
            limits,
            physical_liability_bytes: limits.physical_liability_bytes()?,
        };
        if observed != self.layout {
            return Err(refuse("original retirement inspection layout changed"));
        }
        self.verify(exclusive)?;
        Ok(observed)
    }

    /// Release the original payload lease/file/parent before the caller closes
    /// its exclusive guard and then the returned original directory loan.
    pub fn close_file(self) -> io::Result<LinuxStorageCasDirectoryGuard> {
        self.original.close_file()
    }
}
