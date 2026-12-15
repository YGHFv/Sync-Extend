//! Acquire a private ext4 mount from a mandatorily held backing image.
//! Authority comes from acquisition, never from mountinfo or a boolean.
//! Privileged administrators remain trusted. Other UID peers cannot enter the
//! nondumpable owner process or open the private image during an admitted attempt.
use super::{mount_id, private, HeldPrivateDirectory, HeldPrivateVolume};
use crate::{
    linux_write_lease::{
        OriginalWriteLease, OriginalWriteLeaseAcquireFailure, OriginalWriteLeaseCloseFailure,
    },
    LinuxStorageCloseBudget, OutsidePreparationPair, UnixFileKey,
};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, IntoRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

const LOOP_CTL_GET_FREE: libc::Ioctl = 0x4c82;
const LOOP_CONFIGURE: libc::Ioctl = 0x4c0a;
const LOOP_GET_STATUS64: libc::Ioctl = 0x4c05;
const LOOP_CLR_FD: libc::Ioctl = 0x4c01;
const LO_FLAGS_AUTOCLEAR: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct LoopInfo {
    device: u64,
    inode: u64,
    rdevice: u64,
    offset: u64,
    size_limit: u64,
    number: u32,
    encrypt_type: u32,
    encrypt_key_size: u32,
    flags: u32,
    file_name: [u8; 64],
    crypt_name: [u8; 64],
    encrypt_key: [u8; 32],
    init: [u64; 2],
}
#[repr(C)]
struct LoopConfig {
    fd: u32,
    block_size: u32,
    info: LoopInfo,
    reserved: [u64; 8],
}

fn refusal(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
fn terminated(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| refusal("NUL in owner path"))
}

fn check_parent_budget(budget: LinuxStorageCloseBudget) -> io::Result<()> {
    if budget.remaining().is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "original namespace parent budget exhausted",
        ))
    } else {
        Ok(())
    }
}

/// Owns acquired mount, image lease, namespace and fresh owner generation.
/// It has no Clone/Deserialize/public fields or observation-based constructor.
pub struct LinuxNamespaceCapability {
    volume: HeldPrivateVolume,
    image: File,
    image_lease: OriginalWriteLease,
    image_path: PathBuf,
    image_key: UnixFileKey,
    image_parent: File,
    image_parent_key: UnixFileKey,
    initial_namespace: File,
    namespace: File,
    namespace_key: UnixFileKey,
    loop_device: File,
    loop_number: u32,
    loop_rdev: u64,
    generation: [u8; 16],
    owner_pid: u32,
    acquiring_thread: std::thread::ThreadId,
    acquiring_tid: libc::pid_t,
    namespace_created: bool,
    pub(crate) publication: std::sync::Mutex<crate::publication_epoch::PublicationCursor>,
    released: AtomicBool,
    close_budget: Option<LinuxStorageCloseBudget>,
    service_probe: Option<crate::LinuxStorageServiceProbe>,
    acquisition_closed_descriptors: usize,
}

impl LinuxNamespaceCapability {
    pub(crate) fn complete_daemon_startup(
        &mut self,
        parent: LinuxStorageCloseBudget,
    ) -> io::Result<()> {
        if self.service_probe.is_some() {
            return Err(refusal("registered service namespace cannot clear invocation authority"));
        }
        let startup = self
            .close_budget
            .ok_or_else(|| refusal("bounded daemon startup required"))?;
        check_parent_budget(startup.tighten(parent))?;
        self.close_budget = None;
        Ok(())
    }

    /// Runs before this owner starts threads. The explicit image is already
    /// formatted ext4 and unmounted; this function never launches a formatter.
    /// A foreign outstanding open fails F_WRLCK before any loop/mount effect.
    pub fn acquire_private_ext4_image(image_path: &Path, mount_path: &Path) -> io::Result<Self> {
        Self::acquire_compatibility(image_path, mount_path, None)
    }

    /// Compatibility entry point. New Storage owners pass their absolute
    /// parent budget to the retaining entry point instead.
    pub fn acquire_storage_only_private_ext4_image(
        image_path: &Path,
        mount_path: &Path,
        expected_image: UnixFileKey,
    ) -> io::Result<Self> {
        Self::acquire_compatibility(image_path, mount_path, Some(expected_image))
    }

    fn acquire_compatibility(
        image_path: &Path,
        mount_path: &Path,
        expected: Option<UnixFileKey>,
    ) -> io::Result<Self> {
        let budget = LinuxStorageCloseBudget::compatibility();
        match Self::acquire_private_ext4_image_impl(image_path, mount_path, expected, budget, None) {
            Ok(mut owner) => {
                // A legacy caller has no actor lifetime budget. This startup
                // budget is not a deadline for a future independent release.
                owner.close_budget = None;
                Ok(owner)
            }
            Err(failure) => Err(failure
                .close_remaining_with_budget(budget)
                .retain_and_report()),
        }
    }

    /// Retains every acquired original and actual lease startup prefix on
    /// refusal. A later retry can tighten, but never renew, this parent budget.
    pub fn acquire_private_ext4_image_retaining(
        image_path: &Path,
        mount_path: &Path,
        budget: LinuxStorageCloseBudget,
    ) -> Result<Self, LinuxNamespaceAcquireFailure> {
        Self::acquire_private_ext4_image_impl(image_path, mount_path, None, budget, None)
    }

    pub fn acquire_storage_only_private_ext4_image_retaining(
        image_path: &Path,
        mount_path: &Path,
        expected_image: UnixFileKey,
        budget: LinuxStorageCloseBudget,
    ) -> Result<Self, LinuxNamespaceAcquireFailure> {
        Self::acquire_private_ext4_image_impl(image_path, mount_path, Some(expected_image), budget, None)
    }

    pub fn acquire_storage_only_private_ext4_image_with_parent_budget(
        image_path: &Path,
        mount_path: &Path,
        expected_image: UnixFileKey,
        budget: LinuxStorageCloseBudget,
    ) -> Result<Self, LinuxNamespaceAcquireFailure> {
        Self::acquire_storage_only_private_ext4_image_retaining(image_path, mount_path, expected_image, budget)
    }

    /// New original only. Registration exists before the first native acquisition;
    /// there is no attach/reset API for an already acquired namespace.
    pub fn acquire_storage_only_private_ext4_image_for_service(
        image_path: &Path, mount_path: &Path, expected_image: UnixFileKey,
        budget: LinuxStorageCloseBudget, probe: crate::LinuxStorageServiceProbe,
    ) -> Result<Self, LinuxNamespaceAcquireFailure> {
        Self::acquire_private_ext4_image_impl(image_path, mount_path, Some(expected_image), budget, Some(probe))
    }
    pub fn service_probe(&self) -> Option<crate::LinuxStorageServiceProbe> {
        self.service_probe.clone()
    }

    /// Attach one distinct original image to this live owner's namespace.
    /// Only the original acquiring thread may borrow this nonserialized proof.
    /// This neither enters another namespace nor relaxes ordinary acquisition.
    pub fn acquire_storage_peer_private_ext4_image_retaining(
        &self, image_path: &Path, mount_path: &Path, expected_image: UnixFileKey,
        parent: LinuxStorageCloseBudget,
    ) -> Result<Self, LinuxNamespaceAcquireFailure> {
        let budget = self.close_budget.map_or(parent, |original| original.tighten(parent));
        Self::acquire_private_ext4_image_in_namespace(
            image_path, mount_path, Some(expected_image), budget, None, Some(self))
    }

    fn acquire_private_ext4_image_impl(
        image_path: &Path,
        mount_path: &Path,
        storage_original: Option<UnixFileKey>,
        budget: LinuxStorageCloseBudget,
        service_probe: Option<crate::LinuxStorageServiceProbe>,
    ) -> Result<Self, LinuxNamespaceAcquireFailure> {
        Self::acquire_private_ext4_image_in_namespace(
            image_path, mount_path, storage_original, budget, service_probe, None)
    }

    fn acquire_private_ext4_image_in_namespace(
        image_path: &Path, mount_path: &Path, storage_original: Option<UnixFileKey>,
        budget: LinuxStorageCloseBudget,
        service_probe: Option<crate::LinuxStorageServiceProbe>,
        peer: Option<&Self>,
    ) -> Result<Self, LinuxNamespaceAcquireFailure> {
        let mut prefix = NamespacePrefix::new(mount_path.to_owned(), budget);
        prefix.service_probe = service_probe.clone();
        let mut stage = LinuxNamespaceAcquireStage::Preflight;
        let result = (|| -> io::Result<Self> {
            prefix.check_budget()?;
            if !image_path.is_absolute() || !mount_path.is_absolute() {
                return Err(refusal("absolute image and mount roots required"));
            }
            // SAFETY: native thread ID query takes no user-space pointers.
            let acquiring_tid = libc::pid_t::try_from(unsafe { libc::syscall(libc::SYS_gettid) })
                .map_err(|_| refusal("actual original acquiring TID required"))?;
            if acquiring_tid <= 0 { return Err(refusal("positive original acquiring TID required")); }
            // SAFETY: uid query has no pointers.
            if unsafe { libc::geteuid() } != 0
            {
                return Err(refusal("dedicated privileged Linux owner required"));
            }
            if let Some(original) = peer {
                // Lease watchers already exist, but only the first original
                // acquiring thread and its live capability grant this branch.
                if original.acquiring_thread != std::thread::current().id()
                    || original.acquiring_tid != acquiring_tid
                    || original.owner_pid != std::process::id()
                    || original.close_budget.is_none()
                    || original.service_probe.is_some() || service_probe.is_some()
                    || storage_original.is_none()
                    || storage_original == Some(original.image_key)
                    || image_path == original.image_path
                    || image_path.starts_with(original.mount_path())
                    || original.mount_path().starts_with(image_path)
                    || mount_path.starts_with(&original.image_path)
                    || original.image_path.starts_with(mount_path)
                    || mount_path.starts_with(original.mount_path())
                    || original.mount_path().starts_with(mount_path)
                { return Err(refusal("distinct same-thread live local peer originals required")); }
                original.verify()?;
            } else if std::fs::read_dir("/proc/self/task")?.count() != 1 {
                return Err(refusal("dedicated single-thread privileged Linux owner required"));
            }
            stage = LinuxNamespaceAcquireStage::ImageParent;
            let image_parent_path = image_path
                .parent()
                .ok_or_else(|| refusal("image parent absent"))?;
            prefix.image_parent = Some(prefix.open_directory(image_parent_path)?);
            private(prefix.image_parent.as_ref().expect("original parent"), true)?;
            let image_parent_key =
                super::super::key(prefix.image_parent.as_ref().expect("original parent"))?;
            stage = LinuxNamespaceAcquireStage::MountParent;
            prefix.mount_parent = Some(
                prefix.open_directory(
                    mount_path
                        .parent()
                        .ok_or_else(|| refusal("mount parent absent"))?,
                )?,
            );
            private(prefix.mount_parent.as_ref().expect("mount parent"), true)?;
            stage = LinuxNamespaceAcquireStage::MountSlot;
            prefix.mount_slot = Some(prefix.open_directory(mount_path)?);
            private(prefix.mount_slot.as_ref().expect("mount slot"), true)?;
            if std::fs::read_dir(mount_path)?.next().is_some() {
                return Err(refusal("empty original owner mount slot required"));
            }
            stage = LinuxNamespaceAcquireStage::ImageOpen;
            prefix.check_budget()?;
            prefix.image = Some(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open(image_path)?,
            );
            stage = LinuxNamespaceAcquireStage::ImageAudit;
            private(prefix.image(), false)?;
            let image_key = super::super::key(prefix.image())?;
            let image_length = prefix.image().metadata()?.len();
            if !(16 * 1024 * 1024..=16 * 1024 * 1024 * 1024).contains(&image_length) {
                return Err(refusal("bounded preformatted private ext4 image required"));
            }
            if let Some(expected) = storage_original {
                if image_key != expected {
                    return Err(refusal(
                        "storage original image was substituted before mount",
                    ));
                }
                stage = LinuxNamespaceAcquireStage::ImageLease;
                prefix.acquire_lease()?;
                stage = LinuxNamespaceAcquireStage::ImageAudit;
                super::super::linux_metadata::LinuxMetadataBudget::preflight_storage_only_image(
                    prefix.image(),
                )?;
                prefix.lease()?.verify()?;
            }
            stage = LinuxNamespaceAcquireStage::InitialNamespace;
            prefix.check_budget()?;
            prefix.initial_namespace = Some(match peer {
                Some(original) => {
                    original.verify()?;
                    // The new descriptor is immediately registered in the
                    // existing prefix; every failure/close owns this clone.
                    original.initial_namespace.try_clone()?
                }
                None => File::open("/proc/self/ns/mnt")?,
            });
            if peer.is_none() {
            stage = LinuxNamespaceAcquireStage::SetDumpable;
            prefix.check_budget()?;
            // SAFETY: nondumpable setting blocks unprivileged proc/root/fd access.
            if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            prefix.nondumpable_acquired = true;
            stage = LinuxNamespaceAcquireStage::Unshare;
            prefix.check_budget()?;
            // SAFETY: explicit dedicated owner acquires its new mount namespace.
            if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
                return Err(io::Error::last_os_error());
            }
            prefix.namespace_changed = true;
            stage = LinuxNamespaceAcquireStage::PrivatePropagation;
            let slash = CString::new("/").expect("fixed root");
            prefix.check_budget()?;
            // SAFETY: fixed root, private recursive flags, no data pointer.
            if unsafe {
                libc::mount(
                    std::ptr::null(),
                    slash.as_ptr(),
                    std::ptr::null(),
                    libc::MS_PRIVATE | libc::MS_REC,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            }
            stage = LinuxNamespaceAcquireStage::NamespaceDescriptor;
            prefix.check_budget()?;
            prefix.namespace = Some(match peer {
                Some(original) => { original.verify()?; original.namespace.try_clone()? }
                None => File::open("/proc/self/ns/mnt")?,
            });
            let namespace_key =
                super::super::key(prefix.namespace.as_ref().expect("new namespace"))?;
            if namespace_key
                == super::super::key(
                    prefix
                        .initial_namespace
                        .as_ref()
                        .expect("initial namespace"),
                )?
            {
                return Err(refusal("new owner namespace was not acquired"));
            }
            if prefix.lease.is_none() {
                stage = LinuxNamespaceAcquireStage::ImageLease;
                prefix.acquire_lease()?;
            }
            stage = LinuxNamespaceAcquireStage::LoopControl;
            prefix.check_budget()?;
            prefix.control = Some(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open("/dev/loop-control")?,
            );
            prefix.check_budget()?;
            // SAFETY: loop control ioctl has no pointer argument.
            let loop_number = unsafe {
                libc::ioctl(
                    prefix.control.as_ref().expect("loop control").as_raw_fd(),
                    LOOP_CTL_GET_FREE,
                )
            };
            let loop_number = u32::try_from(loop_number).map_err(|_| io::Error::last_os_error())?;
            let loop_path = PathBuf::from(format!("/dev/loop{loop_number}"));
            stage = LinuxNamespaceAcquireStage::LoopDevice;
            prefix.check_budget()?;
            prefix.loop_device = Some(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                    .open(&loop_path)?,
            );
            if !prefix
                .loop_device
                .as_ref()
                .expect("loop device")
                .metadata()?
                .file_type()
                .is_block_device()
            {
                return Err(refusal("original Linux loop block descriptor required"));
            }
            stage = LinuxNamespaceAcquireStage::LoopConfigure;
            let mut generation = [0u8; 16];
            prefix.check_budget()?;
            getrandom::fill(&mut generation)
                .map_err(|_| io::Error::other("owner generation randomness unavailable"))?;
            let mut info = LoopInfo {
                device: 0,
                inode: 0,
                rdevice: 0,
                offset: 0,
                size_limit: image_length,
                number: loop_number,
                encrypt_type: 0,
                encrypt_key_size: 0,
                flags: LO_FLAGS_AUTOCLEAR,
                file_name: [0; 64],
                crypt_name: [0; 64],
                encrypt_key: [0; 32],
                init: [0; 2],
            };
            info.file_name[..17].copy_from_slice(b"sync-extend.r02.1");
            info.file_name[17..33].copy_from_slice(&generation);
            let config = LoopConfig {
                fd: u32::try_from(prefix.image().as_raw_fd())
                    .map_err(|_| refusal("image fd invalid"))?,
                block_size: 4096,
                info,
                reserved: [0; 8],
            };
            prefix.lease()?.verify()?;
            prefix.check_budget()?;
            // SAFETY: claim only the exact retained loop and original image.
            if unsafe {
                libc::ioctl(
                    prefix
                        .loop_device
                        .as_ref()
                        .expect("loop device")
                        .as_raw_fd(),
                    LOOP_CONFIGURE,
                    &config,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            prefix.loop_configured = true;
            stage = LinuxNamespaceAcquireStage::Mount;
            let source = terminated(&loop_path)?;
            let target = terminated(mount_path)?;
            let filesystem = CString::new("ext4").expect("fixed filesystem");
            let options = CString::new("errors=remount-ro").expect("fixed options");
            prefix.check_budget()?;
            if let Some(original) = peer { original.verify()?; }
            // SAFETY: newly owned loop and original empty slot, fixed mount policy.
            if unsafe {
                libc::mount(
                    source.as_ptr(),
                    target.as_ptr(),
                    filesystem.as_ptr(),
                    libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
                    options.as_ptr().cast(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            prefix.mounted = true;
            stage = LinuxNamespaceAcquireStage::MountPermission;
            prefix.check_budget()?;
            std::fs::set_permissions(mount_path, std::fs::Permissions::from_mode(0o700))?;
            stage = LinuxNamespaceAcquireStage::VolumeOpen;
            prefix.acquire_volume()?;
            let loop_rdev = prefix
                .loop_device
                .as_ref()
                .expect("loop device")
                .metadata()?
                .rdev();
            // Temporary original admission FDs are explicitly ended once.
            stage = LinuxNamespaceAcquireStage::Close;
            prefix.close_temporary()?;
            let capability = Self {
                volume: prefix.volume.take().expect("acquired volume"),
                image: prefix.image.take().expect("original image"),
                image_lease: match prefix.lease.take().expect("acquired lease") {
                    LeaseChild::Live(lease) => lease,
                    _ => unreachable!("startup succeeded"),
                },
                image_path: image_path.to_owned(),
                image_key,
                image_parent: prefix.image_parent.take().expect("image parent"),
                image_parent_key,
                initial_namespace: prefix.initial_namespace.take().expect("initial namespace"),
                namespace: prefix.namespace.take().expect("new namespace"),
                namespace_key,
                loop_device: prefix.loop_device.take().expect("loop device"),
                loop_number,
                loop_rdev,
                generation,
                owner_pid: std::process::id(),
                acquiring_thread: std::thread::current().id(),
                acquiring_tid,
                namespace_created: peer.is_none(),
                publication: std::sync::Mutex::new(
                    crate::publication_epoch::PublicationCursor::initial(generation),
                ),
                released: AtomicBool::new(false),
                close_budget: Some(budget),
                service_probe: service_probe.clone(),
                acquisition_closed_descriptors: prefix.closed_descriptors,
            };
            stage = LinuxNamespaceAcquireStage::FinalOwnerAudit;
            let verified = capability
                .verify()
                .and_then(|_| peer.map_or(Ok(()), Self::verify))
                .and_then(|_| check_parent_budget(budget));
            if let Err(error) = verified {
                prefix = NamespacePrefix::from_capability(capability, budget);
                return Err(error);
            }
            Ok(capability)
        })();
        result.map_err(|error| {
            // Factory cleanup of an actual partial prefix uses Owner only after
            // its private controller has selected that legitimate partial path.
            prefix.service_cleanup = true;
            LinuxNamespaceAcquireFailure {
                stage, terminal: LinuxNamespaceCloseFailure::new(error, prefix),
            }
        })
    }

    pub fn verify(&self) -> io::Result<()> {
        let stamp = self.service_probe.as_ref().map(|probe| probe.begin(probe.phase()?)).transpose()?;
        let result = self.verify_original();
        let post = stamp.map_or(Ok(()), |stamp| stamp.finish());
        if super::super::storage_cas::retirement_auxiliary_active(){return match(result,post){(Err(first),Err(later))=>{super::super::storage_cas::retirement_auxiliary_note_later(later);Err(first)},(Err(e),_)|(_,Err(e))=>Err(e),_=>Ok(())};}
        result.and(post)
    }
    fn verify_original(&self) -> io::Result<()> {
        if self.released.load(Ordering::Acquire) || std::process::id() != self.owner_pid {
            return Err(refusal("original namespace owner is terminal or foreign"));
        }
        // SAFETY: pointer-free process security query.
        if unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(refusal("original namespace owner became dumpable"));
        }
        self.image_lease.verify()?;
        private(&self.image, false)?;
        private(&self.image_parent, true)?;
        let image_name = self
            .image_path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| refusal("image component encoding"))?;
        let mut status = std::mem::MaybeUninit::<libc::stat>::uninit();
        let component = super::super::name(image_name)?;
        // SAFETY: retained parent and bounded filename; no symlink is followed.
        if unsafe {
            libc::fstatat(
                self.image_parent.as_raw_fd(),
                component.as_ptr(),
                status.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful fstatat initialized the full output.
        let status = unsafe { status.assume_init() };
        let current_namespace = File::open("/proc/self/ns/mnt")?;
        let current_namespace=super::super::storage_cas::retirement_auxiliary_file(current_namespace);
        if super::super::key(&self.image)? != self.image_key
            || status.st_dev != self.image_key.device
            || status.st_ino != self.image_key.inode
            || super::super::key(&self.image_parent)? != self.image_parent_key
            || super::super::key(&self.namespace)? != self.namespace_key
            || super::super::key(&current_namespace)? != self.namespace_key
            || super::super::key(&self.initial_namespace)? == self.namespace_key
        {
            return Err(refusal(
                "original image slot, owner parent or namespace changed",
            ));
        }
        let mut info = std::mem::MaybeUninit::<LoopInfo>::uninit();
        // SAFETY: retained block descriptor and sized loop_info64 output.
        if unsafe {
            libc::ioctl(
                self.loop_device.as_raw_fd(),
                LOOP_GET_STATUS64,
                info.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful ioctl initialized the full output.
        let info = unsafe { info.assume_init() };
        if info.device != self.image_key.device
            || info.inode != self.image_key.inode
            || info.number != self.loop_number
            || info.offset != 0
            || info.flags & LO_FLAGS_AUTOCLEAR == 0
            || info.size_limit != self.image.metadata()?.len()
            || info.file_name[17..33] != self.generation
            || self.loop_device.metadata()?.rdev() != self.loop_rdev
            || self.volume.observation().root_key.device != self.loop_rdev
        {
            return Err(refusal("private loop backing or owner generation changed"));
        }
        self.volume.verify()?;
        self.volume
            .observe_original_private_mount_topology()?
            .verify()?;
        self.image_lease.verify()
    }

    pub fn volume(&self) -> &HeldPrivateVolume {
        &self.volume
    }
    pub fn mount_descriptor(&self) -> &File {
        &self.volume.root.file
    }
    pub fn owner_generation(&self) -> [u8; 16] {
        self.generation
    }
    pub fn backing_image_key(&self) -> UnixFileKey {
        self.image_key
    }
    pub fn namespace_key(&self) -> UnixFileKey {
        self.namespace_key
    }
    pub fn mount_path(&self) -> &Path {
        &self.volume.path
    }

    /// Both live prepared helpers must belong to this acquired owner before ARM.
    /// SQL/CAS/full-plan preparation grants no protected native effect.
    pub fn verify_prepared_helpers(&self, session: &crate::OutsideHelperSession) -> io::Result<()> {
        self.verify_publication_state(&session.epoch)?;
        if session.epoch.attempt_issued.load(Ordering::Acquire) {
            return Err(refusal(
                "original namespace Final attempt was already consumed",
            ));
        }
        session.verify_prepared_owner(self)
    }

    /// Actual both-READY/ARM helpers must retain this same acquired root.
    /// The native capability is single-attempt and expires after 2 seconds.
    pub fn admit_native_attempt<'a>(
        &'a self,
        session: &'a crate::OutsideHelperSession,
    ) -> io::Result<LinuxNativeAttempt<'a>> {
        self.verify_publication_state(&session.epoch)?;
        let pair = session.pair();
        pair.verify_original_mount(&self.volume.root.file)?;
        if session.epoch.attempt_issued.swap(true, Ordering::AcqRel) {
            return Err(refusal("original namespace attempt was already consumed"));
        }
        let scope = pair.original_attempt_scope()?;
        *session
            .epoch
            .attempt_scope
            .lock()
            .map_err(|_| refusal("original attempt scope poisoned"))? = Some(scope.clone());
        let attempt = LinuxNativeAttempt {
            owner: self,
            epoch: std::sync::Arc::clone(&session.epoch),
            pair,
            deadline: pair.original_guardian_arm_deadline()?,
            scope,
        };
        attempt.verify()?;
        Ok(attempt)
    }

    /// Release only an unarmed acquired mount. This deletes no persistent
    /// image, journal, worktree object, directory or unfamiliar residue.
    pub fn release_unarmed_mount(self) -> io::Result<()> {
        let budget = LinuxStorageCloseBudget::compatibility();
        self.release_unarmed_mount_retaining(budget)
            .map(|_| ())
            .map_err(LinuxNamespaceCloseFailure::retain_and_report)
    }

    pub fn release_unarmed_mount_retaining(
        self,
        budget: LinuxStorageCloseBudget,
    ) -> Result<ClosedLinuxNamespaceResources, LinuxNamespaceCloseFailure> {
        let budget = self
            .close_budget
            .map_or(budget, |original| original.tighten(budget));
        let original_gate = (|| {
            if let Some(probe) = &self.service_probe { probe.check(crate::LinuxStorageServicePhase::Owner)?; }
            check_parent_budget(budget)?;
            self.verify()?;
            let cursor = self
                .publication
                .lock()
                .map_err(|_| refusal("publication cursor poisoned"))?;
            if cursor
                .current
                .helper_preparation_started
                .load(Ordering::Acquire)
                || cursor.current.attempt_issued.load(Ordering::Acquire)
            {
                return Err(refusal(
                    "started helpers require their retained original terminal release",
                ));
            }
            check_parent_budget(budget)
        })();
        self.release_owned_mount(original_gate, budget, None)
    }

    /// Terminal release is still issued only by the two exact original helpers.
    pub fn release_mount_after_helpers(
        self,
        terminal: crate::OriginalPairTerminalRelease,
    ) -> io::Result<()> {
        let budget = LinuxStorageCloseBudget::compatibility();
        self.release_mount_after_helpers_retaining(terminal, budget)
            .map(|_| ())
            .map_err(LinuxNamespaceCloseFailure::retain_and_report)
    }

    pub fn release_mount_after_helpers_retaining(
        self,
        terminal: crate::OriginalPairTerminalRelease,
        budget: LinuxStorageCloseBudget,
    ) -> Result<ClosedLinuxNamespaceResources, LinuxNamespaceCloseFailure> {
        let budget = self
            .close_budget
            .map_or(budget, |original| original.tighten(budget));
        let original_gate = (|| {
            if let Some(probe) = &self.service_probe { probe.check(crate::LinuxStorageServicePhase::Owner)?; }
            check_parent_budget(budget)?;
            self.verify()?;
            terminal.verify_owner(&self)?;
            self.verify_original_terminal(&terminal)?;
            check_parent_budget(budget)
        })();
        self.release_owned_mount(original_gate, budget, Some(terminal))
    }

    pub(crate) fn verify_original_terminal(
        &self,
        terminal: &crate::OriginalPairTerminalRelease,
    ) -> io::Result<()> {
        self.verify_publication_state(&terminal.epoch)?;
        let scope = terminal
            .epoch
            .attempt_scope
            .lock()
            .map_err(|_| refusal("original attempt scope poisoned"))?;
        if scope.is_some() != terminal.epoch.attempt_issued.load(Ordering::Acquire) {
            return Err(refusal("original attempt issuance state differs"));
        }
        terminal.verify_attempt_state(scope.as_ref())
    }

    fn release_owned_mount(
        self,
        original_gate: io::Result<()>,
        budget: LinuxStorageCloseBudget,
        helper_terminal: Option<crate::OriginalPairTerminalRelease>,
    ) -> Result<ClosedLinuxNamespaceResources, LinuxNamespaceCloseFailure> {
        let mut prefix = NamespacePrefix::from_capability(self, budget);
        prefix.release_authorized = original_gate.is_ok();
        prefix._helper_terminal = helper_terminal;
        let mut terminal = LinuxNamespaceCloseFailure {
            first: original_gate.err(),
            later: Vec::new(),
            prefix: Some(prefix),
        };
        terminal.advance();
        if let Err(error) = terminal
            .prefix
            .as_ref()
            .expect("original prefix")
            .check_budget()
        {
            terminal.note(error);
        }
        if terminal.first.is_none() && !terminal.actual_closed() {
            terminal.note(io::Error::other(
                "original namespace graph remains retained",
            ));
        }
        if terminal.first.is_none() {
            let original = terminal.prefix.take().expect("original prefix");
            Ok(ClosedLinuxNamespaceResources {
                descriptors: original.closed_descriptors + original.lease_closed_descriptors,
            })
        } else {
            Err(terminal)
        }
    }
}

fn close_original(file: File) -> io::Result<()> {
    let descriptor = file.into_raw_fd();
    // SAFETY: consume this exact original descriptor once. Never retry EINTR,
    // because Linux may already have closed and reused its descriptor number.
    if unsafe { libc::close(descriptor) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub struct LinuxNativeAttempt<'a> {
    owner: &'a LinuxNamespaceCapability,
    epoch: std::sync::Arc<crate::publication_epoch::PublicationEpochState>,
    pair: &'a OutsidePreparationPair,
    deadline: Instant,
    scope: (String, u64),
}
impl LinuxNativeAttempt<'_> {
    pub fn verify(&self) -> io::Result<()> {
        if Instant::now() >= self.deadline {
            return Err(refusal("native namespace attempt deadline expired"));
        }
        self.owner.verify_publication_state(&self.epoch)?;
        if self.pair.original_attempt_scope()? != self.scope
            || self
                .epoch
                .attempt_scope
                .lock()
                .map_err(|_| refusal("original attempt scope poisoned"))?
                .as_ref()
                != Some(&self.scope)
        {
            return Err(refusal("original native transaction or ARM scope changed"));
        }
        self.pair
            .verify_original_mount(self.owner.mount_descriptor())?;
        if mount_id(self.owner.mount_descriptor())?
            != self.owner.volume.observation().runtime_mount_id
        {
            return Err(refusal("original native attempt mount changed"));
        }
        if Instant::now() >= self.deadline {
            return Err(refusal(
                "native namespace attempt deadline expired during original verification",
            ));
        }
        Ok(())
    }
    pub fn owner(&self) -> &LinuxNamespaceCapability {
        self.owner
    }
    pub fn transaction_id(&self) -> &str {
        &self.scope.0
    }
    pub fn held_directory(&self, relative: &Path) -> io::Result<HeldPrivateDirectory<'_>> {
        self.verify()?;
        let held = self.owner.volume.directory(relative)?;
        self.verify()?;
        Ok(held)
    }
}

// Original creator/terminal graph. No descriptor number is stored for retry.
enum LeaseChild {
    Live(OriginalWriteLease),
    Acquiring(OriginalWriteLeaseAcquireFailure),
    Closing(OriginalWriteLeaseCloseFailure),
}

struct NamespacePrefix {
    budget: LinuxStorageCloseBudget,
    service_probe: Option<crate::LinuxStorageServiceProbe>,
    service_cleanup: bool,
    mount_path: PathBuf,
    volume: Option<HeldPrivateVolume>,
    volume_root: Option<File>,
    image: Option<File>,
    lease: Option<LeaseChild>,
    image_parent: Option<File>,
    initial_namespace: Option<File>,
    namespace: Option<File>,
    loop_device: Option<File>,
    mount_parent: Option<File>,
    mount_slot: Option<File>,
    control: Option<File>,
    walked_parents: Vec<File>,
    loop_configured: bool,
    mounted: bool,
    // These irreversible process effects are diagnostic custody, not a claim
    // that closing FDs restores process security or its original namespace.
    nondumpable_acquired: bool,
    namespace_changed: bool,
    release_authorized: bool,
    effects_blocked: bool,
    image_sync_attempted: bool,
    uncertain: usize,
    closed_descriptors: usize,
    lease_closed_descriptors: usize,
    lease_uncertain: usize,
    // Keep the exact original epoch/provenance on terminal rejection. These
    // values cannot construct or admit a replacement namespace capability.
    owner_identity: Option<NamespaceOwnerIdentity>,
    _helper_terminal: Option<crate::OriginalPairTerminalRelease>,
}

struct NamespaceOwnerIdentity {
    _publication: std::sync::Mutex<crate::publication_epoch::PublicationCursor>,
    _image_path: PathBuf,
    _image_key: UnixFileKey,
    _image_parent_key: UnixFileKey,
    _namespace_key: UnixFileKey,
    _loop_number: u32,
    _loop_rdev: u64,
    _generation: [u8; 16],
    _owner_pid: u32,
}

impl NamespacePrefix {
    fn new(mount_path: PathBuf, budget: LinuxStorageCloseBudget) -> Self {
        Self {
            budget,
            service_probe: None,
            service_cleanup: false,
            mount_path,
            volume: None,
            volume_root: None,
            image: None,
            lease: None,
            image_parent: None,
            initial_namespace: None,
            namespace: None,
            loop_device: None,
            mount_parent: None,
            mount_slot: None,
            control: None,
            walked_parents: Vec::new(),
            loop_configured: false,
            mounted: false,
            nondumpable_acquired: false,
            namespace_changed: false,
            release_authorized: false,
            effects_blocked: false,
            image_sync_attempted: false,
            uncertain: 0,
            closed_descriptors: 0,
            lease_closed_descriptors: 0,
            lease_uncertain: 0,
            owner_identity: None,
            _helper_terminal: None,
        }
    }
    fn from_capability(owner: LinuxNamespaceCapability, budget: LinuxStorageCloseBudget) -> Self {
        let budget = owner
            .close_budget
            .map_or(budget, |original| original.tighten(budget));
        let mut prefix = Self::new(owner.volume.path.clone(), budget);
        prefix.service_probe = owner.service_probe.clone();
        prefix.service_cleanup = true;
        prefix.volume = Some(owner.volume);
        prefix.image = Some(owner.image);
        prefix.lease = Some(LeaseChild::Live(owner.image_lease));
        prefix.image_parent = Some(owner.image_parent);
        prefix.initial_namespace = Some(owner.initial_namespace);
        prefix.namespace = Some(owner.namespace);
        prefix.loop_device = Some(owner.loop_device);
        prefix.loop_configured = true;
        prefix.mounted = true;
        prefix.nondumpable_acquired = owner.namespace_created;
        prefix.namespace_changed = owner.namespace_created;
        prefix.closed_descriptors = owner.acquisition_closed_descriptors;
        prefix.owner_identity = Some(NamespaceOwnerIdentity {
            _publication: owner.publication,
            _image_path: owner.image_path,
            _image_key: owner.image_key,
            _image_parent_key: owner.image_parent_key,
            _namespace_key: owner.namespace_key,
            _loop_number: owner.loop_number,
            _loop_rdev: owner.loop_rdev,
            _generation: owner.generation,
            _owner_pid: owner.owner_pid,
        });
        prefix
    }
    fn image(&self) -> &File {
        self.image.as_ref().expect("original image")
    }
    fn lease(&self) -> io::Result<&OriginalWriteLease> {
        match self.lease.as_ref() {
            Some(LeaseChild::Live(lease)) => Ok(lease),
            _ => Err(refusal("complete original image lease absent")),
        }
    }
    fn check_budget(&self) -> io::Result<()> {
        if let Some(probe) = &self.service_probe {
            probe.check(if self.service_cleanup { crate::LinuxStorageServicePhase::Owner }
                else { crate::LinuxStorageServicePhase::Work })?;
        }
        check_parent_budget(self.budget)
    }
    fn acquire_lease(&mut self) -> io::Result<()> {
        match OriginalWriteLease::acquire_retaining_for_service(self.image(), self.budget, self.service_probe.clone()) {
            Ok(lease) => {
                self.lease = Some(LeaseChild::Live(lease));
                Ok(())
            }
            Err(failure) => {
                let (error, failure) = failure.into_error_pair();
                self.lease = Some(LeaseChild::Acquiring(failure));
                Err(error)
            }
        }
    }
    fn open_directory(&mut self, path: &Path) -> io::Result<File> {
        if !path.is_absolute() {
            return Err(super::super::unsupported("absolute native parent required"));
        }
        self.check_budget()?;
        let root = CString::new("/").expect("fixed root");
        // SAFETY: terminated root, no variadic mode, actual non-symlink directory.
        let descriptor = unsafe {
            libc::open(
                root.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        self.walked_parents
            .push(super::super::owned_descriptor(descriptor)?);
        for component in path.components() {
            match component {
                std::path::Component::RootDir => {}
                std::path::Component::Normal(component) => {
                    let component = CString::new(component.as_bytes())
                        .map_err(|_| super::super::unsupported("NUL in native parent"))?;
                    self.check_budget()?;
                    let file = super::super::open_directory_at(
                        self.walked_parents.last().expect("original walking parent"),
                        &component,
                    )?;
                    // No validation, next open, or fallible operation precedes
                    // this transfer of the actual new component into custody.
                    self.walked_parents.push(file);
                }
                _ => return Err(super::super::unsupported("unsafe native parent component")),
            }
        }
        let final_file = self
            .walked_parents
            .last()
            .expect("original final directory");
        if !final_file.metadata()?.is_dir() {
            return Err(super::super::unsupported(
                "retained parent is not a directory",
            ));
        }
        super::super::key(final_file)?;
        self.check_budget()?;
        // Caller immediately installs this exact File in its named prefix slot.
        Ok(self.walked_parents.pop().expect("original final directory"))
    }
    fn acquire_volume(&mut self) -> io::Result<()> {
        if !self.mount_path.is_absolute()
            || self.mount_path.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            })
        {
            return Err(super::super::unsupported(
                "normalized absolute private root required",
            ));
        }
        // Capture the actual root immediately, before private/ext4/flock/key
        // or final verification can refuse this partial creator.
        let path = self.mount_path.clone();
        self.volume_root = Some(self.open_directory(&path)?);
        let root = self.volume_root.as_ref().expect("original volume root");
        private(root, true)?;
        super::ext4(root)?;
        self.check_budget()?;
        // SAFETY: same retained directory and pointer-free nonblocking flock.
        if unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let observation = super::PrivateVolumeObservation {
            root_key: super::super::key(root)?,
            runtime_mount_id: mount_id(root)?,
        };
        self.volume = Some(HeldPrivateVolume {
            root: super::super::UnixDirectory {
                file: self.volume_root.take().expect("original volume root"),
            },
            path: self.mount_path.clone(),
            observation,
        });
        self.volume.as_ref().expect("original volume").verify()
    }
    fn close_temporary(&mut self) -> io::Result<()> {
        for slot in [
            &mut self.control,
            &mut self.mount_slot,
            &mut self.mount_parent,
        ] {
            if self.budget.remaining().is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "namespace temporary close parent budget",
                ));
            }
            if let Some(file) = slot.take() {
                match close_original(file) {
                    Ok(()) => self.closed_descriptors += 1,
                    Err(error) => {
                        self.uncertain += 1;
                        return Err(error);
                    }
                }
            }
        }
        while !self.walked_parents.is_empty() {
            self.check_budget()?;
            let file = self.walked_parents.pop().expect("original walking parent");
            match close_original(file) {
                Ok(()) => self.closed_descriptors += 1,
                Err(error) => {
                    self.uncertain += 1;
                    return Err(error);
                }
            }
        }
        Ok(())
    }
    fn actual_closed(&self) -> bool {
        self.uncertain == 0
            && !self.loop_configured
            && !self.mounted
            && self.volume.is_none()
            && self.volume_root.is_none()
            && self.image.is_none()
            && self.lease.is_none()
            && self.image_parent.is_none()
            && self.initial_namespace.is_none()
            && self.namespace.is_none()
            && self.loop_device.is_none()
            && self.control.is_none()
            && self.mount_slot.is_none()
            && self.mount_parent.is_none()
            && self.walked_parents.is_empty()
    }
}

/// Successful ending of this actual namespace resource graph. This certifies
/// original resources only; it does not restore a process namespace/security
/// setting, delete persistent objects, or grant a new owner generation.
#[derive(Debug)]
pub struct ClosedLinuxNamespaceResources {
    descriptors: usize,
}
impl ClosedLinuxNamespaceResources {
    pub fn original_mount_and_loop_released(&self) -> bool {
        true
    }
    pub fn original_namespace_descriptors_closed(&self) -> bool {
        true
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.descriptors
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxNamespaceAcquireStage {
    Preflight,
    ImageParent,
    MountParent,
    MountSlot,
    ImageOpen,
    ImageAudit,
    InitialNamespace,
    SetDumpable,
    Unshare,
    PrivatePropagation,
    NamespaceDescriptor,
    ImageLease,
    LoopControl,
    LoopDevice,
    LoopConfigure,
    Mount,
    MountPermission,
    VolumeOpen,
    FinalOwnerAudit,
    Close,
}

/// Original partial acquisition, including the exact startup lease/task and
/// any already acquired loop/mount effects. No replacement owner is inferred.
#[must_use]
#[derive(Debug)]
pub struct LinuxNamespaceAcquireFailure {
    stage: LinuxNamespaceAcquireStage,
    terminal: LinuxNamespaceCloseFailure,
}
impl LinuxNamespaceAcquireFailure {
    pub fn stage(&self) -> LinuxNamespaceAcquireStage {
        self.stage
    }
    pub fn has_retained_originals(&self) -> bool {
        self.terminal.has_retained_originals()
    }
    pub fn budget(&self) -> LinuxStorageCloseBudget {
        self.terminal.budget()
    }
    pub fn actual_closed(&self) -> bool {
        self.terminal.actual_closed()
    }
    pub fn first_error(&self) -> &io::Error {
        self.terminal.first_error()
    }
    pub fn later_errors(&self) -> &[io::Error] {
        self.terminal.later_errors()
    }
    pub fn has_retained_mount_effects(&self) -> bool {
        self.terminal.has_retained_mount_effects()
    }
    pub fn close_remaining_with_budget(mut self, parent: LinuxStorageCloseBudget) -> Self {
        self.terminal = self.terminal.close_remaining_with_budget(parent);
        self
    }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let (error, terminal) = self.terminal.into_error_pair();
        self.terminal = terminal;
        (error, self)
    }
    pub fn retain_and_report(self) -> io::Error {
        self.terminal.retain_and_report()
    }
}

/// Ordered real errors and the retained original graph. Numeric close errors
/// are terminal uncertainty: neither their integer nor parent scope is retried.
#[must_use]
pub struct LinuxNamespaceCloseFailure {
    first: Option<io::Error>,
    later: Vec<io::Error>,
    prefix: Option<NamespacePrefix>,
}
impl std::fmt::Debug for LinuxNamespaceCloseFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("LinuxNamespaceCloseFailure")
            .field("first", &self.first)
            .field("later", &self.later)
            .field("actual_closed", &self.actual_closed())
            .field("retained_mount_effects", &self.has_retained_mount_effects())
            .field(
                "process_namespace_changed",
                &self.prefix.as_ref().is_some_and(|p| p.namespace_changed),
            )
            .field(
                "process_nondumpable_acquired",
                &self.prefix.as_ref().is_some_and(|p| p.nondumpable_acquired),
            )
            .field(
                "original_owner_identity_retained",
                &self
                    .prefix
                    .as_ref()
                    .is_some_and(|p| p.owner_identity.is_some()),
            )
            .finish()
    }
}
impl LinuxNamespaceCloseFailure {
    pub fn has_retained_originals(&self) -> bool {
        !self.actual_closed()
    }
    pub fn actual_released(&self) -> bool {
        self.actual_closed()
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.prefix.as_ref().map_or(0, |original| {
            original.closed_descriptors + original.lease_closed_descriptors
        })
    }
    pub fn original_mount_released(&self) -> bool {
        self.prefix.as_ref().is_none_or(|original| !original.mounted)
    }
    pub fn original_loop_released(&self) -> bool {
        self.prefix.as_ref().is_none_or(|original| !original.loop_configured)
    }
    pub fn close_remaining(self) -> Self {
        let budget = self.budget();
        self.close_remaining_with_budget(budget)
    }
    fn new(error: io::Error, prefix: NamespacePrefix) -> Self {
        Self {
            first: Some(error),
            later: Vec::new(),
            prefix: Some(prefix),
        }
    }
    fn note(&mut self, error: io::Error) {
        if self.first.is_none() {
            self.first = Some(error);
        } else {
            self.later.push(error);
        }
    }
    pub fn first_error(&self) -> &io::Error {
        self.first.as_ref().expect("original first error")
    }
    pub fn budget(&self) -> LinuxStorageCloseBudget {
        self.prefix
            .as_ref()
            .expect("original namespace prefix")
            .budget
    }
    pub fn later_errors(&self) -> &[io::Error] {
        &self.later
    }
    pub fn actual_closed(&self) -> bool {
        self.prefix
            .as_ref()
            .is_none_or(NamespacePrefix::actual_closed)
    }
    pub fn has_retained_mount_effects(&self) -> bool {
        self.prefix
            .as_ref()
            .is_some_and(|original| original.mounted || original.loop_configured)
    }
    fn advance(&mut self) {
        let admitted = (|| -> io::Result<_> {
            let Some(original) = &self.prefix else { return Ok(None); };
            if original.actual_closed() { return Ok(None); }
            original.service_probe.as_ref()
                .map(|probe| probe.begin(crate::LinuxStorageServicePhase::Owner)).transpose()
        })();
        let stamp = match admitted { Ok(stamp) => stamp, Err(error) => { self.note(error); return; } };
        self.advance_original();
        if let Err(error) = stamp.map_or(Ok(()), |stamp| stamp.finish()) { self.note(error); }
    }
    fn advance_original(&mut self) {
        let Some(mut original) = self.prefix.take() else {
            return;
        };
        if original.actual_closed() {
            self.prefix = Some(original);
            return;
        }
        // Keep all remaining scopes on every return, including timeouts and
        // uncertain actual close. This local closure never owns a substitute FD.
        let result = (|| -> io::Result<()> {
            original.check_budget()?;
            if original.uncertain != 0 || original.effects_blocked {
                return Ok(());
            }
            if original.mounted || original.loop_configured {
                // An incomplete creator or a failed original helper gate has
                // no authority to retry an unmount by pathname. Retain effects.
                if !original.release_authorized {
                    return Ok(());
                }
                let target = terminated(&original.mount_path)?;
                original.check_budget()?;
                if let Some(volume) = original.volume.take() {
                    let root = volume.root.file;
                    // SAFETY: release only the original cooperative root flock.
                    if unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_UN) } != 0 {
                        let error = io::Error::last_os_error();
                        // Preserve this original root even when unlock fails.
                        original.volume = Some(HeldPrivateVolume {
                            root: super::super::UnixDirectory { file: root },
                            path: volume.path,
                            observation: volume.observation,
                        });
                        original.effects_blocked = true;
                        return Err(error);
                    }
                    match close_original(root) {
                        Ok(()) => original.closed_descriptors += 1,
                        Err(error) => {
                            original.uncertain += 1;
                            return Err(error);
                        }
                    }
                }
                if original.mounted {
                    original.check_budget()?;
                    // SAFETY: original gate and root close succeeded in this
                    // same owned graph; never MNT_DETACH or retry a failed gate.
                    if unsafe { libc::umount2(target.as_ptr(), 0) } != 0 {
                        original.effects_blocked = true;
                        return Err(io::Error::last_os_error());
                    }
                    original.mounted = false;
                }
                if original.loop_configured {
                    original.check_budget()?;
                    // SAFETY: only successful original unmount authorizes clear.
                    if unsafe {
                        libc::ioctl(
                            original
                                .loop_device
                                .as_ref()
                                .expect("original loop")
                                .as_raw_fd(),
                            LOOP_CLR_FD,
                            0,
                        )
                    } != 0
                    {
                        original.effects_blocked = true;
                        return Err(io::Error::last_os_error());
                    }
                    original.loop_configured = false;
                }
            }
            if !original.image_sync_attempted {
                original.check_budget()?;
                original.image_sync_attempted = true;
                if let Some(image) = original.image.as_ref() {
                    if let Err(error) = image.sync_all() {
                        self.note(error);
                    }
                }
            }
            original.check_budget()?;
            if let Some(child) = original.lease.take() {
                match child {
                    LeaseChild::Live(lease) => {
                        match lease.close_retaining_with_budget(original.budget) {
                            Ok(closed) => original.lease_closed_descriptors = closed,
                            Err(failure) => original.lease = Some(LeaseChild::Closing(failure)),
                        }
                    }
                    LeaseChild::Acquiring(failure) => {
                        original.lease = Some(LeaseChild::Acquiring(
                            failure.close_remaining_with_budget(original.budget),
                        ));
                    }
                    LeaseChild::Closing(failure) => {
                        original.lease = Some(LeaseChild::Closing(
                            failure.close_remaining_with_budget(original.budget),
                        ));
                    }
                }
                if let Some(child) = original.lease.take() {
                    let (error, child, closed) = match child {
                        LeaseChild::Acquiring(failure) => {
                            let closed = failure.actual_closed();
                            let (error, failure) = failure.into_error_pair();
                            (error, LeaseChild::Acquiring(failure), closed)
                        }
                        LeaseChild::Closing(failure) => {
                            let closed = failure.actual_closed();
                            let (error, failure) = failure.into_error_pair();
                            (error, LeaseChild::Closing(failure), closed)
                        }
                        LeaseChild::Live(_) => unreachable!("terminal child state"),
                    };
                    if let Some(chain) = crate::UnixOriginalCloseAttempt::error_chain(&error) {
                        original.lease_closed_descriptors = chain.actual_closed_descriptors;
                        original.lease_uncertain = chain.uncertain_close_attempts;
                    }
                    self.note(error);
                    if !closed {
                        original.lease = Some(child);
                        return Ok(());
                    }
                }
            }
            // Only the actual terminated lease/watcher permits parent close.
            // Each taken File is consumed in one syscall; an error stops here.
            let service_probe = original.service_probe.clone();
            for slot in [
                &mut original.loop_device,
                &mut original.volume_root,
                &mut original.image,
                &mut original.image_parent,
                &mut original.namespace,
                &mut original.initial_namespace,
                &mut original.control,
                &mut original.mount_slot,
                &mut original.mount_parent,
            ] {
                if let Some(probe) = &service_probe { probe.check(crate::LinuxStorageServicePhase::Owner)?; }
                if original.budget.remaining().is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "namespace parent close budget exhausted",
                    ));
                }
                if let Some(file) = slot.take() {
                    match close_original(file) {
                        Ok(()) => original.closed_descriptors += 1,
                        Err(error) => {
                            original.uncertain += 1;
                            return Err(error);
                        }
                    }
                }
            }
            while !original.walked_parents.is_empty() {
                original.check_budget()?;
                let file = original
                    .walked_parents
                    .pop()
                    .expect("original walking parent");
                match close_original(file) {
                    Ok(()) => original.closed_descriptors += 1,
                    Err(error) => {
                        original.uncertain += 1;
                        return Err(error);
                    }
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.note(error);
        }
        // Even after successful resource ending, a real first error survives.
        self.prefix = Some(original);
    }
    pub fn close_remaining_with_budget(mut self, parent: LinuxStorageCloseBudget) -> Self {
        if let Some(original) = self.prefix.as_mut() {
            original.budget = original.budget.tighten(parent);
        }
        self.advance();
        self
    }
    pub fn into_error_pair(mut self) -> (io::Error, Self) {
        let first = self.first.take().expect("original namespace first error");
        let later = std::mem::take(&mut self.later);
        let (closed, uncertain, retained) = self.prefix.as_ref().map_or((0, 0, 0), |original| {
            (
                original.closed_descriptors + original.lease_closed_descriptors,
                original.uncertain + original.lease_uncertain,
                usize::from(!original.actual_closed()),
            )
        });
        let error = io::Error::new(
            first.kind(),
            crate::protected_artifact_unix::UnixIoErrorChain {
                first,
                later,
                actual_closed_descriptors: closed,
                uncertain_close_attempts: uncertain,
                retained_parent_scopes: retained,
            },
        );
        let (reported, retained) = crate::protected_artifact_unix::share_io_error(error);
        self.first = Some(retained);
        (reported, self)
    }
    pub fn retain_and_report(self) -> io::Error {
        let (reported, retained) = self.into_error_pair();
        // Drop retains only a graph that still has actual resources/effects.
        drop(retained);
        reported
    }
}
impl Drop for LinuxNamespaceCloseFailure {
    fn drop(&mut self) {
        if let Some(original) = self.prefix.take() {
            if !original.actual_closed() {
                let _ = Box::leak(Box::new(original));
            }
        }
    }
}
