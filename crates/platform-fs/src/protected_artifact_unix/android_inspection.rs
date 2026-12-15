//! Read-only preflight for a private artifact in the calling Android domain.
use super::{observe_fd, refuse, UnixOriginalCloseAttempt, UnixProtectedArtifactSource};
use std::{
    fs::{File, OpenOptions},
    io,
    mem::MaybeUninit,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, OpenOptionsExt},
    },
    path::Path,
};

const CONTEXT_BYTES: usize = 4096;
const PROC_FS: libc::c_long = 0x9fa0;
const SELINUX_FS: libc::c_long = 0xf97cff8c_u32 as libc::c_long;

#[derive(Eq, PartialEq)]
struct Caller {
    pid: libc::pid_t,
    tid: libc::pid_t,
    uid: libc::uid_t,
    euid: libc::uid_t,
    gid: libc::gid_t,
    egid: libc::gid_t,
}

impl Caller {
    fn current() -> Self {
        // SAFETY: these Bionic calls take no arguments and read current credentials.
        unsafe {
            Self {
                pid: libc::getpid(),
                tid: libc::gettid(),
                uid: libc::getuid(),
                euid: libc::geteuid(),
                gid: libc::getgid(),
                egid: libc::getegid(),
            }
        }
    }
}

fn security_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
}

fn security_observation(file: &File, magic: libc::c_long) -> io::Result<super::FileObservation> {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the original file owns the descriptor and fstatfs initializes stat on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful fstatfs call initialized the structure.
    if unsafe { stat.assume_init() }.f_type as libc::c_long != magic {
        return Err(refuse("unexpected Android security filesystem"));
    }
    observe_fd(file.as_raw_fd())
}

fn context(mut bytes: Vec<u8>) -> io::Result<String> {
    if bytes.len() > CONTEXT_BYTES {
        return Err(refuse("Android SELinux context exceeds bound"));
    }
    while matches!(bytes.last(), Some(0 | b'\n')) {
        bytes.pop();
    }
    if bytes.iter().filter(|b| **b == b':').count() < 3 || !bytes.iter().all(u8::is_ascii_graphic) {
        return Err(refuse("invalid Android SELinux context"));
    }
    String::from_utf8(bytes).map_err(|_| refuse("invalid Android SELinux context encoding"))
}

fn domain_context(file: &File) -> io::Result<String> {
    let mut bytes = vec![0; CONTEXT_BYTES + 1];
    let size = file.read_at(&mut bytes, 0)?;
    bytes.truncate(size);
    context(bytes)
}

fn file_context(file: &File) -> io::Result<String> {
    let mut bytes = vec![0; CONTEXT_BYTES + 1];
    // SAFETY: the file owns the FD and the attribute and bounded output buffer are live.
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"security.selinux".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if size < 0 {
        return Err(io::Error::last_os_error());
    }
    bytes.truncate(size as usize);
    context(bytes)
}

fn enforcing(file: &File) -> io::Result<()> {
    let mut bytes = [0; 3];
    let size = file.read_at(&mut bytes, 0)?;
    if !matches!(&bytes[..size], b"1" | b"1\n") {
        return Err(refuse("Android SELinux enforcing required"));
    }
    Ok(())
}

pub struct AndroidPrivateInput {
    pub effective_uid: u32,
    pub domain: String,
    pub file_context: String,
    pub bytes: usize,
    pub closed_descriptors: usize,
}

pub fn inspect_android_private_input(
    path: &Path,
    maximum: usize,
) -> io::Result<AndroidPrivateInput> {
    if maximum == 0 || maximum > 1024 * 1024 {
        return Err(refuse("Android input bound must be 1..1048576 bytes"));
    }
    let caller = Caller::current();
    let mut domain_fd = None;
    let mut enforce_fd = None;
    let mut input = None;
    let work = (|| {
        domain_fd = Some(security_file(Path::new(&format!(
            "/proc/self/task/{}/attr/current",
            caller.tid
        )))?);
        enforce_fd = Some(security_file(Path::new("/sys/fs/selinux/enforce"))?);
        let domain = domain_fd.as_ref().expect("opened domain");
        let state = enforce_fd.as_ref().expect("opened enforcing state");
        let domain_key = security_observation(domain, PROC_FS)?;
        let state_key = security_observation(state, SELINUX_FS)?;
        enforcing(state)?;
        let domain_before = domain_context(domain)?;
        input = Some(UnixProtectedArtifactSource::open_original(
            path, maximum, true,
        )?);
        let original = input.as_ref().expect("opened private file");
        let label = file_context(&original.file)?;
        let bytes = original.read_bounded()?;
        if original.key().uid != caller.euid
            || original.read_bounded()? != bytes
            || file_context(&original.file)? != label
            || Caller::current() != caller
            || security_observation(domain, PROC_FS)? != domain_key
            || security_observation(state, SELINUX_FS)? != state_key
            || domain_context(domain)? != domain_before
        {
            return Err(refuse(
                "Android credentials, SELinux context or original input changed",
            ));
        }
        enforcing(state)?;
        Ok((domain_before, label, bytes.len()))
    })();
    let mut close = UnixOriginalCloseAttempt::new();
    let observed = match work {
        Ok(value) => Some(value),
        Err(error) => {
            close.note_error(error);
            None
        }
    };
    if let Some(file) = input {
        close.append_result(file.close_retaining());
    }
    if let Some(file) = enforce_fd {
        close.close_file(file);
    }
    if let Some(file) = domain_fd {
        close.close_file(file);
    }
    let closed = close
        .finish()
        .map_err(|failure| failure.close_remaining().retain_and_report())?;
    let (domain, file_context, bytes) = observed.expect("successful observation and close");
    Ok(AndroidPrivateInput {
        effective_uid: caller.euid,
        domain,
        file_context,
        bytes,
        closed_descriptors: closed.actual_closed_descriptors(),
    })
}

// Native acquisition is separate from the read-only artifact observation above.
#[cfg(target_arch = "aarch64")]
mod native_issuer;
#[cfg(target_arch = "aarch64")]
pub use native_issuer::{close_android_original_tcp_stream,close_android_original_tcp_listener,
    AndroidReplacementRetention, AndroidReplacementRetentionFailure,
    AndroidReplacementRetentionTerminal, AndroidReplacementRetentionFacts,
    AndroidRequestTree, AndroidRequestTreeEntry, AndroidReceivedUpload, AndroidNativeResourcePrefix, AndroidNativeResourceAcquireFailure,
    AndroidNativeResourceCloseFailure, AndroidJournalOriginals, AndroidJournalAcquireFailure,
    AndroidReplacementJournalSqlite, AndroidReplacementJournalTerminal,
    AndroidJournalLayout, AndroidJournalSqlite, AndroidJournalSqliteFailure, AndroidJournalSqliteClosed,
    AndroidJournalSqliteWork, AndroidCasIo, AndroidCasStage, AndroidCasPublication, AndroidCasPublicationFacts,
    AndroidTargetCreator, AndroidTargetCreatorFacts, AndroidTargetLineage,
    AndroidFileCopyBinding, AndroidFileCopyObservation, AndroidFileCopyLineage, AndroidFileCopyTransition, AndroidFileCopyContentRead, AndroidFileCopyMembership, AndroidFileCopyFacts, AndroidFileCopyIo, AndroidFileCopyTerminal,
    AndroidFileDeleteBinding, AndroidFileDeleteObservation, AndroidFileDeleteFacts, AndroidFileDeleteTransition, AndroidFileDeleteContentRead, AndroidFileDeleteMembership, AndroidFileDeleteIo, AndroidFileDeleteTerminal,
    AndroidDirectoryBinding, AndroidDirectoryObservation, AndroidDirectoryFacts, AndroidDirectoryTransition, AndroidDirectoryIo, AndroidDirectoryTerminal,
    AndroidReplacementSlotObservation, AndroidReplacementObservationScope, AndroidReplacementSlotObservations};
