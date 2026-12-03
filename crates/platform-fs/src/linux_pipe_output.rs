//! A borrowed stdout pipe and a separate, owned nonblocking description.
//! No F_SETFL touches the inherited open-file description. Files, devices,
//! sockets and terminals are refused before the caller acquires native owners.
use crate::{ClosedUnixOriginalResources, UnixOriginalCloseAttempt, UnixOriginalResourceCloseFailure};
use std::{fs::File, io::{self, Write}, mem::MaybeUninit,
    os::fd::{AsRawFd, FromRawFd, RawFd}};

#[derive(Clone, Copy, PartialEq, Eq)]
struct PipeKey { device: libc::dev_t, inode: libc::ino_t, kind: libc::mode_t }
fn key(fd: RawFd) -> io::Result<PipeKey> {
    let mut value = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat only observes this borrowed descriptor and initializes value.
    if unsafe { libc::fstat(fd, value.as_mut_ptr()) } != 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: successful fstat initialized the complete structure.
    let value = unsafe { value.assume_init() };
    let result = PipeKey { device:value.st_dev, inode:value.st_ino, kind:value.st_mode & libc::S_IFMT };
    if result.kind != libc::S_IFIFO { return Err(io::Error::other("bounded Storage stdout requires an actual pipe")); }
    Ok(result)
}
fn flags(fd: RawFd, command: libc::c_int) -> io::Result<libc::c_int> {
    // SAFETY: these read-only fcntl commands take no additional argument.
    let result = unsafe { libc::fcntl(fd, command) };
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

pub struct LinuxPipeOutput {
    file: Option<File>, inherited_fd: RawFd, inherited_key: PipeKey, inherited_flags: libc::c_int,
    atomic_bytes: usize,
}
impl LinuxPipeOutput {
    pub fn acquire_stdout() -> Result<Self, UnixOriginalResourceCloseFailure> { Self::acquire(libc::STDOUT_FILENO, c"/proc/thread-self/fd/1") }
    pub fn acquire_stderr() -> Result<Self, UnixOriginalResourceCloseFailure> { Self::acquire(libc::STDERR_FILENO, c"/proc/thread-self/fd/2") }
    fn acquire(inherited_fd: RawFd, path: &std::ffi::CStr) -> Result<Self, UnixOriginalResourceCloseFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        let mut owned = None;
        let acquired = (|| -> io::Result<Self> {
            let inherited_key = key(inherited_fd)?;
            let inherited_flags = flags(inherited_fd, libc::F_GETFL)?;
            if inherited_flags & libc::O_ACCMODE == libc::O_RDONLY {
                return Err(io::Error::other("Storage stdout pipe is not writable"));
            }
            // SAFETY: fixed NUL-terminated proc path; O_NONBLOCK applies to a
            // new open-file description, not a dup of the inherited stdout.
            let fd = unsafe { libc::open(path.as_ptr(),
                libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if fd < 0 { return Err(io::Error::last_os_error()); }
            // SAFETY: open returned this new, exclusively owned descriptor.
            owned = Some(unsafe { File::from_raw_fd(fd) });
            // SAFETY: fpathconf observes the live owned pipe descriptor.
            let atomic_bytes = unsafe { libc::fpathconf(fd, libc::_PC_PIPE_BUF) };
            let atomic_bytes = usize::try_from(atomic_bytes).ok().filter(|size| *size >= 512)
                .ok_or_else(|| io::Error::other("actual pipe atomic write bound unavailable"))?;
            let result = Self { file:owned.take(), inherited_fd, inherited_key, inherited_flags, atomic_bytes };
            if let Err(error) = result.verify() {
                owned = result.into_file(); return Err(error);
            }
            Ok(result)
        })();
        match acquired {
            Ok(output) => Ok(output),
            Err(error) => {
                close.note_error(error);
                if let Some(file) = owned { close.close_file(file); }
                Err(close.finish().expect_err("recorded acquisition error"))
            }
        }
    }
    fn into_file(mut self) -> Option<File> { self.file.take() }
    pub fn verify(&self) -> io::Result<()> {
        let fd = self.file.as_ref().ok_or_else(|| io::Error::other("output descriptor consumed"))?.as_raw_fd();
        if key(self.inherited_fd)? != self.inherited_key || key(fd)? != self.inherited_key
            || flags(self.inherited_fd, libc::F_GETFL)? != self.inherited_flags
            || flags(fd, libc::F_GETFL)? & (libc::O_ACCMODE | libc::O_NONBLOCK)
                != libc::O_WRONLY | libc::O_NONBLOCK
            || flags(fd, libc::F_GETFD)? & libc::FD_CLOEXEC == 0 {
            return Err(io::Error::other("actual stdout pipe identity or original/owned flags changed"));
        }
        Ok(())
    }
    /// At most PIPE_BUF bytes: an actual nonblocking pipe write cannot wait
    /// for the reader. WouldBlock is returned to the owning executor.
    pub fn try_write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.verify()?;
        let count = bytes.len().min(self.atomic_bytes);
        self.file.as_mut().expect("verified output descriptor").write(&bytes[..count])
    }
    pub fn close_retaining(mut self) -> Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        // Inherited flags were never modified; a mismatch is preserved, never
        // 'restored' over a third party's new settings.
        if let Err(error) = self.verify() { close.note_error(error); }
        if let Some(file) = self.file.take() { close.close_file(file); }
        close.finish()
    }
}
impl Drop for LinuxPipeOutput {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let mut close = UnixOriginalCloseAttempt::new(); close.close_file(file);
            if let Err(failure) = close.finish() { let _ = Box::leak(Box::new(failure)); }
        }
    }
}
