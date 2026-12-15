//! Kernel-credential control bound to one held private state directory.
//! Abstract Unix sockets have no stale pathname or reusable PID-file authority.
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::MetadataExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalControlOperation {
    Status,
    Stop,
    ProbeWebDav(String),
}

const PROBE_PREFIX: &[u8] = b"PROBE ";
const MAX_EXPORT_BYTES: usize = 64;
const MAX_COMMAND_BYTES: usize = PROBE_PREFIX.len() + MAX_EXPORT_BYTES + 1;

fn valid_export(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= MAX_EXPORT_BYTES
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(byte))
}

fn refuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn private_directory(path: &Path, retained: &File) -> io::Result<(u64, u64, u32)> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(refuse("exact absolute local control directory required"));
    }
    let current = std::fs::symlink_metadata(path)?;
    let original = retained.metadata()?;
    // SAFETY: geteuid is a pointer-free query of this process's actual identity.
    let uid = unsafe { libc::geteuid() };
    if !current.is_dir()
        || current.file_type().is_symlink()
        || !original.is_dir()
        || original.uid() != uid
        || original.mode() & 0o077 != 0
        || current.dev() != original.dev()
        || current.ino() != original.ino()
        || current.uid() != uid
        || current.mode() & 0o077 != 0
    {
        return Err(refuse("original private local control directory changed"));
    }
    Ok((original.dev(), original.ino(), uid))
}

fn address(identity: (u64, u64, u32)) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let name = format!(
        "sync-extend.control.v1.{}.{}.{}",
        identity.2, identity.0, identity.1
    );
    // SAFETY: a zero-initialized sockaddr_un has valid integer and byte fields.
    let mut value: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if name.len() + 1 > value.sun_path.len() {
        return Err(refuse("local control address byte bound"));
    }
    value.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (target, byte) in value.sun_path[1..].iter_mut().zip(name.bytes()) {
        *target = byte as libc::c_char;
    }
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len();
    let length = libc::socklen_t::try_from(length)
        .map_err(|_| refuse("local control address integer bound"))?;
    Ok((value, length))
}

fn peer(stream: &UnixStream, owner: u32) -> io::Result<u32> {
    let mut value = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut size = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>())
        .map_err(|_| refuse("local control credential size"))?;
    // SAFETY: live Unix socket; output points to a correctly sized ucred and
    // getsockopt receives the exact writable size field for SO_PEERCRED.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            value.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if size as usize != std::mem::size_of::<libc::ucred>() {
        return Err(refuse("local control credential shape differs"));
    }
    // SAFETY: successful getsockopt returned exactly one initialized ucred.
    let value = unsafe { value.assume_init() };
    if value.uid != owner || value.pid <= 1 {
        return Err(refuse("local control peer has another kernel owner"));
    }
    u32::try_from(value.pid).map_err(|_| refuse("local control kernel PID bound"))
}

pub struct LocalControlListener {
    listener: UnixListener,
    directory: File,
    path: PathBuf,
    identity: (u64, u64, u32),
}

impl LocalControlListener {
    pub fn verify_original(&self) -> io::Result<()> {
        if private_directory(&self.path, &self.directory)? != self.identity {
            return Err(refuse("original stopped control owner changed"));
        }
        Ok(())
    }
    /// Consume the original stopped-owner socket and directory exactly once.
    pub fn close_retaining(self) -> Result<crate::ClosedUnixOriginalResources, crate::UnixOriginalResourceCloseFailure> {
        use std::os::fd::IntoRawFd;
        let mut close = crate::UnixOriginalCloseAttempt::new();
        if let Err(error) = private_directory(&self.path, &self.directory).and_then(|key|
            if key == self.identity { Ok(()) } else { Err(refuse("control original changed at close")) }) {
            close.note_error(error);
        }
        // SAFETY: consume the sole listener into a File solely for the shared
        // once-only close accumulator. No second socket owner survives.
        close.close_file(unsafe { File::from_raw_fd(self.listener.into_raw_fd()) });
        close.close_file(self.directory);
        close.finish()
    }

    pub fn bind(path: &Path) -> io::Result<Self> {
        let directory = crate::UnixPrivateConfig::acquire_control_owner_closed(path)?;
        let mut listener = None;
        let checked = (|| {
        let identity = private_directory(path, &directory)?;
        let (address, length) = address(identity)?;
        // SAFETY: pointer-free socket creation yields one owned close-on-exec fd.
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the newly created descriptor transfers sole close ownership.
        listener = Some(unsafe { UnixListener::from_raw_fd(fd) });
        let original = listener.as_ref().expect("created original control listener");
        // SAFETY: the sockaddr_un remains live for this bind call, and length
        // contains precisely the abstract-name bytes initialized above.
        if unsafe {
            libc::bind(
                original.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                length,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: live bound listener and fixed bounded backlog, no pointers.
        if unsafe { libc::listen(original.as_raw_fd(), 4) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(identity)
        })();
        let identity = match checked {
            Ok(identity) => identity,
            Err(error) => {
                use std::os::fd::IntoRawFd;
                let mut close = crate::UnixOriginalCloseAttempt::new(); close.note_error(error);
                if let Some(listener) = listener {
                    // SAFETY: sole owned socket transferred for once-only close.
                    close.close_file(unsafe { File::from_raw_fd(listener.into_raw_fd()) });
                }
                close.close_file(directory);
                return Err(close.finish().err().expect("control bind first error").retain_and_report());
            }
        };
        Ok(Self {
            listener:listener.expect("bound original control listener"),
            directory,
            path: path.to_owned(),
            identity,
        })
    }

    pub fn accept(&self) -> io::Result<Option<LocalControlConnection>> {
        if private_directory(&self.path, &self.directory)? != self.identity {
            return Err(refuse("local control original directory identity differs"));
        }
        let (stream, _) = match self.listener.accept() {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(error),
        };
        peer(&stream, self.identity.2)?;
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_millis(250)))?;
        stream.set_write_timeout(Some(Duration::from_millis(250)))?;
        Ok(Some(LocalControlConnection { stream }))
    }
}

pub struct LocalControlConnection {
    stream: UnixStream,
}

impl LocalControlConnection {
    pub fn operation(&mut self) -> io::Result<LocalControlOperation> {
        let mut bytes = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            let mut byte = [0];
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || bytes.len() >= MAX_COMMAND_BYTES {
                return Err(refuse("bounded local control command required"));
            }
            self.stream.set_read_timeout(Some(remaining))?;
            if self.stream.read(&mut byte)? != 1 {
                return Err(refuse("bounded local control command required"));
            }
            bytes.push(byte[0]);
            if byte[0] == b'\n' {
                return match bytes.as_slice() {
                    b"STATUS\n" => Ok(LocalControlOperation::Status),
                    b"STOP\n" => Ok(LocalControlOperation::Stop),
                    line => match line
                        .strip_suffix(b"\n")
                        .and_then(|line| line.strip_prefix(PROBE_PREFIX))
                    {
                        Some(name) if valid_export(name) => Ok(LocalControlOperation::ProbeWebDav(
                            String::from_utf8(name.to_vec())
                                .map_err(|_| refuse("invalid WebDAV export name"))?,
                        )),
                        _ => Err(refuse("unknown local control command")),
                    },
                };
            }
        }
    }

    pub fn respond(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > 4096 || !bytes.ends_with(b"\n") {
            return Err(refuse("bounded complete local control response required"));
        }
        self.stream.write_all(bytes)
    }
}

pub struct LocalControlResponse {
    pub peer_pid: u32,
    pub bytes: Vec<u8>,
}

pub fn request_local_control(
    path: &Path,
    operation: LocalControlOperation,
) -> io::Result<LocalControlResponse> {
    // A client holds the exact directory but does not acquire the server lock.
    let directory = super::unix_noreplace::open_control_directory(path)?;
    let identity = private_directory(path, &directory)?;
    let (address, length) = address(identity)?;
    // SAFETY: pointer-free socket creation yields one owned close-on-exec fd.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the new descriptor transfers sole close ownership to UnixStream.
    let mut stream = unsafe { UnixStream::from_raw_fd(fd) };
    let timeout = if matches!(&operation, LocalControlOperation::ProbeWebDav(_)) {
        5
    } else {
        2
    };
    stream.set_read_timeout(Some(Duration::from_secs(timeout)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    // SAFETY: live sockaddr_un with the precisely initialized abstract-name length.
    if unsafe {
        libc::connect(
            stream.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let peer_pid = peer(&stream, identity.2)?;
    match operation {
        LocalControlOperation::Status => stream.write_all(b"STATUS\n")?,
        LocalControlOperation::Stop => stream.write_all(b"STOP\n")?,
        LocalControlOperation::ProbeWebDav(name) if valid_export(name.as_bytes()) => {
            let mut line = Vec::with_capacity(MAX_COMMAND_BYTES);
            line.extend_from_slice(PROBE_PREFIX);
            line.extend_from_slice(name.as_bytes());
            line.push(b'\n');
            stream.write_all(&line)?;
        }
        LocalControlOperation::ProbeWebDav(_) => return Err(refuse("invalid WebDAV export name")),
    }
    let mut bytes = Vec::new();
    (&mut stream).take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 || !bytes.ends_with(b"\n") {
        return Err(refuse("local control response byte bound or incomplete"));
    }
    if private_directory(path, &directory)? != identity {
        return Err(refuse("local control client directory changed"));
    }
    Ok(LocalControlResponse { peer_pid, bytes })
}
