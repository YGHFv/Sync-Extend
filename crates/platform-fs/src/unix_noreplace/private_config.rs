//! Bounded configuration replacement under the original owner-private parent.
//! A caller must retain its actual service/control owner while invoking replace.
use super::{key, name, owned_descriptor, UnixDirectory, UnixFileKey};
use std::{
    fs::File,
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
    path::{Component, Path, PathBuf},
};

const MAXIMUM: usize = 65_536;

fn refuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn private(file: &File, directory: bool) -> io::Result<()> {
    let metadata = file.metadata()?;
    // SAFETY: geteuid is a pointer-free query of the current effective identity.
    let uid = unsafe { libc::geteuid() };
    if metadata.uid() != uid
        || metadata.mode() & 0o7777 != if directory { 0o700 } else { 0o600 }
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file() || metadata.nlink() != 1
        }
    {
        return Err(refuse("same-UID private configuration object required"));
    }
    Ok(())
}

fn open_at(parent: &File, component: &std::ffi::CString, flags: i32) -> io::Result<File> {
    // SAFETY: original parent and counted single component; an explicit mode is
    // supplied for O_CREAT, and O_NOFOLLOW prevents adopting a symbolic link.
    owned_descriptor(unsafe {
        libc::openat(
            parent.as_raw_fd(),
            component.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600 as libc::mode_t,
        )
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Observation {
    key: UnixFileKey,
    bytes: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn observation(file: &File) -> io::Result<Observation> {
    private(file, false)?;
    let metadata = file.metadata()?;
    if metadata.len() > MAXIMUM as u64 {
        return Err(refuse("private configuration byte bound"));
    }
    Ok(Observation {
        key: key(file)?,
        bytes: metadata.len(),
        modified: (metadata.mtime(), metadata.mtime_nsec()),
        changed: (metadata.ctime(), metadata.ctime_nsec()),
    })
}

pub struct UnixPrivateConfig {
    directory: UnixDirectory,
    parent: PathBuf,
    parent_key: UnixFileKey,
    component: std::ffi::CString,
    source: File,
    observed: Observation,
}

pub struct UnixPrivateConfigReplacement {
    pub backup: PathBuf,
    pub bytes: usize,
    pub identity: UnixFileKey,
}

#[derive(Debug)]
pub struct UnixPrivateConfigReplaceFailure {
    pub error: io::Error,
    pub may_have_committed: bool,
    pub backup: Option<PathBuf>,
    pub staged: Option<PathBuf>,
}

impl std::fmt::Display for UnixPrivateConfigReplaceFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "private configuration update failed (may_have_committed={}): {}",
            self.may_have_committed, self.error
        )
    }
}
impl std::error::Error for UnixPrivateConfigReplaceFailure {}

impl UnixPrivateConfig {
    pub fn observe_directory(path: &Path) -> io::Result<(u64, u64, u32)> {
        let directory = UnixDirectory::open(path)?;
        private(&directory.file, true)?;
        let key = directory.key()?;
        Ok((key.device, key.inode, directory.file.metadata()?.uid()))
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        if path.components().collect::<PathBuf>().as_os_str() != path.as_os_str()
            || !path.is_absolute()
            || path
                .components()
                .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
        {
            return Err(refuse("exact absolute private configuration path required"));
        }
        let parent = path
            .parent()
            .ok_or_else(|| refuse("private configuration parent absent"))?
            .to_owned();
        let directory = UnixDirectory::open(&parent)?;
        private(&directory.file, true)?;
        let component = name(
            path.file_name()
                .and_then(|part| part.to_str())
                .ok_or_else(|| refuse("private configuration filename"))?,
        )?;
        let source = open_at(&directory.file, &component, libc::O_RDONLY)?;
        let observed = observation(&source)?;
        let value = Self {
            parent_key: directory.key()?,
            directory,
            parent,
            component,
            source,
            observed,
        };
        value.verify()?;
        Ok(value)
    }

    pub fn identity(&self) -> UnixFileKey {
        self.observed.key
    }

    pub fn verify(&self) -> io::Result<()> {
        private(&self.directory.file, true)?;
        let current = UnixDirectory::open(&self.parent)?;
        private(&current.file, true)?;
        let slot = open_at(&self.directory.file, &self.component, libc::O_RDONLY)?;
        if current.key()? != self.parent_key
            || self.directory.key()? != self.parent_key
            || observation(&self.source)? != self.observed
            || observation(&slot)? != self.observed
        {
            return Err(refuse("original configuration parent or file changed"));
        }
        Ok(())
    }

    pub fn read(&self) -> io::Result<Vec<u8>> {
        self.verify()?;
        let mut bytes = vec![0; self.observed.bytes as usize];
        self.source.read_exact_at(&mut bytes, 0)?;
        self.verify()?;
        Ok(bytes)
    }

    pub fn replace(
        &self,
        expected: &[u8],
        replacement: &[u8],
    ) -> Result<UnixPrivateConfigReplacement, UnixPrivateConfigReplaceFailure> {
        let mut failure = UnixPrivateConfigReplaceFailure {
            error: refuse("private configuration preflight"),
            may_have_committed: false,
            backup: None,
            staged: None,
        };
        let result = (|| {
            if replacement.is_empty() || replacement.len() > MAXIMUM || self.read()? != expected {
                return Err(refuse(
                    "private configuration exact expected bytes or size differ",
                ));
            }
            // Cooperating configuration writers share this original directory
            // flock. It is additional to the caller's actual service owner gate.
            // SAFETY: live original directory, nonblocking flock has no pointers.
            if unsafe {
                libc::flock(
                    self.directory.file.as_raw_fd(),
                    libc::LOCK_EX | libc::LOCK_NB,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).map_err(io::Error::other)?;
            let id = random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let backup_name = format!(".sync-extend-config-{id}.backup");
            let staged_name = format!(".sync-extend-config-{id}.stage");
            let backup_component = name(&backup_name)?;
            let staged_component = name(&staged_name)?;
            let mut backup = open_at(
                &self.directory.file,
                &backup_component,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            )?;
            failure.backup = Some(self.parent.join(&backup_name));
            backup.write_all(expected)?;
            backup.sync_all()?;
            private(&backup, false)?;
            let backup_observation = observation(&backup)?;
            let mut backup_bytes = vec![0; expected.len()];
            backup.read_exact_at(&mut backup_bytes, 0)?;
            let backup_slot = open_at(&self.directory.file, &backup_component, libc::O_RDONLY)?;
            if backup_bytes != expected || observation(&backup_slot)? != backup_observation {
                return Err(refuse("configuration backup changed before publication"));
            }
            self.directory.sync()?;
            let mut staged = open_at(
                &self.directory.file,
                &staged_component,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            )?;
            failure.staged = Some(self.parent.join(&staged_name));
            staged.write_all(replacement)?;
            staged.sync_all()?;
            let staged_observation = observation(&staged)?;
            let mut readback = vec![0; replacement.len()];
            staged.read_exact_at(&mut readback, 0)?;
            if readback != replacement || self.read()? != expected {
                return Err(refuse("configuration changed before publication"));
            }
            let backup_slot = open_at(&self.directory.file, &backup_component, libc::O_RDONLY)?;
            let stage_slot = open_at(&self.directory.file, &staged_component, libc::O_RDONLY)?;
            if observation(&stage_slot)? != staged_observation
                || observation(&backup_slot)? != backup_observation
            {
                return Err(refuse("configuration stage changed before publication"));
            }
            // SAFETY: both names are single components under the same original
            // private parent FD. Rename atomically publishes the complete file.
            if unsafe {
                libc::renameat(
                    self.directory.file.as_raw_fd(),
                    staged_component.as_ptr(),
                    self.directory.file.as_raw_fd(),
                    self.component.as_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            failure.may_have_committed = true;
            self.directory.sync()?;
            let published = open_at(&self.directory.file, &self.component, libc::O_RDONLY)?;
            // Rename may change ctime. The original stage FD and named target
            // must still identify the same private inode, length and bytes.
            private(&published, false)?;
            let current = UnixDirectory::open(&self.parent)?;
            if current.key()? != self.parent_key
                || key(&published)? != key(&staged)?
                || published.metadata()?.len() != replacement.len() as u64
            {
                return Err(refuse("published configuration original identity differs"));
            }
            let mut published_bytes = vec![0; replacement.len()];
            published.read_exact_at(&mut published_bytes, 0)?;
            if published_bytes != replacement {
                return Err(refuse("published configuration bytes differ"));
            }
            let backup_slot = open_at(&self.directory.file, &backup_component, libc::O_RDONLY)?;
            let mut backup_bytes = vec![0; expected.len()];
            backup_slot.read_exact_at(&mut backup_bytes, 0)?;
            if observation(&backup_slot)? != backup_observation || backup_bytes != expected {
                return Err(refuse("configuration backup changed after publication"));
            }
            Ok(UnixPrivateConfigReplacement {
                backup: self.parent.join(backup_name),
                bytes: replacement.len(),
                identity: key(&published)?,
            })
        })();
        result.map_err(|error| {
            failure.error = error;
            failure
        })
    }
}
