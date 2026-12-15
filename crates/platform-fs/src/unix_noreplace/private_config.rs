//! Bounded configuration replacement under the original owner-private parent.
//! A caller must retain its actual service/control owner while invoking replace.
use super::{key, name, owned_descriptor, open_directory_at, UnixDirectory, UnixFileKey};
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

// Account operations must observe close errors on intermediate ancestor FDs as
// well as the final retained parent. Keep this change local to private config.
fn open_directory_closed(path: &Path) -> io::Result<UnixDirectory> {
    use std::os::unix::ffi::OsStrExt;
    let components = path.components().collect::<Vec<_>>();
    if !path.is_absolute() || components.len() > 128 || components.iter().any(|part|
        !matches!(part, Component::RootDir | Component::Normal(_))) {
        return Err(refuse("bounded exact private configuration parent required"));
    }
    let root = std::ffi::CString::new("/").expect("fixed root");
    // SAFETY: fixed terminated path and directory-only nonfollowing flags.
    let mut current = Some(owned_descriptor(unsafe { libc::open(root.as_ptr(),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW) })?);
    let mut close = crate::UnixOriginalCloseAttempt::new();
    let result = (|| -> io::Result<()> {
        for part in components {
            if let Component::Normal(part) = part {
                let component = std::ffi::CString::new(part.as_bytes()).map_err(io::Error::other)?;
                let next = open_directory_at(current.as_ref().expect("retained ancestor"), &component)?;
                close.close_file(current.replace(next).expect("original ancestor"));
                if close.has_retained_originals() { return Err(refuse("private ancestor close uncertain")); }
            }
        }
        if !current.as_ref().expect("original parent").metadata()?.is_dir() {
            return Err(refuse("original private parent is not a directory"));
        }
        Ok(())
    })();
    if let Err(error) = result {
        close.note_error(error);
        if let Some(file) = current.take() { close.close_file(file); }
    }
    match close.finish() {
        Ok(_) => Ok(UnixDirectory { file:current.expect("retained original parent") }),
        Err(failure) => Err(failure.retain_and_report()),
    }
}

fn acquire_control_owner_closed(path: &Path) -> io::Result<File> {
    let directory = open_directory_closed(path)?;
    let checked = (|| {
        private(&directory.file, true)?;
        // SAFETY: live original directory; no pointer arguments.
        if unsafe { libc::flock(directory.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if let Err(error) = checked {
        let mut close = crate::UnixOriginalCloseAttempt::new(); close.note_error(error);
        close.close_file(directory.file);
        return Err(close.finish().err().expect("control acquire first error").retain_and_report());
    }
    Ok(directory.file)
}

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
    pub(crate) fn acquire_control_owner_closed(path: &Path) -> io::Result<File> {
        acquire_control_owner_closed(path)
    }
    /// Closing the original is separate from checking its named slot: a
    /// successful gateway replace legitimately removes the original slot.
    pub fn close_retaining(self) -> Result<crate::ClosedUnixOriginalResources, crate::UnixOriginalResourceCloseFailure> {
        let mut close = crate::UnixOriginalCloseAttempt::new();
        // nlink may now be zero after a successful replacement. Closing does
        // not re-adopt a named slot and must not mistake that effect for a
        // failed close or reopen the old name.
        close.close_file(self.source);
        close.close_file(self.directory.file);
        close.finish()
    }

    /// Same publication protocol as replace, with explicit custody of every
    /// new backup/stage/readback FD and no implicit close-based success.
    pub fn replace_closed(&self, expected: &[u8], replacement: &[u8])
        -> Result<UnixPrivateConfigReplacement, UnixPrivateConfigReplaceFailure> {
        let mut files: Vec<File> = Vec::new();
        let mut backup_path = None;
        let mut stage_path = None;
        let mut committed = false;
        let result = (|| -> io::Result<UnixPrivateConfigReplacement> {
            if replacement.is_empty() || replacement.len() > MAXIMUM || self.read()? != expected {
                return Err(refuse("private configuration exact bytes or bound differ"));
            }
            // SAFETY: original directory retained for this complete operation.
            if unsafe { libc::flock(self.directory.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut random = [0; 16]; getrandom::fill(&mut random).map_err(io::Error::other)?;
            let id = random.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
            let backup_name = name(&format!(".sync-extend-config-{id}.backup"))?;
            let stage_name = name(&format!(".sync-extend-config-{id}.stage"))?;
            files.push(open_at(&self.directory.file, &backup_name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?);
            backup_path = Some(self.parent.join(backup_name.to_str().map_err(io::Error::other)?));
            // SAFETY: original fresh CREATE; establish exact owner-only mode
            // even under a more restrictive process umask.
            if unsafe { libc::fchmod(files[0].as_raw_fd(), 0o600) } != 0 { return Err(io::Error::last_os_error()); }
            files[0].write_all(expected)?; files[0].sync_all()?;
            let backup_observed = observation(&files[0])?;
            let mut actual = vec![0; expected.len()]; files[0].read_exact_at(&mut actual, 0)?;
            if actual != expected { return Err(refuse("private backup original readback differs")); }
            self.directory.sync()?;
            files.push(open_at(&self.directory.file, &stage_name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?);
            stage_path = Some(self.parent.join(stage_name.to_str().map_err(io::Error::other)?));
            // SAFETY: same original stage CREATE, never a reopened path.
            if unsafe { libc::fchmod(files[1].as_raw_fd(), 0o600) } != 0 { return Err(io::Error::last_os_error()); }
            files[1].write_all(replacement)?; files[1].sync_all()?;
            let staged_observed = observation(&files[1])?;
            actual.resize(replacement.len(), 0); files[1].read_exact_at(&mut actual, 0)?;
            if actual != replacement || self.read()? != expected { return Err(refuse("private stage original readback differs")); }
            files.push(open_at(&self.directory.file, &backup_name, libc::O_RDONLY)?);
            files.push(open_at(&self.directory.file, &stage_name, libc::O_RDONLY)?);
            if observation(&files[2])? != backup_observed || observation(&files[3])? != staged_observed {
                return Err(refuse("private publication slots changed"));
            }
            // SAFETY: terminated single components of the same original parent.
            if unsafe { libc::renameat(self.directory.file.as_raw_fd(), stage_name.as_ptr(),
                self.directory.file.as_raw_fd(), self.component.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            committed = true;
            self.directory.sync()?;
            files.push(open_at(&self.directory.file, &self.component, libc::O_RDONLY)?);
            files.push(open_at(&self.directory.file, &backup_name, libc::O_RDONLY)?);
            private(&files[4], false)?;
            if key(&files[4])? != key(&files[1])? || files[4].metadata()?.len() != replacement.len() as u64
                || observation(&files[5])? != backup_observed {
                return Err(refuse("private published original identities differ"));
            }
            actual.resize(replacement.len(), 0); files[4].read_exact_at(&mut actual, 0)?;
            if actual != replacement { return Err(refuse("private published readback differs")); }
            actual.resize(expected.len(), 0); files[5].read_exact_at(&mut actual, 0)?;
            if actual != expected { return Err(refuse("private backup final readback differs")); }
            let current = open_directory_closed(&self.parent)?;
            let same = current.key().map(|value| value == self.parent_key);
            files.push(current.file);
            if !same? { return Err(refuse("private original parent moved")); }
            Ok(UnixPrivateConfigReplacement { backup: backup_path.clone().expect("created backup"),
                bytes: replacement.len(), identity: key(&files[4])? })
        })();
        let mut close = crate::UnixOriginalCloseAttempt::new();
        let published = match result { Ok(value) => Some(value), Err(error) => { close.note_error(error); None } };
        for file in files.into_iter().rev() { close.close_file(file); }
        match close.finish() {
            Ok(_) => Ok(published.expect("successful operation and close")),
            Err(failure) => Err(UnixPrivateConfigReplaceFailure { error: failure.retain_and_report(),
                may_have_committed: committed, backup: backup_path, staged: stage_path }),
        }
    }

    pub fn observe_directory(path: &Path) -> io::Result<(u64, u64, u32)> {
        let directory = open_directory_closed(path)?;
        let result = (|| {
            private(&directory.file, true)?;
            let key = directory.key()?;
            Ok((key.device, key.inode, directory.file.metadata()?.uid()))
        })();
        let mut close = crate::UnixOriginalCloseAttempt::new();
        let value = match result { Ok(value) => Some(value), Err(error) => { close.note_error(error); None } };
        close.close_file(directory.file);
        close.finish().map_err(crate::UnixOriginalResourceCloseFailure::retain_and_report)?;
        Ok(value.expect("observed and closed"))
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
        let component = name(
            path.file_name()
                .and_then(|part| part.to_str())
                .ok_or_else(|| refuse("private configuration filename"))?,
        )?;
        let directory = open_directory_closed(&parent)?;
        let mut source = None;
        let checked = (|| {
            private(&directory.file, true)?;
            let parent_key = directory.key()?;
            source = Some(open_at(&directory.file, &component, libc::O_RDONLY)?);
            Ok((parent_key, observation(source.as_ref().expect("opened original"))?))
        })();
        let (parent_key, observed) = match checked {
            Ok(value) => value,
            Err(error) => {
                let mut close = crate::UnixOriginalCloseAttempt::new(); close.note_error(error);
                if let Some(source) = source { close.close_file(source); }
                close.close_file(directory.file);
                return Err(close.finish().err().expect("original open first error").retain_and_report());
            }
        };
        let value = Self {
            parent_key,
            directory,
            parent,
            component,
            source:source.expect("checked original"),
            observed,
        };
        if let Err(error) = value.verify() {
            let mut close = crate::UnixOriginalCloseAttempt::new(); close.note_error(error);
            close.append_result(value.close_retaining());
            return Err(close.finish().err().expect("original verify first error").retain_and_report());
        }
        Ok(value)
    }

    pub fn identity(&self) -> UnixFileKey {
        self.observed.key
    }

    pub fn parent_identity(&self) -> UnixFileKey {
        self.parent_key
    }

    pub fn verify(&self) -> io::Result<()> {
        let mut current = None;
        let mut slot = None;
        let result = (|| {
            private(&self.directory.file, true)?;
            current = Some(open_directory_closed(&self.parent)?);
            let directory = current.as_ref().expect("original parent observation");
            private(&directory.file, true)?;
            slot = Some(open_at(&self.directory.file, &self.component, libc::O_RDONLY)?);
            if directory.key()? != self.parent_key || self.directory.key()? != self.parent_key
                || observation(&self.source)? != self.observed
                || observation(slot.as_ref().expect("original slot observation"))? != self.observed {
                return Err(refuse("original configuration parent or file changed"));
            }
            Ok(())
        })();
        let mut close = crate::UnixOriginalCloseAttempt::new();
        if let Err(error) = result { close.note_error(error); }
        if let Some(slot) = slot { close.close_file(slot); }
        if let Some(current) = current { close.close_file(current.file); }
        close.finish().map(|_| ()).map_err(crate::UnixOriginalResourceCloseFailure::retain_and_report)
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
            let current = open_directory_closed(&self.parent)?;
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
