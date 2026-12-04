//! CREATE-only private profile initialization. No existing-profile adoption.
use super::{directory_create, invalid, LockedDirectory};
use crate::{FileKey, WindowsOriginalCloseAttempt, WindowsOriginalResourceOpenFailure,
    WindowsOriginalResourceCloseFailure, ClosedWindowsOriginalResources};
use std::{io, path::{Component, Path, PathBuf, Prefix}};

pub struct WindowsPrivateProfile {
    held: Vec<(PathBuf, LockedDirectory, FileKey, bool)>,
}
impl WindowsPrivateProfile {
    pub fn create(path: &Path) -> Result<Self, WindowsOriginalResourceOpenFailure> {
        let mut held = Self { held: Vec::new() };
        let mut failed = Vec::new();
        let mut created_failure = None;
        let result = (|| -> io::Result<()> {
            let components: Vec<_> = path.components().collect();
            if !path.is_absolute() || path.as_os_str().len() > 32768 || components.len() < 3
                || components.len() > 64
                || !matches!(components.first(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
                || !matches!(components.get(1), Some(Component::RootDir)) {
                return Err(invalid("bounded absolute local disk profile path required"));
            }
            for component in &components[2..] {
                let Component::Normal(name) = component else { return Err(invalid("exact profile components required")); };
                super::protected_artifact::private_config::safe_component(name.to_str().ok_or_else(|| invalid("profile component encoding"))?)?;
            }
            let mut chain: Vec<_> = path.ancestors().collect();
            chain.reverse();
            let mut missing = false;
            for (index, name) in chain.iter().enumerate() {
                let final_profile = index + 1 == chain.len();
                let (directory, created) = if index > 0 && (missing || final_profile) {
                    let parent = &held.held.last().ok_or_else(|| invalid("held native parent absent"))?.1;
                    let component = name.file_name().and_then(|name| name.to_str()).ok_or_else(|| invalid("profile filename absent"))?;
                    let file = directory_create::create_private_profile_directory_attempt(&parent.file, component).map_err(|failure| {
                        created_failure = failure.original_created; failure.error
                    })?;
                    (LockedDirectory { file }, true)
                } else {
                    match LockedDirectory::open_retaining(name) {
                        Ok(directory) => (directory, false),
                        Err(failure) if index > 0 && failure.error.kind() == io::ErrorKind::NotFound => {
                            if let Some(original) = failure.original_resources {
                                failed.push(original);
                                return Err(invalid("original ancestor open cleanup uncertain"));
                            }
                            missing = true;
                            let parent = &held.held.last().ok_or_else(|| invalid("held native parent absent"))?.1;
                            let component = name.file_name().and_then(|name| name.to_str()).ok_or_else(|| invalid("profile filename absent"))?;
                            let file = directory_create::create_private_profile_directory_attempt(&parent.file, component).map_err(|failure| {
                                created_failure = failure.original_created; failure.error
                            })?;
                            (LockedDirectory { file }, true)
                        }
                        Err(failure) => {
                            if let Some(original) = failure.original_resources { failed.push(original); }
                            return Err(failure.error);
                        }
                    }
                };
                // Retain before fallible identity and filesystem inspection.
                held.held.push((name.to_path_buf(), directory, FileKey { volume: 0, id: 0 }, created));
                let (_, directory, original, _) = held.held.last_mut().expect("new original retained");
                *original = directory.key()?;
                directory.require_local_ntfs(name)?;
                directory.require_case_insensitive()?;
                held.verify()?;
            }
            if !held.held.last().is_some_and(|entry| entry.3) { return Err(invalid("actual final profile CREATE required")); }
            Ok(())
        })();
        if let Err(error) = result {
            let mut close = WindowsOriginalCloseAttempt::new();
            if let Some(file) = created_failure { close.close_file(file); }
            for original in failed { close.append_failure(original); }
            for (_, directory, _, _) in held.held.into_iter().rev() { close.close_directory(directory); }
            return Err(WindowsOriginalResourceOpenFailure { error, original_resources: close.finish().err() });
        }
        Ok(held)
    }
    pub fn verify(&self) -> io::Result<()> {
        for (path, directory, original, created) in &self.held {
            if directory.key()? != *original || !directory.matches_path(path)? { return Err(invalid("profile ancestor identity changed")); }
            directory.require_local_ntfs(path)?;
            directory.require_case_insensitive()?;
            if *created { directory.require_current_user_private()?; }
        }
        Ok(())
    }
    pub fn key(&self) -> io::Result<FileKey> {
        self.verify()?;
        self.held.last().map(|entry| entry.2).ok_or_else(|| invalid("created profile absent"))
    }
    pub fn created_directories(&self) -> usize { self.held.iter().filter(|entry| entry.3).count() }
    pub fn close_retaining(self) -> Result<ClosedWindowsOriginalResources, WindowsOriginalResourceCloseFailure> {
        let mut close = WindowsOriginalCloseAttempt::new();
        for (_, directory, _, _) in self.held.into_iter().rev() { close.close_directory(directory); }
        close.finish()
    }
}
