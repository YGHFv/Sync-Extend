//! Existing local directory ancestry, retained for a stopped configuration edit.
use super::{invalid, LockedDirectory};
use crate::FileKey;
use std::{io, path::{Component, Path, PathBuf}};

pub struct WindowsExistingDirectory {
    chain: Vec<(PathBuf, LockedDirectory, FileKey)>,
}

impl WindowsExistingDirectory {
    pub fn open(root: &Path, subtree: Option<&str>) -> io::Result<Self> {
        let mut result = Self { chain: Vec::new() };
        let opened = (|| {
            if !root.is_absolute() || root.as_os_str().len() > 32768
                || root.components().any(|part| matches!(part, Component::ParentDir | Component::CurDir)) {
                return Err(invalid("exact existing absolute directory required"));
            }
            let mut prefixes: Vec<_> = root.ancestors().filter(|path| path.is_absolute())
                .map(Path::to_path_buf).collect();
            prefixes.reverse();
            if let Some(subtree) = subtree {
                if subtree.is_empty() || subtree.len() > 4096 {
                    return Err(invalid("bounded nonempty existing subtree required"));
                }
                let mut path = root.to_path_buf();
                for part in subtree.split('/') {
                    super::protected_artifact::private_config::safe_component(part)?;
                    path.push(part);
                    prefixes.push(path.clone());
                }
            }
            for path in prefixes {
                let directory = LockedDirectory::open(&path)?;
                let key = match directory.key() { Ok(key) => key, Err(error) => {
                    let mut close = crate::WindowsOriginalCloseAttempt::new(); close.close_directory(directory);
                    if let Err(original) = close.finish() { let _ = original.retain_and_report(); }
                    return Err(error);
                } };
                result.chain.push((path, directory, key));
                let (path, directory, _) = result.chain.last().expect("just opened");
                directory.require_local_ntfs(path)?;
                directory.require_case_insensitive()?;
                result.verify()?;
            }
            Ok(())
        })();
        if let Err(error) = opened {
            if let Err(close) = result.close_retaining() { let _ = close.retain_and_report(); }
            return Err(error);
        }
        Ok(result)
    }

    pub fn identities(&self) -> Vec<FileKey> {
        self.chain.iter().map(|(_, _, key)| *key).collect()
    }

    pub(crate) fn configuration_source_security(&self) -> io::Result<Vec<Vec<u8>>> {
        self.verify()?;
        self.chain.iter().enumerate().map(|(index, (_, directory, _))| {
            super::current_user_file::capture_configuration_source_security(
                &directory.file, true, index + 1 == self.chain.len())
        }).collect()
    }

    /// Descriptive original owner/DACL bytes, not a private-directory grant.
    /// The selected directory must belong to the current user; system-owned
    /// ancestors remain allowed and every actual HANDLE identity is retained.
    pub fn configuration_source_security_descriptors(&self) -> io::Result<Vec<Vec<u8>>> {
        self.configuration_source_security()
    }

    pub fn verify(&self) -> io::Result<()> {
        for (path, directory, key) in &self.chain {
            if directory.key()? != *key || !directory.matches_path(path)? {
                return Err(invalid("original existing directory ancestry changed"));
            }
            directory.require_local_ntfs(path)?;
            directory.require_case_insensitive()?;
        }
        Ok(())
    }

    pub fn close_retaining(self) -> Result<crate::ClosedWindowsOriginalResources, crate::WindowsOriginalResourceCloseFailure> {
        let mut close = crate::WindowsOriginalCloseAttempt::new();
        for (_, directory, _) in self.chain.into_iter().rev() { close.close_directory(directory); }
        close.finish()
    }
}
