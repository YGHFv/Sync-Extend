//! Existing original owner locks exclude an ordinary Unix SQLite open.
//! Missing optional sentinels stay missing; no native close witness is issued.
use crate::{JournalError, Result};
use std::{
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

// Keep the actual private parent, not a cached public dev/ino/UID description.
struct LockParent {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    original: sync_extend_platform_fs::UnixProtectedArtifactParent,
}

impl LockParent {
    fn open(path: &Path) -> Result<Self> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let original = sync_extend_platform_fs::UnixProtectedArtifactParent::open_private(
            path.parent().ok_or_else(refusal)?,
        )?;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = path;
        let parent = Self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            original,
        };
        parent.verify(path)?;
        Ok(parent)
    }

    fn verify(&self, path: &Path) -> Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if self.original.path() != path.parent().ok_or_else(refusal)? {
                return Err(refusal());
            }
            self.original.verify_original()?;
            // Also exclude special bits on the exact retained private parent.
            if fs::symlink_metadata(self.original.path())?.mode() & 0o7777 != 0o700 {
                return Err(refusal());
            }
            self.original.verify_original()?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = path;
        Ok(())
    }

    fn permits(&self, held: &fs::Metadata, named: &fs::Metadata) -> Result<bool> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let uid = self.original.key()?.uid;
            let mode_ok = |metadata: &fs::Metadata| {
                let mode = metadata.mode() & 0o7777;
                mode & 0o7000 == 0 && (mode & 0o077 == 0 || mode == 0o644)
            };
            Ok(held.uid() == uid && named.uid() == uid && mode_ok(held) && mode_ok(named))
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            // Preserve the original strict clause and I/O order on other Unix.
            let _ = named;
            Ok(held.mode() & 0o077 == 0)
        }
    }
}

pub(crate) struct Schema076Exclusion<'a> {
    borrowed: Vec<(&'a File, PathBuf, LockParent)>,
    owned: Vec<(File, PathBuf, LockParent)>,
    marker_parents: Vec<(PathBuf, LockParent)>,
    known_worktree: Option<PathBuf>,
}

fn refusal() -> JournalError {
    JournalError::Invariant("ordinary Unix SQLite open requires existing original owner exclusions")
}

fn lock(file: &File) -> Result<()> {
    #[cfg(target_os = "android")]
    {
        fs2::FileExt::try_lock_exclusive(file).map_err(|error| {
            if error.kind() == std::io::ErrorKind::WouldBlock {
                refusal()
            } else {
                error.into()
            }
        })
    }
    #[cfg(not(target_os = "android"))]
    {
        file.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => refusal(),
            std::fs::TryLockError::Error(error) => error.into(),
        })
    }
}

fn verify(file: &File, path: &Path, parent: &LockParent) -> Result<()> {
    parent.verify(path)?;
    for ancestor in path.parent().ok_or_else(refusal)?.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(refusal());
        }
    }
    let held = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if !held.is_file()
        || !named.is_file()
        || named.file_type().is_symlink()
        || held.len() != 0
        || named.len() != 0
        || held.nlink() != 1
        || named.nlink() != 1
        || (held.dev(), held.ino(), held.uid()) != (named.dev(), named.ino(), named.uid())
        || !parent.permits(&held, &named)?
    {
        return Err(refusal());
    }
    parent.verify(path)
}

fn worktree_root(path: &Path) -> Result<()> {
    let value = path.to_str().ok_or_else(refusal)?;
    if !value.starts_with('/')
        || value.contains(['\\', '\0'])
        || value.split('/').skip(1).any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        return Err(refusal());
    }
    Ok(())
}

impl<'a> Schema076Exclusion<'a> {
    pub(crate) fn pre_open(
        database: &Path,
        writer: Option<&'a File>,
        worktree: Option<(&Path, Option<&'a File>)>,
    ) -> Result<Self> {
        let data = database.parent().ok_or_else(refusal)?;
        let mut guard = Self {
            borrowed: Vec::new(),
            owned: Vec::new(),
            marker_parents: Vec::new(),
            known_worktree: None,
        };
        let writer_path = data.join("writer.lock");
        if let Some(file) = writer {
            guard.borrow(file, &writer_path)?;
        } else {
            guard.existing(&writer_path)?;
        }
        for name in ["cas.lock", "cas-access.lock"] {
            guard.existing(&data.join(name))?;
        }
        if let Some((root, file)) = worktree {
            worktree_root(root)?;
            let path = root.join(".sync-extend/writer.lock");
            // Existing marker directories must be private even if their optional
            // writer slot is missing. No directory or sentinel is created here.
            guard.retain_marker_parent(&path)?;
            if let Some(file) = file {
                guard.borrow(file, &path)?;
            } else {
                guard.existing(&path)?;
            }
            guard.known_worktree = Some(root.to_owned());
        }
        guard.verify()?;
        Ok(guard)
    }

    pub(crate) fn complete_after_open(&mut self, connection: &rusqlite::Connection) -> Result<()> {
        let has_state: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='local_state')",
            [],
            |row| row.get(0),
        )?;
        if has_state {
            use rusqlite::OptionalExtension;
            let worktree: Option<String> = connection.query_row(
                "SELECT CASE WHEN length(CAST(value AS BLOB))<=4096 THEN value ELSE '' END FROM main.local_state WHERE key='worktree'",
                [],
                |row| row.get(0),
            ).optional()?;
            if let Some(root) = worktree {
                let root = Path::new(&root);
                worktree_root(root)?;
                if self.known_worktree.as_deref().is_some_and(|known| known != root) {
                    return Err(refusal());
                }
                // A raw opener could not know this root before SQLite. Keep
                // that boundary explicit, and still perform the full check.
                let path = root.join(".sync-extend/writer.lock");
                self.retain_marker_parent(&path)?;
                self.existing(&path)?;
            }
        }
        self.verify()
    }

    fn retain_marker_parent(&mut self, path: &Path) -> Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if !self.marker_parents.iter().any(|(held, _)| held == path) {
            match fs::symlink_metadata(path.parent().ok_or_else(refusal)?) {
                Ok(_) => self.marker_parents.push((path.to_owned(), LockParent::open(path)?)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = path;
        Ok(())
    }

    fn borrow(&mut self, file: &'a File, path: &Path) -> Result<()> {
        let parent = LockParent::open(path)?;
        verify(file, path, &parent)?;
        lock(file)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        verify(file, path, &parent)?;
        self.borrowed.push((file, path.to_owned(), parent));
        Ok(())
    }

    fn existing(&mut self, path: &Path) -> Result<()> {
        if self.borrowed.iter().any(|(_, held, _)| held == path)
            || self.owned.iter().any(|(_, held, _)| held == path)
        {
            return Ok(());
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
            Ok(_) => return Err(refusal()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let parent = LockParent::open(path)?;
        parent.verify(path)?;
        // The owned description is opened once and never re-opened or cloned.
        let file = File::open(path)?;
        verify(&file, path, &parent)?;
        lock(&file)?;
        verify(&file, path, &parent)?;
        self.owned.push((file, path.to_owned(), parent));
        Ok(())
    }

    pub(crate) fn verify(&self) -> Result<()> {
        for (file, path, parent) in &self.borrowed {
            verify(file, path, parent)?;
            lock(file)?;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            verify(file, path, parent)?;
        }
        for (file, path, parent) in &self.owned {
            verify(file, path, parent)?;
            lock(file)?;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            verify(file, path, parent)?;
        }
        for (path, parent) in &self.marker_parents {
            parent.verify(path)?;
        }
        Ok(())
    }

    pub(crate) fn finish<T>(&self, result: Result<T>) -> Result<T> {
        match (result, self.verify()) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(first), Ok(())) => Err(first),
            (Ok(_), Err(terminal)) => Err(terminal),
            (Err(first), Err(terminal)) => Err(JournalError::UnixOpenExclusion {
                first: Box::new(first),
                terminal: Box::new(terminal),
            }),
        }
    }
}
