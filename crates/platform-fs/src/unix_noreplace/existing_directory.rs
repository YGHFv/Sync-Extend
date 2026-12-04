//! Existing export scope observation; no directories are created or followed
//! through links. This is an identity guard, not mandatory exclusion against
//! malicious processes with the same UID and arbitrary namespace write access.
use super::{open_directory_at, unsupported, UnixDirectory};
use std::{
    ffi::CString,
    io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
};

pub struct UnixExistingDirectory {
    chain: Vec<(PathBuf, UnixDirectory, [u64; 4])>,
    root_index: usize,
}

fn observation(directory: &UnixDirectory) -> io::Result<[u64; 4]> {
    let key = directory.key()?;
    let metadata = directory.file.metadata()?;
    Ok([
        key.device,
        key.inode,
        u64::from(metadata.uid()),
        u64::from(metadata.mode()),
    ])
}

impl UnixExistingDirectory {
    /// Retain every original ancestor from `/` through the configured worktree
    /// and selected subtree. Empty subtree explicitly selects the whole root.
    pub fn open(root: &Path, subtree: Option<&str>) -> io::Result<Self> {
        if !root.is_absolute() {
            return Err(unsupported("absolute export worktree required"));
        }
        let directory = UnixDirectory::open(Path::new("/"))?;
        let observed = observation(&directory)?;
        let mut chain = vec![(PathBuf::from("/"), directory, observed)];
        let components = root
            .components()
            .filter(|part| !matches!(part, Component::RootDir))
            .map(|part| match part {
                Component::Normal(value) => Ok(value.to_owned()),
                _ => Err(unsupported("exact export root components required")),
            })
            .collect::<io::Result<Vec<_>>>()?;
        let root_count = components.len();
        let mut components = components;
        if let Some(subtree) = subtree {
            if subtree.is_empty()
                || subtree.split('/').any(|part| {
                    part.is_empty() || part == "." || part == ".." || part.contains('\\')
                })
            {
                return Err(unsupported(
                    "exact relative export subtree components required",
                ));
            }
            components.extend(subtree.split('/').map(std::ffi::OsString::from));
        }
        if components.len() > 1024 {
            return Err(unsupported("export directory depth exceeds bound"));
        }
        for component in components {
            let component_c = CString::new(component.as_bytes())
                .map_err(|_| unsupported("NUL in export directory"))?;
            let (parent_path, parent, _) = chain.last().expect("root retained");
            let directory = UnixDirectory {
                file: open_directory_at(&parent.file, &component_c)?,
            };
            let observed = observation(&directory)?;
            chain.push((parent_path.join(component), directory, observed));
        }
        let value = Self {
            chain,
            root_index: root_count,
        };
        value.verify()?;
        Ok(value)
    }

    /// Device/inode/UID/mode of the original worktree, target parent and target.
    /// Native integers remain native; protocol callers encode them losslessly.
    pub fn identities(&self) -> [[u64; 4]; 3] {
        let target = self.chain.len() - 1;
        [
            self.chain[self.root_index].2,
            self.chain[target.saturating_sub(1)].2,
            self.chain[target].2,
        ]
    }

    pub fn verify(&self) -> io::Result<()> {
        let mut current = UnixDirectory::open(Path::new("/"))?;
        for (index, (path, original, expected)) in self.chain.iter().enumerate() {
            if index != 0 {
                let component =
                    CString::new(path.file_name().expect("non-root component").as_bytes())
                        .map_err(|_| unsupported("NUL in export directory"))?;
                current = UnixDirectory {
                    file: open_directory_at(&current.file, &component)?,
                };
            }
            if observation(original)? != *expected || observation(&current)? != *expected {
                return Err(unsupported(
                    "original export root/parent/target identity or permissions changed",
                ));
            }
        }
        Ok(())
    }
}
