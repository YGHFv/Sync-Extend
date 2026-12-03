//! Empty-directory relocation retains the exact directory FD and ancestors.
//! Nonempty trees require a complete descendant rebasing loan before admission.
use super::{AcquiredUnixChildDirectory, OriginalUnixNativeRoot};
use super::super::{component, mount_identity, observe_fd, observe_slot, refuse,
    AnchoredParent, DirectoryAnchor, UnixOriginalCloseAttempt};
use std::{ffi::OsStr, io, os::fd::AsRawFd, sync::Arc};

impl AcquiredUnixChildDirectory<'_> {
    pub fn move_empty_to_root(&mut self, target: &OriginalUnixNativeRoot<'_>, name: &str) -> io::Result<()> {
        let (namespace, parent) = target.relocation_parent()?;
        self.move_empty(namespace, parent, name)
    }
    pub fn move_empty_to_directory(&mut self, target: &AcquiredUnixChildDirectory<'_>, name: &str) -> io::Result<()> {
        let (namespace, parent) = target.relocation_parent()?;
        self.move_empty(namespace, parent, name)
    }
    fn move_empty(&mut self, namespace: &super::namespace::NamespaceLoan<'_>, target: &Arc<AnchoredParent>, name: &str) -> io::Result<()> {
        self.verify()?; namespace.verify_current()?; target.verify()?;
        if !self.namespace.same_original(namespace) || Arc::strong_count(&self.original.original) != 1 {
            return Err(refuse("exclusive original empty directory relocation required"));
        }
        let source = &self.original.original;
        let leaf = source.directories.last().ok_or_else(|| refuse("original directory leaf absent"))?;
        let parent = source.directories.get(source.directories.len().checked_sub(2).ok_or_else(|| refuse("original directory parent absent"))?)
            .ok_or_else(|| refuse("original directory parent absent"))?;
        let source_name = leaf.component.as_ref().ok_or_else(|| refuse("original directory name absent"))?;
        let destination = component(OsStr::new(name))?;
        let target_fd = target.fd()?;
        if target.directories.len() >= 65 || target.directories.iter().any(|ancestor| ancestor.key == leaf.key)
            || mount_identity::mount_id(target_fd)? != leaf.mount_id {
            return Err(refuse("bounded same-mount non-descendant original directory destination"));
        }
        super::super::directory_entries::require_empty(leaf.file.as_raw_fd())?;
        match observe_slot(target_fd, &destination) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {},
            Err(error) => return Err(error),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::AlreadyExists, "original directory destination exists")),
        }
        // All destination ancestor duplicates are acquired before rename.
        // Failure closes this exact prefix without changing the source owner.
        let mut ancestors = Vec::new();
        let prepared = (|| -> io::Result<()> {
            for original in &target.directories {
                ancestors.push(DirectoryAnchor { file: original.file.try_clone()?, key: original.key,
                    mount_id: original.mount_id, component: original.component.clone() });
            }
            self.verify()?; target.verify()?;
            super::super::directory_entries::require_empty(leaf.file.as_raw_fd())?;
            Ok(())
        })();
        if let Err(error) = prepared {
            let mut close = UnixOriginalCloseAttempt::new(); close.note_error(error);
            for ancestor in ancestors.into_iter().rev() { close.close_file(ancestor.file); }
            return Err(close.finish().err().expect("failed original prepare").retain_and_report());
        }
        // SAFETY: exact source and target parent descriptors remain retained;
        // NOREPLACE never removes a competing destination inode.
        if unsafe { libc::syscall(libc::SYS_renameat2, parent.file.as_raw_fd(), source_name.as_ptr(),
            target_fd, destination.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
            let mut close = UnixOriginalCloseAttempt::new(); close.note_error(io::Error::last_os_error());
            for ancestor in ancestors.into_iter().rev() { close.close_file(ancestor.file); }
            return Err(close.finish().err().expect("failed original rename").retain_and_report());
        }
        // Successful syscall is the only authority to rebase this held FD.
        // Arc uniqueness was verified before effects; no descendant exists.
        let source = Arc::get_mut(&mut self.original.original).expect("exclusive original directory remained borrowed");
        let mut original_leaf = source.directories.pop().expect("same original directory");
        original_leaf.component = Some(destination);
        let mut old_ancestors = std::mem::replace(&mut source.directories, ancestors);
        source.directories.push(original_leaf);
        source.path = target.path.join(name);
        let checked = (|| -> io::Result<()> {
            old_ancestors.last().ok_or_else(|| refuse("retained old parent absent"))?.file.sync_all()?;
            target.directories.last().ok_or_else(|| refuse("retained target parent absent"))?.file.sync_all()?;
            let leaf = self.original.original.directories.last().unwrap();
            if observe_fd(leaf.file.as_raw_fd())?.key != leaf.key { return Err(refuse("relocated original directory changed")); }
            self.verify()
        })();
        let mut close = UnixOriginalCloseAttempt::new();
        if let Err(error) = checked { close.note_error(error); }
        for ancestor in old_ancestors.drain(..).rev() { close.close_file(ancestor.file); }
        close.finish().map(|_| ()).map_err(|failure| failure.retain_and_report())
    }
}
