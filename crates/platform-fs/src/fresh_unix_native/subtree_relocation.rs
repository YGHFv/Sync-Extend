//! All descendants cross one native rename with their actual ancestor FDs.
//! The private detached interval never contains a fabricated parent relation.
use super::super::{
    AnchoredParent, DirectoryAnchor, FileObservation, UnixOriginalCloseAttempt,
    UnixOriginalResourceCloseFailure, UnixProtectedArtifactCreator, UnixProtectedArtifactKey,
    component, mount_identity, observe_slot, refuse,
};
use super::{
    AcquiredUnixChildDirectory, FreshUnixNativeFile, ObservedUnixNativeFile,
    OriginalUnixNativeRoot, SealedUnixNativeFile, namespace::NamespaceLoan,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsStr},
    fs::File,
    io,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
mod file_root;

/// Members are actual originals, not keys or reopenable paths. A directory
/// batch has its root at index zero and exact descendants. A file batch has
/// exactly one actual file and no invented directory member.
pub struct OriginalUnixSubtree<'n> {
    members: Option<Members<'n>>,
    close_failures: Vec<UnixOriginalResourceCloseFailure>,
}
struct Members<'n> {
    directories: Vec<AcquiredUnixChildDirectory<'n>>,
    observed: Vec<ObservedUnixNativeFile<'n>>,
    sealed: Vec<SealedUnixNativeFile<'n>>,
}
pub struct OriginalUnixSubtreeFailure<'n> {
    pub error: io::Error,
    pub renamed: bool,
    pub original: OriginalUnixSubtree<'n>,
}
impl std::fmt::Debug for OriginalUnixSubtreeFailure<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginalUnixSubtreeFailure")
            .field("error", &self.error)
            .field("renamed", &self.renamed)
            .finish()
    }
}
impl<'n> OriginalUnixSubtree<'n> {
    pub fn retain(
        directories: Vec<AcquiredUnixChildDirectory<'n>>,
        observed: Vec<ObservedUnixNativeFile<'n>>,
        sealed: Vec<SealedUnixNativeFile<'n>>,
    ) -> Self {
        Self {
            close_failures: Vec::new(),
            members: Some(Members {
                directories,
                observed,
                sealed,
            }),
        }
    }
    pub fn has_uncertain_terminal(&self) -> bool {
        !self.close_failures.is_empty()
    }
    pub fn take_close_failures(&mut self) -> Vec<UnixOriginalResourceCloseFailure> {
        std::mem::take(&mut self.close_failures)
    }
    pub fn into_originals(
        mut self,
    ) -> (
        Vec<AcquiredUnixChildDirectory<'n>>,
        Vec<ObservedUnixNativeFile<'n>>,
        Vec<SealedUnixNativeFile<'n>>,
    ) {
        let members = self.members.take().expect("retained subtree members");
        (members.directories, members.observed, members.sealed)
    }
    pub fn relocate_to_root(
        self,
        target: &OriginalUnixNativeRoot<'_>,
        name: &str,
        maximum_members: usize,
        maximum_parent_fds: usize,
    ) -> Result<Self, OriginalUnixSubtreeFailure<'n>> {
        match target.relocation_parent() {
            Ok((namespace, parent)) => {
                self.relocate(namespace, parent, name, maximum_members, maximum_parent_fds)
            }
            Err(error) => Err(OriginalUnixSubtreeFailure {
                error,
                renamed: false,
                original: self,
            }),
        }
    }
    pub fn relocate_to_directory(
        self,
        target: &AcquiredUnixChildDirectory<'_>,
        name: &str,
        maximum_members: usize,
        maximum_parent_fds: usize,
    ) -> Result<Self, OriginalUnixSubtreeFailure<'n>> {
        match target.relocation_parent() {
            Ok((namespace, parent)) => {
                self.relocate(namespace, parent, name, maximum_members, maximum_parent_fds)
            }
            Err(error) => Err(OriginalUnixSubtreeFailure {
                error,
                renamed: false,
                original: self,
            }),
        }
    }
    pub fn admit_to_root(
        self,
        target: &OriginalUnixNativeRoot<'n>,
        name: &str,
        maximum_members: usize,
        maximum_parent_fds: usize,
    ) -> Result<AdmittedOriginalUnixSubtree<'n>, OriginalUnixSubtreeFailure<'n>> {
        match target.relocation_parent() {
            Ok((namespace, parent)) => self.admit(
                namespace,
                parent,
                name,
                maximum_members,
                maximum_parent_fds,
                None,
                None,
            ),
            Err(error) => Err(OriginalUnixSubtreeFailure {
                error,
                renamed: false,
                original: self,
            }),
        }
    }
    pub fn admit_to_directory(
        self,
        target: &AcquiredUnixChildDirectory<'n>,
        name: &str,
        maximum_members: usize,
        maximum_parent_fds: usize,
    ) -> Result<AdmittedOriginalUnixSubtree<'n>, OriginalUnixSubtreeFailure<'n>> {
        match target.relocation_parent() {
            Ok((namespace, parent)) => self.admit(
                namespace,
                parent,
                name,
                maximum_members,
                maximum_parent_fds,
                None,
                None,
            ),
            Err(error) => Err(OriginalUnixSubtreeFailure {
                error,
                renamed: false,
                original: self,
            }),
        }
    }
    /// Finite absent-destination complete-directory admission. This consumes
    /// actual member owners; a key/path description never constructs this batch.
    pub fn admit_to_root_until(
        self, target: &OriginalUnixNativeRoot<'n>, name: &str,
        maximum_members: usize, maximum_parent_fds: usize, deadline: Instant,
    ) -> Result<AdmittedOriginalUnixSubtree<'n>, OriginalUnixSubtreeFailure<'n>> {
        match target.relocation_parent() {
            Ok((namespace, parent)) => self.admit(namespace, parent, name,
                maximum_members, maximum_parent_fds, None, Some(deadline)),
            Err(error) => Err(OriginalUnixSubtreeFailure { error, renamed: false, original: self }),
        }
    }
    pub fn admit_to_directory_until(
        self, target: &AcquiredUnixChildDirectory<'n>, name: &str,
        maximum_members: usize, maximum_parent_fds: usize, deadline: Instant,
    ) -> Result<AdmittedOriginalUnixSubtree<'n>, OriginalUnixSubtreeFailure<'n>> {
        match target.relocation_parent() {
            Ok((namespace, parent)) => self.admit(namespace, parent, name,
                maximum_members, maximum_parent_fds, None, Some(deadline)),
            Err(error) => Err(OriginalUnixSubtreeFailure { error, renamed: false, original: self }),
        }
    }
    fn admit(
        mut self,
        namespace: &NamespaceLoan<'n>,
        target: &Arc<AnchoredParent>,
        name: &str,
        maximum_members: usize,
        maximum_parent_fds: usize,
        occupied: Option<&Members<'n>>,
        deadline: Option<Instant>,
    ) -> Result<AdmittedOriginalUnixSubtree<'n>, OriginalUnixSubtreeFailure<'n>> {
        let prepared = match self.prepare(
            namespace,
            target,
            name,
            maximum_members,
            maximum_parent_fds,
            occupied,
            deadline,
        ) {
            Ok(value) => value,
            Err(mut failure) => {
                self.close_failures.append(&mut failure.terminal);
                return Err(OriginalUnixSubtreeFailure {
                    error: failure.error,
                    renamed: false,
                    original: self,
                });
            }
        };
        Ok(AdmittedOriginalUnixSubtree {
            original: Some(self),
            prepared: Some(prepared),
            namespace: namespace.clone(),
            target: Some(Arc::clone(target)),
            maximum_members,
        })
    }

    /// Bind the current destination to the root of another actual admitted
    /// batch. This does not move that destination or authorize replacing it:
    /// execute still uses NOREPLACE after the caller retains the old batch.
    pub fn admit_to_root_after_retaining(
        self,
        target: &OriginalUnixNativeRoot<'n>,
        name: &str,
        retained: &AdmittedOriginalUnixSubtree<'n>,
        maximum_members: usize,
        maximum_parent_fds: usize,
    ) -> Result<AdmittedOriginalUnixSubtree<'n>, OriginalUnixSubtreeFailure<'n>> {
        match target.relocation_parent() {
            Ok((namespace, parent)) => self.admit(
                namespace,
                parent,
                name,
                maximum_members,
                maximum_parent_fds,
                Some(
                    retained
                        .original
                        .as_ref()
                        .expect("same retained batch")
                        .members
                        .as_ref()
                        .unwrap(),
                ),
                None,
            ),
            Err(error) => Err(OriginalUnixSubtreeFailure {
                error,
                renamed: false,
                original: self,
            }),
        }
    }
    pub fn admit_to_directory_after_retaining(
        self,
        target: &AcquiredUnixChildDirectory<'n>,
        name: &str,
        retained: &AdmittedOriginalUnixSubtree<'n>,
        maximum_members: usize,
        maximum_parent_fds: usize,
    ) -> Result<AdmittedOriginalUnixSubtree<'n>, OriginalUnixSubtreeFailure<'n>> {
        match target.relocation_parent() {
            Ok((namespace, parent)) => self.admit(
                namespace,
                parent,
                name,
                maximum_members,
                maximum_parent_fds,
                Some(
                    retained
                        .original
                        .as_ref()
                        .expect("same retained batch")
                        .members
                        .as_ref()
                        .unwrap(),
                ),
                None,
            ),
            Err(error) => Err(OriginalUnixSubtreeFailure {
                error,
                renamed: false,
                original: self,
            }),
        }
    }
}
/// Retains both the complete actual subtree and the prepared target ancestors.
/// The caller can seal its durable intent before consuming this native effect.
pub struct AdmittedOriginalUnixSubtree<'n> {
    original: Option<OriginalUnixSubtree<'n>>,
    prepared: Option<Prepared>,
    namespace: NamespaceLoan<'n>,
    target: Option<Arc<AnchoredParent>>,
    maximum_members: usize,
}
/// Complete descriptive observations from an actual admitted batch. These
/// values cannot recreate a native owner or issue the relocation token.
pub struct OriginalUnixSubtreeBinding {
    pub namespace: (u64, u64, u32),
    pub directories: Vec<OriginalUnixSubtreeDirectoryBinding>,
    pub files: Vec<OriginalUnixSubtreeFileBinding>,
    pub target_ancestors: Vec<OriginalUnixSubtreeAncestorBinding>,
    pub source_path: PathBuf,
    pub destination_path: PathBuf,
    pub held_and_prepared_descriptors: usize,
    pub occupied_destination: Option<(u64, u64, u32)>,
    pub root_file_ancestors: Vec<OriginalUnixSubtreeAncestorBinding>,
}
pub struct OriginalUnixSubtreeAncestorBinding {
    pub identity: (u64, u64, u32),
    pub mount: u64,
    pub component: Option<Vec<u8>>,
}
pub struct OriginalUnixSubtreeDirectoryBinding {
    pub source_path: PathBuf,
    pub destination_path: PathBuf,
    pub ancestors: Vec<OriginalUnixSubtreeAncestorBinding>,
    pub children: Vec<String>,
}
pub struct OriginalUnixSubtreeFileBinding {
    pub path: PathBuf,
    pub identity: (u64, u64, u32),
    /// Directory member index, or None for a file root with its own ancestors.
    pub parent: Option<usize>,
    pub bytes: u64,
    pub mode: u32,
    pub links: u64,
    pub modified: (i64, i64),
    pub changed: (i64, i64),
    pub fresh: bool,
}
fn described_key(key: UnixProtectedArtifactKey) -> (u64, u64, u32) {
    (key.device, key.inode, key.uid)
}
fn described_ancestors(parent: &AnchoredParent) -> Vec<OriginalUnixSubtreeAncestorBinding> {
    parent
        .directories
        .iter()
        .map(|anchor| OriginalUnixSubtreeAncestorBinding {
            identity: described_key(anchor.key),
            mount: anchor.mount_id,
            component: anchor
                .component
                .as_ref()
                .map(|component| component.as_bytes().to_vec()),
        })
        .collect()
}
impl<'n> AdmittedOriginalUnixSubtree<'n> {
    pub fn binding(&self) -> io::Result<OriginalUnixSubtreeBinding> {
        self.namespace.verify_current()?;
        let target = self
            .target
            .as_ref()
            .ok_or_else(|| refuse("admitted subtree target absent"))?;
        target.verify()?;
        let members = self
            .original
            .as_ref()
            .and_then(|batch| batch.members.as_ref())
            .ok_or_else(|| refuse("admitted subtree members absent"))?;
        let prepared = self
            .prepared
            .as_ref()
            .ok_or_else(|| refuse("admitted subtree plan absent"))?;
        check_deadline(prepared.deadline)?;
        if prepared.file_root.is_some() {
            return file_root::binding(members, prepared, &self.namespace, target);
        }
        let mut directories = Vec::new();
        let mut files = Vec::new();
        reserve(&mut directories, members.directories.len())?;
        reserve(&mut files, members.observed.len() + members.sealed.len())?;
        let mut descriptors = target.directories.len() * members.directories.len()
            + members.observed.len()
            + members.sealed.len()
            + 1;
        for ((directory, parent), children) in members
            .directories
            .iter()
            .zip(&prepared.parents)
            .zip(&prepared.listings)
        {
            check_deadline(prepared.deadline)?;
            directory.verify()?;
            descriptors += directory.original.original.directories.len();
            directories.push(OriginalUnixSubtreeDirectoryBinding {
                source_path: directory.path().to_path_buf(),
                destination_path: parent.path.clone(),
                ancestors: described_ancestors(&directory.original.original),
                children: children.clone(),
            });
        }
        for (file, parent) in members.observed.iter().zip(&prepared.observed_parents) {
            check_deadline(prepared.deadline)?;
            file.verify()?;
            let actual = super::super::observe_fd(
                file.original
                    .as_ref()
                    .ok_or_else(|| refuse("admitted observed source absent"))?
                    .as_raw_fd(),
            )?;
            files.push(OriginalUnixSubtreeFileBinding {
                path: members.directories[*parent].path().join(OsStr::new(
                    file.component
                        .to_str()
                        .map_err(|_| refuse("subtree UTF8 component"))?,
                )),
                identity: described_key(actual.key),
                parent: Some(*parent),
                bytes: actual.bytes,
                mode: actual.mode,
                links: actual.links,
                modified: (actual.modified_seconds, actual.modified_nanoseconds),
                changed: (actual.changed_seconds, actual.changed_nanoseconds),
                fresh: false,
            });
        }
        for (file, parent) in members.sealed.iter().zip(&prepared.sealed_parents) {
            check_deadline(prepared.deadline)?;
            file.verify()?;
            let actual = file.captured;
            files.push(OriginalUnixSubtreeFileBinding {
                path: members.directories[*parent].path().join(OsStr::new(
                    file.original
                        .original
                        .component
                        .to_str()
                        .map_err(|_| refuse("subtree UTF8 component"))?,
                )),
                identity: described_key(actual.key),
                parent: Some(*parent),
                bytes: actual.bytes,
                mode: actual.mode,
                links: actual.links,
                modified: (actual.modified_seconds, actual.modified_nanoseconds),
                changed: (actual.changed_seconds, actual.changed_nanoseconds),
                fresh: true,
            });
        }
        check_deadline(prepared.deadline)?;
        Ok(OriginalUnixSubtreeBinding {
            namespace: described_key(self.namespace.key()?),
            directories,
            files,
            target_ancestors: described_ancestors(target),
            source_path: members.directories[0].path().to_path_buf(),
            destination_path: prepared.parents[0].path.clone(),
            held_and_prepared_descriptors: descriptors,
            occupied_destination: prepared.occupied_destination.map(described_key),
            root_file_ancestors: Vec::new(),
        })
    }
    pub fn cancel(mut self) -> Result<OriginalUnixSubtree<'n>, OriginalUnixSubtreeFailure<'n>> {
        let mut original = self.original.take().expect("same admitted subtree");
        let closed = self.prepared.as_mut().unwrap().close_prefixes(None);
        match self.close_target(closed) {
            Ok(()) => Ok(original),
            Err(mut failure) => {
                original.close_failures.append(&mut failure.terminal);
                Err(OriginalUnixSubtreeFailure {
                    error: failure.error,
                    renamed: false,
                    original,
                })
            }
        }
    }
    pub fn relocate(mut self) -> Result<OriginalUnixSubtree<'n>, OriginalUnixSubtreeFailure<'n>> {
        let original = self.original.take().expect("same admitted subtree");
        let prepared = self
            .prepared
            .take()
            .expect("same prepared target ancestors");
        let result = original.execute(
            prepared,
            &self.namespace,
            self.target.as_ref().unwrap(),
            self.maximum_members,
        );
        match result {
            Ok(mut original) => match self.close_target(Ok(())) {
                Ok(()) => Ok(original),
                Err(mut failure) => {
                    original.close_failures.append(&mut failure.terminal);
                    Err(OriginalUnixSubtreeFailure {
                        error: failure.error,
                        renamed: true,
                        original,
                    })
                }
            },
            Err(mut failure) => {
                let mut terminal = self.close_target(Err(failure.error.into())).unwrap_err();
                failure
                    .original
                    .close_failures
                    .append(&mut terminal.terminal);
                Err(OriginalUnixSubtreeFailure {
                    error: terminal.error,
                    renamed: failure.renamed,
                    original: failure.original,
                })
            }
        }
    }
    fn close_target(&mut self, result: Result<(), PrefixFailure>) -> Result<(), PrefixFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        if let Some(target) = self.target.take() {
            if let Ok(target) = Arc::try_unwrap(target) {
                target.close_into_attempt(&mut close);
            }
        }
        merge_close(result, close.finish().err())
    }
}
impl Drop for AdmittedOriginalUnixSubtree<'_> {
    fn drop(&mut self) {
        if let Some(target) = self.target.take() {
            if Arc::strong_count(&target) == 1 {
                let _ = Box::leak(Box::new(target));
            }
        }
    }
}
impl Drop for OriginalUnixSubtree<'_> {
    fn drop(&mut self) {
        for failure in std::mem::take(&mut self.close_failures) {
            failure.retain_until_process_exit();
        }
        if let Some(members) = self.members.take() {
            let _ = Box::leak(Box::new(members));
        }
    }
}

struct PrefixFailure {
    error: io::Error,
    terminal: Vec<UnixOriginalResourceCloseFailure>,
}
impl From<io::Error> for PrefixFailure {
    fn from(error: io::Error) -> Self {
        Self {
            error,
            terminal: Vec::new(),
        }
    }
}
impl std::fmt::Debug for PrefixFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrefixFailure")
            .field("error", &self.error)
            .field("uncertain_terminals", &self.terminal.len())
            .finish()
    }
}
fn merge_close(
    result: Result<(), PrefixFailure>,
    terminal: Option<UnixOriginalResourceCloseFailure>,
) -> Result<(), PrefixFailure> {
    match (result, terminal) {
        (Ok(()), None) => Ok(()),
        (Err(error), None) => Err(error),
        (Ok(()), Some(terminal)) => {
            let (error, terminal) = terminal.into_error_pair();
            Err(PrefixFailure { error, terminal: vec![terminal] })
        },
        (Err(mut error), Some(terminal)) => {
            error.terminal.push(terminal);
            Err(error)
        }
    }
}

struct PreparedParent {
    replacement: Vec<DirectoryAnchor>,
    old_prefix: Vec<DirectoryAnchor>,
    path: PathBuf,
    destination: Option<CString>,
}
struct Prepared {
    deadline: Option<Instant>,
    file_root: Option<file_root::FileRoot>,
    parents: Vec<PreparedParent>,
    observed_parents: Vec<usize>,
    sealed_parents: Vec<usize>,
    root_index: usize,
    source_parent: libc::c_int,
    source_name: CString,
    target_fd: libc::c_int,
    destination: CString,
    listings: Vec<Vec<String>>,
    uses: Vec<usize>,
    occupied_destination: Option<UnixProtectedArtifactKey>,
}
impl Drop for Prepared {
    fn drop(&mut self) {
        // No default File close may erase an uncertain cloned prefix.
        for parent in &mut self.parents {
            let replacement = std::mem::take(&mut parent.replacement);
            let old = std::mem::take(&mut parent.old_prefix);
            if !replacement.is_empty() {
                let _ = Box::leak(Box::new(replacement));
            }
            if !old.is_empty() {
                let _ = Box::leak(Box::new(old));
            }
        }
    }
}
impl Prepared {
    fn close_prefixes(&mut self, first: Option<io::Error>) -> Result<(), PrefixFailure> {
        let mut close = UnixOriginalCloseAttempt::new();
        for parent in &mut self.parents {
            for original in std::mem::take(&mut parent.replacement).into_iter().rev() {
                close.close_file(original.file);
            }
            for original in std::mem::take(&mut parent.old_prefix).into_iter().rev() {
                close.close_file(original.file);
            }
        }
        merge_close(
            first.map_or(Ok(()), |error| Err(error.into())),
            close.finish().err(),
        )
    }
}
fn check_deadline(deadline: Option<Instant>) -> io::Result<()> {
    if deadline.is_some_and(|limit| Instant::now() >= limit) {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "original subtree deadline"));
    }
    Ok(())
}
fn reserve<T>(values: &mut Vec<T>, count: usize) -> io::Result<()> {
    values
        .try_reserve_exact(count)
        .map_err(|_| refuse("bounded subtree allocation failed"))
}
fn parent_index(
    directories: &[AcquiredUnixChildDirectory<'_>],
    parent: &Arc<AnchoredParent>,
) -> io::Result<usize> {
    directories
        .iter()
        .position(|d| Arc::ptr_eq(&d.original.original, parent))
        .ok_or_else(|| refuse("original subtree file parent outside owned batch"))
}
fn named_child(parent: &Path, path: &Path) -> io::Result<String> {
    if path.parent() != Some(parent) {
        return Err(refuse("exact subtree direct parent required"));
    }
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or_else(|| refuse("subtree UTF8 component required"))
}

impl OriginalUnixSubtree<'_> {
    fn prepare(
        &self,
        namespace: &NamespaceLoan<'_>,
        target: &Arc<AnchoredParent>,
        name: &str,
        maximum_members: usize,
        maximum_parent_fds: usize,
        occupied: Option<&Members<'_>>,
        deadline: Option<Instant>,
    ) -> Result<Prepared, PrefixFailure> {
        check_deadline(deadline)?;
        let members = self
            .members
            .as_ref()
            .ok_or_else(|| refuse("retained subtree absent"))?;
        let count = members
            .directories
            .len()
            .checked_add(members.observed.len())
            .and_then(|n| n.checked_add(members.sealed.len()))
            .ok_or_else(|| refuse("subtree member overflow"))?;
        if members.directories.is_empty() {
            if deadline.is_some() {
                return Err(refuse("finite subtree admission requires actual directory root").into());
            }
            return file_root::prepare(members, namespace, target, name, maximum_members,
                maximum_parent_fds, occupied);
        }
        if maximum_members == 0
            || maximum_members > 4096
            || count > maximum_members
            || members.directories.is_empty()
            || maximum_parent_fds == 0
            || maximum_parent_fds > 262144
        {
            return Err(refuse("bounded complete original subtree required").into());
        }
        namespace.verify_current()?;
        target.verify()?;
        let root = &members.directories[0];
        root.verify()?;
        if !root.namespace.same_original(namespace) {
            return Err(refuse("same original subtree namespace required").into());
        }
        let root_anchors = &root.original.original.directories;
        let root_index = root_anchors
            .len()
            .checked_sub(1)
            .filter(|index| *index > 0)
            .ok_or_else(|| refuse("original subtree root parent required"))?;
        let root_key = root_anchors[root_index].key;
        let target_fd = target.fd()?;
        if target
            .directories
            .iter()
            .any(|anchor| anchor.key == root_key)
            || mount_identity::mount_id(target_fd)? != root_anchors[root_index].mount_id
        {
            return Err(refuse("same-mount non-descendant subtree target required").into());
        }
        let destination = component(OsStr::new(name))?;
        let occupied_destination = match observe_slot(target_fd, &destination) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && occupied.is_none() => None,
            Err(error) => return Err(error.into()),
            Ok(actual) if occupied.is_some() => {
                let occupied = occupied.unwrap();
                let held = file_root::root_reference(occupied)?;
                if !held.namespace.same_original(namespace)
                    || actual != held.observation
                    || held.path != target.path.join(name)
                    || held.parent != target.key()?
                    || mount_identity::slot_mount_id(target_fd, &destination)?
                        != root_anchors[root_index].mount_id
                {
                    return Err(refuse("same actual admitted occupied target required").into());
                }
                Some(actual.key)
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "original subtree destination exists",
                )
                .into());
            }
        };
        let mut listings = vec![BTreeSet::new(); members.directories.len()];
        let mut paths = BTreeMap::new();
        let mut parent_fds = target
            .directories
            .len()
            .checked_mul(members.directories.len())
            .and_then(|count| count.checked_add(members.observed.len()))
            .and_then(|count| count.checked_add(members.sealed.len()))
            .and_then(|count| count.checked_add(1)) // one actual enumeration cursor
            .ok_or_else(|| refuse("subtree FD reservation overflow"))?;
        for (index, directory) in members.directories.iter().enumerate() {
            check_deadline(deadline)?;
            directory.verify()?;
            let original = &directory.original.original;
            if !directory.namespace.same_original(namespace)
                || original.directories.len() <= root_index
                || original.directories[root_index].key != root_key
                || original.directories.len() - root_index + target.directories.len() > 65
                || original
                    .directories
                    .iter()
                    .skip(root_index)
                    .any(|a| a.mount_id != root_anchors[root_index].mount_id)
                || !original.path.starts_with(&root.original.original.path)
                || paths.insert(original.path.clone(), index).is_some()
            {
                return Err(
                    refuse("complete same-mount original subtree ancestry required").into(),
                );
            }
            parent_fds = parent_fds
                .checked_add(original.directories.len())
                .ok_or_else(|| refuse("subtree FD reservation overflow"))?;
        }
        if parent_fds > maximum_parent_fds {
            return Err(refuse("complete original subtree parent FD budget").into());
        }
        for (index, directory) in members.directories.iter().enumerate().skip(1) {
            check_deadline(deadline)?;
            let parent = directory
                .path()
                .parent()
                .and_then(|path| paths.get(path))
                .copied()
                .ok_or_else(|| refuse("subtree directory direct parent absent"))?;
            let name = named_child(members.directories[parent].path(), directory.path())?;
            if !listings[parent].insert(name) || parent == index {
                return Err(refuse("subtree directory duplicate member").into());
            }
        }
        let mut observed_parents = Vec::new();
        reserve(&mut observed_parents, members.observed.len())?;
        let mut sealed_parents = Vec::new();
        reserve(&mut sealed_parents, members.sealed.len())?;
        let mut uses = vec![1usize; members.directories.len()];
        for file in &members.observed {
            check_deadline(deadline)?;
            file.verify()?;
            if !file.namespace.same_original(namespace)
                || mount_identity::mount_id(
                    file.original
                        .as_ref()
                        .ok_or_else(|| refuse("held subtree file absent"))?
                        .as_raw_fd(),
                )? != root_anchors[root_index].mount_id
            {
                return Err(refuse("same original subtree observed namespace").into());
            }
            let index = parent_index(
                &members.directories,
                file.parent
                    .as_ref()
                    .ok_or_else(|| refuse("held subtree parent absent"))?,
            )?;
            let name = file
                .component
                .to_str()
                .map_err(|_| refuse("subtree UTF8 file name required"))?
                .to_owned();
            if !listings[index].insert(name) {
                return Err(refuse("subtree observed duplicate member").into());
            }
            observed_parents.push(index);
            uses[index] += 1;
        }
        for file in &members.sealed {
            check_deadline(deadline)?;
            file.verify()?;
            if !file.original.namespace.same_original(namespace)
                || mount_identity::mount_id(file.original.original.file.as_raw_fd())?
                    != root_anchors[root_index].mount_id
            {
                return Err(refuse("same original subtree sealed namespace").into());
            }
            let index = parent_index(&members.directories, &file.original.original.parent)?;
            let name = file
                .original
                .original
                .component
                .to_str()
                .map_err(|_| refuse("subtree UTF8 file name required"))?
                .to_owned();
            if !listings[index].insert(name) {
                return Err(refuse("subtree sealed duplicate member").into());
            }
            sealed_parents.push(index);
            uses[index] += 1;
        }
        for (index, directory) in members.directories.iter().enumerate() {
            check_deadline(deadline)?;
            if Arc::strong_count(&directory.original.original) != uses[index]
                || Arc::weak_count(&directory.original.original) != 0
                || directory.observed_child_names(maximum_members)?
                    != listings[index].iter().cloned().collect::<Vec<_>>()
            {
                return Err(refuse(
                    "exclusive complete original subtree descriptor membership required",
                )
                .into());
            }
        }
        let mut prepared = Prepared {
            deadline,
            file_root: None,
            parents: Vec::new(),
            observed_parents,
            sealed_parents,
            root_index,
            source_parent: root_anchors[root_index - 1].file.as_raw_fd(),
            source_name: root_anchors[root_index]
                .component
                .clone()
                .ok_or_else(|| refuse("subtree source name absent"))?,
            target_fd,
            destination: destination.clone(),
            listings: listings
                .into_iter()
                .map(|names| names.into_iter().collect())
                .collect(),
            uses,
            occupied_destination,
        };
        reserve(&mut prepared.parents, members.directories.len())?;
        let acquired = (|| -> io::Result<()> {
            for directory in &members.directories {
                check_deadline(deadline)?;
                let original = &directory.original.original;
                let relative = original
                    .path
                    .strip_prefix(&root.original.original.path)
                    .map_err(|_| refuse("subtree relative path required"))?;
                let mut parent = PreparedParent {
                    replacement: Vec::new(),
                    old_prefix: Vec::new(),
                    path: target.path.join(name).join(relative),
                    destination: Some(destination.clone()),
                };
                reserve(
                    &mut parent.replacement,
                    target.directories.len() + original.directories.len() - root_index,
                )?;
                reserve(&mut parent.old_prefix, root_index)?;
                prepared.parents.push(parent);
                for ancestor in &target.directories {
                    check_deadline(deadline)?;
                    prepared
                        .parents
                        .last_mut()
                        .unwrap()
                        .replacement
                        .push(DirectoryAnchor {
                            file: ancestor.file.try_clone()?,
                            key: ancestor.key,
                            mount_id: ancestor.mount_id,
                            component: ancestor.component.clone(),
                        });
                }
            }
            // Recheck the actual inputs after all fallible acquisitions. No
            // callback or external action runs during the detached interval.
            for (directory, names) in members.directories.iter().zip(&prepared.listings) {
                check_deadline(deadline)?;
                if directory.observed_child_names(maximum_members)? != *names {
                    return Err(refuse("original subtree changed during admission"));
                }
            }
            for file in &members.observed {
                check_deadline(deadline)?;
                file.verify()?;
            }
            for file in &members.sealed {
                check_deadline(deadline)?;
                file.verify()?;
            }
            target.verify()?;
            namespace.verify_current()?;
            Ok(())
        })();
        if let Err(error) = acquired {
            return Err(prepared.close_prefixes(Some(error)).unwrap_err());
        }
        Ok(prepared)
    }
}

struct DetachedSealed<'n> {
    namespace: NamespaceLoan<'n>,
    maximum: u64,
    file: File,
    key: UnixProtectedArtifactKey,
    attempted: bool,
    component: CString,
    captured: FileObservation,
    metadata: crate::PortableMetadataCapture,
}
impl<'n> DetachedSealed<'n> {
    fn detach(original: SealedUnixNativeFile<'n>) -> Self {
        let SealedUnixNativeFile {
            original,
            captured,
            metadata,
        } = original;
        let FreshUnixNativeFile {
            namespace,
            original,
            maximum,
        } = original;
        let UnixProtectedArtifactCreator {
            parent,
            component,
            file,
            key,
            write_attempted,
        } = original;
        drop(parent); // The matching batch directory retains this exact Arc.
        Self {
            namespace,
            maximum,
            file,
            key,
            attempted: write_attempted,
            component,
            captured,
            metadata,
        }
    }
    fn attach(self, parent: Arc<AnchoredParent>) -> SealedUnixNativeFile<'n> {
        SealedUnixNativeFile {
            original: FreshUnixNativeFile {
                namespace: self.namespace,
                maximum: self.maximum,
                original: UnixProtectedArtifactCreator {
                    parent,
                    component: self.component,
                    file: self.file,
                    key: self.key,
                    write_attempted: self.attempted,
                },
            },
            captured: self.captured,
            metadata: self.metadata,
        }
    }
}
struct DetachedOriginalParents<'n> {
    original: Option<OriginalUnixSubtree<'n>>,
    sealed: Vec<DetachedSealed<'n>>,
}
impl Drop for DetachedOriginalParents<'_> {
    fn drop(&mut self) {
        // Unwinding can retain the detached originals, but cannot assert that
        // the namespace or an old parent relation has been rolled back.
        let sealed = std::mem::take(&mut self.sealed);
        if !sealed.is_empty() {
            let _ = Box::leak(Box::new(sealed));
        }
    }
}

/// Only the successful syscall creates this private relocation authority.
struct RenamedOriginalSubtree {
    original: UnixProtectedArtifactKey,
    from: PathBuf,
    to: PathBuf,
}
impl<'n> OriginalUnixSubtree<'n> {
    fn relocate(
        mut self,
        namespace: &NamespaceLoan<'_>,
        target: &Arc<AnchoredParent>,
        name: &str,
        maximum_members: usize,
        maximum_parent_fds: usize,
    ) -> Result<Self, OriginalUnixSubtreeFailure<'n>> {
        let prepared = match self.prepare(
            namespace,
            target,
            name,
            maximum_members,
            maximum_parent_fds,
            None,
            None,
        ) {
            Ok(value) => value,
            Err(mut failure) => {
                self.close_failures.append(&mut failure.terminal);
                return Err(OriginalUnixSubtreeFailure {
                    error: failure.error,
                    renamed: false,
                    original: self,
                });
            }
        };
        self.execute(prepared, namespace, target, maximum_members)
    }
    fn execute(
        mut self,
        mut prepared: Prepared,
        namespace: &NamespaceLoan<'_>,
        target: &Arc<AnchoredParent>,
        maximum_members: usize,
    ) -> Result<Self, OriginalUnixSubtreeFailure<'n>> {
        if prepared.file_root.is_some() {
            return file_root::execute(self, prepared, namespace, target);
        }
        // Admission may precede a durable intent. Revalidate the exact held
        // scope immediately before the no-callback detached/native interval.
        let verify = (|| -> io::Result<()> {
            check_deadline(prepared.deadline)?;
            let members = self.members.as_ref().unwrap();
            if prepared.parents.len() != members.directories.len()
                || prepared
                    .parents
                    .iter()
                    .any(|parent| parent.destination.is_none())
            {
                return Err(refuse("complete prepared subtree destination components"));
            }
            for (index, (directory, names)) in members
                .directories
                .iter()
                .zip(&prepared.listings)
                .enumerate()
            {
                check_deadline(prepared.deadline)?;
                if Arc::strong_count(&directory.original.original) != prepared.uses[index]
                    || Arc::weak_count(&directory.original.original) != 0
                    || directory.observed_child_names(maximum_members)? != *names
                {
                    return Err(refuse("admitted subtree changed before effect"));
                }
            }
            for file in &members.observed {
                check_deadline(prepared.deadline)?;
                file.verify()?;
            }
            for file in &members.sealed {
                check_deadline(prepared.deadline)?;
                file.verify()?;
            }
            target.verify()?;
            namespace.verify_current()?;
            check_deadline(prepared.deadline)?;
            Ok(())
        })();
        if let Err(error) = verify {
            let mut failure = prepared.close_prefixes(Some(error)).unwrap_err();
            self.close_failures.append(&mut failure.terminal);
            return Err(OriginalUnixSubtreeFailure {
                error: failure.error,
                renamed: false,
                original: self,
            });
        }
        let members = self.members.as_ref().unwrap();
        let mut detached = Vec::new();
        if let Err(error) = reserve(&mut detached, members.sealed.len()) {
            let mut failure = prepared.close_prefixes(Some(error)).unwrap_err();
            self.close_failures.append(&mut failure.terminal);
            return Err(OriginalUnixSubtreeFailure {
                error: failure.error,
                renamed: false,
                original: self,
            });
        }
        let from = members.directories[0].path().to_path_buf();
        let to = prepared.parents[0].path.clone();
        let original =
            members.directories[0].original.original.directories[prepared.root_index].key;
        // Last fallible deadline gate after every allocation, before any
        // parent alias is detached. Expiry retains all actual original owners
        // and explicitly closes the acquired provisional ancestor prefixes.
        if let Err(error) = check_deadline(prepared.deadline) {
            let mut failure = prepared.close_prefixes(Some(error)).unwrap_err();
            self.close_failures.append(&mut failure.terminal);
            return Err(OriginalUnixSubtreeFailure { error: failure.error, renamed: false, original: self });
        }
        let mut guard = DetachedOriginalParents {
            original: Some(self),
            sealed: detached,
        };
        let members = guard.original.as_mut().unwrap().members.as_mut().unwrap();
        for file in &mut members.observed {
            drop(file.parent.take());
        }
        // Reverse twice to preserve the exact preflight parent-index order.
        while let Some(file) = members.sealed.pop() {
            guard.sealed.push(DetachedSealed::detach(file));
        }
        guard.sealed.reverse();
        // SAFETY: exact actual parents and names were fully admitted above.
        // All native owners remain retained in this exclusive typed batch.
        let native = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                prepared.source_parent,
                prepared.source_name.as_ptr(),
                prepared.target_fd,
                prepared.destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        let (token, error) = if native == 0 {
            (Some(RenamedOriginalSubtree { original, from, to }), None)
        } else {
            (None, Some(io::Error::last_os_error()))
        };
        if token.is_some() {
            for (directory, parent) in members.directories.iter_mut().zip(&mut prepared.parents) {
                let original = Arc::get_mut(&mut directory.original.original)
                    .expect("preflight exact exclusive subtree parents");
                // All token/key/path checks and each destination component
                // were admitted before syscall. This no-callback move loop
                // performs no allocation, fallible operation or assertion.
                let mut destination = parent.destination.take();
                for (index, mut ancestor) in original.directories.drain(..).enumerate() {
                    if index < prepared.root_index {
                        parent.old_prefix.push(ancestor);
                    } else {
                        if index == prepared.root_index {
                            ancestor.component = destination.take();
                        }
                        parent.replacement.push(ancestor);
                    }
                }
                original.directories = std::mem::take(&mut parent.replacement);
                original.path = std::mem::take(&mut parent.path);
            }
        }
        for (file, index) in members.observed.iter_mut().zip(&prepared.observed_parents) {
            file.parent = Some(Arc::clone(&members.directories[*index].original.original));
        }
        guard.sealed.reverse();
        while let Some(file) = guard.sealed.pop() {
            let index = prepared.sealed_parents[members.sealed.len()];
            members
                .sealed
                .push(file.attach(Arc::clone(&members.directories[index].original.original)));
        }
        let mut original = guard.original.take().unwrap();
        let checked = (|| -> io::Result<()> {
            if let Some(error) = error {
                return Err(error);
            }
            let members = original.members.as_ref().unwrap();
            let token = token
                .as_ref()
                .ok_or_else(|| refuse("actual subtree rename token absent"))?;
            if members.directories[0].path() != token.to
                || members.directories[0].original.original.key()? != token.original
                || token.from == token.to
            {
                return Err(refuse("same actual subtree rename token binding"));
            }
            prepared.parents[0]
                .old_prefix
                .last()
                .ok_or_else(|| refuse("retained actual old subtree parent absent"))?
                .file
                .sync_all()?;
            target
                .directories
                .last()
                .ok_or_else(|| refuse("retained subtree target parent absent"))?
                .file
                .sync_all()?;
            check_deadline(prepared.deadline)?;
            for (directory, names) in members.directories.iter().zip(&prepared.listings) {
                check_deadline(prepared.deadline)?;
                if directory.observed_child_names(maximum_members)? != *names {
                    return Err(refuse("original subtree changed during native relocation"));
                }
            }
            for file in &members.observed {
                check_deadline(prepared.deadline)?;
                file.verify()?;
            }
            for file in &members.sealed {
                check_deadline(prepared.deadline)?;
                file.verify()?;
            }
            target.verify()?;
            namespace.verify_current()?;
            check_deadline(prepared.deadline)?;
            Ok(())
        })();
        match prepared.close_prefixes(checked.err()) {
            Ok(()) => Ok(original),
            Err(mut failure) => {
                original.close_failures.append(&mut failure.terminal);
                Err(OriginalUnixSubtreeFailure {
                    error: failure.error,
                    renamed: token.is_some(),
                    original,
                })
            }
        }
    }
}
