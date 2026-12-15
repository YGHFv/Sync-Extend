//! Owned frames, synchronously driven under one original scoped source.
//! This is not an actor yield API or a cross-request native-view identity proof.
use super::{Scan, ScannedEntry, is_internal, single_link, Budget};
use crate::{
    ReconcileError, Result,
    fault::checkpoint,
    filesystem::{ObservedFile, PathIdentity, same_metadata},
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
use sync_extend_cas::{Cas, is_reparse};
use sync_extend_core_model::{EntryKind, PortablePath, limits::LocalLimits};

pub(super) enum ScopedSource<'scan> {
    Observe,
    Import(&'scan Cas),
    #[cfg(windows)]
    Native {
        cas: &'scan Cas,
        view: &'scan dyn crate::native_file_view::NativeFileView,
    },
}
impl ScopedSource<'_> {
    fn cas(&self) -> Option<&Cas> {
        match self {
            Self::Observe => None,
            Self::Import(cas) => Some(cas),
            #[cfg(windows)]
            Self::Native { cas, .. } => Some(cas),
        }
    }
    #[cfg(windows)]
    fn view(&self) -> Option<&dyn crate::native_file_view::NativeFileView> {
        match self {
            Self::Native { view, .. } => Some(*view),
            _ => None,
        }
    }
}
pub(super) fn drive(root: &Path, limits: &LocalLimits, source: ScopedSource<'_>) -> Result<Scan> {
    let mut traversal = Traversal::new(root, limits)?;
    // This closed synchronous loop is the only caller of step. The immutable
    // binding cannot be exchanged and neither traversal nor borrowed source
    // escapes to LocalSpace/HTTP/preview dispatch between steps.
    while matches!(traversal.step(&source)?, Step::Progress) {}
    traversal.into_complete()
}
enum Step {
    Progress,
    Complete,
}
enum State {
    Running,
    Complete,
    Failed,
}
struct Traversal<'scan> {
    root: PathBuf,
    frames: Vec<DirectoryFrame>,
    result: Scan,
    collisions: BTreeSet<String>,
    budget: Budget<'scan>,
    state: State,
}
struct DirectoryFrame {
    path: PathBuf,
    before: fs::Metadata,
    children: std::vec::IntoIter<fs::DirEntry>,
    identity: PathIdentity,
    on_return: Option<PendingDirectoryEntry>,
}
struct PendingDirectoryEntry {
    portable: PortablePath,
    full_path: PathBuf,
    // Original parent's child guard, distinct from the child's own frame guard.
    identity: PathIdentity,
    // DirEntry may retain its parent's enumeration descriptor. Recursive visit
    // held this exact child until the whole child call and insertion ended.
    original_entry: fs::DirEntry,
}
impl DirectoryFrame {
    fn open(
        path: &Path,
        on_return: Option<PendingDirectoryEntry>,
        budget: &mut Budget,
    ) -> Result<Self> {
        let before = fs::symlink_metadata(path)?;
        if !before.is_dir() || before.file_type().is_symlink() || is_reparse(&before) {
            return Err(ReconcileError::Invariant(
                "directory is unavailable or a link/reparse point",
            ));
        }
        let identity = PathIdentity::capture(path)?;
        let mut children = Vec::new();
        for child in fs::read_dir(path)? {
            let child = child?;
            if child.file_name().to_str().is_some_and(is_internal) {
                continue;
            }
            budget.reserve_entry()?;
            children.push(child);
        }
        children.sort_by_key(|child| child.file_name());
        Ok(Self {
            path: path.into(),
            before,
            identity,
            children: children.into_iter(),
            on_return,
        })
    }
    fn finish(mut self) -> Result<Option<PendingDirectoryEntry>> {
        // Keep the frame intact on every error: its child guard must close
        // before the original parent's guard in on_return, as recursive unwind
        // did. Destructuring into locals would reverse those two on early `?`.
        drop(std::mem::replace(
            &mut self.children,
            Vec::new().into_iter(),
        ));
        checkpoint("before_scan_directory_verify");
        if !same_metadata(&self.before, &fs::symlink_metadata(&self.path)?) {
            return Err(ReconcileError::Unstable);
        }
        self.identity.verify(&self.path)?;
        let on_return = self.on_return.take();
        drop(self); // Child's own guard ended before the parent's check.
        Ok(on_return)
    }
}
impl<'scan> Traversal<'scan> {
    fn new(root: &Path, limits: &'scan LocalLimits) -> Result<Self> {
        let mut budget = Budget {
            limits,
            entries: 0,
            bytes: 0,
            chunks: 0,
        };
        let frame = DirectoryFrame::open(root, None, &mut budget)?;
        Ok(Self {
            root: root.into(),
            frames: vec![frame],
            result: Scan::new(),
            collisions: BTreeSet::new(),
            budget,
            state: State::Running,
        })
    }
    fn step(&mut self, source: &ScopedSource<'_>) -> Result<Step> {
        if !matches!(self.state, State::Running) {
            return Err(ReconcileError::Invariant("scan traversal is not running"));
        }
        let outcome = self.advance(source);
        if outcome.is_err() {
            self.state = State::Failed;
        }
        outcome
    }
    fn advance(&mut self, source: &ScopedSource<'_>) -> Result<Step> {
        let child = self
            .frames
            .last_mut()
            .expect("running directory frame")
            .children
            .next();
        let Some(child) = child else {
            let pending = self
                .frames
                .pop()
                .expect("running directory frame")
                .finish()?;
            if let Some(pending) = pending {
                pending.identity.verify(&pending.full_path)?;
                let entry = ScannedEntry {
                    kind: EntryKind::Directory,
                    content: None,
                    metadata: None,
                    physical_identity: pending.identity.physical.clone(),
                    single_link: false,
                };
                drop(pending.identity); // Original entry construction ended here.
                self.result.insert(pending.portable, entry);
                drop(pending.original_entry);
            }
            if self.frames.is_empty() {
                self.state = State::Complete;
                return Ok(Step::Complete);
            }
            return Ok(Step::Progress);
        };
        let full_path = child.path();
        let relative = full_path
            .strip_prefix(&self.root)
            .map_err(|_| ReconcileError::Invariant("path escaped root"))?;
        let path = PortablePath::new(
            relative
                .iter()
                .map(|c| {
                    c.to_str()
                        .ok_or(ReconcileError::Invariant("non-UTF8 component"))
                })
                .collect::<Result<Vec<_>>>()?
                .join("/"),
        )?;
        if !self.collisions.insert(path.collision_key()) {
            return Err(ReconcileError::Invariant(
                "portable case collision; no files overwritten",
            ));
        }
        let metadata = fs::symlink_metadata(&full_path)?;
        if metadata.file_type().is_symlink() || is_reparse(&metadata) {
            return Err(ReconcileError::Invariant(
                "links/reparse points are not supported",
            ));
        }
        if metadata.is_dir() {
            let identity = PathIdentity::capture(&full_path)?;
            let pending = PendingDirectoryEntry {
                portable: path,
                full_path: full_path.clone(),
                identity,
                original_entry: child,
            };
            let frame = DirectoryFrame::open(&full_path, Some(pending), &mut self.budget)?;
            self.frames.push(frame);
        } else if metadata.is_file() {
            self.file(path, full_path, metadata, source)?;
        } else {
            return Err(ReconcileError::Invariant("unsupported special file"));
        }
        Ok(Step::Progress)
    }
    fn file(
        &mut self,
        path: PortablePath,
        full_path: PathBuf,
        metadata: fs::Metadata,
        source: &ScopedSource<'_>,
    ) -> Result<()> {
        let budget = &mut self.budget;
        let result = &mut self.result;
        let cas = source.cas();
        #[cfg(windows)]
        let view = source.view();
        let entry = {
            #[cfg(windows)]
            if let Some(native) = view
                .map(|view| view.observe_file(&full_path))
                .transpose()?
                .flatten()
            {
                let content = native.content.ok_or(ReconcileError::Invariant(
                    "native scan view requires exact observed target",
                ))?;
                if !same_metadata(&metadata, &native.metadata) || content.length != metadata.len() {
                    return Err(ReconcileError::Unstable);
                }
                budget.reserve_bytes(content.length)?;
                if content.chunks.len() > budget.limits.max_scan_chunks - budget.chunks {
                    return Err(ReconcileError::ResourceLimit("scan chunks"));
                }
                budget.chunks += content.chunks.len();
                result.insert(
                    path,
                    ScannedEntry {
                        kind: EntryKind::File,
                        content: Some(content),
                        metadata: native.portable,
                        physical_identity: native.physical_identity,
                        single_link: true,
                    },
                );
                return Ok(());
            }
            let observed = ObservedFile::open(&full_path)?;
            let single_link = single_link(&observed.file)?;
            if !same_metadata(&metadata, &observed.metadata) {
                return Err(ReconcileError::Unstable);
            }
            budget.reserve_bytes(metadata.len())?;
            checkpoint("after_scan_file_open");
            let content = match cas {
                Some(cas) => {
                    let content = cas.import_bounded(
                        &observed.file,
                        metadata.len(),
                        budget.limits.max_scan_chunks - budget.chunks,
                    )?;
                    checkpoint("after_scan_file_import");
                    content
                }
                None => sync_extend_cas::observe_bounded_content(
                    &observed.file,
                    metadata.len(),
                    budget.limits.max_scan_chunks - budget.chunks,
                )?,
            };
            observed.verify(&full_path)?;
            if single_link != self::single_link(&observed.file)? {
                return Err(ReconcileError::Unstable);
            }
            if content.length != metadata.len() {
                return Err(ReconcileError::Unstable);
            }
            budget.chunks += content.chunks.len();
            ScannedEntry {
                kind: EntryKind::File,
                content: Some(content),
                metadata: observed.portable.clone(),
                physical_identity: observed.identity.physical,
                single_link,
            }
        };
        result.insert(path, entry);
        Ok(())
    }
    fn into_complete(mut self) -> Result<Scan> {
        if !matches!(self.state, State::Complete) || !self.frames.is_empty() {
            return Err(ReconcileError::Invariant(
                "complete scan traversal required",
            ));
        }
        Ok(std::mem::take(&mut self.result))
    }
}
impl Drop for Traversal<'_> {
    fn drop(&mut self) {
        // Failed recursive visits unwound deepest directory first. Preserve
        // that resource order for the remaining owned stack as well.
        while let Some(frame) = self.frames.pop() {
            drop(frame);
        }
    }
}
