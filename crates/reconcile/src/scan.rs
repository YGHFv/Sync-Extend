use crate::{
    fault::checkpoint,
    filesystem::{same_metadata, ObservedFile, PathIdentity},
    ReconcileError, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use sync_extend_cas::{is_reparse, Cas};
use sync_extend_core_model::{
    limits::LocalLimits, ContentId, EntryKind, FileManifest, PortableEntryMetadata, PortablePath,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScannedEntry {
    pub kind: EntryKind,
    pub content: Option<FileManifest>,
    pub metadata: Option<PortableEntryMetadata>,
    // Local observation only: identity is not part of the portable manifest.
    pub physical_identity: ContentId,
    pub single_link: bool,
}

mod traversal;

pub type Scan = BTreeMap<PortablePath, ScannedEntry>;

pub fn scan(root: &Path, cas: &Cas, limits: &LocalLimits) -> Result<Scan> {
    traversal::drive(root, limits, traversal::ScopedSource::Import(cas))
}
pub(crate) fn observe(root: &Path, limits: &LocalLimits) -> Result<Scan> {
    traversal::drive(root, limits, traversal::ScopedSource::Observe)
}
#[cfg(windows)]
pub(crate) fn scan_native(
    root: &Path,
    cas: &Cas,
    limits: &LocalLimits,
    view: &dyn crate::native_file_view::NativeFileView,
) -> Result<Scan> {
    view.verify()?;
    let result = traversal::drive(root, limits, traversal::ScopedSource::Native { cas, view })?;
    view.verify()?;
    Ok(result)
}

fn single_link(file: &fs::File) -> Result<bool> {
    #[cfg(windows)]
    {
        Ok(sync_extend_platform_fs::regular_file_link_count(file)? == 1)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(file.metadata()?.nlink() == 1)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = file;
        Ok(false)
    }
}

fn is_internal(name: &str) -> bool {
    [".sync-extend", ".sync-tmp", ".git"]
        .iter()
        .any(|internal| name.eq_ignore_ascii_case(internal))
}

struct Budget<'a> {
    limits: &'a LocalLimits,
    entries: usize,
    bytes: u64,
    chunks: usize,
}

impl Budget<'_> {
    fn reserve_entry(&mut self) -> Result<()> {
        if self.entries >= self.limits.max_scan_entries {
            return Err(ReconcileError::ResourceLimit("scan entries"));
        }
        self.entries += 1;
        Ok(())
    }

    fn reserve_bytes(&mut self, bytes: u64) -> Result<()> {
        if bytes > self.limits.max_file_bytes {
            return Err(ReconcileError::ResourceLimit("file bytes"));
        }
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.limits.max_scan_bytes)
            .ok_or(ReconcileError::ResourceLimit("scan bytes"))?;
        Ok(())
    }
}


// Incremental scanning keeps directory guards across actor turns.
use std::{ffi::OsString, io::Read, path::PathBuf, rc::Rc};
use sync_extend_cas::{ContentCursor, ContentCursorStep};

struct OriginalReader(Rc<ObservedFile>);
impl Read for OriginalReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let mut original = &self.0.file;
        original.read(out)
    }
}
struct DirectoryFrame {
    path: PathBuf,
    before: fs::Metadata,
    identity: PathIdentity,
    reader: Option<fs::ReadDir>,
    children: BTreeMap<OsString, fs::DirEntry>,
    // Preserve the separate caller's directory observation and verification.
    completion: Option<(PortablePath, PathIdentity)>,
}
impl DirectoryFrame {
    fn open(path: PathBuf, completion: Option<(PortablePath, PathIdentity)>) -> Result<Self> {
        let before = fs::symlink_metadata(&path)?;
        if !before.is_dir() || before.file_type().is_symlink() || is_reparse(&before) {
            return Err(ReconcileError::Invariant("directory is unavailable or a link/reparse point"));
        }
        let identity = PathIdentity::capture(&path)?;
        let reader = Some(fs::read_dir(&path)?);
        Ok(Self { path, before, identity, reader, children: BTreeMap::new(), completion })
    }
}
struct ActiveFile {
    path: PortablePath,
    full: PathBuf,
    original: Rc<ObservedFile>,
    single_link: bool,
    content: Option<ContentCursor<OriginalReader>>,
    ended: bool,
}

pub(crate) enum ScanWork {
    Metadata,
    FileFinalized { elapsed_ns: u128 },
    ReadChunk { source_bytes: u64, content_bytes: u64 },
    Chunk { source_bytes: u64, content_bytes: u64 },
    Complete,
}
pub(crate) struct ScanCursor {
    root: PathBuf,
    limits: LocalLimits,
    entries: usize,
    bytes: u64,
    chunks: usize,
    source_bytes: u128,
    frames: Vec<DirectoryFrame>,
    file: Option<ActiveFile>,
    result: Scan,
    collisions: BTreeSet<String>,
    started: bool,
    failed: bool,
}
impl ScanCursor {
    pub(crate) fn new(root: PathBuf, limits: LocalLimits) -> Self {
        Self { root, limits, entries: 0, bytes: 0, chunks: 0, source_bytes: 0, frames: Vec::new(),
            file: None, result: BTreeMap::new(), collisions: BTreeSet::new(), started: false, failed: false }
    }
    pub(crate) fn source_bytes_total(&self) -> u128 { self.source_bytes }
    fn with_budget(&mut self, f: impl FnOnce(&mut Budget<'_>) -> Result<()>) -> Result<()> {
        let mut budget = Budget { limits: &self.limits, entries: self.entries, bytes: self.bytes, chunks: self.chunks };
        let result = f(&mut budget);
        self.entries = budget.entries; self.bytes = budget.bytes; self.chunks = budget.chunks;
        result
    }
    pub(crate) fn step(&mut self, cas: &Cas) -> Result<ScanWork> {
        if self.failed { return Err(ReconcileError::Invariant("failed scan cursor cannot resume")); }
        let result = self.step_original(cas);
        if result.is_err() { self.failed = true; }
        result
    }
    fn step_original(&mut self, cas: &Cas) -> Result<ScanWork> {
        if !self.started {
            self.started = true;
            self.frames.push(DirectoryFrame::open(self.root.clone(), None)?);
            return Ok(ScanWork::Metadata);
        }
        if let Some(active) = self.file.as_mut() {
            if !active.ended {
                let import = active.content.as_mut().ok_or(ReconcileError::Invariant("original import missing"))?;
                let before = import.source_bytes_total();
                let outcome = import.step(cas);
                let consumed = import.source_bytes_total().checked_sub(before)
                    .ok_or(ReconcileError::Invariant("source read counter regressed"))?;
                self.source_bytes = self.source_bytes.checked_add(u128::from(consumed))
                    .ok_or(ReconcileError::ResourceLimit("scan source read accounting"))?;
                // Account before propagating the ORIGINAL error, including failed
                // chunks and EOF steps. There is no extra read/retry for accounting.
                match outcome? {
                    ContentCursorStep::ReadChunk { source_bytes, content_bytes } => {
                        return Ok(ScanWork::ReadChunk { source_bytes, content_bytes });
                    }
                    ContentCursorStep::Chunk { source_bytes, content_bytes } => {
                        return Ok(ScanWork::Chunk { source_bytes, content_bytes });
                    }
                    ContentCursorStep::End { .. } => { active.ended = true; }
                }
                // Even a real EOF returns through the caller's post-read and
                // next-work gates before original atomic manifest/FD verification.
                return Ok(ScanWork::Metadata);
            }
            let began = std::time::Instant::now();
            let content = active.content.take().ok_or(ReconcileError::Invariant("original import consumed"))?.finish()?;
            checkpoint("after_scan_file_import");
            active.original.verify(&active.full)?;
            if active.single_link != single_link(&active.original.file)? || content.length != active.original.metadata.len() {
                return Err(ReconcileError::Unstable);
            }
            self.chunks = self.chunks.checked_add(content.chunks.len())
                .filter(|n| *n <= self.limits.max_scan_chunks)
                .ok_or(ReconcileError::ResourceLimit("scan chunks"))?;
            self.result.insert(active.path.clone(), ScannedEntry {
                kind: EntryKind::File, content: Some(content), metadata: active.original.portable.clone(),
                physical_identity: active.original.identity.physical.clone(), single_link: active.single_link,
            });
            self.file.take();
            return Ok(ScanWork::FileFinalized { elapsed_ns: began.elapsed().as_nanos() });
        }
        let Some(frame) = self.frames.last_mut() else { return Ok(ScanWork::Complete); };
        if let Some(reader) = frame.reader.as_mut() {
            match reader.next() {
                Some(child) => {
                    let child = child?;
                    let name = child.file_name();
                    if name.to_str().is_some_and(is_internal) { return Ok(ScanWork::Metadata); }
                    if frame.children.contains_key(&name) { return Err(ReconcileError::Unstable); }
                    frame.children.insert(name, child);
                    self.with_budget(|budget| budget.reserve_entry())?;
                }
                None => { frame.reader.take(); }
            }
            return Ok(ScanWork::Metadata);
        }
        if let Some((_, child)) = frame.children.pop_first() {
            let full = child.path();
            let relative = full.strip_prefix(&self.root).map_err(|_| ReconcileError::Invariant("path escaped root"))?;
            let path = PortablePath::new(relative.iter().map(|c| c.to_str().ok_or(ReconcileError::Invariant("non-UTF8 component")))
                .collect::<Result<Vec<_>>>()?.join("/"))?;
            if !self.collisions.insert(path.collision_key()) {
                return Err(ReconcileError::Invariant("portable case collision; no files overwritten"));
            }
            let metadata = fs::symlink_metadata(&full)?;
            if metadata.file_type().is_symlink() || is_reparse(&metadata) {
                return Err(ReconcileError::Invariant("links/reparse points are not supported"));
            }
            if metadata.is_dir() {
                let outer = PathIdentity::capture(&full)?;
                self.frames.push(DirectoryFrame::open(full, Some((path, outer)))?);
            } else if metadata.is_file() {
                let original = Rc::new(ObservedFile::open(&full)?);
                let single_link = single_link(&original.file)?;
                if !same_metadata(&metadata, &original.metadata) { return Err(ReconcileError::Unstable); }
                self.with_budget(|budget| budget.reserve_bytes(metadata.len()))?;
                checkpoint("after_scan_file_open");
                let remaining = self.limits.max_scan_chunks.checked_sub(self.chunks)
                    .ok_or(ReconcileError::ResourceLimit("scan chunks"))?;
                let content = cas.begin_content_cursor(OriginalReader(original.clone()), metadata.len(), remaining)?;
                self.file = Some(ActiveFile { path, full, original, single_link, content: Some(content), ended: false });
            } else {
                return Err(ReconcileError::Invariant("unsupported special file"));
            }
            return Ok(ScanWork::Metadata);
        }
        checkpoint("before_scan_directory_verify");
        if !same_metadata(&frame.before, &fs::symlink_metadata(&frame.path)?) { return Err(ReconcileError::Unstable); }
        frame.identity.verify(&frame.path)?;
        if let Some((path, outer)) = &frame.completion {
            outer.verify(&frame.path)?;
            self.result.insert(path.clone(), ScannedEntry {
                kind: EntryKind::Directory, content: None, metadata: None,
                physical_identity: outer.physical.clone(), single_link: false,
            });
        }
        self.frames.pop();
        Ok(ScanWork::Metadata)
    }
    pub(crate) fn take_result(&mut self) -> Result<Scan> {
        if self.failed || !self.started || !self.frames.is_empty() || self.file.is_some() {
            return Err(ReconcileError::Invariant("partial scan is not a complete observation"));
        }
        Ok(std::mem::take(&mut self.result))
    }
    /// One bounded cleanup item. No new filesystem observation or publication.
    pub(crate) fn discard_one(&mut self) -> bool {
        self.failed = true;
        if let Some(file) = self.file.as_mut() {
            if file.content.as_mut().is_some_and(|content| !content.discard_one()) { return false; }
            self.file.take(); return false;
        }
        if let Some(frame) = self.frames.last_mut() {
            if frame.children.pop_first().is_none() { self.frames.pop(); }
            return false;
        }
        if !discard_scan_item(&mut self.result) { return false; }
        self.collisions.pop_first().is_none()
    }
}

pub(crate) fn discard_scan_item(scan: &mut Scan) -> bool {
    let Some(mut entry) = scan.first_entry() else { return true; };
    if entry.get_mut().content.as_mut().is_some_and(|content| content.chunks.pop().is_some()) { return false; }
    entry.remove();
    false
}
