//! Clean-stopped LocalWorktree capture through actual namespace/FD owners.
//! No source SQLite connection is opened; nonempty WAL/journal/SHM refuse.
use super::restore::{keep_close_error, keep_closed_prefix, share_native_error};
use super::{
    layout::SourceSection, ArchiveBounds, ArchiveRole, FramedNodeArchive, VerifiedNodeStateArchive,
};
use crate::{ReconcileError, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use sync_extend_core_model::{ContentId, DeviceId, EntryKind, Manifest, SpaceId};
use sync_extend_journal::{JournalBackupImage, JournalError, NodeInspectionBounds};
use sync_extend_platform_fs::{
    AcquiredUnixChildDirectory, AcquiredUnixChildDirectoryFailure, ClosedUnixOriginalResources,
    ObservedUnixNativeFile, OriginalUnixNamespace, OriginalUnixNativeRoot,
    ReacquiredUnixSqliteFileFailure, ReacquiredUnixSqliteLock, UnixOriginalCloseAttempt,
    UnixOriginalResourceCloseFailure, UnixProtectedArtifactSource,
};

pub struct CapturedCleanStoppedUnixNode {
    archive: VerifiedNodeStateArchive,
    closed: ClosedUnixOriginalResources,
    standalone_header_normalized: bool,
    original_journal_digest: ContentId,
    exported_journal_digest: ContentId,
}
impl CapturedCleanStoppedUnixNode {
    pub fn archive(&self) -> &VerifiedNodeStateArchive {
        &self.archive
    }
    pub fn actual_closed_descriptors(&self) -> usize {
        self.closed.actual_closed_descriptors()
    }
    /// Only the exported copy's SQLite read/write format bytes may change from
    /// WAL mode to rollback mode after proving all native sidecars empty.
    pub fn standalone_header_normalized(&self) -> bool {
        self.standalone_header_normalized
    }
    pub fn original_journal_digest(&self) -> &ContentId {
        &self.original_journal_digest
    }
    pub fn exported_journal_digest(&self) -> &ContentId {
        &self.exported_journal_digest
    }
}

/// All namespace-borrowing owners have been consumed through typed close before
/// this failure is returned. Any uncertain parent scopes remain actually owned
/// by `original_close`; the error does not stand in for their custody.
pub struct CleanStoppedUnixCaptureFailure {
    pub error: ReconcileError,
    pub original_close: Option<UnixOriginalResourceCloseFailure>,
}
impl std::fmt::Debug for CleanStoppedUnixCaptureFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CleanStoppedUnixCaptureFailure")
            .field("error", &self.error)
            .field("original_close", &self.original_close)
            .finish()
    }
}
impl CleanStoppedUnixCaptureFailure {
    pub fn actual_closed_descriptors(&self) -> usize {
        super::restore::closed_error_prefix(&self.error)
            + self
                .original_close
                .as_ref()
                .map_or(0, |f| f.actual_closed_descriptors)
    }
    pub fn has_retained_originals(&self) -> bool {
        self.original_close
            .as_ref()
            .is_some_and(|f| f.retained_parent_scopes() != 0)
    }
    pub fn close_remaining(mut self) -> Self {
        let mut attempt = UnixOriginalCloseAttempt::new();
        if let Some(failure) = self.original_close.take() {
            attempt.append_result(Err(failure.close_remaining()));
        }
        match attempt.finish() {
            Ok(closed) => keep_closed_prefix(&mut self.error, closed),
            Err(failure) => self.original_close = Some(keep_close_error(&mut self.error, failure)),
        }
        self
    }
}
impl Drop for CleanStoppedUnixCaptureFailure {
    fn drop(&mut self) {
        if let Some(failure) = self.original_close.take() {
            failure.retain_until_process_exit();
        }
    }
}

impl std::fmt::Display for CleanStoppedUnixCaptureFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "{}; source Closed descriptors: {}; retained source parents: {}",
            self.error,
            self.actual_closed_descriptors(),
            self.has_retained_originals()
        )
    }
}
impl std::error::Error for CleanStoppedUnixCaptureFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

enum Directory<'n> {
    Root(OriginalUnixNativeRoot<'n>),
    Child(AcquiredUnixChildDirectory<'n>),
}
impl<'n> Directory<'n> {
    fn key(&self) -> std::io::Result<sync_extend_platform_fs::UnixProtectedArtifactKey> {
        match self {
            Self::Root(value) => value.key(),
            Self::Child(value) => value.key(),
        }
    }
    fn names(&self, maximum: usize) -> std::io::Result<Vec<String>> {
        match self {
            Self::Root(v) => v.observed_child_names(maximum),
            Self::Child(v) => v.observed_child_names(maximum),
        }
    }
    fn is_directory(&self, name: &str) -> std::io::Result<bool> {
        match self {
            Self::Root(v) => v.child_is_directory(name),
            Self::Child(v) => v.child_is_directory(name),
        }
    }
    fn child(
        &self,
        name: &str,
    ) -> std::result::Result<AcquiredUnixChildDirectory<'n>, AcquiredUnixChildDirectoryFailure<'n>>
    {
        match self {
            Self::Root(v) => v.acquire_existing_child(name),
            Self::Child(v) => v.acquire_existing_child(name),
        }
    }
    fn file(
        &self,
        name: &str,
        maximum: usize,
        private: bool,
    ) -> std::io::Result<ObservedUnixNativeFile<'n>> {
        match self {
            Self::Root(v) => v.observe_file(name, maximum, private),
            Self::Child(v) => v.observe_file(name, maximum, private),
        }
    }
    fn lock(
        &self,
        name: &str,
        expected: sync_extend_platform_fs::UnixProtectedArtifactKey,
    ) -> std::result::Result<ReacquiredUnixSqliteLock<'n>, ReacquiredUnixSqliteFileFailure<'n>>
    {
        match self {
            Self::Root(v) => v.reacquire_sqlite_file(name, expected, 1),
            Self::Child(v) => v.reacquire_sqlite_file(name, expected, 1),
        }?
        .lock_exclusive()
    }
    fn close(
        self,
    ) -> std::result::Result<ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure> {
        match self {
            Self::Root(v) => v.close_retaining(),
            Self::Child(v) => v.close_retaining(),
        }
    }
}
struct Capture<'n> {
    directories: Vec<(Directory<'n>, Vec<String>)>,
    files: Vec<(ObservedUnixNativeFile<'n>, ContentId)>,
    config: Option<(UnixProtectedArtifactSource, ContentId)>,
    locks: Vec<ReacquiredUnixSqliteLock<'n>>,
    directory_failures: Vec<AcquiredUnixChildDirectoryFailure<'n>>,
    lock_failures: Vec<ReacquiredUnixSqliteFileFailure<'n>>,
    bounds: ArchiveBounds,
    total_read: u64,
    deadline: Instant,
}
impl<'n> Capture<'n> {
    fn remaining(&self) -> Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or(ReconcileError::ResourceLimit(
                "Unix stopped capture deadline",
            ))
    }
    fn inspection(&self, mut bounds: NodeInspectionBounds) -> Result<NodeInspectionBounds> {
        bounds.max_query_time = bounds.max_query_time.min(self.remaining()?);
        bounds.validate()?;
        Ok(bounds)
    }
    fn charge(&mut self, bytes: u64) -> Result<()> {
        self.remaining()?;
        self.total_read = self
            .total_read
            .checked_add(bytes)
            .filter(|n| *n <= self.bounds.archive_bytes.saturating_mul(2))
            .ok_or(ReconcileError::ResourceLimit(
                "Unix source aggregate read work",
            ))?;
        // Each original contributes at most 130 descriptors (one file and the
        // bounded <=128 ancestor chain plus its leaf). Shared parent loans do
        // not duplicate descriptors. Admission counts locks and failed owners,
        // with one transient acquisition prefix also bounded by 130.
        let originals = self.files.len()
            + self.directories.len()
            + self.locks.len()
            + self.directory_failures.len()
            + self.lock_failures.len();
        if originals + usize::from(self.config.is_some()) >= self.bounds.sections {
            return Err(ReconcileError::ResourceLimit(
                "Unix source original inventory count",
            ));
        }
        Ok(())
    }
    fn root(&mut self, namespace: &'n OriginalUnixNamespace, path: &Path) -> Result<usize> {
        self.charge(0)?;
        let root = OriginalUnixNativeRoot::acquire_private(namespace, path)?;
        self.directories.push((Directory::Root(root), Vec::new()));
        let index = self.directories.len() - 1;
        self.directories[index].1 = self.directories[index].0.names(self.bounds.sections)?;
        Ok(index)
    }
    fn child(&mut self, parent: usize, name: &str) -> Result<usize> {
        self.charge(0)?;
        let child = match self.directories[parent].0.child(name) {
            Ok(v) => v,
            Err(mut failure) => {
                let error = share_native_error(&mut failure.error);
                self.directory_failures.push(failure);
                return Err(error.into());
            }
        };
        self.directories.push((Directory::Child(child), Vec::new()));
        let index = self.directories.len() - 1;
        self.directories[index].1 = self.directories[index].0.names(self.bounds.sections)?;
        Ok(index)
    }
    fn file(
        &mut self,
        parent: usize,
        name: &str,
        maximum: usize,
        private: bool,
    ) -> Result<Vec<u8>> {
        self.charge(0)?;
        let remaining = self
            .bounds
            .archive_bytes
            .saturating_mul(2)
            .checked_sub(self.total_read)
            .filter(|remaining| *remaining != 0)
            .ok_or(ReconcileError::ResourceLimit(
                "Unix source remaining read budget",
            ))?;
        let maximum =
            maximum.max(1).min(usize::try_from(remaining).map_err(|_| {
                ReconcileError::ResourceLimit("Unix source read budget conversion")
            })?);
        let file = self.directories[parent].0.file(name, maximum, private)?;
        // Retain before any subsequent allocation/read can fail.
        self.files.push((file, ContentId::hash(&[])));
        let index = self.files.len() - 1;
        let bytes = self.files[index].0.read_bounded()?;
        self.files[index].1 = ContentId::hash(&bytes);
        self.charge(bytes.len() as u64)?;
        Ok(bytes)
    }
    fn lock(&mut self, parent: usize) -> Result<()> {
        let bytes = self.file(parent, "writer.lock", 1, true)?;
        if !bytes.is_empty() {
            return Err(ReconcileError::Invariant(
                "empty original source writer lock",
            ));
        }
        let key = self.files.last().ok_or(ReconcileError::Unstable)?.0.key()?;
        self.charge(0)?;
        match self.directories[parent].0.lock("writer.lock", key) {
            Ok(lock) => {
                self.locks.push(lock);
                Ok(())
            }
            Err(mut failure) => {
                let error = share_native_error(&mut failure.error);
                self.lock_failures.push(failure);
                Err(error.into())
            }
        }
    }
    fn verify(&mut self) -> Result<()> {
        self.remaining()?;
        if let Some((file, _)) = &self.config {
            self.charge(file.bytes())?;
            let (file, digest) = self.config.as_ref().expect("retained explicit config");
            if ContentId::hash(&file.read_bounded_until(self.deadline)?) != *digest {
                return Err(ReconcileError::Unstable);
            }
        }
        for lock in &self.locks {
            self.remaining()?;
            lock.verify()?;
        }
        for (directory, names) in &self.directories {
            self.remaining()?;
            if directory.names(self.bounds.sections)? != *names {
                return Err(ReconcileError::Unstable);
            }
        }
        for index in 0..self.files.len() {
            // Reserve the complete original size before the revalidation read;
            // the same aggregate byte budget includes both source passes.
            let bytes = self.files[index].0.bytes()?;
            self.charge(bytes)?;
            if ContentId::hash(&self.files[index].0.read_bounded()?) != self.files[index].1 {
                return Err(ReconcileError::Unstable);
            }
        }
        Ok(())
    }
    fn close_into(&mut self, close: &mut UnixOriginalCloseAttempt) {
        // Complete every source file read before releasing either writer lock.
        // Close observations, then lock FDs, then parent scopes so no actual
        // retained lock loan is mistaken for an independently closable parent.
        if let Some((file, _)) = self.config.take() {
            close.append_result(file.close_retaining());
        }
        for (file, _) in self.files.drain(..).rev() {
            close.append_result(file.close_retaining());
        }
        for mut failure in self.directory_failures.drain(..).rev() {
            if let Some(v) = failure.acquired.take() {
                close.append_result(v.close_retaining());
            }
            if let Some(v) = failure.original_close.take() {
                close.append_result(Err(v));
            }
        }
        for mut failure in self.lock_failures.drain(..).rev() {
            if let Some(v) = failure.original.take() {
                close.append_result(v.close_retaining());
            }
        }
        for lock in self.locks.drain(..).rev() {
            close.append_result(lock.close_retaining());
        }
        for (directory, _) in self.directories.drain(..).rev() {
            close.append_result(directory.close());
        }
    }
    fn worktree(&mut self, root: usize, manifest: &Manifest) -> Result<()> {
        let mut expected = manifest
            .entries
            .values()
            .map(|entry| (entry.path.as_str().to_owned(), entry))
            .collect::<BTreeMap<_, _>>();
        let mut pending = vec![(root, String::new())];
        while let Some((directory, prefix)) = pending.pop() {
            self.remaining()?;
            for name in self.directories[directory].1.clone() {
                if directory == root && name == ".sync-extend" {
                    continue;
                }
                let path = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                };
                if path.split('/').count() > 64 {
                    return Err(ReconcileError::ResourceLimit("bounded Unix source depth"));
                }
                let entry = expected.remove(&path).ok_or(ReconcileError::Invariant(
                    "uncommitted Unix source worktree member",
                ))?;
                let is_directory = self.directories[directory].0.is_directory(&name)?;
                match entry.kind {
                    EntryKind::Directory if is_directory && entry.metadata.is_none() => {
                        let child = self.child(directory, &name)?;
                        pending.push((child, path));
                    }
                    EntryKind::File if !is_directory => {
                        let content = entry
                            .content
                            .as_ref()
                            .ok_or(ReconcileError::Invariant("source file content absent"))?;
                        let bytes = self.file(
                            directory,
                            &name,
                            usize::try_from(content.length.max(1)).map_err(|_| {
                                ReconcileError::ResourceLimit("source content length")
                            })?,
                            false,
                        )?;
                        if bytes.len() as u64 != content.length
                            || ContentId::hash(&bytes) != content.content_id
                        {
                            return Err(ReconcileError::Invariant(
                                "original Unix worktree file content differs",
                            ));
                        }
                        if let Some(expected) = &entry.metadata {
                            let file = &self.files.last().ok_or(ReconcileError::Unstable)?.0;
                            if crate::filesystem::portable_metadata_from_capture(file.metadata()?)?
                                != *expected
                            {
                                return Err(ReconcileError::Invariant(
                                    "original Unix worktree metadata differs",
                                ));
                            }
                        }
                    }
                    _ => {
                        return Err(ReconcileError::Invariant(
                            "original Unix worktree kind or directory metadata differs",
                        ))
                    }
                }
            }
        }
        if !expected.is_empty() {
            return Err(ReconcileError::Invariant(
                "committed Unix source worktree member absent",
            ));
        }
        Ok(())
    }
}

/// Capture one clean stopped node without source CREATE, migration, checkpoint,
/// recovery, or implicit close. Every ID comes from actual original source data.
/// Only ordinary archives are captured; explicit configuration is omitted.
/// `deadline` is the invocation's existing monotonic absolute deadline.
/// Source reads plus their final revalidation are conservatively charged against
/// twice `bounds.archive_bytes`; original owner count must be below `sections`.
pub fn capture_clean_stopped_unix_node<'n>(
    namespace: &'n OriginalUnixNamespace,
    data: &Path,
    worktree: &Path,
    bounds: ArchiveBounds,
    inspection: NodeInspectionBounds,
    maximum_hash_bytes: u64,
    deadline: Instant,
) -> std::result::Result<CapturedCleanStoppedUnixNode, CleanStoppedUnixCaptureFailure> {
    capture_stopped_unix_node(
        namespace,
        data,
        worktree,
        None,
        bounds,
        inspection,
        maximum_hash_bytes,
        deadline,
    )
}

/// Capture an explicitly named private configuration from outside the node roots.
/// Its original FD stays live until the locked node and config are reverified.
pub fn capture_clean_stopped_unix_node_with_config<'n>(
    namespace: &'n OriginalUnixNamespace,
    data: &Path,
    worktree: &Path,
    config: &Path,
    bounds: ArchiveBounds,
    inspection: NodeInspectionBounds,
    maximum_hash_bytes: u64,
    deadline: Instant,
) -> std::result::Result<CapturedCleanStoppedUnixNode, CleanStoppedUnixCaptureFailure> {
    capture_stopped_unix_node(
        namespace,
        data,
        worktree,
        Some(config),
        bounds,
        inspection,
        maximum_hash_bytes,
        deadline,
    )
}

fn capture_stopped_unix_node<'n>(
    namespace: &'n OriginalUnixNamespace,
    data: &Path,
    worktree: &Path,
    config: Option<&Path>,
    bounds: ArchiveBounds,
    inspection: NodeInspectionBounds,
    maximum_hash_bytes: u64,
    deadline: Instant,
) -> std::result::Result<CapturedCleanStoppedUnixNode, CleanStoppedUnixCaptureFailure> {
    let mut capture = Capture {
        directories: Vec::new(),
        files: Vec::new(),
        config: None,
        locks: Vec::new(),
        directory_failures: Vec::new(),
        lock_failures: Vec::new(),
        bounds,
        total_read: 0,
        deadline,
    };
    let operation = (|| -> Result<(VerifiedNodeStateArchive, bool, ContentId, ContentId)> {
        capture.remaining()?;
        bounds.validate()?;
        inspection.validate()?;
        namespace.verify_current()?;
        if !normal_absolute(data)
            || !normal_absolute(worktree)
            || data.starts_with(worktree)
            || worktree.starts_with(data)
            || maximum_hash_bytes == 0
            || maximum_hash_bytes > 256 * 1024 * 1024
        {
            return Err(ReconcileError::Invariant(
                "bounded independent Unix clean source roots",
            ));
        }
        let data_root = capture.root(namespace, data)?;
        let work_root = capture.root(namespace, worktree)?;
        if capture.directories[data_root].0.key()? == capture.directories[work_root].0.key()? {
            return Err(ReconcileError::Invariant(
                "distinct original Unix capture roots",
            ));
        }
        capture.lock(data_root)?;
        let marker = capture.child(work_root, ".sync-extend")?;
        if capture.directories[marker].1 != ["space-id", "writer.lock"] {
            return Err(ReconcileError::Invariant(
                "complete Unix source marker inventory",
            ));
        }
        capture.lock(marker)?;
        let marker_bytes = capture.file(marker, "space-id", 128, false)?;
        let space: SpaceId = std::str::from_utf8(&marker_bytes)
            .map_err(|_| ReconcileError::Invariant("source marker UTF8"))?
            .parse()?;
        let allowed: BTreeSet<&str> = [
            "journal.sqlite",
            "journal.sqlite-wal",
            "journal.sqlite-shm",
            "journal.sqlite-journal",
            "device.secret",
            "writer.lock",
            "cas-access.lock",
            "cas.lock",
            "cas",
            "peers",
        ]
        .into_iter()
        .collect();
        let data_names = capture.directories[data_root].1.clone();
        if data_names
            .iter()
            .any(|name| !allowed.contains(name.as_str()))
        {
            return Err(ReconcileError::Invariant(
                "unclassified Unix clean source data member",
            ));
        }
        for name in [
            "journal.sqlite-wal",
            "journal.sqlite-shm",
            "journal.sqlite-journal",
            "cas-access.lock",
            "cas.lock",
        ] {
            if data_names.iter().any(|n| n == name)
                && !capture.file(data_root, name, 1, true)?.is_empty()
            {
                return Err(ReconcileError::Invariant(
                    "clean Unix capture refuses nonempty sidecar or coordination state",
                ));
            }
        }
        let mut journal = capture.file(
            data_root,
            "journal.sqlite",
            usize::try_from(bounds.archive_bytes.min(256 * 1024 * 1024))
                .map_err(|_| ReconcileError::ResourceLimit("source Journal bound"))?,
            true,
        )?;
        let original_journal_digest = ContentId::hash(&journal);
        let normalized = journal.get(18..20) == Some(&[2, 2]);
        if normalized {
            // Under both actual writer locks, all original sidecars above are
            // absent/empty and remain retained/reverified. Only exported header
            // mode changes; original source bytes are never written.
            journal[18] = 1;
            journal[19] = 1;
        }
        let journal_digest = ContentId::hash(&journal);
        let source_inspection = capture.inspection(inspection)?;
        let (schema, (device, snapshot)) = JournalBackupImage::with_original_inspection_deadline(
            deadline,
            || {
                JournalBackupImage::inspect_current_node_image(
                    &journal,
                    journal_digest.as_str(),
                    journal.len(),
                    &space,
                    source_inspection,
                    |database| {
                        let state = database.prepare("SELECT key,value FROM main.local_state WHERE key IN ('space_id','device_id','worktree') ORDER BY key")?
                    .query_map([], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?.collect::<rusqlite::Result<BTreeMap<_,_>>>()?;
                        if state.len() != 3
                            || state.get("space_id").map(String::as_str) != Some(space.as_str())
                            || state.get("worktree").map(PathBuf::from).as_deref() != Some(worktree)
                        {
                            return Err(JournalError::Invariant(
                                "actual Unix source Journal/root/marker binding",
                            ));
                        }
                        let device: DeviceId = state
                            .get("device_id")
                            .ok_or(JournalError::Invariant("source device absent"))?
                            .parse()?;
                        let unresolved:bool=database.query_row(
                    "SELECT EXISTS(SELECT 1 FROM publications WHERE state!='committed' OR cleaned=0)
                     OR EXISTS(SELECT 1 FROM mutations WHERE state IN ('prepared','executing','quarantined','moved','replaced'))",
                    [], |row|row.get(0))?;
                        if unresolved {
                            return Err(JournalError::Invariant(
                                "clean Unix source has unresolved publication or mutation",
                            ));
                        }
                        let rows = database
                    .prepare(
                        "SELECT space_id,snapshot_id FROM main.current_manifests ORDER BY space_id",
                    )?
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                        let snapshot = match rows.as_slice() {
                            [(s, id)] if s == space.as_str() => id.parse()?,
                            _ => {
                                return Err(JournalError::Invariant(
                                    "one materialized Unix source current pointer required",
                                ))
                            }
                        };
                        Ok((device, snapshot))
                    },
                )
            },
        )?;
        let secret = capture.file(data_root, "device.secret", 4096, true)?;
        let mut decoded = crate::identity::decode_stored_backup(&secret)?;
        let signing = ed25519_dalek::SigningKey::from_bytes(&decoded);
        decoded.fill(0);
        if DeviceId::from_public_key(signing.verifying_key().as_bytes()) != device {
            return Err(ReconcileError::Invariant(
                "actual Unix source protected device identity differs",
            ));
        }
        let mut sections = vec![
            SourceSection {
                role: ArchiveRole::Journal,
                bytes: journal,
            },
            SourceSection {
                role: ArchiveRole::DeviceSecret,
                bytes: secret,
            },
        ];
        if let Some(path) = config {
            if !normal_absolute(path)
                || [data, worktree]
                    .into_iter()
                    .any(|root| path.starts_with(root) || root.starts_with(path))
            {
                return Err(ReconcileError::Invariant(
                    "independent original Unix config path",
                ));
            }
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(ReconcileError::Invariant("original config leaf absent"))?;
            capture.charge(0)?;
            let file = UnixProtectedArtifactSource::open_original(path, 1024 * 1024, true)?;
            let size = file.bytes();
            capture.config = Some((file, ContentId::hash(&[])));
            capture.charge(size)?;
            let (file, digest) = capture.config.as_mut().expect("retained explicit config");
            let bytes = file.read_bounded_until(deadline)?;
            *digest = ContentId::hash(&bytes);
            sections.push(SourceSection {
                role: ArchiveRole::ExplicitConfig { name: name.into() },
                bytes,
            });
        }
        let cas = capture.child(data_root, "cas")?;
        if capture.directories[cas].1 != ["objects", "tmp"] {
            return Err(ReconcileError::Invariant(
                "complete Unix source CAS inventory",
            ));
        }
        let temporary = capture.child(cas, "tmp")?;
        if !capture.directories[temporary].1.is_empty() {
            return Err(ReconcileError::Invariant("Unix source staging unresolved"));
        }
        let objects = capture.child(cas, "objects")?;
        for prefix in capture.directories[objects].1.clone() {
            if prefix.len() != 2
                || !prefix
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            {
                return Err(ReconcileError::Invariant("Unix source CAS prefix"));
            }
            let directory = capture.child(objects, &prefix)?;
            for name in capture.directories[directory].1.clone() {
                let content: ContentId = name.parse()?;
                if !name.starts_with(&prefix) {
                    return Err(ReconcileError::Invariant("Unix source CAS slot"));
                }
                let bytes = capture.file(directory, &name, 4 * 1024 * 1024, true)?;
                if ContentId::hash(&bytes) != content {
                    return Err(ReconcileError::Invariant("Unix source CAS bytes differ"));
                }
                sections.push(SourceSection {
                    role: ArchiveRole::CasObject {
                        content_id: content,
                    },
                    bytes,
                });
            }
        }
        if data_names.iter().any(|n| n == "peers") {
            let peers = capture.child(data_root, "peers")?;
            for name in capture.directories[peers].1.clone() {
                let peer: DeviceId = name
                    .strip_suffix(".json")
                    .ok_or(ReconcileError::Invariant("Unix source peer slot"))?
                    .parse()?;
                sections.push(SourceSection {
                    role: ArchiveRole::PeerApproval { device_id: peer },
                    bytes: capture.file(peers, &name, 64 * 1024, true)?,
                });
            }
        }
        let framed =
            FramedNodeArchive::assemble(space, device, Some(snapshot), schema, sections, bounds)?;
        let verified = JournalBackupImage::with_original_inspection_deadline(deadline, || {
            framed.verify_node_state(bounds, capture.inspection(inspection)?, maximum_hash_bytes)
        })?;
        if config.is_some() && verified.original_config_data() != Some(data) {
            return Err(ReconcileError::Invariant(
                "original Unix config data scope differs",
            ));
        }
        let manifest = JournalBackupImage::with_original_inspection_deadline(deadline, || {
            verified.current_node_manifest(capture.inspection(inspection)?)
        })?;
        capture.worktree(work_root, &manifest)?;
        capture.verify()?;
        namespace.verify_current()?;
        capture.remaining()?;
        Ok((
            verified,
            normalized,
            original_journal_digest,
            journal_digest,
        ))
    })();
    let mut close = UnixOriginalCloseAttempt::new();
    capture.close_into(&mut close);
    let operation = operation.and_then(|value| {
        capture.remaining()?;
        Ok(value)
    });
    match (operation, close.finish()) {
        (
            Ok((
                archive,
                standalone_header_normalized,
                original_journal_digest,
                exported_journal_digest,
            )),
            Ok(closed),
        ) => Ok(CapturedCleanStoppedUnixNode {
            archive,
            closed,
            standalone_header_normalized,
            original_journal_digest,
            exported_journal_digest,
        }),
        (Err(mut error), Ok(closed)) => {
            keep_closed_prefix(&mut error, closed);
            Err(CleanStoppedUnixCaptureFailure {
                error,
                original_close: None,
            })
        }
        (Ok(_), Err(failure)) => {
            let (error, failure) = failure.into_error_pair();
            Err(CleanStoppedUnixCaptureFailure {
                error: ReconcileError::Io(error),
                original_close: Some(failure),
            })
        }
        (Err(mut error), Err(failure)) => {
            let failure = keep_close_error(&mut error, failure);
            Err(CleanStoppedUnixCaptureFailure {
                error,
                original_close: Some(failure),
            })
        }
    }
}

fn normal_absolute(path: &Path) -> bool {
    path.to_str().is_some_and(|spelling| {
        path.is_absolute()
            && spelling.len() <= 32_768
            && !spelling.contains(['\\', '\0'])
            && !spelling
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
    })
}
