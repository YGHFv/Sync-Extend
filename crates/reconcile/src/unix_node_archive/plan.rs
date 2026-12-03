//! Full immutable restore planning before any original destination CREATE.
use super::{ArchiveRole, VerifiedNodeStateArchive};
use crate::{ReconcileError, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
    time::Instant,
};
use sync_extend_core_model::{ContentId, EntryId, EntryKind, Manifest, PortableEntryMetadata};
use sync_extend_journal::{
    JournalBackupImage, NativeHistoryPreparedProjectionEvidence, NodeInspectionBounds,
};
use sync_extend_platform_fs::{UnixProtectedArtifactKey, UnixProtectedArtifactSource};

#[derive(Clone, Copy)]
pub struct UnixNodeRestoreBounds {
    pub maximum_creations: usize,
    pub maximum_file_bytes: u64,
    /// Aggregate allocation bound, including the full admitted main database
    /// capacity and all three sidecar capacities, rather than current lengths.
    pub maximum_total_bytes: u64,
    pub maximum_journal_bytes: usize,
    pub journal_sidecar_bytes: u64,
}
impl UnixNodeRestoreBounds {
    pub(super) fn validate(self) -> Result<()> {
        if self.maximum_creations == 0
            || self.maximum_creations > 100_000
            || self.maximum_file_bytes == 0
            || self.maximum_file_bytes > 1024 * 1024 * 1024
            || self.maximum_total_bytes == 0
            || self.maximum_total_bytes > 4 * 1024 * 1024 * 1024
            || !(512..=256 * 1024 * 1024).contains(&self.maximum_journal_bytes)
            || self.journal_sidecar_bytes < 32 * 1024
            || self.journal_sidecar_bytes > 256 * 1024 * 1024
            || self.journal_sidecar_bytes % (32 * 1024) != 0
        {
            return Err(ReconcileError::ResourceLimit(
                "bounded original Unix restore allocations",
            ));
        }
        Ok(())
    }

    // Generation records describe database identities separately from their
    // sized objects. Reserve these capacities once in every aggregate plan;
    // neither current file lengths nor record membership can replace them.
    pub(super) fn database_reserved_bytes(self) -> Result<u64> {
        u64::try_from(self.maximum_journal_bytes)
            .ok()
            .and_then(|main| {
                self.journal_sidecar_bytes
                    .checked_mul(3)
                    .and_then(|sidecars| main.checked_add(sidecars))
            })
            .ok_or(ReconcileError::ResourceLimit(
                "Unix database reserved capacity sum",
            ))
    }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct Slot {
    pub(super) data: bool,
    pub(super) parts: Vec<String>,
}
impl Slot {
    pub(super) fn new(data: bool, parts: &[&str]) -> Self {
        Self {
            data,
            parts: parts.iter().map(|p| (*p).to_owned()).collect(),
        }
    }
    pub(super) fn parent(&self) -> Self {
        Self {
            data: self.data,
            parts: self.parts[..self.parts.len() - 1].to_vec(),
        }
    }
    pub(super) fn name(&self) -> &str {
        self.parts.last().expect("planned leaf")
    }
}

pub(super) enum Content {
    Section(ArchiveRole),
    Current(EntryId),
    SpaceMarker,
}
pub(super) struct PlannedFile {
    pub(super) source: Content,
    pub(super) bytes: u64,
    pub(super) digest: ContentId,
    pub(super) projected: Option<PortableEntryMetadata>,
}

pub struct PreparedUnixNodeRestore<'archive> {
    pub(super) archive: &'archive VerifiedNodeStateArchive,
    pub(super) data: PathBuf,
    pub(super) worktree: PathBuf,
    pub(super) directories: Vec<Slot>,
    pub(super) files: BTreeMap<Slot, PlannedFile>,
    pub(super) mapped: JournalBackupImage,
    pub(super) native_projection: Option<NativeHistoryPreparedProjectionEvidence>,
    pub(super) manifest: Manifest,
    pub(super) bounds: UnixNodeRestoreBounds,
    pub(super) inspection: NodeInspectionBounds,
    pub(super) total_bytes: u64,
    pub(super) execution_deadline: Option<Instant>,
}

pub struct VerifiedUnixInstalledConfig {
    archive: ContentId,
    data: PathBuf,
    worktree: PathBuf,
    original: UnixProtectedArtifactKey,
    mapped: super::ExplicitOriginalConfigMapping,
}

impl VerifiedUnixInstalledConfig {
    pub fn verify_original_until(
        &self,
        source: &UnixProtectedArtifactSource,
        deadline: Instant,
    ) -> Result<()> {
        check_execution(Some(deadline))?;
        source.verify_private_original()?;
        if source.key() != self.original
            || source.read_bounded_until(deadline)? != self.mapped.mapped_bytes()
        {
            return Err(ReconcileError::Invariant(
                "installed Unix config original or contents differ",
            ));
        }
        check_execution(Some(deadline))
    }
}

fn root(path: &Path) -> Result<()> {
    let spelling = path
        .to_str()
        .ok_or(ReconcileError::Invariant("UTF8 Unix restore root"))?;
    if !path.is_absolute()
        || path.parent().is_none()
        || path.to_str().is_none()
        || path.as_os_str().len() > 32_768
        || spelling.split('/').skip(1).any(|part| {
            part.is_empty() || matches!(part, "." | "..") || part.contains(['\\', '\0'])
        })
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(ReconcileError::Invariant(
            "explicit normalized Unix restore root",
        ));
    }
    Ok(())
}

impl VerifiedNodeStateArchive {
    /// Verify the entire explicit configuration set against a retained installed file.
    pub fn verify_unix_installed_config_until(
        &self,
        name: &str,
        data: &Path,
        worktree: &Path,
        source: &UnixProtectedArtifactSource,
        approved: &ContentId,
        deadline: Instant,
    ) -> Result<VerifiedUnixInstalledConfig> {
        check_execution(Some(deadline))?;
        let mut config_names = self.archive.roles().filter_map(|role| match role {
            ArchiveRole::ExplicitConfig { name } => Some(name.as_str()),
            _ => None,
        });
        if config_names.next() != Some(name) || config_names.next().is_some() {
            return Err(ReconcileError::Invariant(
                "one fully mapped original Unix config required",
            ));
        }
        let original_data = self
            .original_config_data()
            .ok_or(ReconcileError::Invariant(
                "original Unix config data absent",
            ))?;
        let mapped = self.map_explicit_original_config(
            name,
            original_data,
            data,
            worktree,
            2 * 1024 * 1024,
        )?;
        if mapped.mapped_digest() != approved {
            return Err(ReconcileError::Invariant(
                "approved Unix config mapping digest differs",
            ));
        }
        let verified = VerifiedUnixInstalledConfig {
            archive: self.digest().clone(),
            data: data.into(),
            worktree: worktree.into(),
            original: source.key(),
            mapped,
        };
        verified.verify_original_until(source, deadline)?;
        Ok(verified)
    }

    pub fn prepare_unix_restore<'archive>(
        &'archive self,
        data: &Path,
        worktree: &Path,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
    ) -> Result<PreparedUnixNodeRestore<'archive>> {
        self.prepare_unix_restore_inner(data, worktree, inspection, bounds, false, None, None)
    }

    /// Preserve every original native row and hold as inert history while
    /// preparing the existing safe active projection. Logical preparation
    /// records are not actual target creator or restart certificates.
    pub fn prepare_unix_restore_with_native_history<'archive>(
        &'archive self,
        data: &Path,
        worktree: &Path,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
    ) -> Result<PreparedUnixNodeRestore<'archive>> {
        self.prepare_unix_restore_inner(data, worktree, inspection, bounds, true, None, None)
    }

    /// Bound planning and the resulting original restore/close to the caller's
    /// existing absolute deadline. Filesystem calls are cooperatively checked.
    pub fn prepare_unix_restore_with_native_history_until<'archive>(
        &'archive self,
        data: &Path,
        worktree: &Path,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
        deadline: Instant,
    ) -> Result<PreparedUnixNodeRestore<'archive>> {
        self.prepare_unix_restore_inner(
            data,
            worktree,
            inspection,
            bounds,
            true,
            Some(deadline),
            None,
        )
    }

    pub fn prepare_unix_restore_with_installed_config_until<'archive>(
        &'archive self,
        installed: &VerifiedUnixInstalledConfig,
        source: &UnixProtectedArtifactSource,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
        deadline: Instant,
    ) -> Result<PreparedUnixNodeRestore<'archive>> {
        installed.verify_original_until(source, deadline)?;
        if installed.archive != *self.digest() {
            return Err(ReconcileError::Invariant(
                "installed Unix config archive binding differs",
            ));
        }
        self.prepare_unix_restore_inner(
            &installed.data,
            &installed.worktree,
            inspection,
            bounds,
            true,
            Some(deadline),
            Some(installed),
        )
    }

    fn prepare_unix_restore_inner<'archive>(
        &'archive self,
        data: &Path,
        worktree: &Path,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
        native_history: bool,
        execution_deadline: Option<Instant>,
        installed: Option<&VerifiedUnixInstalledConfig>,
    ) -> Result<PreparedUnixNodeRestore<'archive>> {
        check_execution(execution_deadline)?;
        bounds.validate()?;
        inspection.validate()?;
        root(data)?;
        root(worktree)?;
        if data.starts_with(worktree)
            || worktree.starts_with(data)
            || data.starts_with(self.original_worktree())
            || self.original_worktree().starts_with(data)
            || worktree.starts_with(self.original_worktree())
            || self.original_worktree().starts_with(worktree)
        {
            return Err(ReconcileError::Invariant(
                "independent original Unix restore roots",
            ));
        }
        // Configuration/provider remapping is a separate deployment stage.
        if installed.is_none()
            && self
                .archive
                .roles()
                .any(|role| matches!(role, ArchiveRole::ExplicitConfig { .. }))
        {
            return Err(ReconcileError::Invariant(
                "Unix node configuration requires separate verified deployment mapping",
            ));
        }
        let image_inspection = remaining_inspection(execution_deadline, inspection)?;
        let image = inspect_until(execution_deadline, || {
            Ok(JournalBackupImage::from_current_node_image(
                self.journal_bytes()?.to_vec(),
                self.journal_digest.as_str(),
                bounds.maximum_journal_bytes,
                self.space(),
                image_inspection,
            )?)
        })?;
        let projection_inspection = remaining_inspection(execution_deadline, inspection)?;
        let (mapped, native_projection) = if native_history {
            // These bounds are persisted in canonical native-history evidence.
            // Tighten actual work through the absolute scope, never its proof.
            let (image, evidence) = inspect_until(execution_deadline, || {
                Ok(image.prepare_native_history_projection(
                    self.space(),
                    self.device(),
                    self.original_worktree(),
                    worktree,
                    inspection,
                    bounds.maximum_journal_bytes,
                )?)
            })?
            .into_parts();
            (image, Some(evidence))
        } else {
            (
                inspect_until(execution_deadline, || {
                    Ok(image.mapped_portable_worktree_image(
                        self.space(),
                        self.original_worktree(),
                        worktree,
                        projection_inspection,
                        bounds.maximum_journal_bytes,
                    )?)
                })?,
                None,
            )
        };
        let manifest_inspection = remaining_inspection(execution_deadline, inspection)?;
        let manifest = inspect_until(execution_deadline, || {
            self.current_node_manifest(manifest_inspection)
        })?;
        let mut directories = BTreeSet::from([
            Slot::new(true, &["cas"]),
            Slot::new(true, &["cas", "objects"]),
            Slot::new(true, &["cas", "tmp"]),
            Slot::new(false, &[".sync-extend"]),
        ]);
        let mut files = BTreeMap::new();
        // The live original database may grow after entering WAL mode. Reserve
        // its entire admitted creator capacity alongside all sidecar bounds.
        let mut total = bounds.database_reserved_bytes()?;
        for role in self.archive.roles() {
            check_execution(execution_deadline)?;
            let slot = match role {
                ArchiveRole::StorageDescriptor | ArchiveRole::StorageTraffic => {
                    return Err(ReconcileError::Invariant(
                        "Storage archive cannot issue LocalWorktree restore authority",
                    ))
                }
                ArchiveRole::Journal => continue,
                ArchiveRole::DeviceSecret => Slot::new(true, &["device.secret"]),
                ArchiveRole::CasObject { content_id } => {
                    let prefix = &content_id.as_str()[..2];
                    directories.insert(Slot::new(true, &["cas", "objects", prefix]));
                    Slot::new(true, &["cas", "objects", prefix, content_id.as_str()])
                }
                ArchiveRole::PeerApproval { device_id } => {
                    directories.insert(Slot::new(true, &["peers"]));
                    Slot::new(true, &["peers", &format!("{device_id}.json")])
                }
                ArchiveRole::ExplicitConfig { .. } => continue,
            };
            let bytes = self.archive.section(role).ok_or(ReconcileError::Invariant(
                "original Unix source section missing",
            ))?;
            total = total
                .checked_add(bytes.len() as u64)
                .ok_or(ReconcileError::ResourceLimit("Unix restore sum overflow"))?;
            files.insert(
                slot,
                PlannedFile {
                    source: Content::Section(role.clone()),
                    bytes: bytes.len() as u64,
                    digest: hash_until(bytes, execution_deadline)?,
                    projected: None,
                },
            );
        }
        for entry in manifest.entries.values() {
            check_execution(execution_deadline)?;
            let parts: Vec<_> = entry.path.as_str().split('/').map(str::to_owned).collect();
            if parts.first().is_some_and(|name| name == ".sync-extend") {
                return Err(ReconcileError::Invariant(
                    "original current path overlaps Unix control directory",
                ));
            }
            let slot = Slot { data: false, parts };
            if entry.kind == EntryKind::Directory {
                directories.insert(slot);
                continue;
            }
            if entry.kind != EntryKind::File {
                return Err(ReconcileError::Invariant(
                    "supported original Unix current entry kind",
                ));
            }
            let content = entry.content.as_ref().ok_or(ReconcileError::Invariant(
                "original current file content missing",
            ))?;
            content.validate()?;
            let projected = entry
                .metadata
                .as_ref()
                .map(crate::filesystem::projected_metadata)
                .transpose()?;
            if let Some(projected) = &projected {
                crate::filesystem::platform_metadata_for_apply(projected)?;
            }
            total = total
                .checked_add(content.length)
                .ok_or(ReconcileError::ResourceLimit("Unix restore sum overflow"))?;
            if files
                .insert(
                    slot,
                    PlannedFile {
                        source: Content::Current(entry.entry_id.clone()),
                        bytes: content.length,
                        digest: content.content_id.clone(),
                        projected,
                    },
                )
                .is_some()
            {
                return Err(ReconcileError::Invariant(
                    "duplicate original Unix file slot",
                ));
            }
        }
        let marker = self.space().as_str().as_bytes();
        total = total
            .checked_add(marker.len() as u64)
            .ok_or(ReconcileError::ResourceLimit("Unix marker bytes overflow"))?;
        files.insert(
            Slot::new(false, &[".sync-extend", "space-id"]),
            PlannedFile {
                source: Content::SpaceMarker,
                bytes: marker.len() as u64,
                digest: ContentId::hash(marker),
                projected: None,
            },
        );
        // Account all actual fixed creators and the intent bytes before effects.
        total = total
            .checked_add(65_536)
            .ok_or(ReconcileError::ResourceLimit("Unix restore allocated sum"))?;
        if total > bounds.maximum_total_bytes
            || files
                .values()
                .any(|file| file.bytes > bounds.maximum_file_bytes)
            || files.len() + directories.len() + 8 > bounds.maximum_creations
        {
            return Err(ReconcileError::ResourceLimit(
                "complete original Unix restore budget",
            ));
        }
        for slot in files.keys().chain(directories.iter()) {
            check_execution(execution_deadline)?;
            if slot.parts.is_empty()
                || slot.parts.len() > 128
                || slot.parts.iter().any(|part| {
                    part.is_empty()
                        || part.len() > 255
                        || matches!(part.as_str(), "." | "..")
                        || part.contains(['\\', '/', '\0'])
                })
                || (!slot.parent().parts.is_empty() && !directories.contains(&slot.parent()))
                || files.contains_key(&slot.parent())
                || files.contains_key(slot) && directories.contains(slot)
            {
                return Err(ReconcileError::Invariant(
                    "complete Unix normalized parent-before-child slots",
                ));
            }
        }
        let mut directories: Vec<_> = directories.into_iter().collect();
        directories.sort_by(|a, b| (a.parts.len(), a).cmp(&(b.parts.len(), b)));
        check_execution(execution_deadline)?;
        Ok(PreparedUnixNodeRestore {
            archive: self,
            data: data.into(),
            worktree: worktree.into(),
            directories,
            files,
            mapped,
            native_projection,
            manifest,
            bounds,
            inspection,
            total_bytes: total,
            execution_deadline,
        })
    }
}

impl PreparedUnixNodeRestore<'_> {
    pub(super) fn check_execution(&self) -> Result<()> {
        check_execution(self.execution_deadline)
    }
    pub fn native_projection_evidence(&self) -> Option<&NativeHistoryPreparedProjectionEvidence> {
        self.native_projection.as_ref()
    }
    pub fn required_bytes(&self) -> u64 {
        self.total_bytes
    }
    pub fn archive_digest(&self) -> &ContentId {
        self.archive.digest()
    }
    pub(super) fn chunks<'a>(&'a self, file: &PlannedFile) -> Result<Vec<&'a [u8]>> {
        self.check_execution()?;
        let chunks = match &file.source {
            Content::Section(role) => Ok(vec![self.archive.archive.section(role).ok_or(
                ReconcileError::Invariant("verified Unix section disappeared"),
            )?]),
            Content::SpaceMarker => Ok(vec![self.archive.space().as_str().as_bytes()]),
            Content::Current(id) => {
                let content = self
                    .manifest
                    .entries
                    .get(id)
                    .and_then(|entry| entry.content.as_ref())
                    .ok_or(ReconcileError::Invariant(
                        "verified Unix current contents disappeared",
                    ))?;
                content
                    .chunks
                    .iter()
                    .map(|chunk| {
                        self.check_execution()?;
                        self.archive
                            .archive
                            .section(&ArchiveRole::CasObject {
                                content_id: chunk.content_id.clone(),
                            })
                            .ok_or(ReconcileError::Invariant(
                                "verified Unix ordered chunk disappeared",
                            ))
                    })
                    .collect::<Result<Vec<_>>>()
            }
        }?;
        self.check_execution()?;
        Ok(chunks)
    }
}

pub(super) fn check_execution(deadline: Option<Instant>) -> Result<()> {
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return Err(ReconcileError::ResourceLimit(
            "original Unix restore absolute deadline",
        ));
    }
    Ok(())
}
fn remaining_inspection(
    deadline: Option<Instant>,
    mut bounds: NodeInspectionBounds,
) -> Result<NodeInspectionBounds> {
    check_execution(deadline)?;
    if let Some(end) = deadline {
        bounds.max_query_time = bounds.max_query_time.min(
            end.checked_duration_since(Instant::now())
                .filter(|value| !value.is_zero())
                .ok_or(ReconcileError::ResourceLimit(
                    "original Unix restore SQL remaining deadline",
                ))?,
        );
    }
    bounds.validate()?;
    Ok(bounds)
}
// Only immutable image/manifest preparation passes through this helper. Native
// owners use their own retained deadline rather than escaping an inspection scope.
fn inspect_until<T>(deadline: Option<Instant>, work: impl FnOnce() -> Result<T>) -> Result<T> {
    check_execution(deadline)?;
    let result = match deadline {
        Some(end) => JournalBackupImage::with_original_inspection_deadline(end, work),
        None => work(),
    }?;
    check_execution(deadline)?;
    Ok(result)
}

pub(super) fn hash_until(bytes: &[u8], deadline: Option<Instant>) -> Result<ContentId> {
    let mut hash = blake3::Hasher::new();
    for part in bytes.chunks(64 * 1024) {
        check_execution(deadline)?;
        hash.update(part);
    }
    check_execution(deadline)?;
    Ok(ContentId::from_hasher(&hash))
}
