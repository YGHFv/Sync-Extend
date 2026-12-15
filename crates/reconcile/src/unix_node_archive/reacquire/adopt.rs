//! In-place ordinary admission retains existing inodes as observations or
//! reacquired writable members. None of them are represented as creators.
use super::*;
use crate::PreparedOriginalNativePage;
use std::{collections::BTreeSet, time::Instant};
use sync_extend_core_model::EntryKind;
#[path = "adopt_open_plan.rs"]
mod open_plan;

/// The ordinary source is locked and fully observed, but has no initial close
/// frame yet. This type deliberately exposes no native mutation methods.
pub struct AdmittedOrdinaryUnixNode<'archive, 'namespace> {
    original: Option<ReacquiredOriginalUnixNode<'archive, 'namespace>>,
    image: sync_extend_journal::JournalBackupImage,
    inspection: NodeInspectionBounds,
    missing_sidecars: Vec<String>,
    request: ContentId,
    resumed_intent: Option<Vec<u8>>,
    open_plan: Option<open_plan::VerifiedOpenPlan>,
    reopen_existing: bool,
}

/// An authenticated pending adoption can only finish generation zero or close
/// its same actual owners. It never exposes a general mutation owner.
pub struct PendingOrdinaryUnixAdoption<'archive, 'namespace> {
    admitted: AdmittedOrdinaryUnixNode<'archive, 'namespace>,
}
impl<'a, 'n> PendingOrdinaryUnixAdoption<'a, 'n> {
    pub fn resume(self) -> std::result::Result<ClosedReacquiredUnixGeneration, UnixGenerationReacquireFailure<'a, 'n>> {
        self.admitted.adopt()
    }
    pub fn close(self) -> std::result::Result<ClosedUnixOriginalResources, UnixGenerationReacquireFailure<'a, 'n>> {
        self.admitted.close()
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptionIntent {
    tag: String,
    request: ContentId,
    before: budget::Record,
    missing_sidecars: Vec<String>,
    maximum_journal_bytes: usize,
    sidecar_bytes: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SidecarWitness {
    tag: String,
    intent: ContentId,
    name: String,
    original: budget::Key,
    parent: budget::Key,
}

fn sidecar_witness_name(name: &str) -> String {
    format!("unix-adopt-{name}.witness")
}

impl VerifiedNodeStateArchive {
    pub fn ordinary_unix_adoption_required_bytes(
        &self,
        data: &Path,
        worktree: &Path,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
    ) -> Result<u64> {
        bounds.validate()?;
        inspection.validate()?;
        if self.original_worktree() != worktree
            || data == worktree
            || data.starts_with(worktree)
            || worktree.starts_with(data)
        {
            return Err(ReconcileError::Invariant(
                "ordinary adoption same original worktree and independent data required",
            ));
        }
        self.current_node_manifest(inspection)?;
        let reserve = bounds
            .database_reserved_bytes()?
            .checked_add(4 * completion_frames::MAX_FRAME_BYTES as u64 + 3 * 4096)
            .filter(|n| *n <= bounds.maximum_total_bytes.min(budget::MAX_HELD_BYTES))
            .ok_or(ReconcileError::ResourceLimit(
                "ordinary adoption fixed physical reserve",
            ))?;
        Ok(reserve)
    }
    /// Reconstruct only immutable received inputs from the verified stopped
    /// archive. Admission still acquires and verifies every actual original.
    pub fn admit_received_ordinary_unix_node_until<'a, 'n>(
        &'a self,
        namespace: &'n OriginalUnixNamespace,
        data: &Path,
        worktree: &Path,
        request: &ContentId,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
        deadline: Instant,
    ) -> std::result::Result<AdmittedOrdinaryUnixNode<'a, 'n>, UnixGenerationReacquireFailure<'a, 'n>>
    {
        self.admit_received_ordinary_unix_node_mode(namespace, data, worktree, request, inspection, bounds, deadline, false)
    }

    /// Resume only a signed v2 pre-open witness. Legacy intent-only states are
    /// still handled by ordinary admission and never upgraded after SQLite IO.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_received_ordinary_unix_adoption_until<'a, 'n>(
        &'a self, namespace: &'n OriginalUnixNamespace, data: &Path, worktree: &Path,
        request: &ContentId, inspection: NodeInspectionBounds, bounds: UnixNodeRestoreBounds,
        deadline: Instant,
    ) -> std::result::Result<PendingOrdinaryUnixAdoption<'a, 'n>, UnixGenerationReacquireFailure<'a, 'n>> {
        self.admit_received_ordinary_unix_node_mode(namespace, data, worktree, request, inspection, bounds, deadline, true)
            .map(|admitted| PendingOrdinaryUnixAdoption { admitted })
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_received_ordinary_unix_node_mode<'a, 'n>(
        &'a self, namespace: &'n OriginalUnixNamespace, data: &Path, worktree: &Path,
        request: &ContentId, inspection: NodeInspectionBounds, bounds: UnixNodeRestoreBounds,
        deadline: Instant, resume_open: bool,
    ) -> std::result::Result<AdmittedOrdinaryUnixNode<'a, 'n>, UnixGenerationReacquireFailure<'a, 'n>> {
        let prepared=(||->Result<_> {
            let baseline=self.current_node_manifest_until(inspection,deadline)?;
            let bytes=self.journal_bytes()?;
            let (_, (envelope,cursor))=sync_extend_journal::JournalBackupImage::inspect_current_node_image(bytes,ContentId::hash(bytes).as_str(),bounds.maximum_journal_bytes,
                self.space(),inspection,|connection| {
                    let encoded:String=connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1",[request.as_str()],|r|r.get(0))?;
                    let envelope:sync_extend_journal::OriginalPageEnvelope=serde_json::from_str(&encoded)?;
                    let cursor:i64=connection.query_row("SELECT contiguous_seq FROM receive_cursors WHERE space_id=?1 AND device_id=?2",[self.space().as_str(),envelope.signed_page.page.origin_device.as_str()],|r|r.get(0))?;
                    Ok((envelope,cursor as u64))
                })?;
            if envelope.signed_page.page.request_id().ok().as_ref()!=Some(request) {return Err(ReconcileError::Invariant("stopped inbox exact request"));}
            crate::PreparedOriginalNativePage::from_stopped(envelope,baseline,cursor)
        })().map_err(|error|UnixGenerationReacquireFailure {error,original:None,original_close:None})?;
        self.admit_ordinary_unix_node_mode(
            namespace, data, worktree, &prepared, inspection, bounds, deadline, resume_open,
        )
    }
    /// Acquire the exact stopped ordinary source in place. All missing slots
    /// are descriptive absence observations only; this call performs no CREATE,
    /// header conversion, received transition or materialization.
    pub fn admit_ordinary_unix_node_until<'a, 'n>(
        &'a self,
        namespace: &'n OriginalUnixNamespace,
        data: &Path,
        worktree: &Path,
        page: &PreparedOriginalNativePage,
        inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds,
        deadline: Instant,
    ) -> std::result::Result<AdmittedOrdinaryUnixNode<'a, 'n>, UnixGenerationReacquireFailure<'a, 'n>>
    {
        self.admit_ordinary_unix_node_mode(namespace, data, worktree, page, inspection, bounds, deadline, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_ordinary_unix_node_mode<'a, 'n>(
        &'a self, namespace: &'n OriginalUnixNamespace, data: &Path, worktree: &Path,
        page: &PreparedOriginalNativePage, inspection: NodeInspectionBounds,
        bounds: UnixNodeRestoreBounds, deadline: Instant, resume_open: bool,
    ) -> std::result::Result<AdmittedOrdinaryUnixNode<'a, 'n>, UnixGenerationReacquireFailure<'a, 'n>> {
        let early = (|| -> Result<_> {
            super::super::plan::check_execution(Some(deadline))?;
            bounds.validate()?;
            inspection.validate()?;
            page.require_supported_mutating_shape()?;
            if data == worktree
                || data.starts_with(worktree)
                || worktree.starts_with(data)
                || self.original_worktree() != worktree
                || self.space() != &page.envelope().signed_page.page.space_id
                || self.device() != &page.envelope().receiver.device_id
                || self.current_node_manifest_until(inspection, deadline)? != *page.baseline()
            {
                return Err(ReconcileError::Invariant(
                    "ordinary Unix admission exact original roots/page",
                ));
            }
            let bytes = self.journal_bytes()?;
            let image = sync_extend_journal::JournalBackupImage::from_current_node_image(
                bytes.to_vec(),
                ContentId::hash(bytes).as_str(),
                bounds.maximum_journal_bytes,
                self.space(),
                inspection,
            )?;
            let request = page.summary()?.request_id;
            sync_extend_journal::JournalBackupImage::inspect_current_node_image(
                image.bytes(),
                image.digest(),
                bounds.maximum_journal_bytes,
                self.space(),
                inspection,
                |connection| {
                    let encoded: String = connection.query_row(
                        "SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1",
                        [request.as_str()], |row| row.get(0),
                    )?;
                    let actual: sync_extend_journal::OriginalPageEnvelope =
                        serde_json::from_str(&encoded)?;
                    if actual != *page.envelope() {
                        return Err(sync_extend_journal::JournalError::Invariant(
                            "ordinary admission exact retained original inbox differs",
                        ));
                    }
                    Ok(())
                },
            )?;
            let manifest = page.baseline().clone();
            // These descriptive placeholders never issue a platform resource.
            // They are replaced by actual observations before a durable record.
            let unset = budget::Key::observed(UnixProtectedArtifactKey {
                device: 0,
                inode: 0,
                uid: 0,
            });
            let record = budget::Record {
                version: 1,
                sequence: 0,
                phase: "close_intended".into(),
                generation: 0,
                turns: 0,
                archive: self.digest().clone(),
                source: None,
                adoption_image: Some(ContentId::hash(bytes)),
                predecessor: None,
                space: self.space().clone(),
                root: manifest.root()?,
                rows: OriginalUnixRestoredJournal::inspect_closed_original_rows(
                    &image,
                    self.space(),
                    inspection,
                )?,
                namespace: budget::Key::observed(namespace.observed_key()?),
                data: unset.clone(),
                worktree: unset.clone(),
                database: std::array::from_fn(|_| unset.clone()),
                objects: Vec::new(),
                runtime_closed_descriptors: None,
                pending_forwarded: None,
                retention_revision: 0,
                retention_head: None,
                retention_basis: None,
                retention_gc: None,
                maintenance_revision: 0,
                maintenance_head: None,
            };
            Ok((image, manifest, record))
        })();
        let (image, manifest, record) = early.map_err(|error| UnixGenerationReacquireFailure {
            error,
            original: None,
            original_close: None,
        })?;
        let mut node = ReacquiredOriginalUnixNode {
            archive: self,
            record,
            record_digest: ContentId::hash(&[]),
            manifest,
            bounds,
            inspection,
            data: None,
            worktree: None,
            directories: BTreeMap::new(),
            observed: BTreeMap::new(),
            record_file: None,
            locks: Vec::new(),
            pending: Vec::new(),
            journal: None,
            journal_failures: Vec::new(),
            io_failures: Vec::new(),
            close_failures: Vec::new(),
            closed_observations: None,
            created: BTreeMap::new(),
            creations: Vec::new(),
            create_failures: Vec::new(),
            directory_failures: Vec::new(),
            frame: None,
            poisoned: true,
            history: None,
            history_pending: BTreeMap::new(),
            execution_deadline: Some(deadline),
            pending_forwarded: None,
            original_recovery: None,
            original_pending_journal: None,
            original_resume_plan: None,
            original_prefix: None,
            original_prefix_journal: None,
            original_prefix_plan_only: None,
            original_compact: None,
            original_compact_journal: None,
            original_compact_plan_only: None,
            original_subtree: None,
            original_subtree_journal: None,
            original_subtree_plan_only: None,
            original_relocation: None,
            original_relocation_journal: None,
            original_relocation_plan_only: None,
        };
        let mut missing_sidecars = Vec::new();
        let mut resumed_intent = None;
        let mut open_plan = None;
        let mut reopen_existing = false;
        let result = (|| -> Result<()> {
            node.data = Some(OriginalUnixNativeRoot::acquire_private(namespace, data)?);
            node.worktree = Some(OriginalUnixNativeRoot::acquire_private(
                namespace, worktree,
            )?);
            node.record.data = budget::Key::observed(node.root(true).key()?);
            node.record.worktree = budget::Key::observed(node.root(false).key()?);
            if node.record.data == node.record.worktree {
                return Err(ReconcileError::Invariant(
                    "ordinary Unix distinct original roots",
                ));
            }
            node.admit_directory(Slot::new(false, &[".sync-extend"]))?;
            // Both original writer locks precede every inventory read and all
            // future creators. CAS coordination is acquired on its own inode.
            for (slot, role) in [
                (Slot::new(true, &["writer.lock"]), "data_lock"),
                (
                    Slot::new(false, &[".sync-extend", "writer.lock"]),
                    "work_lock",
                ),
                (Slot::new(true, &["cas-access.lock"]), "cas_coordination"),
            ] {
                node.admit_file(&slot, 1, true, Some(&[]), None, role)?;
                let key = node.observed[&slot].key()?;
                let file = node.acquire_writable(&slot, key, 4096)?;
                let lock = file.lock_exclusive().map_err(|mut failure| {
                    let error = share_native_io(&mut failure.error);
                    if let Some(file) = failure.original.take() {
                        node.pending.push(file);
                    }
                    error
                })?;
                node.locks.push(lock);
                if role == "cas_coordination" {
                    node.record.database[4] = budget::Key::observed(key);
                }
            }
            let names = node.root(true).observed_child_names(budget::MAX_OBJECTS)?;
            if names
                .iter()
                .any(|name| name.starts_with("unix-generation-"))
            {
                return Err(ReconcileError::Invariant("ordinary Unix adoption already present; exact pending/generation owner required"));
            }
            if names.iter().any(|name| name == open_plan::NAME) != resume_open {
                return Err(ReconcileError::Invariant(
                    "signed adoption open witness requires explicit pending-adoption resume entry",
                ));
            }
            // Signature/archive/request/bounds are checked before allowing any
            // database physical bytes to differ from the stopped source.
            let held_open_plan = if resume_open {
                let file = node.root(true).observe_file(open_plan::NAME, completion_frames::MAX_FRAME_BYTES, true)?;
                let slot = Slot::new(true, &[open_plan::NAME]);
                node.observed.insert(slot.clone(), file);
                let encoded = read_observed(&node.observed[&slot], node.execution_deadline)?;
                let verified = open_plan::VerifiedOpenPlan::verify(self, encoded,
                    &page.summary()?.request_id, inspection, bounds)?;
                Some(verified)
            } else { None };
            let mut expected_directories = BTreeSet::from([
                Slot::new(true, &["cas"]),
                Slot::new(true, &["cas", "objects"]),
                Slot::new(true, &["cas", "tmp"]),
            ]);
            for role in self.archive.roles() {
                match role {
                    super::super::ArchiveRole::PeerApproval { .. } => {
                        expected_directories.insert(Slot::new(true, &["peers"]));
                    }
                    super::super::ArchiveRole::CasObject { content_id } => {
                        expected_directories.insert(Slot::new(
                            true,
                            &["cas", "objects", &content_id.as_str()[..2]],
                        ));
                    }
                    super::super::ArchiveRole::ExplicitConfig { .. } => {
                        return Err(ReconcileError::Invariant(
                            "ordinary adoption configuration is separate",
                        ))
                    }
                    _ => {}
                }
            }
            for entry in node.manifest.entries.values() {
                if entry.kind == EntryKind::Directory {
                    expected_directories.insert(Slot::new(
                        false,
                        &entry.path.as_str().split('/').collect::<Vec<_>>(),
                    ));
                }
            }
            let mut ordered = expected_directories.into_iter().collect::<Vec<_>>();
            ordered.sort_by_key(|slot| slot.parts.len());
            for slot in ordered {
                node.admit_directory(slot)?;
            }
            for role in self.archive.roles() {
                let slot = match role {
                    super::super::ArchiveRole::Journal => continue,
                    super::super::ArchiveRole::DeviceSecret => Slot::new(true, &["device.secret"]),
                    super::super::ArchiveRole::PeerApproval { device_id } => {
                        Slot::new(true, &["peers", &format!("{device_id}.json")])
                    }
                    super::super::ArchiveRole::CasObject { content_id } => Slot::new(
                        true,
                        &[
                            "cas",
                            "objects",
                            &content_id.as_str()[..2],
                            content_id.as_str(),
                        ],
                    ),
                    _ => {
                        return Err(ReconcileError::Invariant(
                            "ordinary admission node archive role",
                        ))
                    }
                };
                let bytes = self
                    .archive
                    .section(role)
                    .ok_or(ReconcileError::Invariant("ordinary archive member absent"))?;
                node.admit_file(
                    &slot,
                    bytes.len().max(1),
                    true,
                    Some(bytes),
                    None,
                    "data_file",
                )?;
            }
            node.admit_file(
                &Slot::new(false, &[".sync-extend", "space-id"]),
                128,
                false,
                Some(self.space().as_str().as_bytes()),
                None,
                "work_file",
            )?;
            for entry in node.manifest.entries.values().cloned().collect::<Vec<_>>() {
                if let Some(content) = &entry.content {
                    let slot =
                        Slot::new(false, &entry.path.as_str().split('/').collect::<Vec<_>>());
                    node.admit_file(
                        &slot,
                        usize::try_from(content.length.max(1)).map_err(|_| {
                            ReconcileError::ResourceLimit("ordinary original work file size")
                        })?,
                        false,
                        None,
                        Some(&content.content_id),
                        "work_file",
                    )?;
                    if let Some(expected) = &entry.metadata {
                        let observed = crate::filesystem::portable_metadata_from_capture(
                            node.observed[&slot].metadata()?,
                        )?;
                        if !crate::filesystem::projected_metadata_matches(expected, &observed)? {
                            return Err(ReconcileError::Invariant(
                                "ordinary original metadata differs",
                            ));
                        }
                    }
                }
            }
            let main_slot = Slot::new(true, &["journal.sqlite"]);
            node.admit_file(
                &main_slot,
                bounds.maximum_journal_bytes,
                true,
                if resume_open { None } else { Some(image.bytes()) },
                None,
                "database_main",
            )?;
            // Exact byte comparison above refuses WAL-mode original headers;
            // exported archive normalization never authorizes source rewriting.
            for (index, name) in [
                "journal.sqlite",
                "journal.sqlite-wal",
                "journal.sqlite-journal",
                "journal.sqlite-shm",
            ]
            .iter()
            .enumerate()
            {
                let slot = Slot::new(true, &[name]);
                if index > 0 {
                    if names.iter().any(|actual| actual == name) {
                        node.admit_file(&slot, if resume_open { bounds.journal_sidecar_bytes as usize } else { 1 },
                            true, if resume_open { None } else { Some(&[]) }, None, "database_sidecar")?;
                    } else {
                        missing_sidecars.push(name.to_string());
                        continue;
                    }
                }
                node.record.database[index] = budget::Key::observed(node.observed[&slot].key()?);
            }
            if resume_open {
                if !missing_sidecars.is_empty() {
                    return Err(ReconcileError::Invariant("pending adoption all witnessed database originals required"));
                }
                let shm = node.observed[&Slot::new(true, &["journal.sqlite-shm"])].bytes()?;
                if shm == 0 {
                    // Plan-only recovery proves SQLite has not begun by the
                    // complete clean main and every still-empty sidecar.
                    if read_observed(&node.observed[&main_slot], node.execution_deadline)? != image.bytes()
                        || ["journal.sqlite-wal", "journal.sqlite-journal"].iter().any(|name|
                            node.observed[&Slot::new(true, &[name])].bytes().ok() != Some(0))
                    {
                        return Err(ReconcileError::Invariant("pending adoption plan-only exact clean physical baseline required"));
                    }
                } else if shm == bounds.journal_sidecar_bytes {
                    reopen_existing = true;
                } else {
                    return Err(ReconcileError::Invariant("pending adoption witnessed SHM allocation is incomplete"));
                }
            }
            // An intent-only interruption can resume the identical request
            // while every prior inode and every originally missing sidecar is
            // still proven unchanged. Unknown creations never become ours.
            if names.iter().any(|name| name == "unix-adopt.intent") {
                let slot = Slot::new(true, &["unix-adopt.intent"]);
                let file = node.root(true).observe_file(
                    "unix-adopt.intent",
                    completion_frames::MAX_FRAME_BYTES,
                    true,
                )?;
                let encoded = read_observed(&file, node.execution_deadline)?;
                let saved: AdoptionIntent = serde_json::from_slice(&encoded)?;
                let mut canonical = node.record.clone();
                let original_missing = saved.missing_sidecars.iter().collect::<BTreeSet<_>>();
                if original_missing.len() != saved.missing_sidecars.len()
                    || saved.missing_sidecars.len() > 3
                    || saved.missing_sidecars.iter().any(|name| {
                        !matches!(
                            name.as_str(),
                            "journal.sqlite-wal" | "journal.sqlite-journal" | "journal.sqlite-shm"
                        )
                    })
                    || missing_sidecars
                        .iter()
                        .any(|name| !original_missing.contains(name))
                {
                    return Err(ReconcileError::Invariant(
                        "ordinary pending adoption fixed absence plan differs",
                    ));
                }
                let mut witnesses = Vec::new();
                for (index, name) in [
                    "journal.sqlite-wal",
                    "journal.sqlite-journal",
                    "journal.sqlite-shm",
                ]
                .iter()
                .enumerate()
                {
                    if original_missing.contains(&name.to_string())
                        && !missing_sidecars.iter().any(|missing| missing == name)
                    {
                        // A creator published its actual inode before the interruption.
                        // Bare CREATE without this witness remains unclaimable.
                        let witness_name = sidecar_witness_name(name);
                        let observed = node.root(true).observe_file(&witness_name, 4096, true)?;
                        let bytes = read_observed(&observed, node.execution_deadline)?;
                        let witness: SidecarWitness = serde_json::from_slice(&bytes)?;
                        if witness.tag != "sync-extend.ordinary-unix-sidecar.v1"
                            || witness.intent != ContentId::hash(&encoded)
                            || witness.name != *name
                            || witness.original != node.record.database[index + 1]
                            || witness.parent != node.record.data
                            || saved.before.database[index + 1].described().inode != 0
                        {
                            return Err(ReconcileError::Invariant(
                                "ordinary pending sidecar actual creator witness differs",
                            ));
                        }
                        canonical.database[index + 1] = saved.before.database[index + 1].clone();
                        witnesses.push((witness_name, observed, bytes));
                    }
                }
                if saved.tag != "sync-extend.ordinary-unix-adoption.v1"
                    || saved.request != page.summary()?.request_id
                    || saved.maximum_journal_bytes != bounds.maximum_journal_bytes
                    || saved.sidecar_bytes != bounds.journal_sidecar_bytes
                    || budget::encode(&saved.before)? != budget::encode(&canonical)?
                {
                    return Err(ReconcileError::Invariant(
                        "ordinary pending adoption exact request/original/absence differs",
                    ));
                }
                for (name, observed, bytes) in witnesses {
                    node.record.objects.push(budget::Object {
                        role: "adoption_progress".into(),
                        path: name.clone(),
                        original: budget::Key::observed(observed.key()?),
                        parent: budget::Key::observed(observed.parent_key()?),
                        bytes: bytes.len() as u64,
                        digest: Some(ContentId::hash(&bytes)),
                        projected_metadata: None,
                    });
                    node.observed.insert(Slot::new(true, &[&name]), observed);
                }
                node.record.objects.push(budget::Object {
                    role: "adoption_intent".into(),
                    path: "unix-adopt.intent".into(),
                    original: budget::Key::observed(file.key()?),
                    parent: budget::Key::observed(file.parent_key()?),
                    bytes: encoded.len() as u64,
                    digest: Some(ContentId::hash(&encoded)),
                    projected_metadata: None,
                });
                node.observed.insert(slot, file);
                resumed_intent = Some(encoded);
            }
            if let Some(verified) = held_open_plan {
                verified.verify_originals(&node.record, resumed_intent.as_ref().ok_or(
                    ReconcileError::Invariant("pending adoption original intent absent"))?)?;
                let file = &node.observed[&Slot::new(true, &[open_plan::NAME])];
                node.record.objects.push(budget::Object {
                    role: "adoption_progress".into(), path: open_plan::NAME.into(),
                    original: budget::Key::observed(file.key()?), parent: budget::Key::observed(file.parent_key()?),
                    bytes: verified.bytes().len() as u64, digest: Some(ContentId::hash(verified.bytes())), projected_metadata: None,
                });
                open_plan = Some(verified);
            }
            node.verify_admission_inventory(&missing_sidecars)?;
            // Before any adoption creator, bind the retained original-domain
            // request to the actual held approval and receiver secret. These
            // observations already matched the complete stopped archive.
            let envelope = page.envelope();
            let peer_bytes = node.held_metadata_bytes(
                &Slot::new(
                    true,
                    &["peers", &format!("{}.json", envelope.source.device_id)],
                ),
                64 * 1024,
            )?;
            let peer: sync_extend_transport::PeerIdentity = serde_json::from_slice(&peer_bytes)?;
            peer.validate().map_err(|_| {
                ReconcileError::Invariant("ordinary adoption current peer identity")
            })?;
            let secret =
                node.held_metadata_bytes(&Slot::new(true, &["device.secret"]), 64 * 1024)?;
            let key = ed25519_dalek::SigningKey::from_bytes(
                &crate::identity::decode_stored_backup(&secret)?,
            );
            let receiver = sync_extend_transport::TransportIdentity::from_signing_key(
                self.space().clone(),
                key,
            )
            .map_err(|_| ReconcileError::Invariant("ordinary adoption receiver identity"))?;
            if peer != envelope.source || receiver.peer_identity() != &envelope.receiver {
                return Err(ReconcileError::Invariant(
                    "ordinary adoption current pairing/receiver differs",
                ));
            }
            let reserved = bounds.database_reserved_bytes()?;
            let total = node
                .record
                .objects
                .iter()
                .try_fold(reserved, |sum, object| sum.checked_add(object.bytes))
                .and_then(|sum| {
                    sum.checked_add(
                        4 * completion_frames::MAX_FRAME_BYTES as u64
                            + missing_sidecars.len() as u64 * 4096,
                    )
                })
                .filter(|sum| *sum <= bounds.maximum_total_bytes.min(budget::MAX_HELD_BYTES));
            if total.is_none()
                || node.record.objects.len() + 2 * missing_sidecars.len() + 4
                    > bounds.maximum_creations.min(budget::MAX_OBJECTS)
            {
                return Err(ReconcileError::ResourceLimit(
                    "ordinary original complete owner/creator budget",
                ));
            }
            let future = budget::Key::observed(UnixProtectedArtifactKey {
                device: u64::MAX,
                inode: u64::MAX,
                uid: u32::MAX,
            });
            let mut additional = Vec::new();
            let mut future_object = |role: &str, path: String, bytes: u64| {
                additional.push(budget::Object {
                    role: role.into(),
                    path,
                    original: future.clone(),
                    parent: future.clone(),
                    bytes,
                    digest: Some(ContentId::hash(&[])),
                    projected_metadata: None,
                })
            };
            if resumed_intent.is_none() {
                future_object(
                    "adoption_intent",
                    "unix-adopt.intent".into(),
                    completion_frames::MAX_FRAME_BYTES as u64,
                );
            }
            for name in &missing_sidecars {
                future_object("adoption_progress", sidecar_witness_name(name), 4096);
            }
            if open_plan.is_none() {
                future_object("adoption_progress", open_plan::NAME.into(), completion_frames::MAX_FRAME_BYTES as u64);
                open_plan::VerifiedOpenPlan::admit(&node, &page.summary()?.request_id, inspection, &additional)?;
            }
            budget::require_future_close(&node.record, &additional, 0)?;
            node.check_execution()
        })();
        match result {
            Ok(()) => Ok(AdmittedOrdinaryUnixNode {
                original: Some(node),
                image,
                inspection,
                missing_sidecars,
                request: page.summary().expect("validated page").request_id,
                resumed_intent,
                open_plan,
                reopen_existing,
            }),
            Err(error) => Err(UnixGenerationReacquireFailure {
                error,
                original: Some(node),
                original_close: None,
            }),
        }
    }
}

impl ReacquiredOriginalUnixNode<'_, '_> {
    pub(super) fn verify_adopted_baseline(&self, inspection: NodeInspectionBounds) -> Result<()> {
        let image = self
            .record
            .adoption_image
            .as_ref()
            .ok_or(ReconcileError::Invariant(
                "explicit ordinary adoption image absent",
            ))?;
        let source = self.archive.journal_bytes()?;
        if self.record.source.is_some()
            || *image != super::super::plan::hash_until(source, self.execution_deadline)?
        {
            return Err(ReconcileError::Invariant(
                "ordinary adoption exact archive image differs",
            ));
        }
        let bytes = self.held_metadata_bytes(
            &Slot::new(true, &["unix-adopt.intent"]),
            completion_frames::MAX_FRAME_BYTES,
        )?;
        let intent: AdoptionIntent = serde_json::from_slice(&bytes)?;
        let before = &intent.before;
        let stored = sync_extend_journal::JournalBackupImage::from_current_node_image(
            source.to_vec(),
            image.as_str(),
            self.bounds.maximum_journal_bytes,
            self.archive.space(),
            inspection,
        )?;
        sync_extend_journal::JournalBackupImage::inspect_current_node_image(
            stored.bytes(),
            stored.digest(),
            self.bounds.maximum_journal_bytes,
            self.archive.space(),
            inspection,
            |connection| {
                let encoded:String=connection.query_row("SELECT CASE WHEN length(CAST(envelope AS BLOB))<=16777216 THEN envelope ELSE NULL END FROM original_page_inbox WHERE request_id=?1",[intent.request.as_str()],|r|r.get(0))?;
                let envelope: sync_extend_journal::OriginalPageEnvelope =
                    serde_json::from_str(&encoded)?;
                let page = &envelope.signed_page.page;
                envelope
                    .signed_page
                    .verify(
                        &envelope.source,
                        &envelope.receiver,
                        &page.channel_binding,
                        page.after_sequence,
                    )
                    .map_err(|_| {
                        sync_extend_journal::JournalError::Invariant(
                            "adoption original retained signature",
                        )
                    })?;
                if page.request_id().ok().as_ref() != Some(&intent.request)
                    || page.space_id != *self.archive.space()
                    || page.receiver_device != *self.archive.device()
                {
                    return Err(sync_extend_journal::JournalError::Invariant(
                        "adoption exact original inbox/receiver",
                    ));
                }
                Ok(())
            },
        )?;
        for original in &before.objects {
            let next = self
                .record
                .objects
                .iter()
                .find(|object| object.role == original.role && object.path == original.path);
            // User work files may move only under the checked ordered transition
            // lineage; all original data/locks/directories stay exact.
            if !matches!(original.role.as_str(), "work_file" | "work_directory")
                && next.is_none_or(|next| {
                    serde_json::to_vec(next).ok() != serde_json::to_vec(original).ok()
                })
            {
                return Err(ReconcileError::Invariant(
                    "adoption protected original inventory differs",
                ));
            }
        }
        if intent.tag != "sync-extend.ordinary-unix-adoption.v1"
            || intent.maximum_journal_bytes != self.bounds.maximum_journal_bytes
            || intent.sidecar_bytes != self.bounds.journal_sidecar_bytes
            || before.generation != 0
            || before.turns != 0
            || before.predecessor.is_some()
            || before.source.is_some()
            || before.adoption_image.as_ref() != Some(image)
            || before.archive != self.record.archive
            || before.space != self.record.space
            || before.namespace != self.record.namespace
            || before.data != self.record.data
            || before.worktree != self.record.worktree
            || before.database[0] != self.record.database[0]
            || before.database[4] != self.record.database[4]
            || before.root != self.archive.current_node_manifest(inspection)?.root()?
            || before.rows
                != OriginalUnixRestoredJournal::inspect_closed_original_rows(
                    &stored,
                    self.archive.space(),
                    inspection,
                )?
            || intent.missing_sidecars.len() > 3
        {
            return Err(ReconcileError::Invariant(
                "versioned original adoption baseline binding differs",
            ));
        }
        for (index, name) in [
            "journal.sqlite-wal",
            "journal.sqlite-journal",
            "journal.sqlite-shm",
        ]
        .iter()
        .enumerate()
        {
            let missing = intent
                .missing_sidecars
                .iter()
                .filter(|missing| missing.as_str() == *name)
                .count();
            if missing > 1
                || missing == 0 && before.database[index + 1] != self.record.database[index + 1]
                || missing == 1 && before.database[index + 1].described().inode != 0
            {
                return Err(ReconcileError::Invariant(
                    "ordinary adoption existing/created database scope",
                ));
            }
        }
        for (index, name) in [
            "journal.sqlite-wal",
            "journal.sqlite-journal",
            "journal.sqlite-shm",
        ]
        .iter()
        .enumerate()
        {
            if intent
                .missing_sidecars
                .iter()
                .any(|missing| missing == name)
            {
                let encoded = self
                    .held_metadata_bytes(&Slot::new(true, &[&sidecar_witness_name(name)]), 4096)?;
                let witness: SidecarWitness = serde_json::from_slice(&encoded)?;
                if witness.tag != "sync-extend.ordinary-unix-sidecar.v1"
                    || witness.intent != ContentId::hash(&bytes)
                    || witness.name != *name
                    || witness.original != self.record.database[index + 1]
                    || witness.parent != self.record.data
                {
                    return Err(ReconcileError::Invariant(
                        "ordinary adopted sidecar creator witness differs",
                    ));
                }
            }
        }
        if intent.missing_sidecars.iter().any(|name| {
            !matches!(
                name.as_str(),
                "journal.sqlite-wal" | "journal.sqlite-journal" | "journal.sqlite-shm"
            )
        }) {
            return Err(ReconcileError::Invariant(
                "ordinary adoption fixed sidecar absence set",
            ));
        }
        self.check_execution()
    }

    fn admit_directory(&mut self, slot: Slot) -> Result<()> {
        self.check_execution()?;
        let parent = slot.parent();
        let acquired = if parent.parts.is_empty() {
            self.root(slot.data).acquire_existing_child(slot.name())
        } else {
            self.directories[&parent].acquire_existing_child(slot.name())
        };
        let directory = acquired.map_err(|mut failure| {
            let error = share_native_io(&mut failure.error);
            self.directory_failures.push(failure);
            error
        })?;
        self.record.objects.push(budget::Object {
            role: if slot.data {
                "data_directory"
            } else {
                "work_directory"
            }
            .into(),
            path: slot.parts.join("/"),
            original: budget::Key::observed(directory.key()?),
            parent: budget::Key::observed(directory.parent_key()?),
            bytes: 0,
            digest: None,
            projected_metadata: None,
        });
        self.directories.insert(slot, directory);
        Ok(())
    }

    fn admit_file(
        &mut self,
        slot: &Slot,
        maximum: usize,
        private: bool,
        bytes: Option<&[u8]>,
        digest: Option<&ContentId>,
        role: &str,
    ) -> Result<()> {
        self.check_execution()?;
        let parent = slot.parent();
        let file = if parent.parts.is_empty() {
            self.root(slot.data)
                .observe_file(slot.name(), maximum, private)
        } else {
            self.directories[&parent].observe_file(slot.name(), maximum, private)
        }?;
        self.observed.insert(slot.clone(), file);
        let file = &self.observed[slot];
        let actual = read_observed(file, self.execution_deadline)?;
        let actual_digest = super::super::plan::hash_until(&actual, self.execution_deadline)?;
        if bytes.is_some_and(|expected| expected != actual.as_slice())
            || digest.is_some_and(|expected| expected != &actual_digest)
        {
            return Err(ReconcileError::Invariant(
                "ordinary original exact observed bytes differ; clean rollback source required",
            ));
        }
        // Main/sidecar and CAS coordination are represented in Record.database,
        // with their full future capacities charged separately, not twice.
        if !matches!(
            role,
            "database_main" | "database_sidecar" | "cas_coordination"
        ) {
            self.record.objects.push(budget::Object {
                role: role.into(),
                path: slot.parts.join("/"),
                original: budget::Key::observed(file.key()?),
                parent: budget::Key::observed(file.parent_key()?),
                bytes: actual.len() as u64,
                digest: Some(actual_digest),
                projected_metadata: if slot.data {
                    None
                } else {
                    Some(crate::filesystem::portable_metadata_from_capture(
                        file.metadata()?,
                    )?)
                },
            });
        }
        Ok(())
    }

    fn verify_admission_inventory(&self, missing: &[String]) -> Result<()> {
        for data in [true, false] {
            self.check_execution()?;
            for parent in std::iter::once(Slot::new(data, &[])).chain(
                self.directories
                    .keys()
                    .filter(|slot| slot.data == data)
                    .cloned(),
            ) {
                let mut expected = self
                    .directories
                    .keys()
                    .chain(self.observed.keys())
                    .chain(self.created.keys())
                    .filter(|slot| slot.data == data && slot.parent() == parent)
                    .map(|slot| slot.name().to_string())
                    .collect::<BTreeSet<_>>();
                // Absence is checked against a fresh actual directory read,
                // while the same roots, writer and CAS owners remain held.
                if parent.parts.is_empty() && data {
                    for (index, name) in ["journal.sqlite", "journal.sqlite-wal", "journal.sqlite-journal", "journal.sqlite-shm"].iter().enumerate() {
                        if self.record.database[index].described().inode != 0 {
                            expected.insert(name.to_string());
                        }
                    }
                    for name in missing {
                        expected.remove(name);
                    }
                }
                let actual = if parent.parts.is_empty() {
                    self.root(data).observed_child_names(budget::MAX_OBJECTS)?
                } else {
                    self.directories[&parent].observed_child_names(budget::MAX_OBJECTS)?
                };
                if actual.into_iter().collect::<BTreeSet<_>>() != expected {
                    return Err(ReconcileError::Invariant(
                        "ordinary original whole inventory/absence changed",
                    ));
                }
            }
        }
        for file in self.observed.values() {
            self.check_execution()?;
            file.verify()?;
        }
        for lock in &self.locks {
            lock.verify()?;
        }
        Ok(())
    }
}

impl<'a, 'n> AdmittedOrdinaryUnixNode<'a, 'n> {
    /// Persist the finite original/absence plan, acquire every actual SQLite
    /// member and close a genuine generation zero. In-step uncertainty leaves
    /// an intended-only adoption, never a clean terminal or mutation permission.
    pub fn adopt(
        mut self,
    ) -> std::result::Result<ClosedReacquiredUnixGeneration, UnixGenerationReacquireFailure<'a, 'n>>
    {
        let mut node = self.original.take().expect("same admitted ordinary owner");
        let prepared = (|| -> Result<_> {
            node.verify_admission_inventory(&self.missing_sidecars)?;
            let intent = match &self.resumed_intent {
                Some(intent) => intent.clone(),
                None => serde_json::to_vec(&AdoptionIntent {
                    tag: "sync-extend.ordinary-unix-adoption.v1".into(),
                    request: self.request.clone(),
                    before: node.record.clone(),
                    missing_sidecars: self.missing_sidecars.clone(),
                    maximum_journal_bytes: node.bounds.maximum_journal_bytes,
                    sidecar_bytes: node.bounds.journal_sidecar_bytes,
                })?,
            };
            if intent.len() > completion_frames::MAX_FRAME_BYTES {
                return Err(ReconcileError::ResourceLimit(
                    "ordinary adoption complete intent bytes",
                ));
            }
            // The actual namespace, writer and CAS locks are all still held.
            if self.resumed_intent.is_none() {
                node.create(&Slot::new(true, &["unix-adopt.intent"]), &intent)?;
                node.record.objects.push(node.describe_created(
                    &Slot::new(true, &["unix-adopt.intent"]),
                    "adoption_intent",
                    &intent,
                )?);
            }
            crate::fault::checkpoint("unix_adoption_intent_durable");
            for (index, name) in [
                "journal.sqlite",
                "journal.sqlite-wal",
                "journal.sqlite-journal",
                "journal.sqlite-shm",
            ]
            .iter()
            .enumerate()
            {
                node.check_execution()?;
                let slot = Slot::new(true, &[name]);
                if self.missing_sidecars.iter().any(|missing| missing == name) {
                    let mut creator = node
                        .root(true)
                        .create_file(name, node.bounds.journal_sidecar_bytes)
                        .map_err(|mut failure| {
                            let error = share_native_io(&mut failure.error);
                            node.create_failures.push(failure);
                            error
                        })?;
                    creator.sync_empty_creation()?;
                    node.record.database[index] = budget::Key::observed(creator.key()?);
                    let witness = serde_json::to_vec(&SidecarWitness {
                        tag: "sync-extend.ordinary-unix-sidecar.v1".into(),
                        intent: ContentId::hash(&intent),
                        name: name.to_string(),
                        original: node.record.database[index].clone(),
                        parent: node.record.data.clone(),
                    })?;
                    node.creations.push(creator);
                    let witness_slot = Slot::new(true, &[&sidecar_witness_name(name)]);
                    node.create(&witness_slot, &witness)?;
                    node.record.objects.push(node.describe_created(
                        &witness_slot,
                        "adoption_progress",
                        &witness,
                    )?);
                    crate::fault::checkpoint("unix_adoption_sidecar_witness_durable");
                } else {
                    let key = node.record.database[index].described();
                    let acquired = node.acquire_writable(
                        &slot,
                        key,
                        if index == 0 {
                            node.bounds.maximum_journal_bytes as u64
                        } else {
                            node.bounds.journal_sidecar_bytes
                        },
                    )?;
                    node.pending.push(acquired);
                    // Stop observing database bytes before this same original
                    // writable descriptor changes their physical WAL format.
                    let file = node
                        .observed
                        .remove(&slot)
                        .expect("actual admitted database observation");
                    let closed = file.end_observation().map_err(|failure| {
                        node.close_failures.push(failure);
                        ReconcileError::Invariant("ordinary database observation close failed")
                    })?;
                    node.closed_observations = Some(match node.closed_observations.take() {
                        None => closed,
                        Some(previous) => {
                            let mut close = UnixOriginalCloseAttempt::new();
                            close.append_result(Ok(previous));
                            close.append_result(Ok(closed));
                            close.finish().map_err(|failure| {
                                node.close_failures.push(failure);
                                ReconcileError::Invariant("ordinary observation witness merge")
                            })?
                        }
                    });
                }
            }
            // All four database identities and all complete original inventory
            // are signed before the VFS may resize SHM or open/change WAL mode.
            // The witness excludes its own unknown creator inode.
            if self.open_plan.is_none() {
                let plan = open_plan::VerifiedOpenPlan::prepare(&node, &self.request, &intent, self.inspection)?;
                let slot = Slot::new(true, &[open_plan::NAME]);
                node.create(&slot, plan.bytes())?;
                node.record.objects.push(node.describe_created(&slot, "adoption_progress", plan.bytes())?);
                self.open_plan = Some(plan);
            }
            node.verify_admission_inventory(&[])?;
            crate::fault::checkpoint("unix_adoption_open_plan_durable");
            let mut acquired = std::mem::take(&mut node.pending).into_iter();
            let main = acquired.next().expect("existing original main");
            let mut created = std::mem::take(&mut node.creations).into_iter();
            let sidecars = [
                "journal.sqlite-wal",
                "journal.sqlite-journal",
                "journal.sqlite-shm",
            ]
            .map(|name| {
                if self.missing_sidecars.iter().any(|missing| missing == name) {
                    OrdinaryUnixSqliteSidecar::Created(
                        created.next().expect("actual missing sidecar creator"),
                    )
                } else {
                    OrdinaryUnixSqliteSidecar::Existing(
                        acquired.next().expect("actual existing sidecar"),
                    )
                }
            });
            let coordination = node.locks.pop().expect("actual CAS owner");
            let io = if self.reopen_existing {
                let [wal, rollback, shm] = sidecars.map(|file| match file {
                    OrdinaryUnixSqliteSidecar::Existing(file) => file,
                    OrdinaryUnixSqliteSidecar::Created(_) => unreachable!("authenticated pending adoption has no missing sidecar"),
                });
                FreshUnixNativeSqliteIo::reacquire([main, wal, rollback, shm], coordination)
            } else {
                FreshUnixNativeSqliteIo::adopt_ordinary(main, sidecars, coordination)
            }
            .map_err(|failure| {
                let (error, failure) = failure.into_error_pair();
                node.io_failures.push(failure);
                ReconcileError::Io(error)
            })?;
            let journal = OriginalUnixRestoredJournal::open_original_until(
                io,
                &self.image,
                node.archive.space(),
                self.inspection,
                node.execution_deadline.expect("adoption deadline"),
            )
            .map_err(|failure| {
                let (error, failure) = failure.into_error_pair();
                node.journal_failures.push(failure);
                ReconcileError::Journal(error)
            })?;
            node.journal = Some(journal);
            let observation = node
                .journal
                .as_mut()
                .expect("same original Journal")
                .observe_original_session()?;
            if observation.rows != node.record.rows
                || observation.root != node.record.root
                || observation.local_turns != 0
            {
                return Err(ReconcileError::Invariant(
                    "ordinary adoption preserved complete rows/root",
                ));
            }
            node.record.database =
                std::array::from_fn(|index| budget::Key::observed(observation.keys[index + 2]));
            node.verify_manifest_membership()?;
            crate::fault::checkpoint("unix_adoption_original_journal_opened");
            budget::require_future_close(&node.record, &[], 0)?;
            let intended = budget::encode(&node.record)?;
            let first = completion_frames::intended(budget::HEADER, &intended)?;
            let mut record = node.record.clone();
            record.sequence = 1;
            record.phase = "runtime_closed".into();
            record.runtime_closed_descriptors = Some(u64::MAX);
            let maximum = completion_frames::terminal(&intended, &budget::encode(&record)?)?.len();
            let creator = node
                .root(true)
                .create_file(
                    "unix-generation-0000.frames",
                    completion_frames::MAX_FRAME_BYTES as u64,
                )
                .map_err(|mut failure| {
                    let error = share_native_io(&mut failure.error);
                    node.create_failures.push(failure);
                    error
                })?;
            node.frame = Some(
                OriginalUnixCloseFrames::begin_until(
                    creator,
                    &first,
                    maximum,
                    node.execution_deadline.expect("same deadline"),
                )
                .map_err(|mut failure| {
                    let error = share_native_io(&mut failure.error);
                    if let Some(file) = failure.original.take() {
                        node.creations.push(file);
                    }
                    error
                })?,
            );
            Ok((
                record,
                intended,
                first,
                node.root(true).path().join("unix-generation-0000.frames"),
            ))
        })();
        match prepared {
            Ok((record, intended, first, path)) => {
                node.finish_generation(record, intended, first, path)
            }
            Err(error) => Err(UnixGenerationReacquireFailure {
                error,
                original: Some(node),
                original_close: None,
            }),
        }
    }

    /// End an inspection with actual typed resource closure. This owner has not
    /// created adoption artifacts or changed the source Journal's physical mode.
    pub fn close(
        mut self,
    ) -> std::result::Result<ClosedUnixOriginalResources, UnixGenerationReacquireFailure<'a, 'n>>
    {
        let mut node = self.original.take().expect("same admitted ordinary owner");
        let checked = node.verify_admission_inventory(&self.missing_sidecars);
        let mut close = UnixOriginalCloseAttempt::new();
        node.close_resources(&mut close);
        match (checked, close.finish()) {
            (Ok(()), Ok(closed)) => Ok(closed),
            (Err(mut error), Ok(closed)) => {
                keep_closed_prefix(&mut error, closed);
                Err(UnixGenerationReacquireFailure {
                    error,
                    original: Some(node),
                    original_close: None,
                })
            }
            (result, Err(failure)) => {
                let (error, original_close) = failure.into_error_pair();
                let error = match result {
                    Ok(()) => ReconcileError::Io(error),
                    Err(first) => append_terminal(first, ReconcileError::Io(error)),
                };
                Err(UnixGenerationReacquireFailure {
                    error,
                    original: Some(node),
                    original_close: Some(original_close),
                })
            }
        }
    }
}

impl Drop for AdmittedOrdinaryUnixNode<'_, '_> {
    fn drop(&mut self) {
        if let Some(node) = self.original.take() {
            let _ = Box::leak(Box::new(node));
        }
    }
}
