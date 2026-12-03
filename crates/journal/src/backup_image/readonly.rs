//! Read-only image audits borrow the original Journal view, never writer gates.
use crate::{JournalCapacityLimits, JournalError, JournalReadView, JournalStoredRow, Result};
use rusqlite::{limits::Limit, Connection, Transaction, TransactionBehavior, MAIN_DB};
use std::time::{Duration, Instant};
use sync_extend_core_model::SpaceId;

/// SQL work limits complement the existing bounded physical row/byte preflight.
/// They do not certify peak process memory or native recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeInspectionBounds {
    pub max_entries: usize,
    pub capacity: JournalCapacityLimits,
    pub max_vm_instructions: u64,
    pub max_query_time: Duration,
}

impl NodeInspectionBounds {
    /// Validate the bounded inspection policy before a protected daemon
    /// acquires any original Journal/native resources.
    pub fn validate(self) -> Result<()> {
        crate::tree_storage_inventory::validate_limits(self.max_entries, self.capacity.inventory)?;
        if self.capacity.max_rows == 0
            || self.capacity.max_rows > self.max_entries as u64
            || self.capacity.max_logical_bytes == 0
            || self.capacity.max_logical_bytes > self.max_entries as u64 * 1024
            || !(1_000..=250_000_000).contains(&self.max_vm_instructions)
            || self.max_query_time.is_zero()
            || self.max_query_time > Duration::from_secs(300)
        {
            return Err(JournalError::Invariant(
                "explicit bounded node inspection required",
            ));
        }
        Ok(())
    }
}

impl super::JournalBackupImage {
    /// First owned-image entry applies the complete current node audit before
    /// constructing an immutable image. No unbounded legacy verify precedes it.
    pub fn from_current_node_image(
        bytes: Vec<u8>,
        expected_digest: &str,
        max_image_bytes: usize,
        space: &SpaceId,
        bounds: NodeInspectionBounds,
    ) -> Result<Self> {
        let (version, ()) = Self::inspect_current_node_image(
            &bytes,
            expected_digest,
            max_image_bytes,
            space,
            bounds,
            |_| Ok(()),
        )?;
        Ok(Self {
            bytes,
            schema_version: version,
            digest: expected_digest.to_owned(),
        })
    }

    /// Complete registered source inspection (69 through current), using the
    /// existing same-platform typed validators. Bytes/schema/digest stay original;
    /// this grants no target mapping, creator, writer or native authority.
    pub fn from_registered_node_image(
        bytes: Vec<u8>, expected_digest: &str, max_image_bytes: usize,
        space: &SpaceId, bounds: NodeInspectionBounds,
    ) -> Result<Self> {
        let (version, ()) = Self::inspect_registered_node_image(
            &bytes, expected_digest, max_image_bytes, space, bounds, |_| Ok(()))?;
        Ok(Self { bytes, schema_version: version, digest: expected_digest.to_owned() })
    }

    pub fn inspect_registered_node_image<T>(
        bytes: &[u8], expected_digest: &str, max_image_bytes: usize,
        space: &SpaceId, bounds: NodeInspectionBounds,
        inspect: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<(u32, T)> {
        Self::inspect_registered_node_image_with_audit_rows(bytes, expected_digest,
            max_image_bytes, space, bounds, |database, _, _| inspect(database))
    }

    /// Catalog/integrity/typed rows/references and callback share the original
    /// SELECT-only connection and aggregate recursive source meter. No proof is
    /// issued and no synthetic root mapping is invented for an inspection.
    pub fn inspect_registered_node_image_with_audit_rows<T>(
        bytes: &[u8], expected_digest: &str, max_image_bytes: usize,
        space: &SpaceId, bounds: NodeInspectionBounds,
        inspect: impl FnOnce(&Connection, &[JournalStoredRow], &[crate::ReferenceReservation]) -> Result<T>,
    ) -> Result<(u32, T)> {
        Self::inspect_registered_source_image(
            bytes, expected_digest, max_image_bytes, space, bounds, None, inspect,
        )
    }

    /// Inspect authenticated immutable source bytes with an explicit root path
    /// grammar. This grants no target mapping, writer, live owner or source proof.
    pub fn inspect_archived_source_image_with_audit_rows<T>(
        bytes: &[u8], expected_digest: &str, max_image_bytes: usize,
        space: &SpaceId, bounds: NodeInspectionBounds,
        source_platform: sync_extend_core_model::deployment::DeploymentPlatform,
        inspect: impl FnOnce(&Connection, &[JournalStoredRow], &[crate::ReferenceReservation]) -> Result<T>,
    ) -> Result<(u32, T)> {
        Self::inspect_registered_source_image(
            bytes, expected_digest, max_image_bytes, space, bounds, Some(source_platform), inspect,
        )
    }

    fn inspect_registered_source_image<T>(
        bytes: &[u8], expected_digest: &str, max_image_bytes: usize,
        space: &SpaceId, bounds: NodeInspectionBounds,
        source_platform: Option<sync_extend_core_model::deployment::DeploymentPlatform>,
        inspect: impl FnOnce(&Connection, &[JournalStoredRow], &[crate::ReferenceReservation]) -> Result<T>,
    ) -> Result<(u32, T)> {
        bounds.validate()?;
        super::limit(max_image_bytes)?;
        let deadline = Instant::now().checked_add(bounds.max_query_time)
            .ok_or(JournalError::Invariant("registered original deadline overflow"))?;
        Self::with_original_inspection_deadline(deadline, || {
            if bytes.len() < super::MIN_IMAGE_BYTES || bytes.len() > max_image_bytes
                || expected_digest.len() != 64
                || !expected_digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                || bytes.get(..16) != Some(b"SQLite format 3\0")
                || bytes.get(18..20) != Some(&[1, 1])
                || super::inspection_deadline::hash_bytes(bytes)?.as_str() != expected_digest {
                return Err(JournalError::Invariant("registered original image header or digest differs",
                ));
            }
            super::inspection_deadline::check()?;
            let output = super::native_history_source_audit::inspect_source_platform(bytes.to_vec(), expected_digest,
                max_image_bytes, space, bounds, source_platform, |database, rows| {
                    let view = JournalReadView { connection: database, dav_read_charge_cache: None };
                    let references = view.reference_reservations(space, bounds.max_entries)?;
                    inspect(database, rows, &references)
                })?;
            super::inspection_deadline::check()?;
            Ok(output)
        })
    }

    /// Move already validated owned bytes without cloning the complete image.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Bounded first entry for an untrusted node archive's borrowed Journal bytes.
    /// Length, digest and standalone header precede SQLite allocation/inspection.
    /// The same VM/time limits cover first integrity/catalog validation and all audits.
    pub fn inspect_current_node_image<T>(
        bytes: &[u8],
        expected_digest: &str,
        max_image_bytes: usize,
        space: &SpaceId,
        bounds: NodeInspectionBounds,
        inspect: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<(u32, T)> {
        Self::inspect_current_node_image_with_audit_rows(
            bytes,
            expected_digest,
            max_image_bytes,
            space,
            bounds,
            |connection, _, _| inspect(connection),
        )
    }

    /// One complete audit supplies both the bounded stored rows and the
    /// original reference states to the caller. No second audit is implied.
    pub fn inspect_current_node_image_with_audit_rows<T>(
        bytes: &[u8],
        expected_digest: &str,
        max_image_bytes: usize,
        space: &SpaceId,
        bounds: NodeInspectionBounds,
        inspect: impl FnOnce(
            &Connection,
            &[JournalStoredRow],
            &[crate::ReferenceReservation],
        ) -> Result<T>,
    ) -> Result<(u32, T)> {
        bounds.validate()?;
        super::inspection_deadline::check()?;
        super::limit(max_image_bytes)?;
        if bytes.len() < super::MIN_IMAGE_BYTES || bytes.len() > max_image_bytes {
            return Err(JournalError::Invariant(
                "node image size outside explicit bound",
            ));
        }
        if expected_digest.len() != 64
            || !expected_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || super::inspection_deadline::hash_bytes(bytes)?.as_str() != expected_digest
            || bytes.get(..16) != Some(b"SQLite format 3\0")
            || bytes.get(18..20) != Some(&[1, 1])
        {
            return Err(JournalError::Invariant(
                "node standalone image header or digest differs",
            ));
        }
        let mut database = Connection::open_in_memory()?;
        super::inspection_deadline::install_memory(&mut database)?;
        database.deserialize_read_exact(MAIN_DB, std::io::Cursor::new(bytes), bytes.len(), true)?;
        configure_inspection(&mut database, bounds)?;
        let version = super::validate(&database)?;
        if version != crate::recovery_schema() {
            return Err(JournalError::Invariant(
                "node audit requires actual current schema",
            ));
        }
        let transaction = Transaction::new_unchecked(&database, TransactionBehavior::Deferred)?;
        let source_phase = super::snapshot_phase::SnapshotReadPhase::begin(&transaction)?;
        let phase = crate::webdav_native::VerifiedDavReadChargePhase::read_archived(&database)?;
        let view = JournalReadView {
            connection: &database,
            dav_read_charge_cache: Some(phase.reader()),
        };
        // Original audits remain mandatory even if an archive-specific callback is empty.
        let snapshot =
            view.audit_original_provenance_capacity(space, bounds.max_entries, bounds.capacity)?;
        let references = view.reference_reservations(space, bounds.max_entries)?;
        // No public callback can execute SQL while the private reuse witness
        // is live. Its borrow ends before arbitrary inspection and rollback.
        source_phase.finish()?;
        let result = inspect(&database, &snapshot.rows, &references)?;
        phase.verify(&database)?;
        transaction.rollback()?;
        super::inspection_deadline::check()?;
        Ok((version, result))
    }

    /// Return owned reference states from the complete original Journal audit.
    /// Length/digest/bounds precede allocation; no Connection or writer escapes.
    pub fn inspect_current_node_reference_reservations(
        bytes: &[u8],
        expected_digest: &str,
        max_image_bytes: usize,
        space: &SpaceId,
        bounds: NodeInspectionBounds,
    ) -> Result<Vec<crate::ReferenceReservation>> {
        Self::inspect_current_node_image(
            bytes,
            expected_digest,
            max_image_bytes,
            space,
            bounds,
            |connection| {
                crate::JournalReadView {
                    connection,
                    dav_read_charge_cache: None,
                }
                .reference_reservations(space, bounds.max_entries)
            },
        )
        .map(|(_, references)| references)
    }

    pub fn with_audited_readonly<T>(
        &self,
        space: &SpaceId,
        bounds: NodeInspectionBounds,
        inspect: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        Self::inspect_current_node_image(
            self.bytes(),
            self.digest(),
            self.bytes().len(),
            space,
            bounds,
            inspect,
        )
        .map(|(_, result)| result)
    }
}

pub(super) trait InspectionConnection {
    fn inspection_connection(&self) -> Result<&Connection>;

    fn install_inspection_budget(&mut self, bounds: NodeInspectionBounds) -> rusqlite::Result<()>;
}

impl InspectionConnection for Connection {
    fn inspection_connection(&self) -> Result<&Connection> {
        Ok(self)
    }

    fn install_inspection_budget(&mut self, bounds: NodeInspectionBounds) -> rusqlite::Result<()> {
        let started = Instant::now();
        let mut remaining = bounds.max_vm_instructions;
        self.progress_handler(
            1_000,
            Some(move || {
                let scoped = super::inspection_deadline::progress();
                let local = super::inspection_deadline::charge_local(&mut remaining);
                scoped || local || started.elapsed() >= bounds.max_query_time
            }),
        )
    }
}

#[cfg(any(windows, target_os = "linux"))]
impl InspectionConnection for crate::journal_connection_owner::JournalConnectionOwner {
    fn inspection_connection(&self) -> Result<&Connection> {
        self.original_ref().ok_or(JournalError::Invariant(
            "original inspection connection has already ended",
        ))
    }

    fn install_inspection_budget(&mut self, bounds: NodeInspectionBounds) -> rusqlite::Result<()> {
        self.install_inspection_budget(bounds)
    }
}

pub(super) fn configure_inspection(
    connection: &mut impl InspectionConnection,
    bounds: NodeInspectionBounds,
) -> Result<()> {
    bounds.validate()?;
    super::inspection_deadline::check()?;
    // Apply limits before the first untrusted integrity/catalog/payload query.
    for (category, limit) in [
        (Limit::SQLITE_LIMIT_LENGTH, 32 * 1024 * 1024),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 1024 * 1024),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
    ] {
        let original = connection.inspection_connection()?;
        original.set_limit(category, limit)?;
        if original.limit(category)? > limit {
            return Err(JournalError::Invariant("node SQL limit not applied"));
        }
    }
    connection.install_inspection_budget(bounds)?;
    let original = connection.inspection_connection()?;
    original.pragma_update(None, "query_only", true)?;
    original.pragma_update(None, "trusted_schema", false)?;
    original.pragma_update(None, "temp_store", "MEMORY")?;
    original.pragma_update(None, "cache_size", -8_192i32)?;
    super::inspection_deadline::check()?;
    Ok(())
}

impl NodeInspectionBounds {
    pub(crate) fn configure_planning_connection(self, connection: &mut Connection) -> Result<()> {
        configure_inspection(connection, self)?;
        connection.busy_timeout(Duration::ZERO)?;
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn configure_original_connection(
        self,
        connection: &mut crate::original_readonly_close::JournalConnectionOwner,
    ) -> Result<()> {
        configure_inspection(connection, self)?;
        connection.busy_timeout(Duration::ZERO)?;
        Ok(())
    }
}

/// Explicit archive-only capacity read. All callers already own bounded inert
/// image/planning connections; online Journal reads retain their live origin.
pub(crate) fn audit_archived_capacity(
    connection: &Connection,
    space: &SpaceId,
    bounds: NodeInspectionBounds,
) -> Result<crate::storage_capacity::CapacitySnapshot> {
    let phase = crate::webdav_native::VerifiedDavReadChargePhase::read_archived(connection)?;
    JournalReadView {
        connection,
        dav_read_charge_cache: Some(phase.reader()),
    }
    .audit_original_provenance_capacity(space, bounds.max_entries, bounds.capacity)
}
