//! One original read transaction for a DAV baseline, never a reusable authority.
use crate::{Journal, JournalError};
use rusqlite::{Connection, Transaction, TransactionBehavior};
use sync_extend_core_model::{Manifest, SpaceId};

fn generation(connection: &Connection) -> crate::Result<(i64, i64, i64, u64)> {
    if connection.is_autocommit() {
        return Err(JournalError::Invariant(
            "DAV baseline lost its original read transaction",
        ));
    }
    let mut databases = connection.prepare("PRAGMA database_list")?;
    let mut rows = databases.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if !matches!(name.as_str(), "main" | "temp") {
            return Err(JournalError::Invariant("DAV baseline attached database"));
        }
    }
    if connection.pragma_query_value(None, "query_only", |row| row.get::<_, i64>(0))? != 1 {
        return Err(JournalError::Invariant(
            "DAV baseline lost its readonly setting",
        ));
    }
    Ok((
        connection.pragma_query_value(Some("main"), "schema_version", |row| row.get(0))?,
        connection.pragma_query_value(Some("temp"), "schema_version", |row| row.get(0))?,
        connection.pragma_query_value(Some("main"), "user_version", |row| row.get(0))?,
        connection.total_changes(),
    ))
}

impl Journal {
    /// Validate the complete DAV idle union and deliver its current manifest to
    /// one synchronous native-tree inspection. The sole production caller keeps
    /// its actual LocalSpace writer. This callback contract is trusted internal
    /// code, not a language-level prohibition on captured Journal operations;
    /// query_only and generation checks enforce a refused SQL mutation at runtime.
    /// Inert source decoding is reused only while the existing SnapshotReadPhase
    /// borrows this same actual transaction. No raw connection is exposed.
    pub fn with_webdav_baseline_snapshot<T, E>(
        &self,
        space: &SpaceId,
        max: usize,
        inspect: impl FnOnce(Manifest) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E>
    where
        E: From<JournalError>,
    {
        let connection: &Connection = &self.connection;
        if !connection.is_autocommit() {
            return Err(JournalError::Invariant(
                "DAV baseline requires an idle original connection",
            )
            .into());
        }
        let query_only: i64 = connection
            .pragma_query_value(None, "query_only", |row| row.get(0))
            .map_err(JournalError::from)?;
        connection
            .pragma_update(None, "query_only", true)
            .map_err(JournalError::from)?;
        let result = (|| {
            let version: i64 = connection
                .pragma_query_value(Some("main"), "data_version", |row| row.get(0))
                .map_err(JournalError::from)?;
            let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Deferred)
                .map_err(JournalError::from)?;
            let inspected = (|| {
                // A fixed main btree SELECT explicitly pins the read snapshot;
                // do not rely on a PRAGMA's schema-cookie behavior to do so.
                let _: i64 = transaction
                    .query_row("SELECT count(*) FROM main.sqlite_schema", [], |row| {
                        row.get(0)
                    })
                    .map_err(JournalError::from)?;
                let before = generation(&transaction)?;
                let phase =
                    crate::backup_image::snapshot_phase::SnapshotReadPhase::begin(&transaction)?;
                let inspected =
                    (|| {
                        self.require_no_remote_rename(space)?;
                        self.require_no_remote_delete(space)?;
                        self.require_no_remote_replace(space)?;
                        self.require_no_tree_restore(space, max)?;
                        if !self.outstanding_mutations(space)?.is_empty() {
                            return Err(JournalError::Invariant(
                            "active mutation requires explicit execute/cancel or forward recovery",
                        ).into());
                        }
                        if !self.outstanding_publications(space)?.is_empty() {
                            return Err(JournalError::Invariant(
                            "active publication requires explicit completion or forward recovery",
                        ).into());
                        }
                        let manifest = self
                            .current(space)?
                            .ok_or(JournalError::Invariant("DAV baseline missing"))?;
                        inspect(manifest)
                    })();
                let unchanged = generation(&transaction).and_then(|after| {
                    if after != before {
                        return Err(JournalError::Invariant(
                            "DAV baseline SQL generation changed",
                        ));
                    }
                    Ok(())
                });
                let phase_finished = phase.finish();
                unchanged?;
                phase_finished?;
                inspected
            })();
            // Even a refused inspection explicitly ends its original snapshot.
            // A terminal failure takes precedence over the inspection result.
            transaction.rollback().map_err(JournalError::from)?;
            let after: i64 = connection
                .pragma_query_value(Some("main"), "data_version", |row| row.get(0))
                .map_err(JournalError::from)?;
            if after != version || !connection.is_autocommit() {
                return Err(
                    JournalError::Invariant("DAV baseline external generation changed").into(),
                );
            }
            inspected
        })();
        // Preserve a pre-existing readonly setting. Never replace authorizers,
        // progress handlers, VFS or connections to recover a failed inspection.
        if !connection.is_autocommit() {
            // Keep query_only enabled when the actual read terminal is unknown.
            return Err(JournalError::Invariant(
                "DAV baseline original read transaction remains unresolved",
            )
            .into());
        }
        connection
            .pragma_update(None, "query_only", query_only)
            .map_err(JournalError::from)?;
        let restored: i64 = connection
            .pragma_query_value(None, "query_only", |row| row.get(0))
            .map_err(JournalError::from)?;
        if restored != query_only || !connection.is_autocommit() {
            return Err(JournalError::Invariant(
                "DAV baseline original terminal remains unresolved",
            )
            .into());
        }
        result
    }
}
