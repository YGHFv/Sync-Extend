//! Separate admitted original-creator ledger. No TREE or legacy path adoption.
use crate::{
    Journal, JournalStorageColumnValue as Value, JournalStoredRow, PublicationIntent,
    PublicationState, Result,
    storage_inventory::reader::{hash, invalid},
};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use sync_extend_core_model::{ContentId, EntryId, tree_storage_capacity::TreeStorageCharge};

#[cfg(windows)]
pub(crate) mod cleanup;
#[cfg(windows)]
pub(crate) mod creation;
#[cfg(windows)]
pub(crate) mod issuance;
pub(crate) mod schema;
mod status;
pub use status::NativePublicationStage;
#[cfg(windows)]
pub(crate) mod sealing;
#[cfg(windows)]
mod view;
#[cfg(windows)]
pub use view::{NativePublicationFileObservation, NativePublicationFileView};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Key {
    volume: String,
    id: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ancestor {
    path: String,
    key: Key,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format: u32,
    intent: PublicationIntent,
    generation: EntryId,
    root: Key,
    parent: Key,
    ancestors: Vec<Ancestor>,
    existing_base: Option<Key>,
    native_peak: TreeStorageCharge,
    worktree_peak_bytes: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct Step {
    component: String,
    kind: &'static str,
}

fn steps(header: &Header) -> Vec<Step> {
    let mut steps = vec![
        Step {
            component: ".sync-tmp".into(),
            kind: "directory",
        },
        Step {
            component: format!("native-{}", header.generation),
            kind: "directory",
        },
        Step {
            component: "owner".into(),
            kind: "file",
        },
    ];
    steps.extend((0..=16).map(|n| Step {
        component: format!("payload-{n}"),
        kind: "file",
    }));
    steps
}
fn valid_key(key: &Key) -> bool {
    [(&key.volume, 16), (&key.id, 32)]
        .into_iter()
        .all(|(s, n)| {
            s.len() == n
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}
fn physical(key: &Key) -> Result<ContentId> {
    if !valid_key(key) {
        return Err(invalid("native full identity encoding"));
    }
    let volume =
        u64::from_str_radix(&key.volume, 16).map_err(|_| invalid("native volume encoding"))?;
    let id = u128::from_str_radix(&key.id, 16).map_err(|_| invalid("native id encoding"))?;
    Ok(ContentId::hash(format!("windows:{volume}:{id}").as_bytes()))
}
fn peak(header: &Header) -> Result<TreeStorageCharge> {
    // Every normalized column including PK/integers; unknown future identities
    // have fixed hex widths. Placeholder widths never authorize native effects.
    let mut charge = TreeStorageCharge::default();
    for (index, step) in steps(header).into_iter().enumerate() {
        if index == 0 && header.existing_base.is_some() {
            continue;
        }
        let activation =
            32 + 32 + 8 + 64 + step.component.len() as u64 + step.kind.len() as u64 + 16 + 32;
        charge.rows += 2;
        charge.logical_bytes += activation * 2 + 16 + 32;
        for stage in ["intended", "absent", "terminal"] {
            charge.rows += 1;
            charge.logical_bytes += 32 + 32 + 8 + 64 + stage.len() as u64 + 64 + 8;
        }
    }
    for _ in 0..=16 {
        for phase in ["ready", "publishing", "observed", "final", "cleanup"] {
            charge.rows += 1;
            charge.logical_bytes +=
                32 + 32 + 8 + 64 + phase.len() as u64 + 64 + 64 + 64 + 8 + 16 + 32 + 16 + 32 + 4096;
        }
    }
    Ok(charge)
}
fn field<'a>(row: &'a JournalStoredRow, name: &str) -> Result<&'a str> {
    match row
        .columns()
        .iter()
        .find(|c| c.name == name)
        .map(|c| &c.value)
    {
        Some(Value::Text(s)) => Ok(s),
        _ => Err(invalid("native expected text field")),
    }
}
fn number(row: &JournalStoredRow, name: &str) -> Result<u64> {
    match row
        .columns()
        .iter()
        .find(|c| c.name == name)
        .map(|c| &c.value)
    {
        Some(Value::Integer(n)) => Ok(*n),
        _ => Err(invalid("native expected integer field")),
    }
}
pub(crate) fn obligations(
    rows: &[JournalStoredRow],
    publications: &[crate::Publication],
) -> Result<Vec<crate::JournalCapacityObligation>> {
    let mut out = Vec::new();
    let mut owners = BTreeMap::new();
    for row in rows
        .iter()
        .filter(|r| r.table() == "native_publication_headers")
    {
        let json = field(row, "header")?;
        let header: Header = serde_json::from_str(json)?;
        let id = header.intent.transaction_id.as_str();
        if header.format != 1
            || serde_json::to_string(&header)? != json
            || field(row, "transaction_id")? != id
            || field(row, "space_id")? != header.intent.space_id.as_str()
            || field(row, "generation")? != header.generation.as_str()
            || field(row, "header_hash")? != hash(&header)?.as_str()
            || header.native_peak != peak(&header)?
            || number(row, "reserved_rows")? != header.native_peak.rows
            || number(row, "reserved_bytes")? != header.native_peak.logical_bytes
            || header.intent.root_identity.as_ref() != Some(&physical(&header.root)?)
            || header.intent.parent_identity.as_ref() != Some(&physical(&header.parent)?)
            || header.ancestors.is_empty()
            || header.ancestors.len() > 256
            || header
                .ancestors
                .iter()
                .any(|a| a.path.is_empty() || !valid_key(&a.key))
            || header.existing_base.as_ref().is_some_and(|k| !valid_key(k))
            || header.worktree_peak_bytes
                != 32u64
                    .checked_add(
                        header
                            .intent
                            .content
                            .length
                            .checked_mul(17)
                            .ok_or(invalid("native worktree peak overflow"))?,
                    )
                    .ok_or(invalid("native worktree peak overflow"))?
        {
            return Err(invalid("native header canonical full scope or capacity"));
        }
        header.intent.validate()?;
        let publication = publications
            .iter()
            .find(|p| p.intent.transaction_id == header.intent.transaction_id)
            .ok_or(invalid("native header publication missing"))?;
        if publication.intent != header.intent
            || !matches!(
                publication.state,
                PublicationState::Preparing | PublicationState::Committed
            )
            || header.intent.completion.is_none()
        {
            return Err(invalid("native creator owner cannot use legacy completion"));
        }
        if let Some(proof) = &header.intent.remote {
            proof.verify()?;
            let operation = rows
                .iter()
                .find(|row| {
                    row.table() == "operations"
                        && row.primary_key() == [proof.operation.op_id.as_str()]
                })
                .ok_or(invalid("native remote original operation missing"))?;
            let expected = if publication.state == PublicationState::Committed {
                "materialized"
            } else {
                "received"
            };
            if field(operation, "payload")? != serde_json::to_string(&proof.operation)?
                || field(operation, "state")? != expected
            {
                return Err(invalid("native remote original operation state differs"));
            }
        }
        let mut actual = TreeStorageCharge::default();
        let mut activations = BTreeMap::new();
        let mut creators = BTreeMap::new();
        let mut phases = Vec::new();
        let mut dispositions = BTreeMap::new();
        let planned = steps(&header);
        for effect in rows.iter().filter(|r| {
            r.table() != "native_publication_headers"
                && r.table().starts_with("native_publication_")
                && matches!(field(r,"transaction_id"),Ok(value) if value==id)
        }) {
            if effect.table() == "native_publication_dispositions" {
                let step = number(effect, "step")? as usize;
                let stage = field(effect, "stage")?;
                if !matches!(stage, "intended" | "absent" | "terminal")
                    || step > 3
                    || field(effect, "generation")? != header.generation.as_str()
                    || field(effect, "header_hash")? != hash(&header)?.as_str()
                    || number(effect, "observed_at_ms")? != header.intent.created_at_ms
                {
                    return Err(invalid("native phase issuer not implemented"));
                }
                dispositions.insert((step, stage), effect);
                actual.rows += 1;
                actual.logical_bytes = actual
                    .logical_bytes
                    .checked_add(effect.logical_bytes())
                    .ok_or(invalid("native actual disposition overflow"))?;
                continue;
            }
            if effect.table() == "native_publication_phases" {
                phases.push(effect);
                actual.rows += 1;
                actual.logical_bytes = actual
                    .logical_bytes
                    .checked_add(effect.logical_bytes())
                    .ok_or(invalid("native actual bytes overflow"))?;
                continue;
            }
            let index = number(effect, "step")? as usize;
            let step = planned
                .get(index)
                .ok_or(invalid("native step exceeds plan"))?;
            if field(effect, "generation")? != header.generation.as_str()
                || field(effect, "header_hash")? != hash(&header)?.as_str()
                || field(effect, "component")? != step.component
                || field(effect, "kind")? != step.kind
                || (index == 0 && header.existing_base.is_some())
            {
                return Err(invalid("native effect full owner scope"));
            }
            let parent = Key {
                volume: field(effect, "parent_volume")?.into(),
                id: field(effect, "parent_id")?.into(),
            };
            if !valid_key(&parent) {
                return Err(invalid("native parent full identity"));
            }
            if effect.table() == "native_publication_activations" {
                activations.insert(index, parent);
            } else if effect.table() == "native_publication_creators" {
                let key = Key {
                    volume: field(effect, "volume")?.into(),
                    id: field(effect, "full_id")?.into(),
                };
                if !valid_key(&key) || key.volume != parent.volume {
                    return Err(invalid("native creator full identity"));
                }
                creators.insert(index, (parent, key));
            } else {
                return Err(invalid("native effect table unknown"));
            }
            actual.rows += 1;
            actual.logical_bytes = actual
                .logical_bytes
                .checked_add(effect.logical_bytes())
                .ok_or(invalid("native actual bytes overflow"))?;
        }
        for (&index, parent) in &activations {
            let expected = match index {
                0 => &header.parent,
                1 => header
                    .existing_base
                    .as_ref()
                    .or_else(|| creators.get(&0).map(|(_, key)| key))
                    .ok_or(invalid("native owner scaffold receipt missing"))?,
                _ => creators
                    .get(&1)
                    .map(|(_, key)| key)
                    .ok_or(invalid("native child owner receipt missing"))?,
            };
            if parent != expected || (index >= 3 && !creators.contains_key(&(index - 1))) {
                return Err(invalid("native step dependency differs"));
            }
        }
        for (&index, (parent, _)) in &creators {
            if activations.get(&index) != Some(parent) {
                return Err(invalid("native creator activation missing"));
            }
        }
        let keys: std::collections::BTreeSet<_> = creators
            .values()
            .map(|(_, key)| (&key.volume, &key.id))
            .collect();
        if keys.len() != creators.len()
            || creators.values().any(|(_, key)| {
                key == &header.root
                    || key == &header.parent
                    || header.ancestors.iter().any(|ancestor| &ancestor.key == key)
                    || header.existing_base.as_ref() == Some(key)
            })
        {
            return Err(invalid("native original identities alias scope"));
        }
        let phase_names: std::collections::BTreeSet<_> = phases
            .iter()
            .map(|phase| field(phase, "phase"))
            .collect::<Result<_>>()?;
        if !phases.is_empty()
            && (!phase_names.contains("ready")
                || (phase_names.contains("observed") && !phase_names.contains("publishing"))
                || (phase_names.contains("final") && !phase_names.contains("observed"))
                || (phase_names.contains("cleanup") && !phase_names.contains("final")))
        {
            return Err(invalid("native forward phase predecessor missing"));
        }
        if (publication.state == PublicationState::Committed) != phase_names.contains("final")
            || (phase_names.contains("final")
                && publication.committed_snapshot.as_ref()
                    != Some(&header.intent.completion.as_ref().unwrap().manifest.root()?))
        {
            return Err(invalid("native final exact history state differs"));
        }
        for (&(step, stage), row) in &dispositions {
            let original = creators
                .get(&step)
                .map(|(_, key)| key)
                .ok_or(invalid("native disposition original receipt missing"))?;
            if !phase_names.contains("final")
                || field(row, "identity_hash")? != physical(original)?.as_str()
                || (stage != "intended" && !dispositions.contains_key(&(step, "intended")))
                || (stage == "terminal" && !dispositions.contains_key(&(step, "absent")))
                || (step < 3 && !dispositions.contains_key(&(step + 1, "terminal")))
            {
                return Err(invalid("native disposition exact prefix differs"));
            }
        }
        let required = if header.existing_base.is_some() {
            1..=3
        } else {
            0..=3
        };
        if publication.cleaned != phase_names.contains("cleanup")
            || (phase_names.contains("cleanup")
                && required
                    .into_iter()
                    .any(|step| !dispositions.contains_key(&(step, "terminal"))))
        {
            return Err(invalid("native cleanup exact terminal closure differs"));
        }
        for phase in &phases {
            let payload = creators
                .get(&3)
                .map(|(_, key)| key)
                .ok_or(invalid("native Ready original payload missing"))?;
            let owner = creators
                .get(&1)
                .map(|(_, key)| key)
                .ok_or(invalid("native Ready original owner missing"))?;
            if phases.len() > 5
                || creators.len() != if header.existing_base.is_some() { 3 } else { 4 }
                || activations.len() != creators.len()
                || !matches!(
                    field(phase, "phase")?,
                    "ready" | "publishing" | "observed" | "final" | "cleanup"
                )
                || number(phase, "attempt")? != 0
                || field(phase, "generation")? != header.generation.as_str()
                || field(phase, "header_hash")? != hash(&header)?.as_str()
                || field(phase, "identity_hash")? != physical(payload)?.as_str()
                || field(phase, "content_id")? != header.intent.content.content_id.as_str()
                || field(phase, "target_hash")? != hash(&header.intent.target_path)?.as_str()
                || number(phase, "observed_at_ms")? != header.intent.created_at_ms
                || field(phase, "source_parent_volume")? != owner.volume
                || field(phase, "source_parent_id")? != owner.id
                || field(phase, "target_parent_volume")? != header.parent.volume
                || field(phase, "target_parent_id")? != header.parent.id
                || field(phase, "target_path")? != header.intent.target_path.as_str()
            {
                return Err(invalid("native Ready exact original scope differs"));
            }
        }
        if owners.insert(id.to_string(), ()).is_some() {
            return Err(invalid("native owner duplicate"));
        }
        out.push(crate::JournalCapacityObligation {
            family: "native_publication_exact_continuation",
            owner_key: vec![id.into()],
            charge: if publication.cleaned {
                TreeStorageCharge::default()
            } else {
                TreeStorageCharge {
                    rows: header
                        .native_peak
                        .rows
                        .checked_sub(actual.rows)
                        .ok_or(invalid("native row liability underflow"))?,
                    logical_bytes: header
                        .native_peak
                        .logical_bytes
                        .checked_sub(actual.logical_bytes)
                        .ok_or(invalid("native byte liability underflow"))?,
                }
            },
        });
    }
    for row in rows.iter().filter(|r| {
        r.table().starts_with("native_publication_") && r.table() != "native_publication_headers"
    }) {
        if !owners.contains_key(field(row, "transaction_id")?) {
            return Err(invalid("native orphan effect"));
        }
    }
    Ok(out)
}
pub(crate) fn scope(rows: &[JournalStoredRow], connection: &rusqlite::Connection) -> Result<()> {
    let root: Option<String> = connection
        .query_row(
            "SELECT value FROM main.local_state WHERE key='worktree'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    for row in rows
        .iter()
        .filter(|r| r.table() == "native_publication_headers")
    {
        let header: Header = serde_json::from_str(field(row, "header")?)?;
        let root = root
            .as_ref()
            .ok_or(invalid("native root not initialized"))?;
        let root_path = std::path::Path::new(root);
        let parent_path = header
            .intent
            .target_path
            .parent()
            .map_or(root_path.to_path_buf(), |p| root_path.join(p.as_str()));
        let paths = parent_path
            .ancestors()
            .map(|p| p.to_str().ok_or(invalid("native ancestor non-UTF8")))
            .collect::<Result<Vec<_>>>()?;
        if !root_path.is_absolute()
            || paths.len() != header.ancestors.len()
            || paths
                .iter()
                .zip(&header.ancestors)
                .any(|(path, ancestor)| *path != ancestor.path)
            || header.ancestors.first().map(|a| &a.key) != Some(&header.parent)
            || !header
                .ancestors
                .iter()
                .any(|a| a.path == *root && a.key == header.root)
        {
            return Err(invalid("native persisted full ancestor scope"));
        }
    }
    Ok(())
}
pub(crate) fn scope_source(rows: &[JournalStoredRow], connection: &rusqlite::Connection) -> Result<()> {
    crate::archived_source_paths::with_readonly(connection, || {
        let root: Option<String> = connection
            .query_row(
                "SELECT value FROM main.local_state WHERE key='worktree'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        for row in rows.iter().filter(|row| row.table() == "native_publication_headers") {
            let header: Header = serde_json::from_str(field(row, "header")?)?;
            let root = root.as_ref().ok_or(invalid("native root not initialized"))?;
            let paths = crate::archived_source_paths::parent_ancestors(root, &header.intent.target_path)?;
            if paths.len() != header.ancestors.len()
                || paths.iter().zip(&header.ancestors)
                    .any(|(path, ancestor)| *path != ancestor.path)
                || header.ancestors.first().map(|ancestor| &ancestor.key) != Some(&header.parent)
                || !header.ancestors.iter()
                    .any(|ancestor| ancestor.path == *root && ancestor.key == header.root)
            {
                return Err(invalid("native persisted full ancestor scope"));
            }
        }
        Ok(())
    })
}

pub(crate) fn legacy_gate(connection: &rusqlite::Connection, id: &EntryId) -> Result<()> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.native_publication_headers WHERE transaction_id=?1)",
        [id.as_str()],
        |r| r.get(0),
    )?;
    if exists {
        return Err(invalid(
            "original-creator publication pending; legacy path refused",
        ));
    }
    let json: Option<String> = connection
        .query_row(
            "SELECT intent FROM main.publications WHERE transaction_id=?1",
            [id.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    if json
        .map(|json| serde_json::from_str::<PublicationIntent>(&json))
        .transpose()?
        .is_some_and(|intent| intent.native_only)
    {
        return Err(invalid("native-only selection refuses legacy execution"));
    }
    Ok(())
}
pub(crate) fn validate_schema(connection: &rusqlite::Connection) -> Result<()> {
    type Objects = Vec<(String, String, Option<String>)>;
    fn objects(connection: &rusqlite::Connection) -> Result<Objects> {
        let mut statement = connection.prepare_cached(
            "SELECT type,name,sql FROM main.sqlite_schema WHERE
             (name LIKE 'native_publication_%' OR tbl_name LIKE 'native_publication_%')
             AND name NOT LIKE 'conflict_resolution_%'
             ORDER BY type,name",
        )?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }
    static EXPECTED: std::sync::OnceLock<Objects> = std::sync::OnceLock::new();
    if EXPECTED.get().is_none() {
        let expected = rusqlite::Connection::open_in_memory()?;
        expected.execute_batch(journal_sql!("migration-034.sql"))?;
        expected.execute_batch(journal_sql!("migration-035.sql"))?;
        expected.execute_batch(journal_sql!("migration-036.sql"))?;
        expected.execute_batch(journal_sql!("migration-037.sql"))?;
        expected.execute_batch(journal_sql!("migration-038.sql"))?;
        let definitions = objects(&expected)?;
        let _ = EXPECTED.set(definitions);
    }
    let expected = EXPECTED.get().ok_or(crate::JournalError::Invariant(
        "compiled reference catalog absent",
    ))?;
    if objects(connection)? != *expected {
        return Err(invalid("native publication schema/trigger/index differs"));
    }
    Ok(())
}
impl Journal {
    pub fn require_legacy_publication(&self, id: &EntryId) -> Result<()> {
        legacy_gate(&self.connection, id)
    }
}
