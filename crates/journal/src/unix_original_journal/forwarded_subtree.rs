//! A complete original signed subtree move/delete is one logical transaction.
//! Invalid intermediate directory parents are never published as snapshots.
use super::*;
use sync_extend_core_model::PortablePath;

pub struct OriginalUnixForwardedSubtreePlan {
    pub(super) manifest: Manifest,
    source: PortablePath,
    destination: Option<PortablePath>,
    members: usize,
}
impl OriginalUnixForwardedSubtreePlan {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn source(&self) -> &PortablePath {
        &self.source
    }
    pub fn destination(&self) -> Option<&PortablePath> {
        self.destination.as_ref()
    }
    pub fn members(&self) -> usize {
        self.members
    }
}
pub(super) fn plan(
    envelope: &ForwardedPageEnvelope,
    baseline: &Manifest,
) -> Result<OriginalUnixForwardedSubtreePlan> {
    envelope
        .validate()
        .map_err(|_| JournalError::Invariant("Unix original subtree signatures"))?;
    baseline.validate()?;
    let page = &envelope.signed_page.page;
    if page.operations.is_empty()
        || page.operations.len() > sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH
        || page.space_id != baseline.space_id
        || baseline.version_vector.get(&page.origin_device) != page.after_sequence
    {
        return Err(JournalError::Invariant(
            "Unix bounded original subtree frontier",
        ));
    }
    let mut selected = std::collections::BTreeMap::new();
    let deleting = matches!(
        page.operations[0].operation.payload.change,
        Change::Delete { .. }
    );
    let mut frontier = baseline.version_vector.clone();
    for (index, signed) in page.operations.iter().enumerate() {
        let operation = &signed.operation;
        let id = match &operation.payload.change {
            Change::Delete { entry_id } if deleting => entry_id,
            Change::Rename { entry_id, .. } if !deleting => entry_id,
            _ => {
                return Err(JournalError::Invariant(
                    "Unix original subtree homogeneous move/delete required",
                ))
            }
        };
        let entry = baseline.entries.get(id).ok_or(JournalError::Invariant(
            "Unix original subtree member absent",
        ))?;
        if selected.insert(id.clone(), entry).is_some()
            || operation.payload.causal != frontier
            || page
                .after_sequence
                .checked_add(index as u64)
                .and_then(|n| n.checked_add(1))
                != Some(operation.payload.origin_seq)
        {
            return Err(JournalError::Invariant(
                "Unix original subtree exact distinct causal sequence",
            ));
        }
        frontier.observe(page.origin_device.clone(), operation.payload.origin_seq);
    }
    let source = selected
        .values()
        .min_by_key(|entry| entry.path.as_str().split('/').count())
        .ok_or(JournalError::Invariant(
            "Unix original subtree source absent",
        ))?;
    if source.kind != EntryKind::Directory {
        return Err(JournalError::Invariant(
            "Unix original subtree directory root required",
        ));
    }
    let prefix = format!("{}/", source.path.as_str());
    let actual = baseline
        .entries
        .values()
        .filter(|entry| entry.path == source.path || entry.path.as_str().starts_with(&prefix))
        .map(|entry| entry.entry_id.clone())
        .collect::<std::collections::BTreeSet<_>>();
    if actual != selected.keys().cloned().collect() {
        return Err(JournalError::Invariant(
            "Unix original page must cover every exact subtree member",
        ));
    }
    let destination = if deleting {
        None
    } else {
        let path = page
            .operations
            .iter()
            .find_map(|signed| match &signed.operation.payload.change {
                Change::Rename { entry_id, path } if entry_id == &source.entry_id => {
                    Some(path.clone())
                }
                _ => None,
            })
            .ok_or(JournalError::Invariant(
                "Unix original subtree root rename absent",
            ))?;
        let a = source.path.collision_key();
        let b = path.collision_key();
        if a == b
            || a.starts_with(&format!("{b}/"))
            || b.starts_with(&format!("{a}/"))
            || baseline
                .entries
                .values()
                .any(|entry| entry.path.collision_key() == b)
        {
            return Err(JournalError::Invariant(
                "Unix original subtree absent disjoint destination required",
            ));
        }
        Some(path)
    };
    let mut manifest = baseline.clone();
    for signed in &page.operations {
        match &signed.operation.payload.change {
            Change::Delete { entry_id } => {
                manifest.entries.remove(entry_id);
                manifest
                    .tombstones
                    .insert(entry_id.clone(), signed.operation.op_id.clone());
            }
            Change::Rename { entry_id, path } => {
                let old = &baseline.entries[entry_id];
                let tail = old.path.as_str().strip_prefix(source.path.as_str()).ok_or(
                    JournalError::Invariant("Unix original subtree relative member"),
                )?;
                let expected = PortablePath::new(format!(
                    "{}{tail}",
                    destination.as_ref().expect("move destination")
                ))?;
                if path != &expected {
                    return Err(JournalError::Invariant(
                        "Unix original subtree exact signed descendant rebase",
                    ));
                }
                manifest
                    .entries
                    .get_mut(entry_id)
                    .expect("same member")
                    .path = path.clone();
            }
            _ => unreachable!("validated original change"),
        }
    }
    manifest.version_vector = frontier;
    manifest.validate()?;
    Ok(OriginalUnixForwardedSubtreePlan {
        manifest,
        source: source.path.clone(),
        destination,
        members: selected.len(),
    })
}
impl OriginalUnixRestoredJournal<'_> {
    /// Portable final-state description only; no native or SQL grant.
    pub fn forwarded_subtree_plan(
        envelope: &ForwardedPageEnvelope,
        baseline: &Manifest,
    ) -> Result<OriginalUnixForwardedSubtreePlan> {
        plan(envelope, baseline)
    }
}
