//! Whole original subtrees move under one admission and one Journal commit.
use super::*;

fn ancestors(values: &[OriginalUnixSubtreeAncestorBinding]) -> Vec<serde_json::Value> {
    values.iter().map(|value| serde_json::json!({"identity":value.identity,"mount":value.mount,"component":value.component})).collect()
}
pub(super) fn describe_admitted(
    admitted: &AdmittedOriginalUnixSubtree<'_>,
) -> Result<(serde_json::Value, usize)> {
    let actual = admitted.binding()?;
    let directories:Vec<_> = actual.directories.iter().map(|directory| serde_json::json!({
        "source":directory.source_path,"destination":directory.destination_path,"ancestors":ancestors(&directory.ancestors),"children":directory.children
    })).collect();
    let files:Vec<_> = actual.files.iter().map(|file| serde_json::json!({
        "source":file.path,"identity":file.identity,"parent":file.parent,"bytes":file.bytes,"mode":file.mode,"links":file.links,
        "modified":file.modified,"changed":file.changed,"fresh":file.fresh
    })).collect();
    let mut binding = serde_json::json!({"namespace":actual.namespace,"directories":directories,"files":files,
        "target_ancestors":ancestors(&actual.target_ancestors),"source":actual.source_path,"destination":actual.destination_path,
        "held_and_prepared_descriptors":actual.held_and_prepared_descriptors,"occupied_destination":actual.occupied_destination});
    // Existing directory binding bytes remain unchanged. Only a real file
    // root carries its separate actual parent chain; its member parent is null.
    if !actual.root_file_ancestors.is_empty() {
        binding["root_file_ancestors"] = serde_json::to_value(ancestors(&actual.root_file_ancestors))?;
    }
    Ok((binding, actual.held_and_prepared_descriptors))
}

/// Preserve both the operation failure and its actual admission terminal.
/// The node already restored its retained batch; this combines diagnostics only.
pub(super) fn combine_operation_terminal<T>(operation: Result<T>, terminal: Result<()>) -> Result<T> {
    match (operation, terminal) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(first), Err(later)) => Err(append_terminal(first, later)),
    }
}

pub(super) fn within(slot: &Slot, root: &Slot) -> bool {
    !slot.data && slot.parts.starts_with(&root.parts)
}
pub(super) fn rebased(slot: &Slot, root: &Slot, target: &Slot) -> Slot {
    let mut parts = target.parts.clone();
    parts.extend_from_slice(&slot.parts[root.parts.len()..]);
    Slot { data: false, parts }
}
pub(super) struct HeldSlots {
    pub(super) directories: Vec<Slot>,
    pub(super) observed: Vec<Slot>,
    pub(super) sealed: Vec<Slot>,
}

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    fn original_root_parent_descriptors(&self, slot: &Slot) -> Result<usize> {
        if let Some(file)=self.observed.get(slot) { return Ok(file.held_ancestor_descriptors()?); }
        Ok(self.created.get(slot).ok_or(ReconcileError::Invariant("actual retained file root absent"))?.held_ancestor_descriptors()?)
    }
    pub(super) fn current_collection_slots(
        &self,
        root: &Slot,
        limits: &sync_extend_core_model::limits::LocalLimits,
        policy: &sync_extend_core_model::deployment::DeploymentCollectionLimits,
    ) -> Result<HeldSlots> {
        let mut slots = HeldSlots {
            directories: self
                .directories
                .keys()
                .filter(|slot| within(slot, root))
                .cloned()
                .collect(),
            observed: self
                .observed
                .keys()
                .filter(|slot| within(slot, root))
                .cloned()
                .collect(),
            sealed: self
                .created
                .keys()
                .filter(|slot| within(slot, root))
                .cloned()
                .collect(),
        };
        slots.directories.sort_by_key(|slot| slot.parts.len());
        let expected: std::collections::BTreeSet<_> = self
            .manifest
            .entries
            .values()
            .map(|entry| Slot::new(false, &entry.path.as_str().split('/').collect::<Vec<_>>()))
            .filter(|slot| within(slot, root))
            .collect();
        let actual: std::collections::BTreeSet<_> = slots
            .directories
            .iter()
            .chain(&slots.observed)
            .chain(&slots.sealed)
            .cloned()
            .collect();
        let count = slots.directories.len() + slots.observed.len() + slots.sealed.len();
        if expected != actual
            || count != actual.len()
            || !(slots.directories.first() == Some(root)
                || slots.directories.is_empty() && count == 1 && actual.contains(root))
            || count > limits.max_scan_entries.min(policy.max_entries).min(4096)
        {
            return Err(ReconcileError::Invariant(
                "complete original target subtree membership",
            ));
        }
        Ok(slots)
    }
    pub(super) fn admit_collection_members(
        &mut self,
        slots: &HeldSlots,
        from: &Slot,
        to: &Slot,
        occupied: Option<&AdmittedOriginalUnixSubtree<'n>>,
        limits: &sync_extend_core_model::limits::LocalLimits,
        policy: &sync_extend_core_model::deployment::DeploymentCollectionLimits,
    ) -> Result<AdmittedOriginalUnixSubtree<'n>> {
        let mut directories = Vec::new();
        let mut observed = Vec::new();
        let mut sealed = Vec::new();
        directories
            .try_reserve_exact(slots.directories.len())
            .map_err(|_| ReconcileError::ResourceLimit("collection directory owners"))?;
        observed
            .try_reserve_exact(slots.observed.len())
            .map_err(|_| ReconcileError::ResourceLimit("collection observed owners"))?;
        sealed
            .try_reserve_exact(slots.sealed.len())
            .map_err(|_| ReconcileError::ResourceLimit("collection sealed owners"))?;
        // All fallible allocation and target-map checks precede owner removal.
        if to.parts.len() > 1 && !self.directories.contains_key(&to.parent()) {
            return Err(ReconcileError::Invariant("held collection target parent"));
        }
        let target_ancestors = if to.parts.len() == 1 {
            self.root(false).held_ancestor_descriptors()?
        } else {
            self.directories[&to.parent()].held_ancestor_descriptors()?
        };
        let additional = target_ancestors
            .checked_mul(slots.directories.len())
            .and_then(|count| count.checked_add(slots.observed.len()))
            .and_then(|count| count.checked_add(slots.sealed.len()))
            .and_then(|count| count.checked_add(1))
            .ok_or(ReconcileError::ResourceLimit(
                "collection prepared descriptor reservation",
            ))?;
        let file_root_ancestors = if slots.directories.is_empty() {
            self.original_root_parent_descriptors(from)?
        } else { 0 };
        let admitted_descriptors =
            slots
                .directories
                .iter()
                .try_fold(additional.checked_add(file_root_ancestors).and_then(|n|
                    n.checked_add(if slots.directories.is_empty() { target_ancestors } else { 0 }))
                    .ok_or(ReconcileError::ResourceLimit("file root descriptor reservation"))?, |total, slot| {
                    total
                        .checked_add(self.directories[slot].held_ancestor_descriptors()?)
                        .ok_or(ReconcileError::ResourceLimit(
                            "collection actual ancestor descriptor reservation",
                        ))
                })?;
        let occupied_descriptors = occupied
            .map(|batch| {
                batch
                    .binding()
                    .map(|binding| binding.held_and_prepared_descriptors)
            })
            .transpose()?
            .unwrap_or(0);
        if admitted_descriptors
            .checked_add(occupied_descriptors)
            .and_then(|count| count.checked_add(4))
            .is_none_or(|count| count > policy.max_handles)
        {
            return Err(ReconcileError::ResourceLimit(
                "complete simultaneous collection batches before descriptor duplication",
            ));
        }
        for slot in &slots.directories {
            directories.push(
                self.directories
                    .remove(slot)
                    .expect("held admitted directory"),
            );
        }
        for slot in &slots.observed {
            observed.push(
                self.observed
                    .remove(slot)
                    .expect("held admitted observed file"),
            );
        }
        for slot in &slots.sealed {
            sealed.push(
                self.created
                    .remove(slot)
                    .expect("held admitted sealed file"),
            );
        }
        let batch = OriginalUnixSubtree::retain(directories, observed, sealed);
        let members = self
            .bounds
            .maximum_creations
            .min(limits.max_storage_entries)
            .min(policy.max_entries)
            .min(4096);
        let handles = policy.max_handles.min(262144);
        let admitted = match (to.parts.len() == 1, occupied) {
            (true, None) => batch.admit_to_root(self.root(false), to.name(), members, handles),
            (false, None) => batch.admit_to_directory(
                &self.directories[&to.parent()],
                to.name(),
                members,
                handles,
            ),
            (true, Some(old)) => batch.admit_to_root_after_retaining(
                self.root(false),
                to.name(),
                old,
                members,
                handles,
            ),
            (false, Some(old)) => batch.admit_to_directory_after_retaining(
                &self.directories[&to.parent()],
                to.name(),
                old,
                members,
                handles,
            ),
        };
        admitted.map_err(|failure| {
            if failure.original.has_uncertain_terminal() {
                self.poisoned = true;
            }
            self.restore_collection_members(failure.original, slots, from, to, false);
            io(failure.error)
        })
    }
    pub(super) fn cancel_collection_members_retaining(
        &mut self,
        admitted: AdmittedOriginalUnixSubtree<'n>,
        slots: &HeldSlots,
        from: &Slot,
        to: &Slot,
    ) -> Result<()> {
        match admitted.cancel() {
            Ok(batch) => {
                self.restore_collection_members(batch, slots, from, to, false);
                Ok(())
            }
            Err(failure) => {
                self.poisoned = true;
                self.restore_collection_members(failure.original, slots, from, to, false);
                Err(ReconcileError::Io(failure.error))
            }
        }
    }
    pub(super) fn restore_collection_members(
        &mut self,
        mut batch: OriginalUnixSubtree<'n>,
        slots: &HeldSlots,
        from: &Slot,
        to: &Slot,
        moved: bool,
    ) {
        self.close_failures.extend(batch.take_close_failures());
        let (directories, observed, sealed) = batch.into_originals();
        let destination = |slot: &Slot| {
            if moved {
                rebased(slot, from, to)
            } else {
                slot.clone()
            }
        };
        for (slot, original) in slots.directories.iter().zip(directories) {
            self.directories.insert(destination(slot), original);
        }
        for (slot, original) in slots.observed.iter().zip(observed) {
            self.observed.insert(destination(slot), original);
        }
        for (slot, original) in slots.sealed.iter().zip(sealed) {
            self.created.insert(destination(slot), original);
        }
    }
}
