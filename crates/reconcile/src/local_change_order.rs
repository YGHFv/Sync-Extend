//! Order newly produced, unsigned scan changes by their real path dependencies.
//!
//! This does not reorder received/signed operations or make a directory move
//! independently applicable: existing whole-group move semantics still apply.
use super::{Change, EntryId, EntryKind, Manifest, PortablePath, ReconcileError, Result};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn order(previous: &Manifest, changes: Vec<Change>) -> Result<Vec<Change>> {
    let count = changes.len();
    // At most one rename and one Put, or one Delete, per entry. These indexes
    // come from the unsigned delta, never from an already assigned sequence.
    let mut renamed = BTreeMap::<&EntryId, usize>::new();
    let mut vacated = BTreeMap::<&EntryId, usize>::new();
    let mut deleted = BTreeMap::<&EntryId, usize>::new();
    let mut directories = BTreeMap::<&PortablePath, usize>::new();
    for (index, change) in changes.iter().enumerate() {
        match change {
            Change::Put { entry } => {
                if entry.kind == EntryKind::Directory {
                    directories.insert(&entry.path, index);
                }
            }
            Change::Rename { entry_id, path } => {
                let source = previous.entries.get(entry_id).ok_or(ReconcileError::Invariant(
                    "local change ordering rename source absent",
                ))?;
                if renamed.insert(entry_id, index).is_some()
                    || vacated.insert(entry_id, index).is_some()
                {
                    return Err(ReconcileError::Invariant("local change ordering duplicate departure"));
                }
                if source.kind == EntryKind::Directory {
                    directories.insert(path, index);
                }
            }
            Change::Delete { entry_id } => {
                if !previous.entries.contains_key(entry_id)
                    || deleted.insert(entry_id, index).is_some()
                    || vacated.insert(entry_id, index).is_some()
                {
                    return Err(ReconcileError::Invariant("local change ordering invalid deletion"));
                }
            }
        }
    }
    let old_paths: BTreeMap<_, _> = previous.entries.values()
        .map(|entry| (entry.path.collision_key(), &entry.entry_id)).collect();
    let old_directories: BTreeMap<_, _> = previous.entries.values()
        .filter(|entry| entry.kind == EntryKind::Directory)
        .map(|entry| (&entry.path, &entry.entry_id)).collect();
    let mut successors = vec![Vec::<usize>::new(); count];
    let mut indegree = vec![0usize; count];
    let mut edge = |before: usize, after: usize| {
        if before != after {
            successors[before].push(after);
            indegree[after] += 1;
        }
    };
    for (index, change) in changes.iter().enumerate() {
        let destination = match change {
            Change::Put { entry } => {
                if let Some(before) = renamed.get(&entry.entry_id) {
                    edge(*before, index); // Keep an entry's Rename before its updated Put.
                }
                Some((&entry.path, &entry.entry_id))
            }
            Change::Rename { entry_id, path } => Some((path, entry_id)),
            Change::Delete { .. } => None,
        };
        if let Some((path, id)) = destination {
            if let Some(before) = path.parent().and_then(|parent| directories.get(&parent).copied()) {
                edge(before, index); // New/moved parent must exist at its destination first.
            }
            if let Some(old_id) = old_paths.get(&path.collision_key())
                .filter(|old| old.as_str() != id.as_str())
            {
                let before = vacated.get(old_id).ok_or(ReconcileError::Invariant(
                    "local change ordering destination remains occupied",
                ))?;
                edge(*before, index);
            }
        }
    }
    // A direct child must leave before a deleted parent. Transitive edges
    // provide the full descendant order without an all-pairs ancestry scan.
    // Moving a directory retains its existing indivisible group semantics;
    // imposing a child-before-parent departure edge on Rename would be wrong.
    for entry in previous.entries.values() {
        if let Some(after) = entry.path.parent()
            .and_then(|parent| old_directories.get(&parent).copied())
            .and_then(|parent_id| deleted.get(parent_id).copied())
        {
            let before = vacated.get(&entry.entry_id).ok_or(ReconcileError::Invariant(
                "local change ordering deleted parent retains child",
            ))?;
            edge(*before, after);
        }
    }
    drop(edge);

    // Each change contributes only a fixed number of edges. BTree indexes and
    // ready queue make this O((entries + changes) log(entries + changes)) time
    // and O(entries + changes) space, with no all-pairs scan at the 1M limit.
    let mut keys = Vec::with_capacity(count);
    for (index, change) in changes.iter().enumerate() {
        let (path, id, kind) = match change {
            Change::Put { entry } => (&entry.path, &entry.entry_id, 2u8),
            Change::Rename { entry_id, path } => (path, entry_id, 1u8),
            Change::Delete { entry_id } => (&previous.entries[entry_id].path, entry_id, 0u8),
        };
        keys.push((path.as_str().split('/').count(), path.as_str(), id, kind, index));
    }
    let mut ready = BTreeSet::new();
    for (index, degree) in indegree.iter().enumerate() {
        if *degree == 0 { ready.insert(keys[index]); }
    }
    let mut indices = Vec::with_capacity(count);
    while let Some(key) = ready.pop_first() {
        let index = key.4;
        indices.push(index);
        for after in &successors[index] {
            indegree[*after] -= 1;
            if indegree[*after] == 0 { ready.insert(keys[*after]); }
        }
    }
    if indices.len() != count {
        // No Operation/sequence/signature has been constructed by either
        // caller yet. Do not publish a partial prefix or invent a temp path.
        return Err(ReconcileError::Invariant("local unsigned changes have cyclic path dependencies"));
    }
    drop(ready);
    drop(keys);
    drop(renamed);
    drop(vacated);
    drop(deleted);
    drop(directories);
    let mut remaining: Vec<_> = changes.into_iter().map(Some).collect();
    Ok(indices.into_iter().map(|index| remaining[index].take().expect("unique ordered change")).collect())
}
