//! One synchronous verification of this VFS's five actual original resources.
use super::super::{AnchoredParent, refuse};
use super::namespace::NamespaceObservation;
use super::sqlite_resources::{SqliteCoordination, SqliteOriginalFile};
use std::{io, marker::PhantomData, rc::Rc};

/// Only `verify_resources` can construct this borrow. It cannot authorize IO or
/// escape into the callback action; distinct parent objects are never merged by
/// path, inode, or any other descriptive identity.
pub(super) struct SqliteParentObservation<'phase> {
    parents: [&'phase AnchoredParent; 5],
    _same_thread: PhantomData<Rc<()>>,
}

impl SqliteParentObservation<'_> {
    pub(super) fn require_same(&self, parent: &AnchoredParent) -> io::Result<()> {
        if self
            .parents
            .iter()
            .any(|actual| std::ptr::eq(*actual, parent))
        {
            Ok(())
        } else {
            Err(refuse("same borrowed SQLite original parent required"))
        }
    }
}

#[derive(Debug)]
struct ParentObservationFailure {
    errors: Vec<io::Error>,
}
impl std::fmt::Display for ParentObservationFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, error) in self.errors.iter().enumerate() {
            if index != 0 {
                write!(out, "; terminal parent observation: ")?;
            }
            write!(out, "{error}")?;
        }
        Ok(())
    }
}
impl std::error::Error for ParentObservationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.errors.first().map(|error| error as _)
    }
}

fn observe_parents(parents: &[&AnchoredParent; 5]) -> Vec<io::Error> {
    let mut errors = Vec::new();
    for (index, parent) in parents.iter().enumerate() {
        if parents[..index]
            .iter()
            .any(|prior| std::ptr::eq(*prior, *parent))
        {
            continue;
        }
        if let Err(error) = parent.verify() {
            errors.push(error);
        }
    }
    errors
}

/// The fixed body performs only resource observations and reasserts the held
/// flock. No SQL, callback action, wait, or caller-supplied body is admitted.
/// Every distinct actual parent chain is checked both before and after it,
/// including terminal observations after a file, slot, mount, or lock failure.
pub(super) fn verify_resources(
    namespace: &NamespaceObservation<'_>,
    files: &[SqliteOriginalFile<'_>; 4],
    coordination: &SqliteCoordination<'_>,
) -> io::Result<()> {
    // Registration may not yet have certified this set. Check every namespace
    // before touching a resource, even when its descriptive parent key matches.
    namespace.require_same(coordination.namespace())?;
    for file in files {
        namespace.require_same(file.namespace())?;
    }
    let parents = [
        coordination.parent(),
        files[0].parent(),
        files[1].parent(),
        files[2].parent(),
        files[3].parent(),
    ];
    let mut errors = observe_parents(&parents);
    if errors.is_empty() {
        let phase = SqliteParentObservation {
            parents,
            _same_thread: PhantomData,
        };
        let checked = (|| -> io::Result<()> {
            coordination.verify_in_observation(namespace, &phase)?;
            for file in files {
                file.verify_in_observation(namespace, &phase)?;
            }
            Ok(())
        })();
        if let Err(error) = checked {
            errors.push(error);
        }
    }
    errors.extend(observe_parents(&parents));
    if errors.is_empty() {
        return Ok(());
    }
    if errors.len() == 1 {
        return Err(errors.remove(0));
    }
    Err(io::Error::new(
        errors[0].kind(),
        ParentObservationFailure { errors },
    ))
}
