//! Typed original file relocation with durable Journal input before effects.
use super::*;
use sync_extend_core_model::{Change, EntryKind, Operation, OperationPayload, PortablePath, SnapshotId, FORMAT_VERSION};

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    pub(super) fn exchange_ready_observed(&mut self, work: &Slot, staging: &Slot) -> Result<()> {
        let mut first = self.observed.remove(work).ok_or(ReconcileError::Invariant("ready actual target observation absent"))?;
        let Some(mut second) = self.observed.remove(staging) else {
            self.observed.insert(work.clone(), first);
            return Err(ReconcileError::Invariant("ready actual staging observation absent"));
        };
        let result = first.exchange_with_observed(&mut second);
        // On any uncertain syscall/sync failure retain both actual originals
        // for typed close; the poisoned owner may not assert successful maps.
        if result.is_ok() {
            self.observed.insert(staging.clone(), first); self.observed.insert(work.clone(), second);
        } else {
            self.observed.insert(work.clone(), first); self.observed.insert(staging.clone(), second);
        }
        result.map_err(io)
    }
    pub(super) fn exchange_current_file(&mut self, work: &Slot, staging: &Slot) -> Result<()> {
        let mut original = self.observed.remove(work);
        let mut created = self.created.remove(work);
        let Some(mut replacement) = self.created.remove(staging) else {
            if let Some(file) = original { self.observed.insert(work.clone(), file); }
            if let Some(file) = created { self.created.insert(work.clone(), file); }
            return Err(ReconcileError::Invariant("actual replacement creator absent"));
        };
        let result = if original.is_some() == created.is_some() {
            Err(std::io::Error::other("one original replacement target required"))
        } else if let Some(file) = original.as_mut() { file.exchange_with(&mut replacement) }
            else { created.as_mut().unwrap().exchange_with(&mut replacement) };
        let (old_slot, new_slot) = if result.is_ok() { (staging, work) } else { (work, staging) };
        if let Some(file) = original { self.observed.insert(old_slot.clone(), file); }
        if let Some(file) = created { self.created.insert(old_slot.clone(), file); }
        self.created.insert(new_slot.clone(), replacement);
        result.map_err(io)
    }
    pub(super) fn relocate_held(&mut self, from: &Slot, to: &Slot) -> Result<()> {
        let mut observed = self.observed.remove(from);
        let mut created = self.created.remove(from);
        if observed.is_some() == created.is_some() {
            if let Some(file) = observed { self.observed.insert(from.clone(), file); }
            if let Some(file) = created { self.created.insert(from.clone(), file); }
            return Err(ReconcileError::Invariant("one actual original relocation file required"));
        }
        let result = if to.parts.len() == 1 {
            let target = self.root(false);
            if let Some(file) = observed.as_mut() { file.relocate_to_root(target, to.name()) }
            else { created.as_mut().unwrap().relocate_to_root(target, to.name()) }
        } else {
            match self.directories.get(&to.parent()) {
                Some(target) => if let Some(file) = observed.as_mut() { file.relocate_to_directory(target, to.name()) }
                    else { created.as_mut().unwrap().relocate_to_directory(target, to.name()) },
                None => Err(std::io::Error::other("actual relocation parent absent")),
            }
        };
        // Failed prefixes may already have moved the same original. Keep that
        // exact resource for close; a poisoned node never asserts map success.
        let slot = if result.is_ok() { to } else { from };
        if let Some(file) = observed { self.observed.insert(slot.clone(), file); }
        if let Some(file) = created { self.created.insert(slot.clone(), file); }
        result.map_err(io)
    }

    pub(super) fn relocate_empty_directory_held(&mut self, from: &Slot, to: &Slot) -> Result<()> {
        let mut directory = self.directories.remove(from).ok_or(ReconcileError::Invariant("actual original directory absent"))?;
        let result = if to.parts.len() == 1 { directory.move_empty_to_root(self.root(false), to.name()) }
            else { match self.directories.get(&to.parent()) {
                Some(target) => directory.move_empty_to_directory(target, to.name()),
                None => Err(std::io::Error::other("actual original directory destination parent absent")),
            } };
        self.directories.insert(if result.is_ok() { to.clone() } else { from.clone() }, directory);
        result.map_err(io)
    }

}
