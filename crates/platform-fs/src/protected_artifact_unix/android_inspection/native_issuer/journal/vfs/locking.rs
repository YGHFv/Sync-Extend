//! Aggregate SQLite's per-xOpen locks before touching process-wide fcntl locks.
//! One original description per inode is retained: no close/dup/path-open can
//! accidentally discard another connection's POSIX locks inside this adapter.
use super::{ffi, refuse, OpenRecord, State};
use std::{collections::BTreeMap, ffi::c_int, io, os::fd::AsRawFd};

const PENDING: i64 = 0x4000_0000;
const SHARED: i64 = PENDING + 2;
const SHARED_BYTES: i64 = 510;
const SHM_BASE: i64 = 120; // SQLite UNIX_SHM_BASE = (22 + SQLITE_SHM_NLOCK) * 4
const NONE: i16 = libc::F_UNLCK as i16;
const READ: i16 = libc::F_RDLCK as i16;
const WRITE: i16 = libc::F_WRLCK as i16;

fn set(fd: c_int, offset: i64, length: i64, kind: i16) -> io::Result<()> {
    // SAFETY: flock is plain C data; all fields used by F_SETLK set below.
    let mut lock = unsafe { std::mem::zeroed::<libc::flock>() };
    lock.l_type = kind;
    lock.l_whence = libc::SEEK_SET as i16;
    lock.l_start = offset as libc::off_t;
    lock.l_len = length as libc::off_t;
    // SAFETY: live original fd, one initialized flock; nonblocking only.
    if unsafe { libc::fcntl(fd, libc::F_SETLK, &lock) } == -1 { Err(io::Error::last_os_error()) }
    else { Ok(()) }
}

fn busy(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EACCES))
}

fn aggregate(records: &BTreeMap<u64, OpenRecord>) -> [i16; 3] {
    let level = records.values().filter(|record| record.class == 0).map(|record| record.level)
        .max().unwrap_or(ffi::SQLITE_LOCK_NONE);
    [if level >= ffi::SQLITE_LOCK_PENDING { WRITE } else { NONE },
        if level >= ffi::SQLITE_LOCK_RESERVED { WRITE } else { NONE },
        if level >= ffi::SQLITE_LOCK_EXCLUSIVE { WRITE }
        else if level >= ffi::SQLITE_LOCK_SHARED { READ } else { NONE }]
}

fn restore_main(fd: c_int, old: [i16; 3]) -> io::Result<()> {
    // Hold any pending exclusion through restoration of the actual shared and
    // reserved ranges. A restoration error is fail-stop, never normal BUSY.
    set(fd, PENDING + 1, 1, old[1])?;
    set(fd, SHARED, SHARED_BYTES, old[2])?;
    set(fd, PENDING, 1, old[0])
}

fn apply_main(fd: c_int, old: [i16; 3], new: [i16; 3]) -> io::Result<c_int> {
    let result: io::Result<()> = (|| {
        if new[0] == WRITE && old[0] != WRITE { set(fd, PENDING, 1, WRITE)?; }
        // An ordinary shared acquisition must first test a foreign pending
        // writer. Keep that temporary read lock until its shared range is held.
        let temporary = new[2] == READ && old[2] == NONE && old[0] == NONE && new[0] == NONE;
        if temporary { set(fd, PENDING, 1, READ)?; }
        if new[1] != old[1] { set(fd, PENDING + 1, 1, new[1])?; }
        if new[2] != old[2] { set(fd, SHARED, SHARED_BYTES, new[2])?; }
        if temporary || new[0] != old[0] { set(fd, PENDING, 1, new[0])?; }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(ffi::SQLITE_OK),
        Err(error) => {
            // All prior effects must be restored before reporting ordinary
            // lock contention. Otherwise exact lock ownership is unknown.
            if let Err(later) = restore_main(fd, old) {
                return Err(io::Error::new(error.kind(), crate::protected_artifact_unix::UnixIoErrorChain {
                    first: error, later: vec![later], actual_closed_descriptors: 0,
                    uncertain_close_attempts: 0, retained_parent_scopes: 1,
                }));
            }
            if busy(&error) { Ok(ffi::SQLITE_BUSY) } else { Err(error) }
        }
    }
}

fn shm_aggregate(records: &BTreeMap<u64, OpenRecord>, slot: usize) -> i16 {
    match records.values().map(|record| record.shm[slot]).max().unwrap_or(0) {
        2 => WRITE, 1 => READ, _ => NONE,
    }
}

impl State {
    pub(super) fn claim_shm_lifetime(&self) -> io::Result<()> {
        self.work()?;
        self.with_file(2, |file| {
            // Require no existing standard-VFS SHM client before starting from
            // an empty original SHM. Hold its real DMS read lock for the whole
            // original file lifetime; never reopen/close another SHM FD.
            set(file.as_raw_fd(), SHM_BASE + 8, 1, WRITE)?;
            set(file.as_raw_fd(), SHM_BASE + 8, 1, READ)
        })
    }
    pub(super) fn main_lock(&self, id: u64, requested: c_int, unlock: bool) -> io::Result<c_int> {
        let mut records = self.files.borrow_mut();
        let original = records.get(&id).ok_or_else(|| refuse("Android SQLite original xOpen absent"))?;
        if original.class != 0 || !(ffi::SQLITE_LOCK_NONE..=ffi::SQLITE_LOCK_EXCLUSIVE).contains(&requested) ||
            unlock && !matches!(requested, ffi::SQLITE_LOCK_NONE | ffi::SQLITE_LOCK_SHARED) ||
            unlock && requested > original.level {
            return Err(refuse("Android SQLite invalid original main lock transition"));
        }
        // SQLite may request an already-held weaker level. xLock never
        // implicitly downgrades; only xUnlock changes that original claim.
        if !unlock && requested <= original.level { return Ok(ffi::SQLITE_OK); }
        if !unlock {
            for (other_id, other) in records.iter().filter(|(_, record)| record.class == 0) {
                if *other_id == id { continue; }
                let conflict = match requested {
                    ffi::SQLITE_LOCK_SHARED => other.level >= ffi::SQLITE_LOCK_PENDING,
                    ffi::SQLITE_LOCK_RESERVED | ffi::SQLITE_LOCK_PENDING => other.level >= ffi::SQLITE_LOCK_RESERVED,
                    ffi::SQLITE_LOCK_EXCLUSIVE => other.level != ffi::SQLITE_LOCK_NONE,
                    _ => false,
                };
                if conflict { return Ok(ffi::SQLITE_BUSY); }
            }
        }
        let old = aggregate(&records);
        let mut proposed = records.clone();
        proposed.get_mut(&id).expect("original record").level = requested;
        let new = aggregate(&proposed);
        let result = self.with_file(0, |file| apply_main(file.as_raw_fd(), old, new))?;
        if result == ffi::SQLITE_OK { *records = proposed; }
        Ok(result)
    }

    pub(super) fn reserved(&self) -> io::Result<c_int> {
        if self.files.borrow().values().any(|record| record.class == 0 && record.level >= ffi::SQLITE_LOCK_RESERVED) {
            return Ok(1);
        }
        self.with_file(0, |file| {
            // SAFETY: initialized plain C flock used only by F_GETLK.
            let mut lock = unsafe { std::mem::zeroed::<libc::flock>() };
            lock.l_type = WRITE; lock.l_whence = libc::SEEK_SET as i16;
            lock.l_start = (PENDING + 1) as libc::off_t; lock.l_len = 1;
            // SAFETY: original fd, writable query structure; no lock effect.
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) } == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(i32::from(lock.l_type != NONE))
        })
    }

    pub(super) fn shm_lock(&self, id: u64, offset: c_int, count: c_int, flags: c_int) -> io::Result<c_int> {
        if offset < 0 || count <= 0 || offset.checked_add(count).is_none_or(|end| end > 8) ||
            ![ffi::SQLITE_SHM_LOCK | ffi::SQLITE_SHM_SHARED, ffi::SQLITE_SHM_LOCK | ffi::SQLITE_SHM_EXCLUSIVE,
                ffi::SQLITE_SHM_UNLOCK | ffi::SQLITE_SHM_SHARED, ffi::SQLITE_SHM_UNLOCK | ffi::SQLITE_SHM_EXCLUSIVE].contains(&flags) {
            return Err(refuse("Android SQLite original SHM lock range/flags"));
        }
        let mut records = self.files.borrow_mut();
        if records.get(&id).is_none_or(|record| record.class != 0) {
            return Err(refuse("Android SQLite SHM needs original main xOpen"));
        }
        let locking = flags & ffi::SQLITE_SHM_LOCK != 0;
        let exclusive = flags & ffi::SQLITE_SHM_EXCLUSIVE != 0;
        let range = offset as usize..(offset + count) as usize;
        if locking {
            for slot in range.clone() {
                if records.iter().any(|(other_id, record)| *other_id != id &&
                    (record.shm[slot] == 2 || exclusive && record.shm[slot] != 0)) {
                    return Ok(ffi::SQLITE_BUSY);
                }
            }
        }
        let mut proposed = records.clone();
        for slot in range.clone() {
            proposed.get_mut(&id).expect("original record").shm[slot] = if !locking { 0 } else if exclusive { 2 } else { 1 };
        }
        let result = self.with_file(2, |file| {
            let mut applied = Vec::new();
            for slot in range {
                let old = shm_aggregate(&records, slot);
                let new = shm_aggregate(&proposed, slot);
                if old == new { continue; }
                if let Err(error) = set(file.as_raw_fd(), SHM_BASE + slot as i64, 1, new) {
                    let mut later = Vec::new();
                    for (slot, old) in applied.into_iter().rev() {
                        if let Err(error) = set(file.as_raw_fd(), SHM_BASE + slot as i64, 1, old) { later.push(error); }
                    }
                    if !later.is_empty() {
                        return Err(io::Error::new(error.kind(), crate::protected_artifact_unix::UnixIoErrorChain {
                            first: error, later, actual_closed_descriptors: 0, uncertain_close_attempts: 0,
                            retained_parent_scopes: 1,
                        }));
                    }
                    return if busy(&error) { Ok(ffi::SQLITE_BUSY) } else { Err(error) };
                }
                applied.push((slot, old));
            }
            Ok(ffi::SQLITE_OK)
        })?;
        if result == ffi::SQLITE_OK { *records = proposed; }
        Ok(result)
    }

    pub(super) fn end_shm(&self, id: u64) -> io::Result<()> {
        // Release only this actual main context's claims. Aggregate locks held
        // by the other original connection remain set on the same SHM FD.
        let result = self.shm_lock(id, 0, 8, ffi::SQLITE_SHM_UNLOCK | ffi::SQLITE_SHM_EXCLUSIVE)?;
        if result != ffi::SQLITE_OK { return Err(refuse("Android SQLite SHM unlock did not complete")); }
        Ok(())
    }
}
