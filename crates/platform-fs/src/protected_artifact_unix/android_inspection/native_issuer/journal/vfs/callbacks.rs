use super::{ffi, refuse, OpenRecord, State, LIMITS, PATHS};
use std::{ffi::{c_char, c_int, c_void, CStr}, io, os::unix::fs::FileExt,
    panic::{catch_unwind, AssertUnwindSafe}, ptr, rc::Rc,
    sync::atomic::{fence, Ordering}, time::{Duration, SystemTime, UNIX_EPOCH}};

#[repr(C)]
struct NativeFile { base: ffi::sqlite3_file, context: *mut OpenFile }
struct OpenFile { state: Rc<State>, id: u64, class: usize }

unsafe fn owner(vfs: *mut ffi::sqlite3_vfs) -> Rc<State> {
    // SAFETY: actual registered table retains one raw Rc until unregister;
    // safe access to its original NO_MUTEX connections is same-thread only.
    let pointer = unsafe { (*vfs).pAppData.cast::<State>() };
    // SAFETY: increment transfers a temporary strong reference to this callback.
    unsafe { Rc::increment_strong_count(pointer); Rc::from_raw(pointer) }
}
unsafe fn opened<'a>(file: *mut ffi::sqlite3_file) -> io::Result<&'a OpenFile> {
    if file.is_null() { return Err(refuse("Android SQLite null original file")); }
    // SAFETY: SQLite allocated our advertised repr(C) NativeFile size.
    let pointer = unsafe { (*file.cast::<NativeFile>()).context };
    if pointer.is_null() { return Err(refuse("Android SQLite original context absent")); }
    // SAFETY: xOpen owns this Box; no reference is retained across a callback.
    Ok(unsafe { &*pointer })
}

fn guarded(state: &State, failure: c_int, cleanup: bool, action: impl FnOnce() -> io::Result<c_int>) -> c_int {
    if !cleanup && state.failed() { return failure; }
    match catch_unwind(AssertUnwindSafe(|| {
        let before = state.verify();
        let run = before.is_ok() || cleanup;
        let mut failed = false;
        if let Err(error) = before { let _ = state.note(error); failed = true; }
        let result = if run { action() } else { Ok(failure) };
        let result = match result { Ok(result) => result, Err(error) => {
            let _ = state.note(error); failed = true; failure
        } };
        let after = state.verify();
        if let Err(error) = after { let _ = state.note(error); failed = true; }
        if failed { failure } else { result }
    })) {
        Ok(result) => result,
        Err(_) => { let _ = state.note(refuse("Android original SQLite callback panicked")); failure }
    }
}
unsafe fn file_io(file: *mut ffi::sqlite3_file, failure: c_int, cleanup: bool,
    action: impl FnOnce(&OpenFile) -> io::Result<c_int>) -> c_int {
    // SAFETY: callback receives SQLite's actual initialized file.
    let opened = match unsafe { opened(file) } { Ok(opened) => opened, Err(_) => return failure };
    guarded(&opened.state, failure, cleanup, || action(opened))
}
fn class(name: &CStr) -> io::Result<usize> {
    PATHS.iter().position(|path| path.as_bytes() == name.to_bytes())
        .ok_or_else(|| refuse("Android SQLite name is outside the original four-file graph"))
}
fn range(class: usize, offset: i64, amount: c_int) -> io::Result<(u64, usize)> {
    let offset = u64::try_from(offset).map_err(|_| refuse("negative Android SQLite offset"))?;
    let amount = usize::try_from(amount).map_err(|_| refuse("negative Android SQLite IO length"))?;
    if amount > 1024 * 1024 || offset.checked_add(amount as u64).is_none_or(|end| end > LIMITS[class]) {
        return Err(refuse("Android SQLite original IO range bound"));
    }
    Ok((offset, amount))
}

unsafe extern "C" fn open(vfs: *mut ffi::sqlite3_vfs, name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file, flags: c_int, out: *mut c_int) -> c_int {
    if file.is_null() || vfs.is_null() || name.is_null() { return ffi::SQLITE_CANTOPEN; }
    // SAFETY: SQLite allocated the exact advertised NativeFile output.
    unsafe { (*file).pMethods = ptr::null(); (*file.cast::<NativeFile>()).context = ptr::null_mut(); }
    // SAFETY: callback receives the stable original VFS registration.
    let state = unsafe { owner(vfs) };
    guarded(&state, ffi::SQLITE_CANTOPEN, false, || {
        // SAFETY: actual SQLite prepared filename is terminated and URI-aware.
        let name = unsafe { CStr::from_ptr(name) };
        let class = class(name)?;
        let kind = flags & (ffi::SQLITE_OPEN_MAIN_DB | ffi::SQLITE_OPEN_WAL | ffi::SQLITE_OPEN_MAIN_JOURNAL);
        if !matches!((class, kind), (0, ffi::SQLITE_OPEN_MAIN_DB) | (1, ffi::SQLITE_OPEN_WAL) |
            (3, ffi::SQLITE_OPEN_MAIN_JOURNAL)) || flags & ffi::SQLITE_OPEN_READWRITE == 0 ||
            flags & (ffi::SQLITE_OPEN_READONLY | ffi::SQLITE_OPEN_DELETEONCLOSE | ffi::SQLITE_OPEN_URI) != 0 {
            return Err(refuse("Android SQLite original file class/open policy"));
        }
        // SAFETY: SQLite prepared filename includes its bounded URI representation.
        if !unsafe { ffi::sqlite3_uri_key(name.as_ptr(), 0) }.is_null() {
            return Err(refuse("Android original SQLite URI options rejected"));
        }
        let id = state.next_file.get();
        state.next_file.set(id.checked_add(1).ok_or_else(|| refuse("Android SQLite xOpen identity exhausted"))?);
        if state.files.borrow().len() >= 8 { return Err(refuse("Android SQLite original xOpen count bound")); }
        state.files.borrow_mut().insert(id, OpenRecord { class, level: ffi::SQLITE_LOCK_NONE, shm: [0; 8] });
        let context = Box::new(OpenFile { state: state.clone(), id, class });
        // SAFETY: transfer one actual context to SQLite; pMethods is set before
        // returning even if mandatory post-verification subsequently refuses.
        unsafe {
            (*file.cast::<NativeFile>()).context = Box::into_raw(context);
            (*file).pMethods = &METHODS;
            if !out.is_null() { *out = ffi::SQLITE_OPEN_READWRITE; }
        }
        Ok(ffi::SQLITE_OK)
    })
}

unsafe extern "C" fn close(file: *mut ffi::sqlite3_file) -> c_int {
    if file.is_null() { return ffi::SQLITE_IOERR_CLOSE; }
    // SAFETY: actual NativeFile. Consume memory once even if its original OS
    // lock cleanup fails; orphan lock records then retain the whole FD graph.
    let native = unsafe { &mut *file.cast::<NativeFile>() };
    if native.context.is_null() { native.base.pMethods = ptr::null(); return ffi::SQLITE_OK; }
    // SAFETY: xOpen transferred exactly this single Box.
    let opened = unsafe { Box::from_raw(native.context) };
    native.context = ptr::null_mut(); native.base.pMethods = ptr::null();
    guarded(&opened.state, ffi::SQLITE_IOERR_CLOSE, true, || {
        if opened.class == 0 {
            opened.state.end_shm(opened.id)?;
            if opened.state.main_lock(opened.id, ffi::SQLITE_LOCK_NONE, true)? != ffi::SQLITE_OK {
                return Err(refuse("Android SQLite original main unlock refused"));
            }
        }
        opened.state.files.borrow_mut().remove(&opened.id)
            .ok_or_else(|| refuse("Android SQLite original xClose identity absent"))?;
        Ok(ffi::SQLITE_OK)
    })
}

unsafe extern "C" fn read(file: *mut ffi::sqlite3_file, output: *mut c_void, amount: c_int, offset: i64) -> c_int {
    if output.is_null() { return ffi::SQLITE_IOERR_READ; }
    // SAFETY: initialized SQLite file plus counted writable output.
    unsafe { file_io(file, ffi::SQLITE_IOERR_READ, false, |opened| {
        let (offset, amount) = range(opened.class, offset, amount)?;
        let output = std::slice::from_raw_parts_mut(output.cast::<u8>(), amount);
        output.fill(0);
        opened.state.with_file(opened.class, |file| {
            let (mut count, mut interrupted) = (0, 0);
            while count < amount {
                match file.read_at(&mut output[count..], offset + count as u64) {
                    Ok(0) => break,
                    Ok(n) => count += n,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted && interrupted < 16 => interrupted += 1,
                    Err(error) => return Err(error),
                }
            }
            Ok(if count == amount { ffi::SQLITE_OK } else { ffi::SQLITE_IOERR_SHORT_READ })
        })
    }) }
}
unsafe extern "C" fn write(file: *mut ffi::sqlite3_file, input: *const c_void, amount: c_int, offset: i64) -> c_int {
    if input.is_null() { return ffi::SQLITE_IOERR_WRITE; }
    // SAFETY: initialized original file and counted readable input.
    unsafe { file_io(file, ffi::SQLITE_IOERR_WRITE, false, |opened| {
        let (offset, amount) = range(opened.class, offset, amount)?;
        let input = std::slice::from_raw_parts(input.cast::<u8>(), amount);
        opened.state.with_file(opened.class, |file| {
            let (mut count, mut interrupted) = (0, 0);
            while count < amount {
                match file.write_at(&input[count..], offset + count as u64) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                    Ok(n) => count += n,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted && interrupted < 16 => interrupted += 1,
                    Err(error) => return Err(error),
                }
            }
            Ok(ffi::SQLITE_OK)
        })
    }) }
}
unsafe extern "C" fn truncate(file: *mut ffi::sqlite3_file, length: i64) -> c_int {
    // SAFETY: actual initialized original file.
    unsafe { file_io(file, ffi::SQLITE_IOERR_TRUNCATE, false, |opened| {
        let length = u64::try_from(length).map_err(|_| refuse("negative Android original truncate"))?;
        opened.state.resize(opened.class, length)?;
        Ok(ffi::SQLITE_OK)
    }) }
}
unsafe extern "C" fn sync(file: *mut ffi::sqlite3_file, _: c_int) -> c_int {
    // SAFETY: actual initialized original file; stronger full fsync is selected.
    unsafe { file_io(file, ffi::SQLITE_IOERR_FSYNC, false, |opened| {
        opened.state.with_file(opened.class, |file| file.sync_all())?;
        Ok(ffi::SQLITE_OK)
    }) }
}
unsafe extern "C" fn size(file: *mut ffi::sqlite3_file, output: *mut i64) -> c_int {
    if output.is_null() { return ffi::SQLITE_IOERR_FSTAT; }
    // SAFETY: original context and one writable SQLite integer output.
    unsafe { file_io(file, ffi::SQLITE_IOERR_FSTAT, false, |opened| {
        *output = opened.state.with_file(opened.class, |file| i64::try_from(file.metadata()?.len())
            .map_err(|_| refuse("Android SQLite original length overflow")))?;
        Ok(ffi::SQLITE_OK)
    }) }
}
unsafe extern "C" fn lock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: original main xOpen with same-thread callback serialization.
    unsafe { file_io(file, ffi::SQLITE_IOERR_LOCK, false, |opened| opened.state.main_lock(opened.id, level, false)) }
}
unsafe extern "C" fn unlock(file: *mut ffi::sqlite3_file, level: c_int) -> c_int {
    // SAFETY: original cleanup is permitted after poison; no new lock claim.
    unsafe { file_io(file, ffi::SQLITE_IOERR_UNLOCK, true, |opened| opened.state.main_lock(opened.id, level, true)) }
}
unsafe extern "C" fn reserved(file: *mut ffi::sqlite3_file, output: *mut c_int) -> c_int {
    if output.is_null() { return ffi::SQLITE_IOERR_CHECKRESERVEDLOCK; }
    // SAFETY: actual context and writable integer output.
    unsafe { file_io(file, ffi::SQLITE_IOERR_CHECKRESERVEDLOCK, false, |opened| {
        *output = opened.state.reserved()?; Ok(ffi::SQLITE_OK)
    }) }
}
unsafe extern "C" fn control(file: *mut ffi::sqlite3_file, operation: c_int, output: *mut c_void) -> c_int {
    // SAFETY: only documented file-control output types are dereferenced below.
    unsafe { file_io(file, ffi::SQLITE_IOERR, false, |opened| {
        if output.is_null() { return Ok(ffi::SQLITE_NOTFOUND); }
        match operation {
            ffi::SQLITE_FCNTL_LOCKSTATE => *output.cast::<c_int>() = opened.state.files.borrow()
                .get(&opened.id).ok_or_else(|| refuse("Android original lock context absent"))?.level,
            ffi::SQLITE_FCNTL_HAS_MOVED | ffi::SQLITE_FCNTL_PERSIST_WAL |
                ffi::SQLITE_FCNTL_POWERSAFE_OVERWRITE => *output.cast::<c_int>() = 0,
            ffi::SQLITE_FCNTL_MMAP_SIZE => *output.cast::<i64>() = 0,
            ffi::SQLITE_FCNTL_SIZE_HINT => {
                let hint = *output.cast::<i64>();
                if hint < 0 || hint as u64 > LIMITS[opened.class] { return Ok(ffi::SQLITE_FULL); }
            }
            _ => return Ok(ffi::SQLITE_NOTFOUND),
        }
        Ok(ffi::SQLITE_OK)
    }) }
}
unsafe extern "C" fn sector(_: *mut ffi::sqlite3_file) -> c_int { 4096 }
unsafe extern "C" fn characteristics(_: *mut ffi::sqlite3_file) -> c_int { 0 }
unsafe extern "C" fn shm_map(file: *mut ffi::sqlite3_file, region: c_int, bytes: c_int, extend: c_int,
    output: *mut *mut c_void) -> c_int {
    if output.is_null() { return ffi::SQLITE_IOERR_SHMMAP; }
    // SAFETY: initialized original file and one writable mapping-pointer output.
    unsafe { *output = ptr::null_mut(); file_io(file, ffi::SQLITE_IOERR_SHMMAP, false, |opened| {
        *output = opened.state.map(opened.id, region, bytes, extend)?; Ok(ffi::SQLITE_OK)
    }) }
}
unsafe extern "C" fn shm_lock(file: *mut ffi::sqlite3_file, offset: c_int, count: c_int, flags: c_int) -> c_int {
    // SAFETY: original main context; aggregate locks retain the other connection.
    unsafe { file_io(file, ffi::SQLITE_IOERR_SHMLOCK, flags & ffi::SQLITE_SHM_UNLOCK != 0,
        |opened| opened.state.shm_lock(opened.id, offset, count, flags)) }
}
unsafe extern "C" fn shm_barrier(file: *mut ffi::sqlite3_file) {
    fence(Ordering::SeqCst);
    // SAFETY: original SQLite context; fence above also executes after poison.
    let _ = unsafe { file_io(file, 0, true, |_| Ok(0)) };
}
unsafe extern "C" fn shm_unmap(file: *mut ffi::sqlite3_file, _: c_int) -> c_int {
    // SAFETY: end only this original connection's claims. Actual mappings stay
    // alive until both DB handles/xOpen contexts close; never pathname unlink.
    unsafe { file_io(file, ffi::SQLITE_IOERR_SHMMAP, true, |opened| {
        opened.state.end_shm(opened.id)?; Ok(ffi::SQLITE_OK)
    }) }
}

unsafe extern "C" fn delete(vfs: *mut ffi::sqlite3_vfs, name: *const c_char, _: c_int) -> c_int {
    if vfs.is_null() || name.is_null() { return ffi::SQLITE_IOERR_DELETE; }
    // SAFETY: stable original registration.
    let state = unsafe { owner(vfs) };
    guarded(&state, ffi::SQLITE_IOERR_DELETE, false, || {
        // SAFETY: SQLite supplies a terminated callback filename.
        let class = class(unsafe { CStr::from_ptr(name) })?;
        if !matches!(class, 1 | 3) { return Err(refuse("Android SQLite original namespace deletion denied")); }
        state.resize(class, 0)?;
        state.with_file(class, |file| file.sync_all())?;
        Ok(ffi::SQLITE_OK)
    })
}
unsafe extern "C" fn access(vfs: *mut ffi::sqlite3_vfs, name: *const c_char, flags: c_int, output: *mut c_int) -> c_int {
    if vfs.is_null() || name.is_null() || output.is_null() { return ffi::SQLITE_IOERR_ACCESS; }
    // SAFETY: original live registration.
    let state = unsafe { owner(vfs) };
    guarded(&state, ffi::SQLITE_IOERR_ACCESS, false, || {
        // SAFETY: SQLite's terminated filename and integer output.
        let class = class(unsafe { CStr::from_ptr(name) })?;
        if !matches!(flags, ffi::SQLITE_ACCESS_EXISTS | ffi::SQLITE_ACCESS_READ | ffi::SQLITE_ACCESS_READWRITE) {
            return Err(refuse("Android SQLite access flags"));
        }
        let present = class == 0 || state.with_file(class, |file| Ok(file.metadata()?.len() != 0))?;
        // SAFETY: output was checked nonnull and belongs to SQLite.
        unsafe { *output = i32::from(present); }
        Ok(ffi::SQLITE_OK)
    })
}
unsafe extern "C" fn full_path(vfs: *mut ffi::sqlite3_vfs, name: *const c_char, length: c_int, output: *mut c_char) -> c_int {
    if vfs.is_null() || name.is_null() || output.is_null() { return ffi::SQLITE_CANTOPEN; }
    // SAFETY: actual stable VFS registration.
    let state = unsafe { owner(vfs) };
    guarded(&state, ffi::SQLITE_CANTOPEN, false, || {
        // SAFETY: SQLite's terminated filename.
        let name = unsafe { CStr::from_ptr(name) };
        let _ = class(name)?;
        if length <= 0 || name.to_bytes_with_nul().len() > length as usize { return Err(refuse("Android SQLite full-path output bound")); }
        // SAFETY: exact whitelisted terminated name fits SQLite's counted output.
        unsafe { ptr::copy_nonoverlapping(name.as_ptr(), output, name.to_bytes_with_nul().len()); }
        Ok(ffi::SQLITE_OK)
    })
}
unsafe extern "C" fn randomness(vfs: *mut ffi::sqlite3_vfs, length: c_int, output: *mut c_char) -> c_int {
    if vfs.is_null() || output.is_null() || !(0..=1024 * 1024).contains(&length) { return 0; }
    // SAFETY: actual original registration.
    let state = unsafe { owner(vfs) };
    guarded(&state, 0, false, || {
        // SAFETY: SQLite allocated this counted writable randomness buffer.
        let bytes = unsafe { std::slice::from_raw_parts_mut(output.cast::<u8>(), length as usize) };
        getrandom::fill(bytes).map_err(io::Error::other)?;
        Ok(length)
    })
}
unsafe extern "C" fn sleep(vfs: *mut ffi::sqlite3_vfs, micros: c_int) -> c_int {
    if vfs.is_null() { return 0; }
    // SAFETY: stable original registration.
    let state = unsafe { owner(vfs) };
    guarded(&state, 0, false, || {
        let micros = micros.clamp(0, 1_000_000);
        std::thread::sleep(Duration::from_micros(micros as u64)); Ok(micros)
    })
}
fn clock() -> io::Result<i64> {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?.as_millis();
    i64::try_from(millis).ok().and_then(|millis| millis.checked_add(210_866_760_000_000))
        .ok_or_else(|| refuse("Android SQLite clock overflow"))
}
unsafe extern "C" fn current_time_int64(vfs: *mut ffi::sqlite3_vfs, output: *mut i64) -> c_int {
    if vfs.is_null() || output.is_null() { return ffi::SQLITE_ERROR; }
    // SAFETY: original registration.
    let state = unsafe { owner(vfs) };
    guarded(&state, ffi::SQLITE_ERROR, false, || {
        // SAFETY: SQLite allocated this one integer clock output.
        unsafe { *output = clock()?; } Ok(ffi::SQLITE_OK)
    })
}
unsafe extern "C" fn current_time(vfs: *mut ffi::sqlite3_vfs, output: *mut f64) -> c_int {
    if vfs.is_null() || output.is_null() { return ffi::SQLITE_ERROR; }
    // SAFETY: original registration.
    let state = unsafe { owner(vfs) };
    guarded(&state, ffi::SQLITE_ERROR, false, || {
        // SAFETY: SQLite allocated one floating clock output.
        unsafe { *output = clock()? as f64 / 86_400_000.0; } Ok(ffi::SQLITE_OK)
    })
}

static METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 2, xClose: Some(close), xRead: Some(read), xWrite: Some(write), xTruncate: Some(truncate),
    xSync: Some(sync), xFileSize: Some(size), xLock: Some(lock), xUnlock: Some(unlock),
    xCheckReservedLock: Some(reserved), xFileControl: Some(control), xSectorSize: Some(sector),
    xDeviceCharacteristics: Some(characteristics), xShmMap: Some(shm_map), xShmLock: Some(shm_lock),
    xShmBarrier: Some(shm_barrier), xShmUnmap: Some(shm_unmap), xFetch: None, xUnfetch: None,
};
pub(super) fn registration() -> Box<ffi::sqlite3_vfs> {
    // SAFETY: SQLite VFS C table has integer/pointer/nullable-function fields.
    let mut table = Box::new(unsafe { std::mem::zeroed::<ffi::sqlite3_vfs>() });
    table.iVersion = 2; table.szOsFile = std::mem::size_of::<NativeFile>() as c_int; table.mxPathname = 4096;
    table.xOpen = Some(open); table.xDelete = Some(delete); table.xAccess = Some(access); table.xFullPathname = Some(full_path);
    table.xRandomness = Some(randomness); table.xSleep = Some(sleep);
    table.xCurrentTime = Some(current_time); table.xCurrentTimeInt64 = Some(current_time_int64);
    table
}
