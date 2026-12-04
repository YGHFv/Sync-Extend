//! Reopen a numeric PID only to refuse reuse or establish actual terminal state.
use super::invalid;
use std::{fs::File, io, os::windows::{ffi::OsStringExt, io::{AsRawHandle, FromRawHandle}}, path::Path};
use windows_sys::Win32::{Foundation::{ERROR_INVALID_PARAMETER, FILETIME, WAIT_OBJECT_0},
    System::Threading::{OpenProcess, GetProcessTimes, GetExitCodeProcess, QueryFullProcessImageNameW,
        WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE}};

/// Absent is not stop authority. The caller must also validate the original
/// persisted actual-wait receipt and hold the real deployment's writer gates.
pub fn verify_windows_stopped_process(pid: u32, birth: u64, image: &Path, exit_code: u32) -> io::Result<bool> {
    if pid == 0 || birth == 0 || !image.is_absolute() { return Err(invalid("exact stopped process binding required")); }
    // SAFETY: bounded fixed rights, no inheritance; returned HANDLE is owned.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) { Ok(false) } else { Err(error) };
    }
    // SAFETY: successful OpenProcess transferred exactly this HANDLE.
    let process = unsafe { File::from_raw_handle(handle) };
    let checked = (|| {
        let (mut created, mut exited, mut kernel, mut user) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        // SAFETY: one retained query HANDLE and four initialized outputs.
        if unsafe { GetProcessTimes(process.as_raw_handle(), &mut created, &mut exited, &mut kernel, &mut user) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let actual_birth = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        if actual_birth != birth { return Err(invalid("recorded process PID was reused")); }
        let mut path = vec![0u16; 32768]; let mut length = path.len() as u32;
        // SAFETY: retained process query HANDLE, sized UTF16 output and count.
        if unsafe { QueryFullProcessImageNameW(process.as_raw_handle(), 0, path.as_mut_ptr(), &mut length) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let actual_image = std::path::PathBuf::from(std::ffi::OsString::from_wide(&path[..length as usize]));
        if !actual_image.as_os_str().to_string_lossy().eq_ignore_ascii_case(&image.as_os_str().to_string_lossy()) {
            return Err(invalid("recorded process image differs"));
        }
        // SAFETY: zero-time kernel wait on the same original process.
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_OBJECT_0 {
            return Err(invalid("recorded deployment is still active"));
        }
        let mut actual_exit = 0;
        // SAFETY: retained terminal process and initialized exit-code output.
        if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut actual_exit) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if actual_exit != exit_code { return Err(invalid("actual process exit differs from stopped receipt")); }
        Ok(true)
    })();
    let mut close = crate::WindowsOriginalCloseAttempt::new(); close.close_file(process);
    if let Err(failure) = close.finish() { return Err(failure.retain_and_report()); }
    checked
}
