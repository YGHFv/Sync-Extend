//! Two bounded metadata observations of one retained NTFS file HANDLE.
//! No stream content read, pathname enumeration, snapshot or mutation authority.
use crate::{FileKey, GuardedReadFile};
use std::{collections::BTreeSet, io, mem::size_of, os::windows::io::AsRawHandle, ptr, time::Instant};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{GetFileInformationByHandleEx, FileBasicInfo, FileStreamInfo, FILE_BASIC_INFO},
};

#[derive(Clone, Copy, Debug)]
pub struct WindowsStreamInspectionLimits {
    /// Includes the mandatory unnamed/default stream.
    pub max_streams: u32,
    pub max_buffer_bytes: u32,
}
impl WindowsStreamInspectionLimits {
    pub fn validate(self) -> io::Result<()> {
        if !(1..=1024).contains(&self.max_streams)
            || !(4096..=1048576).contains(&self.max_buffer_bytes)
            || self.max_buffer_bytes % 8 != 0 {
            return Err(invalid("stream inspection explicit limits"));
        }
        Ok(())
    }
}

/// Safe counts only. Never contains a path, stream name, body or security data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowsStreamInspection {
    pub named_stream_count: u32,
    pub named_logical_bytes: u64,
    pub named_allocation_bytes: u64,
    pub default_stream_bytes: u64,
}

/// Partial observations have no success or new access authority. The original
/// caller still owns and must explicitly close its same GuardedReadFile.
pub struct WindowsStreamInspectionFailure {
    pub error: io::Error,
    pub completed_observations: u8,
    pub first_observation: Option<WindowsStreamInspection>,
}
impl std::fmt::Debug for WindowsStreamInspectionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsStreamInspectionFailure")
            .field("completed_observations", &self.completed_observations)
            .field("first_observation", &self.first_observation)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct Stream {
    // Private raw UTF16. No Debug/Display/serialization implementation.
    name: Vec<u16>,
    logical: u64,
    allocated: u64,
}
struct Observation {
    streams: Vec<Stream>,
    safe: WindowsStreamInspection,
}
#[derive(Eq, PartialEq)]
struct Metadata {
    key: FileKey,
    length: u64,
    created: i64,
    written: i64,
    changed: i64,
    attributes: u32,
}

fn invalid(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }
fn clock(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(io::ErrorKind::TimedOut, "stream inspection original deadline"))
    } else { Ok(()) }
}
fn metadata(file: &GuardedReadFile, deadline: Instant) -> io::Result<Metadata> {
    clock(deadline)?;
    file.verify_single_link()?;
    let key = file.key()?;
    let length = file.reader().metadata()?.len();
    let mut basic = FILE_BASIC_INFO::default();
    clock(deadline)?;
    // SAFETY: the borrowed owner keeps the original live HANDLE; basic is a
    // sized, aligned writable output. No ownership or path operation occurs.
    if unsafe { GetFileInformationByHandleEx(file.reader().as_raw_handle() as HANDLE,
        FileBasicInfo, ptr::from_mut(&mut basic).cast(), size_of::<FILE_BASIC_INFO>() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    clock(deadline)?;
    Ok(Metadata { key, length, created: basic.CreationTime, written: basic.LastWriteTime,
        changed: basic.ChangeTime, attributes: basic.FileAttributes })
}

/// Parse only the linked records ending at NextEntryOffset=0. The API has no
/// bytes-returned output; unconsumed buffer tail is never treated as a record.
fn parse(buffer: &[u8], max_streams: u32, default_length: u64) -> io::Result<Observation> {
    if !(1..=1024).contains(&max_streams) { return Err(invalid("stream count bound")); }
    let mut offset = 0usize;
    let mut streams = Vec::new();
    let mut names = BTreeSet::new();
    let mut default = None;
    let mut safe = WindowsStreamInspection { named_stream_count: 0, named_logical_bytes: 0,
        named_allocation_bytes: 0, default_stream_bytes: default_length };
    loop {
        if streams.len() >= max_streams as usize { return Err(invalid("stream count limit")); }
        let header_end = offset.checked_add(24).ok_or_else(|| invalid("stream header overflow"))?;
        let header = buffer.get(offset..header_end).ok_or_else(|| invalid("stream header truncated"))?;
        let next = u32::from_le_bytes(header[0..4].try_into().map_err(|_| invalid("stream header"))?) as usize;
        let length = u32::from_le_bytes(header[4..8].try_into().map_err(|_| invalid("stream header"))?) as usize;
        let logical = i64::from_le_bytes(header[8..16].try_into().map_err(|_| invalid("stream header"))?);
        let allocated = i64::from_le_bytes(header[16..24].try_into().map_err(|_| invalid("stream header"))?);
        if length == 0 || length % 2 != 0 || logical < 0 || allocated < 0 {
            return Err(invalid("stream field bounds"));
        }
        let end = header_end.checked_add(length).ok_or_else(|| invalid("stream name overflow"))?;
        let raw = buffer.get(header_end..end).ok_or_else(|| invalid("stream name truncated"))?;
        if next != 0 && (next % 8 != 0 || next < 24 + length
            || offset.checked_add(next).is_none_or(|n| n >= buffer.len())) {
            return Err(invalid("stream next offset bounds"));
        }
        let name: Vec<u16> = raw.chunks_exact(2).map(|v| u16::from_le_bytes([v[0], v[1]])).collect();
        // Do not lose invalid UTF16 through lossy conversion. Names stay private.
        if char::decode_utf16(name.iter().copied()).any(|c| c.is_err())
            || name.iter().any(|u| *u == 0 || *u < 32 || *u == 127)
            || !names.insert(name.clone()) {
            return Err(invalid("stream name encoding or duplicate"));
        }
        let suffix: Vec<u16> = ":$DATA".encode_utf16().collect();
        let unnamed: Vec<u16> = "::$DATA".encode_utf16().collect();
        if name == unnamed {
            if default.replace(logical as u64).is_some() || logical as u64 != default_length {
                return Err(invalid("stream default identity differs"));
            }
        } else {
            if name.len() <= suffix.len() + 1 || name[0] != b':' as u16 || !name.ends_with(&suffix)
                || name[1..name.len()-suffix.len()].iter().any(|u| *u == b':' as u16
                    || *u == b'/' as u16 || *u == b'\\' as u16) {
                return Err(invalid("stream type unsupported"));
            }
            safe.named_stream_count = safe.named_stream_count.checked_add(1).ok_or_else(|| invalid("stream count overflow"))?;
            safe.named_logical_bytes = safe.named_logical_bytes.checked_add(logical as u64).ok_or_else(|| invalid("stream size overflow"))?;
            safe.named_allocation_bytes = safe.named_allocation_bytes.checked_add(allocated as u64).ok_or_else(|| invalid("stream allocation overflow"))?;
        }
        streams.push(Stream { name, logical: logical as u64, allocated: allocated as u64 });
        if next == 0 { break; }
        offset = offset.checked_add(next).ok_or_else(|| invalid("stream offset overflow"))?;
    }
    if default != Some(default_length) { return Err(invalid("stream default missing")); }
    streams.sort();
    Ok(Observation { streams, safe })
}

fn query(file: &GuardedReadFile, limits: WindowsStreamInspectionLimits,
    default_length: u64, deadline: Instant) -> io::Result<Observation> {
    clock(deadline)?;
    // u64 storage gives the Win32 flexible record its required 8-byte alignment.
    let words = limits.max_buffer_bytes as usize / 8;
    let mut buffer = Vec::<u64>::new();
    buffer.try_reserve_exact(words).map_err(|_| invalid("stream buffer allocation refused"))?;
    buffer.resize(words, 0);
    clock(deadline)?;
    // SAFETY: the original file HANDLE is borrowed and live. The initialized
    // u64 allocation is aligned and holds exactly max_buffer_bytes writable bytes.
    if unsafe { GetFileInformationByHandleEx(file.reader().as_raw_handle() as HANDLE,
        FileStreamInfo, buffer.as_mut_ptr().cast(), limits.max_buffer_bytes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    clock(deadline)?;
    // SAFETY: the initialized allocation remains live and no mutable alias is
    // used while this byte view is borrowed. All reads remain within its length.
    let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), limits.max_buffer_bytes as usize) };
    let parsed = parse(bytes, limits.max_streams, default_length)?;
    clock(deadline)?;
    Ok(parsed)
}

/// Two finite metadata queries, not an atomic snapshot or a guarantee that ADS
/// writes were excluded between them. The borrowed owner is never closed here.
pub fn inspect_windows_file_streams(file: &GuardedReadFile, limits: WindowsStreamInspectionLimits,
    deadline: Instant) -> Result<WindowsStreamInspection, WindowsStreamInspectionFailure> {
    let mut completed = 0;
    let mut first_safe = None;
    let action = (|| -> io::Result<WindowsStreamInspection> {
        limits.validate()?;
        let before = metadata(file, deadline)?;
        let first = query(file, limits, before.length, deadline)?;
        completed = 1;
        first_safe = Some(first.safe);
        if metadata(file, deadline)? != before { return Err(invalid("stream original metadata changed")); }
        let second = query(file, limits, before.length, deadline)?;
        completed = 2;
        if first.streams != second.streams || metadata(file, deadline)? != before {
            return Err(invalid("stream observations differ"));
        }
        clock(deadline)?;
        Ok(second.safe)
    })();
    action.map_err(|error| WindowsStreamInspectionFailure { error, completed_observations: completed,
        first_observation: first_safe })
}
