//! Bounded streaming on one retained original creator or reader.
use super::{FreshUnixNativeFile, SealedUnixNativeFile, UnixNativeFileSealFailure};
use super::super::{observe_fd, refuse, FileObservation};
use crate::CapturedFileMetadata;
use std::{fs::File, io::{self, Read}, os::fd::AsRawFd};

/// A write observation is useful only with the original creator that made it.
/// Fields stay private; this value cannot reconstruct a creator or open a path.
pub struct StreamedUnixNativeContent {
    captured: FileObservation,
    digest: blake3::Hash,
}

pub(super) struct ScopedOriginalReader<'a> {
    original: &'a File,
    offset: u64,
    end: u64,
}
impl<'a> ScopedOriginalReader<'a> {
    pub(super) fn new(original: &'a File, start: u64, length: u64) -> io::Result<Self> {
        let end = start.checked_add(length).ok_or_else(|| refuse("original reader range overflow"))?;
        if end > original.metadata()?.len() { return Err(refuse("original reader range exceeds file")); }
        Ok(Self { original, offset: start, end })
    }
}
impl Read for ScopedOriginalReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = (self.end - self.offset).min(buffer.len() as u64).min(65536) as usize;
        if length == 0 { return Ok(0); }
        let read = crate::unix_descriptor_io::read_until_eof(self.original, &mut buffer[..length], self.offset)?;
        if read != length { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "original stream truncated")); }
        self.offset += read as u64;
        Ok(read)
    }
}

fn digest(original: &File, length: u64) -> io::Result<blake3::Hash> {
    let mut reader = ScopedOriginalReader::new(original, 0, length)?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 65536];
    loop {
        let size = reader.read(&mut buffer)?;
        if size == 0 { break; }
        hasher.update(&buffer[..size]);
    }
    Ok(hasher.finalize())
}

impl<'n> FreshUnixNativeFile<'n> {
    /// Exactly the admitted length is read. A following socket byte is never
    /// requested, including when length is zero. Failed prefixes stay owned.
    pub fn write_exact_from(&mut self, source: &mut dyn Read, length: u64) -> io::Result<StreamedUnixNativeContent> {
        self.verify()?;
        if length > self.maximum || self.original.write_attempted || self.original.file.metadata()?.len() != 0 {
            return Err(refuse("fresh admitted original stream required"));
        }
        self.original.write_attempted = true;
        let mut offset = 0u64;
        let mut buffer = [0u8; 65536];
        let mut hasher = blake3::Hasher::new();
        while offset < length {
            let size = (length - offset).min(buffer.len() as u64) as usize;
            source.read_exact(&mut buffer[..size])?;
            crate::unix_descriptor_io::write_all(&self.original.file, &buffer[..size], offset)?;
            hasher.update(&buffer[..size]);
            offset += size as u64;
        }
        self.original.file.sync_all()?;
        self.original.parent.directories.last().expect("held streaming parent").file.sync_all()?;
        self.verify()?;
        let captured = observe_fd(self.original.file.as_raw_fd())?;
        let expected = hasher.finalize();
        if captured.bytes != length || digest(&self.original.file, length)? != expected
            || observe_fd(self.original.file.as_raw_fd())? != captured {
            return Err(refuse("actual streamed original bytes changed"));
        }
        Ok(StreamedUnixNativeContent { captured, digest: expected })
    }

    pub fn seal_streamed_metadata(self, streamed: StreamedUnixNativeContent, metadata: Option<&CapturedFileMetadata>)
        -> Result<SealedUnixNativeFile<'n>, UnixNativeFileSealFailure<'n>> {
        let checked = (|| {
            self.verify()?;
            if !self.original.write_attempted || observe_fd(self.original.file.as_raw_fd())? != streamed.captured
                || digest(&self.original.file, streamed.captured.bytes)? != streamed.digest {
                return Err(refuse("same original streamed capture required"));
            }
            if let Some(metadata) = metadata {
                crate::apply_portable_file_metadata(&self.original.file, metadata)?;
                self.original.file.sync_all()?;
            }
            let captured = observe_fd(self.original.file.as_raw_fd())?;
            let metadata = crate::capture_portable_file_metadata(&self.original.file)?;
            if captured.key != streamed.captured.key || captured.bytes != streamed.captured.bytes
                || digest(&self.original.file, captured.bytes)? != streamed.digest
                || observe_fd(self.original.file.as_raw_fd())? != captured {
                return Err(refuse("original streamed metadata/content changed"));
            }
            self.verify()?;
            Ok((captured, metadata))
        })();
        match checked {
            Ok((captured, metadata)) => Ok(SealedUnixNativeFile { original: self, captured, metadata }),
            Err(error) => Err(UnixNativeFileSealFailure { error, original: Some(self) }),
        }
    }
}

impl SealedUnixNativeFile<'_> {
    /// Keep a peer callback failure separate from the actual retained file's
    /// post-read verification so neither terminal can hide the other.
    pub fn with_scoped_reader_terminal<T, E>(&self, start: u64, length: u64,
        read: impl FnOnce(&mut dyn Read) -> Result<T, E>) -> io::Result<(Result<T, E>, io::Result<()>)> {
        self.verify()?;
        let mut reader = ScopedOriginalReader::new(&self.original.original.file, start, length)?;
        let result = read(&mut reader);
        Ok((result, self.verify()))
    }
    /// The callback cannot retain the reader or gain an independent File/fd.
    /// Both normal and error returns verify the original capture again.
    pub fn with_scoped_reader<T, E: From<io::Error>>(&self, start: u64, length: u64,
        read: impl FnOnce(&mut dyn Read) -> Result<T, E>) -> Result<T, E> {
        self.verify()?;
        let mut reader = ScopedOriginalReader::new(&self.original.original.file, start, length)?;
        let result = read(&mut reader);
        let verified = self.verify();
        match result { Err(error) => Err(error), Ok(value) => { verified?; Ok(value) } }
    }
}
