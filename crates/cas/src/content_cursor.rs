//! Retained original import: one read/CDC or original chunk-put phase per call. No synthetic EOF.
use super::*;
use fastcdc::v2020::ChunkData;
use std::{cell::Cell, io::Take, rc::Rc, sync::Arc};

struct Metered<R> { reader: R, bytes: Rc<Cell<u64>> }
impl<R: Read> Read for Metered<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = self.reader.read(out)?;
        let total = self.bytes.get().checked_add(n as u64)
            .ok_or_else(|| std::io::Error::other("original scan read count overflow"))?;
        self.bytes.set(total);
        Ok(n)
    }
}

pub enum ContentCursorStep {
    ReadChunk { source_bytes: u64, content_bytes: u64 },
    Chunk { source_bytes: u64, content_bytes: u64 },
    End { source_bytes: u64 },
}

/// Not a new CAS capability. The originating CAS instance and original session
/// survive all slices; access, durability and readback still use its original put.
pub struct ContentCursor<R: Read> {
    source: StreamCDC<Take<Metered<R>>>,
    source_bytes: Rc<Cell<u64>>,
    instance: Arc<()>,
    session: Option<CasSessionGuard>,
    hasher: blake3::Hasher,
    pending: Option<ChunkData>,
    chunks: Vec<ChunkRef>,
    length: u64,
    max_bytes: u64,
    max_chunks: usize,
    ended: bool,
    failed: bool,
}

impl Cas {
    pub fn begin_content_cursor<R: Read>(
        &self, reader: R, max_bytes: u64, max_chunks: usize,
    ) -> Result<ContentCursor<R>> {
        // Same ordering/lifetime as import_bounded: session before CDC setup.
        let session = self.operation_session()?;
        let bytes = Rc::new(Cell::new(0));
        let source = Metered { reader, bytes: bytes.clone() }.take(max_bytes.saturating_add(1));
        Ok(ContentCursor {
            source: StreamCDC::with_level_and_seed(source, MIN_CHUNK, AVG_CHUNK, MAX_CHUNK, Normalization::Level1, 0),
            source_bytes: bytes, instance: self.instance.clone(), session,
            hasher: blake3::Hasher::new(), pending: None, chunks: Vec::new(), length: 0,
            max_bytes, max_chunks: max_chunks.min(MAX_CHUNKS), ended: false, failed: false,
        })
    }
}

impl<R: Read> ContentCursor<R> {
    /// Includes successful Read prefixes even when later chunking/CAS work fails.
    /// Bytes not reported by a failed OS read are UNKNOWN, never inferred here.
    pub fn source_bytes_total(&self) -> u64 { self.source_bytes.get() }
    pub fn step(&mut self, cas: &Cas) -> Result<ContentCursorStep> {
        if self.failed || self.ended { return Err(CasError::Integrity); }
        let result = self.step_original(cas);
        if result.is_err() { self.failed = true; }
        result
    }

    fn step_original(&mut self, cas: &Cas) -> Result<ContentCursorStep> {
        if !Arc::ptr_eq(&self.instance, &cas.instance) { return Err(CasError::Integrity); }
        // A later call, under a fresh ORIGINAL caller gate, is the only route
        // from retained chunk bytes to new CAS publication. No guard is borrowed
        // across yields and no ReconcileError is converted to a CAS sentinel.
        if let Some(chunk) = self.pending.as_ref() {
            let reference = cas.put(&chunk.data)?;
            let content_bytes = chunk.length as u64;
            self.chunks.push(reference);
            self.pending.take();
            return Ok(ContentCursorStep::Chunk { source_bytes: 0, content_bytes });
        }
        let before = self.source_bytes.get();
        let next = self.source.next();
        let source_bytes = self.source_bytes.get().checked_sub(before).ok_or(CasError::Integrity)?;
        if source_bytes > MAX_CHUNK as u64 { return Err(CasError::Integrity); }
        let Some(chunk) = next else {
            self.ended = true;
            return Ok(ContentCursorStep::End { source_bytes });
        };
        let chunk = chunk.map_err(|e| CasError::Chunking(e.to_string()))?;
        if chunk.data.is_empty() || chunk.data.len() > MAX_CHUNK || chunk.length != chunk.data.len() {
            return Err(CasError::Integrity);
        }
        self.length = self.length.checked_add(chunk.length as u64).ok_or(CasError::Integrity)?;
        if self.length > self.max_bytes { return Err(CasError::ResourceLimit("file bytes")); }
        if self.chunks.len() >= self.max_chunks { return Err(CasError::ResourceLimit("file chunks")); }
        self.hasher.update(&chunk.data);
        let content_bytes = chunk.length as u64;
        self.pending = Some(chunk);
        Ok(ContentCursorStep::ReadChunk { source_bytes, content_bytes })
    }

    pub fn finish(self) -> Result<FileManifest> {
        if self.failed || !self.ended || self.pending.is_some() { return Err(CasError::Integrity); }
        let manifest = FileManifest {
            format_version: FORMAT_VERSION, chunking: "fastcdc-2020-v1".to_owned(),
            hash_algorithm: "blake3".to_owned(), compression: "none".to_owned(),
            content_id: ContentId::from_hasher(&self.hasher), length: self.length, chunks: self.chunks,
        };
        manifest.validate()?;
        // Drop the original import session before the caller's file verification,
        // exactly as a returned import_bounded did. This does not claim typed close.
        drop(self.session);
        Ok(manifest)
    }

    /// Error cleanup only. Never read/publish another chunk after first failure.
    pub fn discard_one(&mut self) -> bool {
        self.failed = true;
        if self.pending.take().is_some() { return false; }
        self.chunks.pop().is_none()
    }
}
