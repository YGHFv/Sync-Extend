//! Same-thread, move-only ownership of one original LocalSpace and its scan.
//! Recovery/commit/syscalls remain explicit synchronous boundaries, not hard RT.
use crate::{scan::{self, ScanCursor, ScanWork}, LocalSpace, ReconcileError, Result, ScanResult};
use std::{ops::{Bound, ControlFlow}, rc::Rc, thread::ThreadId, time::{Duration, Instant}};
use sync_extend_core_model::PortablePath;

const ENTRY_WORK: usize = 32;
const SLICE: Duration = Duration::from_millis(5);

#[derive(Default, serde::Serialize)]
pub struct OwnerScanStats {
    pub slices: u64,
    pub entry_work: u64,
    pub emitted_chunks: u64,
    pub retained_read_chunks: u64,
    /// All bytes returned by original source reads, including failed-import prefixes.
    /// Unreported partial bytes inside an OS Err remain UNKNOWN.
    pub source_bytes: u128,
    pub successful_chunk_cas_write_reserved_upper_bound: u64,
    pub successful_chunk_cas_readback_reserved_upper_bound: u64,
    pub last_slice_elapsed_ns: u128,
    pub recover_elapsed_ns: u128,
    pub commit_elapsed_ns: u128,
    pub file_finalize_elapsed_ns: u128,
    pub file_finalize_count: u64,
    pub optional_deadline_supplied: bool,
}
pub enum OwnerScanProgress { Pending, Terminal }
pub struct OwnerScanTerminal {
    pub local: LocalSpace,
    /// First actual error; a later cancellation/cleanup cannot replace it.
    pub error: Option<ReconcileError>,
    /// Voluntary owner stop is collection, never a successful scan or READY.
    /// Independent of error: prior real errors remain present and authoritative.
    pub cancelled: bool,
    /// Real durable history may exist even when a later gate refused success.
    pub committed: Option<ScanResult>,
    pub stats: OwnerScanStats,
}
#[derive(Clone, Copy)]
enum Phase { Recover, Require, First, FirstDrain, Second, SecondDrain, Compare, DropFirst, Commit, DropSecond, Final, FailedDrain, Terminal }
enum Work { Entry, ReadChunk { source_bytes: u64, content_bytes: u64 }, Chunk { source_bytes: u64, content_bytes: u64 }, FileFinalize { elapsed_ns: u128 }, Atomic }
#[derive(Debug)]
enum ScanInterruption { Error(ReconcileError), Cancelled }
impl From<ReconcileError> for ScanInterruption {
    fn from(error: ReconcileError) -> Self { Self::Error(error) }
}
type Admission<'a> = dyn FnMut() -> Result<ControlFlow<()>> + 'a;
type StepResult<T> = std::result::Result<T, ScanInterruption>;

pub struct OwnerScanAttempt {
    local: LocalSpace,
    cursor: Option<ScanCursor>,
    first: scan::Scan,
    second: scan::Scan,
    last_compared: Option<PortablePath>,
    comparing: Option<PortablePath>,
    chunk_index: usize,
    phase: Phase,
    failure: Option<ReconcileError>,
    cancelled: bool,
    committed: Option<ScanResult>,
    deadline: Option<Instant>,
    original_thread: ThreadId,
    stats: OwnerScanStats,
    _same_thread: Rc<()>,
}
impl LocalSpace {
    /// No IO/new authority. Consumes, rather than clones/reopens, this writer.
    pub fn into_owner_scan(self, deadline: Option<Instant>) -> OwnerScanAttempt {
        OwnerScanAttempt {
            local: self, cursor: None, first: Default::default(), second: Default::default(),
            last_compared: None, comparing: None, chunk_index: 0, phase: Phase::Recover,
            failure: None, cancelled: false, committed: None, deadline, original_thread: std::thread::current().id(),
            stats: OwnerScanStats { optional_deadline_supplied: deadline.is_some(), ..Default::default() },
            _same_thread: Rc::new(()),
        }
    }
}
impl OwnerScanAttempt {
    fn gate(&self, current: &mut Admission<'_>) -> StepResult<()> {
        if self.original_thread != std::thread::current().id() {
            return Err(ReconcileError::Invariant("scan attempted outside original owner thread").into());
        }
        check_deadline(self.deadline)?;
        let admission = current()?;
        // A contended original registry lock must not hide an elapsed end.
        check_deadline(self.deadline)?;
        match admission {
            ControlFlow::Continue(()) => Ok(()),
            ControlFlow::Break(()) => Err(ScanInterruption::Cancelled),
        }
    }
    fn fail(&mut self, error: ReconcileError) {
        if self.failure.is_none() { self.failure = Some(error); }
        self.phase = Phase::FailedDrain;
    }
    /// Refusal is not work admission. The original owner may always collect
    /// already acquired resources after its epoch was revoked.
    pub fn refuse(&mut self, error: ReconcileError) { self.fail(error); }
    fn interrupt(&mut self, reason: ScanInterruption) {
        match reason {
            ScanInterruption::Error(error) => self.fail(error),
            ScanInterruption::Cancelled => {
                self.cancelled = true;
                self.phase = Phase::FailedDrain;
            }
        }
    }
    /// Original owner cancellation only; no new root/CAS/Journal work. Real
    /// thread/deadline refusal is retained, including after a prior IO error.
    pub fn cancel(&mut self) {
        self.cancelled = true;
        if self.original_thread != std::thread::current().id() {
            self.fail(ReconcileError::Invariant("scan attempted outside original owner thread"));
        } else if let Err(error) = check_deadline(self.deadline) {
            self.fail(error);
        } else {
            self.phase = Phase::FailedDrain;
        }
    }
    /// Existing callers retain their exact error-only admission semantics.
    pub fn advance(&mut self, current: &mut dyn FnMut() -> Result<()>) -> OwnerScanProgress {
        self.advance_with_admission(&mut || current().map(|()| ControlFlow::Continue(())))
    }
    /// Break is a typed voluntary stop. Err is always a real refusal, never
    /// string-matched or cleared because a stop was also requested.
    pub fn advance_with_admission(&mut self, current: &mut Admission<'_>) -> OwnerScanProgress {
        if matches!(self.phase, Phase::Terminal) { return OwnerScanProgress::Terminal; }
        let began = Instant::now();
        self.stats.slices = self.stats.slices.saturating_add(1);
        let mut units = 0;
        while units < ENTRY_WORK && began.elapsed() < SLICE {
            if matches!(self.phase, Phase::FailedDrain) {
                // Collection of already owned objects does not acquire a new
                // scan/root observation after a refusal or renew any deadline.
                if self.drain_one() { self.phase = Phase::Terminal; }
                units += 1;
            } else {
                if let Err(reason) = self.gate(current) { self.interrupt(reason); continue; }
                if began.elapsed() >= SLICE { break; }
                let work = match self.work_original(current) {
                    Ok(work) => work,
                    Err(reason) => { self.interrupt(reason); continue; }
                };
                // Do not let a post-commit cancellation erase the actual result.
                if let Err(reason) = self.gate(current) { self.interrupt(reason); }
                units += 1;
                self.stats.entry_work = self.stats.entry_work.saturating_add(1);
                match work {
                    Work::ReadChunk { source_bytes, content_bytes } => {
                        let _ = (source_bytes, content_bytes); // Original Metered total already propagated.
                        self.stats.retained_read_chunks = self.stats.retained_read_chunks.saturating_add(1);
                        break; // MUST return through post-read epoch/stop/end gate before any put.
                    }
                    Work::Chunk { source_bytes, content_bytes } => {
                        self.stats.emitted_chunks = self.stats.emitted_chunks.saturating_add(1);
                        let _ = source_bytes; // Already accounted before propagating any cursor Result.
                        self.stats.successful_chunk_cas_write_reserved_upper_bound = self.stats.successful_chunk_cas_write_reserved_upper_bound.saturating_add(content_bytes);
                        self.stats.successful_chunk_cas_readback_reserved_upper_bound = self.stats.successful_chunk_cas_readback_reserved_upper_bound.saturating_add(content_bytes);
                        break; // At most one original MAX_CHUNK source/write/readback per slice.
                    }
                    Work::FileFinalize { elapsed_ns } => {
                        self.stats.file_finalize_count = self.stats.file_finalize_count.saturating_add(1);
                        self.stats.file_finalize_elapsed_ns = self.stats.file_finalize_elapsed_ns.saturating_add(elapsed_ns);
                        break; // Original full manifest validation/FD verification is explicit.
                    }
                    Work::Atomic => break, // Original recovery/commit is not an ordinary 5ms slice.
                    Work::Entry => {}
                }
            }
            if matches!(self.phase, Phase::Terminal) { break; }
        }
        self.stats.last_slice_elapsed_ns = began.elapsed().as_nanos();
        if matches!(self.phase, Phase::Terminal) { OwnerScanProgress::Terminal } else { OwnerScanProgress::Pending }
    }
    fn work_original(&mut self, current: &mut Admission<'_>) -> StepResult<Work> {
        // Recovery retains its ORIGINAL internal refusal/root ordering. No root
        // probe is inserted before its remote/native recovery prerequisites.
        if matches!(self.phase, Phase::First | Phase::Second | Phase::Compare
            | Phase::DropFirst | Phase::Commit | Phase::DropSecond | Phase::Final) {
            self.local.verify_root()?;
            // Root verification can itself block: revalidate before the next
            // independently admitted cursor/compare/commit work item.
            self.gate(current)?;
        }
        match self.phase {
            Phase::Recover => {
                let began = Instant::now();
                let result = self.local.recover();
                self.stats.recover_elapsed_ns = began.elapsed().as_nanos();
                result?;
                self.phase = Phase::Require;
                Ok(Work::Atomic)
            }
            Phase::Require => {
                self.local.require_no_mutation()?;
                self.local.verify_root()?;
                self.gate(current)?;
                self.cursor = Some(ScanCursor::new(self.local.worktree.clone(), self.local.limits.clone()));
                self.phase = Phase::First;
                Ok(Work::Entry)
            }
            Phase::First | Phase::Second => {
                let cursor = self.cursor.as_mut().ok_or(ReconcileError::Invariant("original scan cursor missing"))?;
                let before = cursor.source_bytes_total();
                let result = cursor.step(&self.local.cas);
                let consumed = cursor.source_bytes_total().checked_sub(before)
                    .ok_or(ReconcileError::Invariant("original scan read counter regressed"))?;
                self.stats.source_bytes = self.stats.source_bytes.checked_add(consumed)
                    .ok_or(ReconcileError::ResourceLimit("owner source read accounting"))?;
                match result? {
                    ScanWork::ReadChunk { source_bytes, content_bytes } => Ok(Work::ReadChunk { source_bytes, content_bytes }),
                    ScanWork::Chunk { source_bytes, content_bytes } => Ok(Work::Chunk { source_bytes, content_bytes }),
                    ScanWork::Metadata => Ok(Work::Entry),
                    ScanWork::FileFinalized { elapsed_ns } => Ok(Work::FileFinalize { elapsed_ns }),
                    ScanWork::Complete => {
                        let observed = cursor.take_result()?;
                        if matches!(self.phase, Phase::First) { self.first = observed; self.phase = Phase::FirstDrain; }
                        else { self.second = observed; self.phase = Phase::SecondDrain; }
                        Ok(Work::Entry)
                    }
                }
            }
            Phase::FirstDrain | Phase::SecondDrain => {
                if self.cursor.as_mut().ok_or(ReconcileError::Invariant("scan cleanup missing"))?.discard_one() {
                    self.cursor.take();
                    if matches!(self.phase, Phase::FirstDrain) {
                        crate::fault::checkpoint("after_first_scan");
                        self.local.verify_root()?;
                        self.cursor = Some(ScanCursor::new(self.local.worktree.clone(), self.local.limits.clone()));
                        self.phase = Phase::Second;
                    } else { self.phase = Phase::Compare; }
                }
                Ok(Work::Entry)
            }
            Phase::Compare => {
                if self.compare_one()? { self.phase = Phase::DropFirst; }
                Ok(Work::Entry)
            }
            Phase::DropFirst => {
                if scan::discard_scan_item(&mut self.first) { self.phase = Phase::Commit; }
                Ok(Work::Entry)
            }
            Phase::Commit => {
                self.local.verify_root()?;
                self.gate(current)?;
                let began = Instant::now();
                let result = self.local.commit_scan(&self.second, None);
                self.stats.commit_elapsed_ns = began.elapsed().as_nanos();
                self.committed = Some(result?);
                self.phase = Phase::DropSecond;
                Ok(Work::Atomic)
            }
            Phase::DropSecond => {
                if scan::discard_scan_item(&mut self.second) { self.phase = Phase::Final; }
                Ok(Work::Entry)
            }
            Phase::Final => { self.phase = Phase::Terminal; Ok(Work::Entry) }
            Phase::FailedDrain | Phase::Terminal => Err(ReconcileError::Invariant("terminal scan cannot start work").into()),
        }
    }
    fn compare_one(&mut self) -> Result<bool> {
        if let Some(key) = self.comparing.as_ref() {
            let left = self.first.get(key).ok_or(ReconcileError::Unstable)?;
            let right = self.second.get(key).ok_or(ReconcileError::Unstable)?;
            if let (Some(a), Some(b)) = (&left.content, &right.content) {
                if let Some(chunk) = a.chunks.get(self.chunk_index) {
                    if b.chunks.get(self.chunk_index) != Some(chunk) { return Err(ReconcileError::Unstable); }
                    self.chunk_index += 1;
                    return Ok(false);
                }
            }
            self.last_compared = self.comparing.take();
            return Ok(false);
        }
        let bounds = (self.last_compared.as_ref().map_or(Bound::Unbounded, Bound::Excluded), Bound::Unbounded);
        let left = self.first.range::<PortablePath, _>(bounds.clone()).next();
        let right = self.second.range::<PortablePath, _>(bounds).next();
        match (left, right) {
            (None, None) => Ok(true),
            (Some((key, a)), Some((other, b))) => {
                if key != other || a.kind != b.kind || a.metadata != b.metadata
                    || a.physical_identity != b.physical_identity || a.single_link != b.single_link {
                    return Err(ReconcileError::Unstable);
                }
                match (&a.content, &b.content) {
                    (None, None) => {}
                    (Some(a), Some(b)) if a.format_version == b.format_version && a.chunking == b.chunking
                        && a.hash_algorithm == b.hash_algorithm && a.compression == b.compression
                        && a.content_id == b.content_id && a.length == b.length && a.chunks.len() == b.chunks.len() => {}
                    _ => return Err(ReconcileError::Unstable),
                }
                self.comparing = Some(key.clone()); self.chunk_index = 0;
                Ok(false)
            }
            _ => Err(ReconcileError::Unstable),
        }
    }
    fn drain_one(&mut self) -> bool {
        if let Some(cursor) = self.cursor.as_mut() {
            if cursor.discard_one() { self.cursor.take(); }
            return false;
        }
        scan::discard_scan_item(&mut self.first) && scan::discard_scan_item(&mut self.second)
    }
    /// No mutable LocalSpace escape before all retained scan resources drain.
    pub fn into_terminal(self) -> std::result::Result<OwnerScanTerminal, Self> {
        if !matches!(self.phase, Phase::Terminal) { return Err(self); }
        Ok(OwnerScanTerminal { local: self.local, error: self.failure, cancelled: self.cancelled, committed: self.committed, stats: self.stats })
    }
}


fn check_deadline(deadline: Option<Instant>) -> Result<()> {
    if deadline.is_some_and(|end| Instant::now() >= end) {
        Err(ReconcileError::ResourceLimit("original scan absolute deadline"))
    } else { Ok(()) }
}
