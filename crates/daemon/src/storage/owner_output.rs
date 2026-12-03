//! One caller-selected cumulative output allowance and absolute owner deadline.
use super::Result;
use std::{io, time::{Duration, Instant}};
use sync_extend_platform_fs::{LinuxPipeOutput, LinuxStorageCloseBudget};

pub(crate) struct BoundedStorageOutput {
    pipe: Option<LinuxPipeOutput>, diagnostic: Option<LinuxPipeOutput>, budget: LinuxStorageCloseBudget,
    cap: usize, terminal_reserve: usize, charged: usize,
    phase_diagnostics: bool, phase_frames: u8,
}
impl BoundedStorageOutput {
    pub(crate) fn acquire(budget: LinuxStorageCloseBudget, cap: u32, terminal_reserve: u32) -> Result<Self> {
        if cap == 0 || cap > 1_048_576 || terminal_reserve == 0 || terminal_reserve >= cap
            || budget.remaining().is_zero() {
            return Err("explicit finite Storage output cap and smaller terminal reserve required".into());
        }
        let pipe = LinuxPipeOutput::acquire_stdout().map_err(NativeOutputFailure::boxed)?;
        let diagnostic = match LinuxPipeOutput::acquire_stderr() {
            Ok(diagnostic) => diagnostic,
            Err(error) => return Err(OutputFailure::append(NativeOutputFailure::boxed(error), pipe.close_retaining().map(|_| ()).map_err(NativeOutputFailure::boxed))),
        };
        Ok(Self { pipe:Some(pipe), diagnostic:Some(diagnostic), budget, cap:cap as usize,
            terminal_reserve:terminal_reserve as usize, charged:0,
            phase_diagnostics:std::env::var_os("SYNC_EXTEND_STORAGE_PHASE_DIAGNOSTICS").as_deref()==Some(std::ffi::OsStr::new("1")),
            phase_frames:0 })
    }
    /// Optional finite diagnosis uses only ordinary output bytes, never the
    /// terminal reserve. Saturation stops observation; it grants no effects.
    pub(crate) fn phase_diagnostic(&mut self, phase:&'static str, elapsed:Option<Duration>)->Result<()> {
        if !self.phase_diagnostics || self.phase_frames>=24 { return Ok(()); }
        let value=serde_json::json!({"storage_sync_phase":phase,
            "elapsed_micros":elapsed.map(|duration|duration.as_micros().min(u128::from(u64::MAX)) as u64)});
        use std::io::Write;
        let available=(self.cap-self.terminal_reserve).saturating_sub(self.charged).saturating_sub(768);
        let mut sink=FrameBytes { bytes:Vec::with_capacity(available.min(256)),limit:available };
        if serde_json::to_writer_pretty(&mut sink,&value).is_err() || sink.write_all(b"\n").is_err() {
            self.phase_frames=24;return Ok(());
        }
        self.phase_frames+=1;
        self.write_sync_to(&value,false,false)
    }
    pub(crate) fn verify(&self) -> Result<()> { self.pipe.as_ref().expect("same output pipe").verify()?; self.diagnostic.as_ref().expect("same diagnostic pipe").verify()?; Ok(()) }
    fn frame(&mut self, value: &impl serde::Serialize, terminal: bool, diagnostic: bool) -> Result<Vec<u8>> {
        use std::io::Write;
        let limit = if diagnostic { self.cap } else if terminal {
            // Keep one quarter of the caller-selected terminal byte reserve
            // for the compact failure prefix on the independent error pipe.
            self.cap - self.terminal_reserve / 4
        } else { self.cap - self.terminal_reserve };
        let available = limit.checked_sub(self.charged).ok_or("same cumulative Storage output cap/reserve exhausted")?;
        // Serialization itself writes into a capped sink; never allocate an
        // unbounded Vec and only check its size after serialization.
        let mut sink = FrameBytes { bytes:Vec::with_capacity(available.min(4096)), limit:available };
        serde_json::to_writer_pretty(&mut sink,value)?; sink.write_all(b"\n")?;
        let bytes = sink.bytes;
        let charged = self.charged.checked_add(bytes.len()).filter(|total| *total <= limit)
            .ok_or("same cumulative Storage output cap/reserve exhausted")?;
        // Charge the entire attempted frame before writing. A partial write
        // never refunds bytes or permits a retry to multiply the allowance.
        self.charged = charged; Ok(bytes)
    }
    fn deadline(&self, terminal: bool) -> Result<Instant> {
        if terminal { Ok(self.budget.deadline()) } else {
            self.budget.deadline().checked_sub(self.budget.terminal_reserve())
                .ok_or_else(|| "Storage output terminal reserve exceeds deadline".into())
        }
    }
    fn step(&mut self, bytes: &[u8], deadline: Instant, diagnostic: bool) -> Result<usize> {
        if Instant::now() >= deadline { return Err("same absolute Storage output deadline expired".into()); }
        let pipe = if diagnostic { self.diagnostic.as_mut() } else { self.pipe.as_mut() };
        match pipe.expect("same output pipe").try_write(bytes) {
            Ok(0) => Err(io::Error::new(io::ErrorKind::WriteZero,"Storage output pipe wrote zero").into()),
            Ok(count) => Ok(count),
            Err(error) if matches!(error.kind(),io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => Ok(0),
            Err(error) => Err(error.into()),
        }
    }
    /// Called only before owner/namespace acquisition, on the sole thread.
    pub(crate) fn preflight(&mut self) -> Result<()> {
        let bytes = self.frame(&serde_json::json!({"acquired_storage_service":"preflight",
            "actual_stdout_pipe":true,"max_output_bytes":self.cap,
            "terminal_output_reserve_bytes":self.terminal_reserve,"native_owner_acquired":false}),false,false)?;
        let deadline = self.deadline(false)?; let mut offset = 0;
        while offset < bytes.len() {
            offset += self.step(&bytes[offset..],deadline,false)?;
            if offset < bytes.len() { std::thread::sleep(Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now()))); }
        }
        self.verify()
    }
    pub(crate) fn preflight_refused(&mut self, error: &dyn std::error::Error) -> Result<()> {
        self.diagnostic_sync(&serde_json::json!({"acquired_storage_service":"preflight_refused",
            "first_error":error.to_string().chars().take(1024).collect::<String>(),
            "native_owner_acquired":false,"successful_terminal":false}))
    }
    /// Before an executor exists, the same independent nonblocking pipe,
    /// cumulative allowance and original terminal deadline bound diagnostics.
    pub(crate) fn diagnostic_sync(&mut self, value:&serde_json::Value) -> Result<()> {
        self.write_sync_to(value,true,true)
    }
    pub(crate) fn write_sync(&mut self,value:&impl serde::Serialize,terminal:bool)->Result<()>{
        self.write_sync_to(value,terminal,false)
    }
    fn write_sync_to(&mut self,value:&impl serde::Serialize,terminal:bool,diagnostic:bool)->Result<()>{
        let bytes = self.frame(value,terminal,diagnostic)?;
        let deadline = self.deadline(diagnostic)?; let mut offset = 0;
        while offset < bytes.len() {
            offset += self.step(&bytes[offset..],deadline,diagnostic)?;
            if offset < bytes.len() { std::thread::sleep(Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now()))); }
        }
        self.verify()
    }
    pub(crate) async fn write(&mut self, value: &impl serde::Serialize, terminal: bool) -> Result<()> {
        self.write_to(value,terminal,false).await
    }
    pub(crate) async fn diagnostic(&mut self, value: &impl serde::Serialize) -> Result<()> {
        self.write_to(value,true,true).await
    }
    async fn write_to(&mut self, value: &impl serde::Serialize, terminal: bool, diagnostic: bool) -> Result<()> {
        let bytes = self.frame(value,terminal,diagnostic)?;
        // Stdout yields the original terminal time reserve to the independent
        // failure pipe, even when serializing an already-closed prefix.
        let deadline = self.deadline(diagnostic)?; let mut offset = 0;
        while offset < bytes.len() {
            offset += self.step(&bytes[offset..],deadline,diagnostic)?;
            if offset < bytes.len() {
                // Sleep only yields the same current-thread executor; no
                // blocking write, blocking helper or abandoned worker exists.
                tokio::time::sleep_until((Instant::now()+Duration::from_millis(1)).min(deadline).into()).await;
            }
        }
        self.verify()
    }
    pub(crate) fn finish(mut self) -> Result<()> {
        let first = self.pipe.take().expect("same output pipe").close_retaining();
        let later = self.diagnostic.take().expect("same diagnostic pipe").close_retaining();
        match (first,later) {
            (Ok(_),Ok(_)) => Ok(()),
            (Err(error),later) => Err(OutputFailure::append(NativeOutputFailure::boxed(error),later.map(|_| ()).map_err(NativeOutputFailure::boxed))),
            (Ok(_),Err(error)) => Err(NativeOutputFailure::boxed(error)),
        }
    }
}

#[derive(Debug)]
pub(crate) struct OutputFailure { first: Box<dyn std::error::Error>, later: Vec<Box<dyn std::error::Error>> }
impl OutputFailure {
    pub(crate) fn append(first: Box<dyn std::error::Error>, later: Result<()>) -> Box<dyn std::error::Error> {
        Box::new(Self { first, later:later.err().into_iter().collect() })
    }
}
impl std::fmt::Display for OutputFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out,"{}",self.first)?; for later in &self.later { write!(out,"; later output closure: {later}")?; } Ok(())
    }
}
impl std::error::Error for OutputFailure {
    fn source(&self) -> Option<&(dyn std::error::Error+'static)> { Some(self.first.as_ref()) }
}

/// Keep the exact single-close native failure, including uncertainty and every
/// later error. It is not flattened into a replacement string or descriptor.
#[derive(Debug)]
struct NativeOutputFailure { original:sync_extend_platform_fs::UnixOriginalResourceCloseFailure }
impl NativeOutputFailure {
    fn boxed(original:sync_extend_platform_fs::UnixOriginalResourceCloseFailure) -> Box<dyn std::error::Error> {
        Box::new(Self { original })
    }
}
impl std::fmt::Display for NativeOutputFailure {
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        write!(out,"{}",self.original.error)?;
        for error in self.original.later_errors() { write!(out,"; later native output: {error}")?; }
        write!(out," (closed={}, uncertain={})",self.original.actual_closed_descriptors,self.original.uncertain_close_attempts)
    }
}
impl std::error::Error for NativeOutputFailure {
    fn source(&self)->Option<&(dyn std::error::Error+'static)> { Some(&self.original.error) }
}

struct FrameBytes { bytes:Vec<u8>, limit:usize }
impl io::Write for FrameBytes {
    fn write(&mut self, bytes:&[u8])->io::Result<usize> {
        if bytes.len()>self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("same cumulative Storage serialized frame cap exhausted"));
        }
        self.bytes.extend_from_slice(bytes); Ok(bytes.len())
    }
    fn flush(&mut self)->io::Result<()> { Ok(()) }
}
