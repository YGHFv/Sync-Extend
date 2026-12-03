use super::*;

pub struct ClosedReacquiredUnixGeneration {
    resources: ClosedUnixOriginalResources,
    path: std::path::PathBuf,
    digest: ContentId,
    generation: u32,
}
impl ClosedReacquiredUnixGeneration {
    pub fn actual_closed_descriptors(&self) -> usize {
        self.resources.actual_closed_descriptors()
    }
    pub fn generation(&self) -> u32 {
        self.generation
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn digest(&self) -> &ContentId {
        &self.digest
    }
}

impl<'a, 'n> ReacquiredOriginalUnixNode<'a, 'n> {
    pub(super) fn require_next_close_budget(
        &self,
        current: &budget::Record,
        additional: &[budget::Object],
        turns: u32,
    ) -> Result<()> {
        self.check_execution()?;
        let prior = self.original_record_description(current.generation)?;
        create_admission::require_next_close_budget(
            current,
            additional,
            turns,
            self.bounds,
            &self.record_digest,
            prior,
            self.execution_deadline,
        )
    }
    pub(super) fn original_record_description(&self, generation: u32) -> Result<budget::Object> {
        self.check_execution()?;
        let prior = self.record_file.as_ref().ok_or(ReconcileError::Invariant(
            "future generation original record absent",
        ))?;
        Ok(create_admission::prior_record_description(
            generation,
            &self.record_digest,
            budget::Key::observed(prior.key()?),
            budget::Key::observed(prior.parent_key()?),
            prior.bytes()?,
        ))
    }
    pub fn close_next_generation(
        mut self,
    ) -> std::result::Result<ClosedReacquiredUnixGeneration, UnixGenerationReacquireFailure<'a, 'n>>
    {
        let prepared = (|| -> Result<_> {
            self.verify()?;
            self.require_next_close_budget(&self.record, &[], 0)?;
            let generation = self
                .record
                .generation
                .checked_add(1)
                .filter(|n| *n < budget::MAX_GENERATIONS)
                .ok_or(ReconcileError::ResourceLimit("Unix generation count"))?;
            let previous = self.record_file.as_ref().expect("verified original record");
            let prior = budget::Object {
                role: "generation_record".into(),
                path: format!("unix-generation-{:04}.frames", self.record.generation),
                original: budget::Key::observed(previous.key()?),
                parent: budget::Key::observed(previous.parent_key()?),
                bytes: previous.bytes()?,
                digest: Some(self.record_digest.clone()),
                projected_metadata: None,
            };
            let mut record = self.record.clone();
            record.generation = generation;
            record.predecessor = Some(self.record_digest.clone());
            record.sequence = 0;
            record.phase = "close_intended".into();
            record.runtime_closed_descriptors = None;
            budget::require_future_close(&record, std::slice::from_ref(&prior), 0)?;
            record.objects.push(prior);
            let intended = budget::encode(&record)?;
            let first = completion_frames::intended(budget::HEADER, &intended)?;
            record.sequence = 1;
            record.phase = "runtime_closed".into();
            record.runtime_closed_descriptors = Some(u64::MAX);
            let maximum = completion_frames::terminal(&intended, &budget::encode(&record)?)?.len();
            let name = format!("unix-generation-{generation:04}.frames");
            self.check_execution()?;
            let file = self
                .root(true)
                .create_file(&name, completion_frames::MAX_FRAME_BYTES as u64)
                .map_err(|mut f| {
                    let e = share_native_io(&mut f.error);
                    self.create_failures.push(f);
                    e
                })?;
            self.frame = Some(
                match self.execution_deadline {
                    Some(end) => OriginalUnixCloseFrames::begin_until(file, &first, maximum, end),
                    None => OriginalUnixCloseFrames::begin(file, &first, maximum),
                }.map_err(|mut f| {
                    let e = share_native_io(&mut f.error);
                    if let Some(v) = f.original.take() {
                        self.creations.push(v);
                    }
                    e
                })?,
            );
            self.check_execution()?;
            Ok((record, intended, first, self.root(true).path().join(name)))
        })();
        let (mut record, intended, first, path) = match prepared {
            Ok(v) => v,
            Err(error) => {
                return Err(UnixGenerationReacquireFailure {
                    error,
                    original: Some(self),
                    original_close: None,
                })
            }
        };
        let data = self.data.take();
        let frame = self.frame.take();
        let mut runtime = UnixOriginalCloseAttempt::new();
        self.close_resources(&mut runtime);
        self.data = data;
        self.frame = frame;
        let closed = match runtime.finish() {
            Ok(v) => v,
            Err(f) => {
                let (error, f) = f.into_error_pair();
                return Err(UnixGenerationReacquireFailure {
                    error: ReconcileError::Io(error),
                    original: Some(self),
                    original_close: Some(f),
                })
            }
        };
        record.runtime_closed_descriptors = Some(closed.actual_closed_descriptors() as u64);
        let mut terminal_close = UnixOriginalCloseAttempt::new();
        terminal_close.append_result(Ok(closed));
        let appended = (|| -> Result<_> {
            self.check_execution()?;
            let terminal = completion_frames::terminal(&intended, &budget::encode(&record)?)?;
            let mut bytes = first;
            bytes.extend_from_slice(&terminal);
            budget::decode(&bytes)?;
            self.frame
                .as_mut()
                .expect("actual same frame creator")
                .append_terminal_and_sync(&terminal)?;
            super::super::plan::hash_until(&bytes, self.execution_deadline)
        })();
        self.close_resources(&mut terminal_close);
        let finished = terminal_close.finish();
        let appended = match (appended, self.check_execution()) {
            (Ok(digest), Ok(())) => Ok(digest),
            (Err(first), Ok(())) => Err(first),
            (Ok(_), Err(error)) => Err(error),
            (Err(first), Err(later)) => Err(append_terminal(first, later)),
        };
        match (appended, finished) {
            (Ok(digest), Ok(resources)) => Ok(ClosedReacquiredUnixGeneration {
                resources,
                path,
                digest,
                generation: record.generation,
            }),
            (Err(mut error), Ok(resources)) => {
                keep_closed_prefix(&mut error, resources);
                Err(UnixGenerationReacquireFailure {
                    error,
                    original: Some(self),
                    original_close: None,
                })
            }
            (Ok(_), Err(failure)) => {
                let (error, failure) = failure.into_error_pair();
                Err(UnixGenerationReacquireFailure {
                    error: ReconcileError::Io(error),
                    original: Some(self),
                    original_close: Some(failure),
                })
            }
            (Err(mut error), Err(failure)) => {
                let failure = keep_close_error(&mut error, failure);
                Err(UnixGenerationReacquireFailure {
                    error,
                    original: Some(self),
                    original_close: Some(failure),
                })
            }
        }
    }
}
