//! Purpose-bound original VFS: retained PENDING and one-shot completion loans.
//! Actual paired SQL/native observations gate each operation; Journal owns COMMIT.
use super::{AndroidJournalSqlite, AndroidJournalSqliteWork, AndroidJournalSqliteFailure,
    AndroidJournalSqliteClosed, Connection, refuse};
use super::super::super::{AndroidRequestTreeEntry, AndroidReplacementRetentionFacts};
use std::{io, time::{Duration, Instant}};

const KEY: &str = "original.local-history.reservation.v1";
const MAX_INTENT: usize = 16 * 1024 * 1024;

#[must_use = "pending replacement needs explicit original closure; no ordinary owner escape"]
pub struct AndroidReplacementJournalSqlite {
    original: Option<AndroidJournalSqlite>,
    deadline: Instant,
    work_end: Instant,
    intent: Option<String>,
    attempt: Option<String>,
    intent_readback: bool,
    postlink_intent_readback: bool,
    intent_work_attempted: bool,
    intent_work_completed: bool,
    phase_attempts: u8,
    phases_completed: u32,
    native_stage_loan: bool,
    native_exchange_loan: bool,
    history_loan: bool,
}

/// Original descriptor terminal plus historical native facts. Closure alone
/// settles no history; the consuming Journal completion owns its real receipt.
#[must_use = "descriptor closure does not settle retained intent or namespace"]
pub struct AndroidReplacementJournalTerminal {
    pub facts: AndroidReplacementRetentionFacts,
    pub intent: Option<String>,
    pub intent_readback: bool,
    pub postlink_intent_readback: bool,
    pub originals: Result<AndroidJournalSqliteClosed, AndroidJournalSqliteFailure>,
    pub terminal_error: Option<io::Error>,
    completion: super::super::retained::ReplacementCompletionFacts,
}

impl AndroidReplacementJournalTerminal {
    pub fn completion_scratch_link_attempted(&self)->bool {self.completion.scratch_link_attempted}
    /// Attempted fsyncs: file, initial scratch parent, target parent, exchange
    /// marker, release marker. Each success remains separate in completion_steps.
    pub fn completion_sync_attempts(&self)->(bool,bool,bool,bool,bool) {completion_sync_attempts(&self.completion)}
    /// stage attempted, payload verified, scratch linked, exchange attempted,
    /// exchange succeeded, target parent synced, exchange marker synced,
    /// scratch unlink attempted/succeeded, release marker synced, final verified,
    /// file synced, initial scratch parent synced. Historical facts only.
    pub fn completion_steps(&self)->(bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,bool) {
        completion_steps(&self.completion)
    }
    /// Actual new key, held target-parent key, payload digest/bytes, written bytes.
    pub fn completion_payload(&self)->(Option<(u64,u64)>,Option<(u64,u64)>,Option<String>,u64,u64) {
        completion_payload(&self.completion)
    }
}

fn completion_sync_attempts(f:&super::super::retained::ReplacementCompletionFacts)->(bool,bool,bool,bool,bool) {
    (f.file_sync_attempted,f.scratch_parent_sync_attempted,f.target_parent_sync_attempted,
        f.exchange_marker_sync_attempted,f.release_marker_sync_attempted)
}

fn completion_steps(f:&super::super::retained::ReplacementCompletionFacts)
    ->(bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,bool) {
    (f.stage_attempted,f.payload_verified,f.scratch_link_succeeded,f.exchange_attempted,f.exchange_succeeded,
        f.target_parent_synced,f.exchange_marker_synced,f.scratch_unlink_attempted,f.scratch_unlink_succeeded,
        f.release_marker_synced,f.final_verified,f.file_synced,f.scratch_parent_synced)
}
fn completion_payload(f:&super::super::retained::ReplacementCompletionFacts)
    ->(Option<(u64,u64)>,Option<(u64,u64)>,Option<String>,u64,u64) {
    (f.new_identity,f.target_parent_identity,f.payload_digest.clone(),f.payload_bytes,f.bytes_written)
}

#[derive(Clone)]
struct Binding {
    old: AndroidRequestTreeEntry,
    new_content: String,
    new_length: u32,
}

impl AndroidJournalSqlite {
    /// Consume this actual pair permanently into a dedicated retained graph.
    /// Requires the selected file already captured in the prefix, either an
    /// untouched existing CAS or this exact graph's completed CAS publication,
    /// and no CREATE/target creator graph. Partial publication is never adopted.
    /// No link or SQL write occurs during this graph conversion.
    pub fn into_replacement_journal(mut self, original_name: &str,
        expected: &AndroidRequestTreeEntry, deadline: Instant)
        -> Result<AndroidReplacementJournalSqlite, AndroidJournalSqliteFailure> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let work_end = deadline.checked_sub(Duration::from_secs(5)).unwrap_or(deadline);
        let setup = (|| -> io::Result<()> {
            if remaining <= Duration::from_secs(5) || remaining > Duration::from_secs(600) {
                return Err(refuse("retained Journal original finite 5..600s deadline required"));
            }
            {
                let state = self.state.as_ref().expect("same original state");
                state.work()?;
                let graph = state.graph.borrow();
                let graph = graph.as_ref().ok_or_else(|| refuse("same original Journal graph absent"))?;
                let cas = graph.cas.as_ref().ok_or_else(|| refuse("original new CAS acquisition absent"))?;
                if graph.retention.is_some() || graph.target.is_some() {
                    return Err(refuse("retained Journal needs no prior retention or CREATE graph"));
                }
                let object=cas.object.ok_or_else(||refuse("retained Journal actual CAS original absent"))?;
                let facts=cas.publication.get();
                // Mutually exclusive original origins. Never clear a stage or
                // link latch, adopt a named inode, or rehabilitate a partial IO.
                let existing=object!=cas.stage && !cas.stage_attempted.get() && !cas.stage_complete.get()
                    && !facts.link_call_attempted && !facts.link_call_succeeded && !facts.slot_verified
                    && !facts.parent_synced && !facts.content_verified;
                let published=object==cas.stage && cas.publishable && cas.stage_attempted.get() && cas.stage_complete.get()
                    && facts.link_call_attempted && facts.link_call_succeeded && facts.slot_verified
                    && facts.parent_synced && facts.content_verified;
                if !existing && !published {
                    return Err(refuse("retained Journal requires untouched or fully published same-graph CAS"));
                }
                graph.verify_cas()?;
                graph.prefix.verify_one(object)?;
                let original=&graph.prefix.originals[object];
                let observed=original.observed.ok_or_else(||refuse("retained Journal CAS original observation absent"))?;
                let slot=original.slot.as_ref().ok_or_else(||refuse("retained Journal CAS original slot absent"))?;
                if !matches!(original.kind,super::super::Kind::CasObject) || slot.parent!=cas.shard
                    || slot.name!=cas.name || observed.links!=1 || observed.bytes!=u64::from(cas.length) {
                    return Err(refuse("retained Journal exact CAS original kind/slot/identity/length differs"));
                }
                if published {
                    let publication=graph.cas_publication_observed()
                        .ok_or_else(||refuse("retained Journal actual same-graph publication observation absent"))?;
                    if publication.content_id()!=cas.content || publication.length()!=cas.length
                        || publication.device()!=observed.key.device || publication.inode()!=observed.key.inode {
                        return Err(refuse("retained Journal publication differs from pinned original CAS"));
                    }
                }
            }
            // Actual original pread/EOF/hash, before the dedicated mode is
            // installed. No caller-returned true or receipt substitutes for IO.
            let state=self.state.as_ref().expect("same original state").clone();
            let binding={
                let held=state.graph.borrow();
                let cas=held.as_ref().and_then(|graph|graph.cas.as_ref())
                    .ok_or_else(||refuse("REPLACE original CAS binding absent"))?;
                if expected.path.len()>4096 || expected.content.as_ref().is_none_or(|value|value.len()!=64) {
                    return Err(refuse("REPLACE bounded original description required"));
                }
                Binding{old:expected.clone(),new_content:cas.content.clone(),new_length:cas.length}
            };
            self.with_work_io(work_end,false,|_primary,cas|verify_new_content(&state,&binding,cas,work_end))?;
            self.with_work_io(work_end, false, |primary, cas| require_no_pending(primary, cas))?;
            let state = self.state.as_ref().expect("same original state");
            let mut held = state.graph.borrow_mut();
            let graph = held.as_mut().ok_or_else(|| refuse("same original Journal graph absent"))?;
            graph.retention = Some(super::super::retained::OriginalRetention::select(
                &mut graph.prefix, original_name, expected, deadline, work_end)?);
            drop(held);
            state.work()?;
            if Instant::now() >= work_end { return Err(refuse("retained Journal graph conversion used work budget")); }
            Ok(())
        })();
        if let Err(error) = setup { return Err(self.failure(error, None)); }
        Ok(AndroidReplacementJournalSqlite { original: Some(self), deadline, work_end,
            intent: None, attempt: None, intent_readback: false, postlink_intent_readback: false,
            intent_work_attempted: false, intent_work_completed: false,
            phase_attempts:0,phases_completed:0,native_stage_loan:false,native_exchange_loan:false,history_loan:false })
    }
}

impl AndroidReplacementJournalSqlite {
    /// Actual original root/namespace observations for the business writer's
    /// persisted inference scope. No raw FD, prefix or issuer escapes.
    pub fn original_scope(&self) -> io::Result<((u64, u64), (u64, u64))> {
        use std::os::unix::fs::MetadataExt;
        let owner = self.original.as_ref().ok_or_else(|| refuse("retained Journal consumed"))?;
        let state = owner.state.as_ref().ok_or_else(|| refuse("retained Journal state absent"))?;
        state.work()?;
        let held = state.graph.borrow();
        let graph = held.as_ref().ok_or_else(|| refuse("retained Journal graph absent"))?;
        let prefix = &graph.prefix;
        let root = prefix.worktree.ok_or_else(|| refuse("retained Journal worktree absent"))?;
        let namespace = prefix.namespace.ok_or_else(|| refuse("retained Journal namespace absent"))?;
        let root = prefix.originals[root].file.metadata()?;
        let namespace = prefix.originals[namespace].file.metadata()?;
        Ok(((root.dev(), root.ino()), (namespace.dev(), namespace.ino())))
    }

    /// This actual captured existing CAS binding is also read/EOF/hash-checked
    /// at conversion and on both sides of the native retention operation.
    pub fn original_new_cas(&self) -> io::Result<(String, u32)> {
        let owner = self.original.as_ref().ok_or_else(|| refuse("retained Journal consumed"))?;
        owner.state.as_ref().ok_or_else(|| refuse("retained Journal state absent"))?.work()?;
        let binding = self.binding()?;
        Ok((binding.new_content, binding.new_length))
    }

    fn binding(&self) -> io::Result<Binding> {
        let owner = self.original.as_ref().ok_or_else(|| refuse("retained Journal consumed"))?;
        let graph = owner.state.as_ref().expect("original state").graph.borrow();
        let graph = graph.as_ref().ok_or_else(|| refuse("retained Journal graph consumed"))?;
        let retention = graph.retention.as_ref().ok_or_else(|| refuse("retained Journal purpose absent"))?;
        let cas = graph.cas.as_ref().ok_or_else(|| refuse("retained Journal new CAS absent"))?;
        Ok(Binding { old: retention.expected().clone(), new_content: cas.content.clone(), new_length: cas.length })
    }

    pub fn selected_original(&self) -> Option<AndroidRequestTreeEntry> {
        self.binding().ok().map(|binding| binding.old)
    }
    pub fn facts(&self) -> AndroidReplacementRetentionFacts {
        self.original.as_ref().and_then(|owner| owner.state.as_ref())
            .and_then(|state| state.graph.borrow().as_ref().and_then(|graph|
                graph.retention.as_ref().map(|retention| retention.facts())))
            .unwrap_or_default()
    }
    pub fn pending_intent(&self) -> Option<&str> { self.intent.as_deref() }
    pub fn committed_intent_observed(&self) -> bool { self.intent_readback }
    pub fn retained_intent_observed(&self) -> bool { self.postlink_intent_readback }
    /// Historical facts remain readable after poison. They authorize no work.
    fn completion_snapshot(&self)->super::super::retained::ReplacementCompletionFacts {
        self.original.as_ref().and_then(|owner|owner.state.as_ref())
            .and_then(|state|state.graph.borrow().as_ref().and_then(|graph|
                graph.retention.as_ref().map(|retained|retained.completion()))).unwrap_or_default()
    }
    pub fn completion_scratch_link_attempted(&self)->bool {self.completion_snapshot().scratch_link_attempted}
    /// Same positional fields as the terminal's documented completion_steps.
    pub fn completion_steps(&self)->(bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,bool) {
        completion_steps(&self.completion_snapshot())
    }
    /// Attempted fsyncs in the same order as the terminal getter.
    pub fn completion_sync_attempts(&self)->(bool,bool,bool,bool,bool) {completion_sync_attempts(&self.completion_snapshot())}
    /// Actual new key, held target-parent key, digest/bytes and written bytes.
    pub fn completion_payload(&self)->(Option<(u64,u64)>,Option<(u64,u64)>,Option<String>,u64,u64) {
        completion_payload(&self.completion_snapshot())
    }

    /// A distinct one-shot purpose loan per phase, gated by real native facts.
    /// The existing Journal appender remains the sole phase codec/writer.
    pub fn with_phase_work<T>(&mut self,sequence:u32,
        action:impl FnOnce(&mut AndroidJournalSqliteWork<'_>,&Connection)->io::Result<T>)->io::Result<T> {
        let facts=self.completion_snapshot();
        if sequence>3 || self.phases_completed!=sequence || self.phase_attempts & (1u8<<sequence)!=0
            || !self.postlink_intent_readback || self.history_loan
            || sequence==2 && !(facts.payload_verified && facts.scratch_parent_synced)
            || sequence==3 && !facts.final_verified {
            return Err(refuse("REPLACE phase original/native order or one-loan latch differs"));
        }
        self.phase_attempts|=1u8<<sequence;
        let binding=self.binding()?;
        let exact=self.intent.as_deref().ok_or_else(||refuse("REPLACE phase intent absent"))?;
        let attempt=self.attempt.as_deref().ok_or_else(||refuse("REPLACE phase attempt absent"))?;
        let completed=&mut self.phases_completed;
        let native=facts;
        self.original.as_mut().ok_or_else(||refuse("REPLACE phase owner absent"))?
            .with_work_io(self.work_end,false,|primary,cas| {
                verify_pair(primary,cas,exact,attempt,&binding)?;
                verify_phase_pair(primary,cas,exact,attempt,sequence,&native)?;
                let value=action(primary,cas)?;
                // Actual inner appender returned; retain before postreadbacks.
                *completed=sequence+1;
                verify_pair(primary,cas,exact,attempt,&binding)?;
                verify_phase_pair(primary,cas,exact,attempt,sequence+1,&native)?;
                Ok(value)
            })
    }

    pub fn stage_new_with_lease<T>(&mut self,
        action:impl FnOnce(&Connection,&mut dyn FnMut()->io::Result<()>)->io::Result<T>)->io::Result<T> {
        self.with_native_work(false,action)
    }
    pub fn exchange_with_lease<T>(&mut self,
        action:impl FnOnce(&Connection,&mut dyn FnMut()->io::Result<()>)->io::Result<T>)->io::Result<T> {
        self.with_native_work(true,action)
    }
    fn with_native_work<T>(&mut self,exchange:bool,
        action:impl FnOnce(&Connection,&mut dyn FnMut()->io::Result<()>)->io::Result<T>)->io::Result<T> {
        if self.history_loan || if exchange {self.native_exchange_loan || self.phases_completed!=3}
            else {self.native_stage_loan || self.phases_completed!=2} {
            return Err(refuse("REPLACE native loan order or one-attempt latch differs"));
        }
        if exchange {self.native_exchange_loan=true;} else {self.native_stage_loan=true;}
        let binding=self.binding()?;
        let exact=self.intent.as_deref().ok_or_else(||refuse("REPLACE native intent absent"))?;
        let attempt=self.attempt.as_deref().ok_or_else(||refuse("REPLACE native attempt absent"))?;
        let work_end=self.work_end;
        let native_facts=self.completion_snapshot();
        let phase_count=self.phases_completed;
        let owner=self.original.as_mut().ok_or_else(||refuse("REPLACE native owner absent"))?;
        let state=owner.state.as_ref().expect("same state").clone();
        owner.with_work_io(work_end,false,|primary,cas| {
            verify_pair(primary,cas,exact,attempt,&binding)?;
            verify_phase_pair(primary,cas,exact,attempt,phase_count,&native_facts)?;
            let mut called=false;
            let mut native=||->io::Result<()> {
                if called {return Err(refuse("REPLACE original native callback already called"));}
                called=true;
                // The callback must hold a REAL original CAS transaction. This
                // read establishes its SQLite snapshot before native mutation;
                // a caller-returned boolean cannot replace the original lease.
                verify_native_lease(cas,exact,&binding.new_content)?;
                state.work()?;
                let result=if exchange {
                    let mut held=state.graph.borrow_mut();
                    let graph=held.as_mut().ok_or_else(||refuse("REPLACE native graph absent"))?;
                    graph.retention.as_mut().ok_or_else(||refuse("REPLACE retained purpose absent"))?
                        .exchange_release(&graph.prefix)
                } else {
                    let mut actor=super::cas_actor::AndroidCasIo {state:state.clone(),deadline:work_end,
                        content:binding.new_content.clone(),length:binding.new_length,_loan:std::marker::PhantomData};
                    let bytes=actor.read()?.ok_or_else(||refuse("REPLACE same original CAS absent"))?;
                    let mut held=state.graph.borrow_mut();
                    let graph=held.as_mut().ok_or_else(||refuse("REPLACE stage graph absent"))?;
                    graph.retention.as_mut().ok_or_else(||refuse("REPLACE retained purpose absent"))?
                        .stage_new(&mut graph.prefix,attempt,&bytes,&binding.new_content)
                };
                result?;
                verify_native_lease(cas,exact,&binding.new_content)
            };
            let value=action(cas,&mut native)?;
            if !called {return Err(refuse("REPLACE original native callback not performed"));}
            verify_pair(primary,cas,exact,attempt,&binding)?;
            verify_new_content(&state,&binding,cas,work_end)?;
            state.work()?;
            Ok(value)
        })
    }

    /// Sole consuming history loan. Its postcondition is KEY absence, rather
    /// than the pending-pair predicate that correctly fails after real COMMIT.
    pub fn with_history_work<T>(&mut self,
        action:impl FnOnce(&mut AndroidJournalSqliteWork<'_>,&Connection)->io::Result<T>)->io::Result<T> {
        if self.history_loan || self.phases_completed!=4 || !self.completion_snapshot().final_verified {
            return Err(refuse("REPLACE history requires exact four phases and actual final native state"));
        }
        self.history_loan=true;
        let binding=self.binding()?;
        let exact=self.intent.as_deref().ok_or_else(||refuse("REPLACE history intent absent"))?;
        let attempt=self.attempt.as_deref().ok_or_else(||refuse("REPLACE history attempt absent"))?;
        let native=self.completion_snapshot();
        self.original.as_mut().ok_or_else(||refuse("REPLACE history owner absent"))?
            .with_work_io(self.work_end,false,|primary,cas| {
                verify_pair(primary,cas,exact,attempt,&binding)?;
                verify_phase_pair(primary,cas,exact,attempt,4,&native)?;
                let value=action(primary,cas)?;
                require_no_pending(primary,cas)?;
                verify_phase_pair(primary,cas,exact,attempt,4,&native)?;
                Ok(value)
            })
    }

    /// Only before any native link attempt: the existing Journal writer can
    /// execute its actual v2 reservation transaction on these SAME originals.
    /// No schema-purpose switch, raw connection ownership or actor is supplied.
    /// This component does NOT itself construct or claim a business COMMIT.
    pub fn with_intent_work<T>(&mut self,
        action: impl FnOnce(&mut AndroidJournalSqliteWork<'_>, &Connection) -> io::Result<T>) -> io::Result<T> {
        if self.facts().link_call_attempted || self.intent.is_some() || self.intent_work_attempted {
            return Err(refuse("retained Journal intent/native attempt already sealed"));
        }
        self.intent_work_attempted = true;
        let result = self.original.as_mut().ok_or_else(|| refuse("retained Journal consumed"))?
            .with_work_io(self.work_end, false, |primary, cas| {
                require_no_pending(primary, cas)?;
                action(primary, cas)
            });
        // This means only that the one real SQL loan and its outer checks
        // returned Ok. It is NOT a caller-provided successful-COMMIT witness.
        self.intent_work_completed = result.is_ok();
        result
    }

    /// Actual primary/CAS autocommit + exact durable-row readback precedes
    /// the sole original-FD link and parent fsync. The caller must pass exact
    /// bytes from the existing v2 writer; no caller boolean arms the syscall.
    /// No Stored validator/catalog is duplicated at the platform layer.
    pub fn retain_committed_v2(&mut self, exact_intent: &str, attempt: &str) -> io::Result<()> {
        if self.intent.is_some() || self.facts().link_call_attempted || !self.intent_work_completed {
            return Err(refuse("retained Journal needs one completed original intent loan and no sealed attempt"));
        }
        validate_intent_input(exact_intent, attempt)?;
        let binding = self.binding()?;
        // Install pending custody before SQL loans, native work or unwind.
        self.intent = Some(exact_intent.to_owned());
        self.attempt = Some(attempt.to_owned());
        let intent = self.intent.as_deref().expect("installed exact pending bytes");
        let readback = &mut self.intent_readback;
        let postlink = &mut self.postlink_intent_readback;
        let work_end = self.work_end;
        let owner = self.original.as_mut().ok_or_else(|| refuse("retained Journal consumed"))?;
        let state = owner.state.as_ref().expect("same original state").clone();
        owner.with_work_io(work_end, false, |primary, cas| {
            verify_new_content(&state, &binding, cas, work_end)?;
            verify_pair(primary, cas, intent, attempt, &binding)?;
            *readback = true;
            if Instant::now() >= work_end { return Err(refuse("retained Journal pre-native work deadline")); }
            {
                // No graph borrow crosses any SQLite operation/callback.
                let mut held = state.graph.borrow_mut();
                let graph = held.as_mut().ok_or_else(|| refuse("retained Journal graph absent"))?;
                let prefix = &graph.prefix;
                graph.retention.as_mut().ok_or_else(|| refuse("retained Journal purpose absent"))?
                    .retain_once(prefix, attempt, work_end)?;
            }
            // The namespace fact is already latched in the retained graph;
            // failure of this real readback leaves it pending, not rolled back.
            verify_new_content(&state, &binding, cas, work_end)?;
            verify_pair(primary, cas, intent, attempt, &binding)?;
            *postlink = true;
            Ok(())
        })
    }

    /// Read-only same-owner pending observation. No replay, rearm, second link,
    /// prefix adoption, target exchange, history consume or cleanup is offered.
    pub fn observe_pending(&mut self) -> io::Result<AndroidReplacementRetentionFacts> {
        let binding = self.binding()?;
        let work_end = self.work_end;
        let intent = self.intent.as_deref().ok_or_else(|| refuse("retained Journal pending intent absent"))?;
        let attempt = self.attempt.as_deref().ok_or_else(|| refuse("retained Journal pending attempt absent"))?;
        let owner = self.original.as_mut().ok_or_else(|| refuse("retained Journal consumed"))?;
        let state = owner.state.as_ref().expect("same original state").clone();
        owner.with_work_io(work_end, false, |primary, cas| {
            verify_pair(primary, cas, intent, attempt, &binding)?;
            verify_new_content(&state, &binding, cas, work_end)?;
            let held = state.graph.borrow();
            let graph = held.as_ref().ok_or_else(|| refuse("retained Journal graph absent"))?;
            let retained = graph.retention.as_ref().ok_or_else(|| refuse("retained Journal purpose absent"))?;
            retained.verify_content(&graph.prefix)?;
            Ok(retained.facts())
        })
    }

    pub fn close_retaining(mut self) -> AndroidReplacementJournalTerminal {
        let facts = self.facts();
        let completion=self.completion_snapshot();
        let originals = self.original.take().expect("single original close").close_retaining();
        let terminal_error = (Instant::now() >= self.deadline).then(||
            io::Error::new(io::ErrorKind::TimedOut, "retained Journal close exceeded original deadline"));
        AndroidReplacementJournalTerminal { facts, intent: self.intent.take(),
            intent_readback: self.intent_readback, postlink_intent_readback: self.postlink_intent_readback,
            originals, terminal_error, completion }
    }
}

impl Drop for AndroidReplacementJournalSqlite {
    fn drop(&mut self) {
        if self.original.is_some() {
            // Keep partial intent alongside the exact same raw graph on unwind
            // or abandonment. No automatic SQL close, unlink or replay occurs.
            let _ = Box::leak(Box::new((self.original.take(), self.intent.take(), self.attempt.take(),
                self.intent_readback, self.postlink_intent_readback)));
        }
    }
}

fn validate_intent_input(exact: &str, attempt: &str) -> io::Result<()> {
    if exact.is_empty() || exact.len() > MAX_INTENT || attempt.len() != 32
        || !attempt.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(refuse("retained Journal bounded exact v2 intent/attempt required"));
    }
    Ok(())
}

fn verify_native_lease(cas:&Connection,exact:&str,content:&str)->io::Result<()> {
    if cas.is_autocommit() {return Err(refuse("REPLACE native action requires actual original CAS read lease"));}
    let observed:Option<String>=cas.query_row(
        "SELECT CASE WHEN length(CAST(value AS BLOB)) BETWEEN 1 AND 16777216 THEN value ELSE NULL END FROM local_state WHERE key=?1",
        [KEY],|row|row.get(0)).map_err(io::Error::other)?;
    if observed.as_deref()!=Some(exact) || cas.is_autocommit() {
        return Err(refuse("REPLACE original CAS lease exact generation differs"));
    }
    verify_cas_fences(cas,content)
}

/// Bounded observations of the EXISTING phase/cursor families. This writes no
/// catalog, reconstructs no issuer and never replaces Journal's full canonical
/// Phase/Stored validator plus exact live-issued chain. Both readers must see
/// identical raw bytes and the prefix must match this graph's actual native facts.
fn verify_phase_pair(primary:&Connection,cas:&Connection,exact:&str,attempt:&str,count:u32,
    native:&super::super::retained::ReplacementCompletionFacts)->io::Result<()> {
    let first=read_phase_prefix(primary,exact,attempt,count,native)?;
    let second=read_phase_prefix(cas,exact,attempt,count,native)?;
    if first!=second {return Err(refuse("REPLACE paired original phase/cursor raw bytes differ"));}
    Ok(())
}

fn read_phase_prefix(connection:&Connection,exact:&str,attempt:&str,count:u32,
    native:&super::super::retained::ReplacementCompletionFacts)->io::Result<(Vec<String>,String)> {
    if count>4 || !connection.is_autocommit() {return Err(refuse("REPLACE bounded ended original phase reader required"));}
    let prefix=format!("original.native-create.phase.v1.{attempt}.");
    let digest=blake3::hash(exact.as_bytes()).to_hex().to_string();
    let stages=["android_replace_intent_committed","android_replace_switch_requested",
        "android_replace_payload_staged","android_replace_published_scratch_absent"];
    let mut query=connection.prepare(
        "SELECT key,length(CAST(value AS BLOB)),CASE WHEN length(CAST(value AS BLOB)) BETWEEN 1 AND 4096 THEN value ELSE NULL END
         FROM local_state WHERE substr(key,1,?1)=?2 ORDER BY key LIMIT 5").map_err(io::Error::other)?;
    let mut rows=query.query(rusqlite::params![prefix.len() as i64,prefix]).map_err(io::Error::other)?;
    let mut phases:Vec<String>=Vec::with_capacity(4);
    while let Some(row)=rows.next().map_err(io::Error::other)? {
        let key:String=row.get(0).map_err(io::Error::other)?;
        let bytes:i64=row.get(1).map_err(io::Error::other)?;
        let raw:Option<String>=row.get(2).map_err(io::Error::other)?;
        if !(1..=4096).contains(&bytes) || phases.len()>=count as usize || raw.is_none() {
            return Err(refuse("REPLACE actual phase prefix count/row bound differs"));
        }
        let raw=raw.expect("bounded original row");
        let sequence=phases.len();
        if raw.len() as i64!=bytes || key!=format!("{prefix}{sequence:04}") {
            return Err(refuse("REPLACE actual contiguous phase key/bytes differ"));
        }
        let (version,actual_attempt,actual_sequence,predecessor,stage,reservation_digest,intent_digest,
            file_key,parent_key,payload,payload_bytes,absent,types):
            (i64,String,i64,Option<String>,String,String,String,Option<String>,Option<String>,Option<String>,i64,String,bool)=
            connection.query_row(
                "SELECT json_extract(?1,'$.version'),json_extract(?1,'$.attempt'),json_extract(?1,'$.sequence'),
                 json_extract(?1,'$.predecessor'),json_extract(?1,'$.stage'),json_extract(?1,'$.original_reservation_digest'),
                 json_extract(?1,'$.intent_digest'),json_extract(?1,'$.original_file_key'),json_extract(?1,'$.original_parent_key'),
                 json_extract(?1,'$.payload_digest'),json_extract(?1,'$.payload_bytes'),json_type(?1,'$.original_create_slot_absent'),
                 json_type(?1,'$.version')='integer' AND json_type(?1,'$.sequence')='integer'
                 AND json_type(?1,'$.payload_bytes')='integer'
                 AND json_type(?1,'$.attempt')='text' AND json_type(?1,'$.stage')='text'
                 AND json_type(?1,'$.original_reservation_digest')='text' AND json_type(?1,'$.intent_digest')='text'
                 AND json_type(?1,'$.predecessor') IN ('null','text')
                 AND json_type(?1,'$.original_file_key') IN ('null','array')
                 AND json_type(?1,'$.original_parent_key') IN ('null','array')
                 AND json_type(?1,'$.payload_digest') IN ('null','text')",
                [&raw],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,
                    r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?,r.get(11)?,r.get(12)?))).map_err(io::Error::other)?;
        let expected_predecessor=phases.last().map(|prior|blake3::hash(prior.as_bytes()).to_hex().to_string());
        if version!=2 || actual_attempt!=attempt || actual_sequence!=sequence as i64 || !types
            || stage!=stages[sequence] || reservation_digest!=digest || intent_digest!=digest
            || predecessor!=expected_predecessor || absent!=if sequence==3 {"true"}else{"false"} {
            return Err(refuse("REPLACE original phase schema/scope/intent/predecessor differs"));
        }
        if sequence<2 {
            if file_key.is_some() || parent_key.is_some() || payload.is_some() || payload_bytes!=0 {
                return Err(refuse("REPLACE pre-native phase claims result"));
            }
        } else {
            let new=native.new_identity.ok_or_else(||refuse("REPLACE actual new identity absent"))?;
            let parent=native.target_parent_identity.ok_or_else(||refuse("REPLACE actual held parent absent"))?;
            if !native.payload_verified || !native.file_synced || !native.scratch_parent_synced
                || !native.scratch_link_succeeded || native.bytes_written!=native.payload_bytes
                || sequence==3 && !native.final_verified
                || file_key.as_deref()!=Some(format!("[{},{}]",new.0,new.1).as_str())
                || parent_key.as_deref()!=Some(format!("[{},{}]",parent.0,parent.1).as_str())
                || payload.as_deref()!=native.payload_digest.as_deref() || payload_bytes<0
                || payload_bytes as u64!=native.payload_bytes {
                return Err(refuse("REPLACE phase differs from actual staged/final original graph"));
            }
        }
        phases.push(raw);
    }
    if phases.len()!=count as usize {return Err(refuse("REPLACE actual phase prefix incomplete"));}
    let cursor_key=format!("original.native-create.cursor.v1.{attempt}");
    let raw:Option<String>=connection.query_row(
        "SELECT CASE WHEN length(CAST(value AS BLOB)) BETWEEN 1 AND 4096 THEN value ELSE NULL END FROM local_state WHERE key=?1",
        [&cursor_key],|row|row.get(0)).map_err(io::Error::other)?;
    let raw=raw.ok_or_else(||refuse("REPLACE original cursor bound differs"))?;
    let (version,actual_attempt,reservation,actual_count,tail,types):(i64,String,String,i64,Option<String>,bool)=
        connection.query_row(
            "SELECT json_extract(?1,'$.version'),json_extract(?1,'$.attempt'),json_extract(?1,'$.reservation_digest'),
             json_extract(?1,'$.phase_count'),json_extract(?1,'$.tail_digest'),json_type(?1,'$.version')='integer'
             AND json_type(?1,'$.phase_count')='integer' AND json_type(?1,'$.attempt')='text'
             AND json_type(?1,'$.reservation_digest')='text' AND json_type(?1,'$.tail_digest') IN ('null','text')",
            [&raw],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(io::Error::other)?;
    let expected_tail=phases.last().map(|phase|blake3::hash(phase.as_bytes()).to_hex().to_string());
    if !types || version!=1 || actual_attempt!=attempt || reservation!=digest || actual_count!=i64::from(count)
        || tail!=expected_tail || !connection.is_autocommit() {
        return Err(refuse("REPLACE actual original cursor differs from exact phase prefix"));
    }
    Ok((phases,raw))
}

fn verify_new_content(state: &std::rc::Rc<super::State>, binding: &Binding,
    cas:&Connection,deadline: Instant) -> io::Result<()> {
    if !cas.is_autocommit() || Instant::now()>=deadline {
        return Err(refuse("REPLACE finite fresh original CAS read lease required"));
    }
    state.work()?;
    let mut lease=rusqlite::Transaction::new_unchecked(cas,rusqlite::TransactionBehavior::Deferred)
        .map_err(io::Error::other)?;
    lease.set_drop_behavior(rusqlite::DropBehavior::Ignore);
    let work=(||->io::Result<()> {
        verify_cas_fences(&lease,&binding.new_content)?;
        let mut actor = super::cas_actor::AndroidCasIo {
            state: state.clone(), deadline, content: binding.new_content.clone(),
            length: binding.new_length, _loan: std::marker::PhantomData,
        };
        let _ = actor.read()?.ok_or_else(|| refuse("retained Journal same original new CAS disappeared"))?;
        verify_cas_fences(&lease,&binding.new_content)?;
        state.work()?;
        if Instant::now()>=deadline {return Err(refuse("REPLACE original CAS read lease work deadline"));}
        Ok(())
    })();
    let terminal=lease.rollback().map_err(io::Error::other);
    match(work,terminal) {
        (Err(first),Err(later))=>{
            // State owns both actual errors in original order through its real
            // terminal; outer wrappers may share the first view again, never
            // substitute a fabricated rollback result or discard the later.
            let reported=state.note(first);let _=state.note(later);Err(reported)
        },
        (Err(first),_)=>Err(first),(_,Err(error))=>Err(error),_=>Ok(()),
    }
}

/// Same two active-fence predicates as JournalReadView::require_cas_access.
/// This is a read observer, not schema validation/initialization or an issuer:
/// real business prepare/catalog and Journal's native-action leases remain
/// mandatory. Missing/malformed tables fail closed through actual SQLite.
fn verify_cas_fences(cas:&Connection,content:&str)->io::Result<()> {
    if cas.is_autocommit() {return Err(refuse("REPLACE CAS fence needs actual original transaction"));}
    let fenced:bool=cas.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.storage_retirement_requests r WHERE r.content_id=?1
         AND NOT EXISTS(SELECT 1 FROM main.storage_retirement_cancellations c WHERE c.request_id=r.request_id))
         OR EXISTS(SELECT 1 FROM main.gc_executions e WHERE e.content_id=?1
         AND NOT EXISTS(SELECT 1 FROM main.gc_execution_aborts b WHERE b.execution_id=e.execution_id)
         AND NOT EXISTS(SELECT 1 FROM main.gc_execution_deletions d WHERE d.execution_id=e.execution_id))",
        [content],|row|row.get(0)).map_err(io::Error::other)?;
    if fenced || cas.is_autocommit() {return Err(refuse("REPLACE original CAS object fenced by retirement or GC"));}
    Ok(())
}

fn require_no_pending(primary: &Connection, cas: &Connection) -> io::Result<()> {
    for connection in [primary, cas] {
        if !connection.is_autocommit() { return Err(refuse("retained Journal pre-intent transaction not ended")); }
        let present: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_state WHERE key=?1)", [KEY], |row| row.get(0))
            .map_err(io::Error::other)?;
        if present { return Err(refuse("retained Journal cannot adopt an existing pending reservation")); }
    }
    Ok(())
}

fn verify_pair(primary: &Connection, cas: &Connection, exact: &str, attempt: &str,
    binding: &Binding) -> io::Result<()> {
    validate_intent_input(exact, attempt)?;
    if !primary.is_autocommit() || !cas.is_autocommit() {
        return Err(refuse("retained Journal requires both original transactions explicitly ended"));
    }
    for connection in [primary, cas] {
        // This is a read of the EXISTING reservation family, not another
        // catalog or new Stored codec. Bind the selected original preimage and
        // the actual verified single-CAS successor; the full writer retains
        // responsibility for complete-plan/canonical/capacity validation.
        let (actual, version, actual_attempt, old_count, new_count): (Option<String>, i64, String, i64, i64) = connection.query_row(
            "SELECT CASE WHEN length(CAST(r.value AS BLOB)) BETWEEN 1 AND 16777216 THEN r.value ELSE NULL END,
             json_extract(r.value,'$.version'),json_extract(r.value,'$.attempt'),
             (SELECT count(*) FROM json_each(r.value,'$.baseline.entries') e
              WHERE json_extract(e.value,'$.path')=?2 AND json_extract(e.value,'$.kind')='file'
               AND json_extract(e.value,'$.content.content_id')=?3 AND json_extract(e.value,'$.content.length')=?4),
             (SELECT count(*) FROM json_each(r.value,'$.planned.entries') e
              WHERE json_extract(e.value,'$.path')=?2 AND json_extract(e.value,'$.kind')='file'
               AND json_extract(e.value,'$.content.content_id')=?5 AND json_extract(e.value,'$.content.length')=?6
               AND json_array_length(json_extract(e.value,'$.content.chunks'))=1
               AND json_extract(e.value,'$.content.chunks[0].content_id')=?5
               AND json_extract(e.value,'$.content.chunks[0].length')=?6)
             FROM local_state r WHERE r.key=?1",
            rusqlite::params![KEY, binding.old.path,
                binding.old.content.as_deref().ok_or_else(|| refuse("retained original content absent"))?,
                binding.old.length as i64, binding.new_content, i64::from(binding.new_length)],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))
            .map_err(io::Error::other)?;
        if actual.as_deref() != Some(exact) || version != 2 || actual_attempt != attempt
            || old_count != 1 || new_count != 1 || binding.old.content.as_deref() == Some(binding.new_content.as_str()) {
            return Err(refuse("retained Journal original paired committed v2 intent differs"));
        }
    }
    if !primary.is_autocommit() || !cas.is_autocommit() {
        return Err(refuse("retained Journal original readback left a transaction"));
    }
    Ok(())
}
