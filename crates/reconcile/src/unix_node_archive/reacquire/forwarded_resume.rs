//! Explicit resume of a proven completed prefix, including a closed checkpoint.
//! An uncertain in-step native/SQL/receipt failure cannot become a checkpoint.
use super::*;
use sync_extend_journal::{OriginalUnixTransitionInput, OriginalUnixTransitionRecord};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::unix_node_archive) struct PendingForwardedPage {
    envelope: ContentId,
    request: ContentId,
    before: ContentId,
    operations: usize,
    generation: u32,
    first_turn: u32,
    first_local_turn: u32,
    #[serde(deserialize_with = "completed_steps")]
    steps: Vec<CompletedStep>,
    pub(in crate::unix_node_archive::reacquire) completed: usize,
    pub(in crate::unix_node_archive::reacquire) resumable: bool,
}
#[derive(Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletedStep {
    generation: u32,
    turn: u32,
    local_turn: u32,
}
fn completed_steps<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<CompletedStep>, D::Error> {
    struct Steps;
    impl<'de> serde::de::Visitor<'de> for Steps {
        type Value = Vec<CompletedStep>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("at most 64 completed original steps")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let maximum = sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH;
            if sequence.size_hint().is_some_and(|n| n > maximum) {
                return Err(serde::de::Error::custom("completed original step bound"));
            }
            let mut values = Vec::new();
            while values.len() < maximum {
                let Some(value) = sequence.next_element()? else {
                    return Ok(values);
                };
                values.push(value);
            }
            if sequence.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom("completed original step bound"));
            }
            Ok(values)
        }
    }
    deserializer.deserialize_seq(Steps)
}
impl PendingForwardedPage {
    fn envelope_digest(envelope: &ForwardedPageEnvelope) -> Result<ContentId> {
        let bytes = serde_json::to_vec(envelope)?;
        if bytes.len() > sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH_BYTES {
            return Err(ReconcileError::ResourceLimit(
                "Unix original pending envelope byte bound",
            ));
        }
        Ok(ContentId::hash(&bytes))
    }
    pub(super) fn new(
        envelope: &ForwardedPageEnvelope,
        record: &budget::Record,
        local_turn: u32,
    ) -> Result<Self> {
        Ok(Self {
            envelope: Self::envelope_digest(envelope)?,
            request: envelope
                .signed_page
                .page
                .request_id()
                .map_err(|_| ReconcileError::Invariant("Unix original pending request"))?,
            before: record.rows.clone(),
            operations: envelope.signed_page.page.operations.len(),
            generation: record.generation,
            first_turn: record.turns,
            first_local_turn: local_turn,
            steps: Vec::new(),
            completed: 0,
            resumable: true,
        })
    }
    pub(in crate::unix_node_archive) fn validate(&self, record: &budget::Record) -> Result<()> {
        if !self.resumable
            || self.completed == 0
            || self.completed != self.steps.len()
            || self.completed >= self.operations
            || self.operations > sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH
            || self.steps.first().is_none_or(|step| {
                step.generation != self.generation
                    || step.turn != self.first_turn
                    || step.local_turn != self.first_local_turn
            })
            || self.steps.iter().any(|step| {
                step.generation >= record.generation
                    || step.turn >= record.turns
                    || step.local_turn >= budget::MAX_TURNS
            })
            || self.steps.windows(2).any(|pair| {
                pair[0].generation > pair[1].generation
                    || pair[0].turn.checked_add(1) != Some(pair[1].turn)
                    || if pair[0].generation == pair[1].generation {
                        pair[0].local_turn.checked_add(1) != Some(pair[1].local_turn)
                    } else {
                        pair[1].local_turn != 0
                    }
            })
            || self.steps.last().and_then(|step| step.turn.checked_add(1)) != Some(record.turns)
            || self.first_turn.checked_add(self.completed as u32) != Some(record.turns)
        {
            return Err(ReconcileError::Invariant(
                "bounded complete original page checkpoint",
            ));
        }
        Ok(())
    }
    /// Descriptive reservation only. Global turn width bounds local turn width.
    pub(super) fn project_step(&mut self, generation: u32, turn: u32) {
        let local_turn = self
            .steps
            .last()
            .filter(|step| step.generation == generation)
            .map_or(
                if generation == self.generation {
                    self.first_local_turn
                } else {
                    0
                },
                |step| step.local_turn + 1,
            );
        self.steps.push(CompletedStep {
            generation,
            turn,
            local_turn,
        });
        self.completed += 1;
    }
    pub(in crate::unix_node_archive::reacquire) fn request(&self) -> &ContentId {
        &self.request
    }
    pub(in crate::unix_node_archive::reacquire) fn verify_envelope(
        &self,
        envelope: &ForwardedPageEnvelope,
    ) -> Result<()> {
        if self.envelope != Self::envelope_digest(envelope)?
            || self.operations != envelope.signed_page.page.operations.len()
            || envelope
                .signed_page
                .page
                .request_id()
                .map_err(|_| ReconcileError::Invariant("checkpoint original request"))?
                != self.request
        {
            return Err(ReconcileError::Invariant(
                "checkpoint exact saved original envelope",
            ));
        }
        Ok(())
    }
    pub(in crate::unix_node_archive::reacquire) fn verify_record(
        &self,
        record: &budget::Record,
        read: &impl Fn(&Slot, usize) -> Result<Vec<u8>>,
    ) -> Result<()> {
        self.validate(record)?;
        let mut frontier = self.before.clone();
        let keys: Vec<_> = std::iter::once(&record.namespace)
            .chain(std::iter::once(&record.data))
            .chain(record.database.iter())
            .map(|key| {
                let key = key.described();
                (key.device, key.inode, key.uid)
            })
            .collect();
        for (index, step) in self.steps.iter().enumerate() {
            let receipt_name = format!("unix-ordered-{}-{}.receipt", step.generation, step.turn);
            let intent_name = format!("unix-forwarded-{}-{}.intent", step.generation, step.turn);
            for (role, name) in [
                ("ordered_receipt", &receipt_name),
                ("forwarded_intent", &intent_name),
            ] {
                if !record
                    .objects
                    .iter()
                    .any(|o| o.role == role && o.path == *name)
                {
                    return Err(ReconcileError::Invariant(
                        "checkpoint original member absent",
                    ));
                }
            }
            let receipt: OriginalUnixTransitionRecord =
                serde_json::from_slice(&read(&Slot::new(true, &[&receipt_name]), 65536)?)?;
            let intent = read(&Slot::new(true, &[&intent_name]), 4096)?;
            if receipt.tag != "sync-extend.original-unix-ordered-transition.v2"
                || receipt.space != record.space
                || receipt.keys.as_slice() != keys.as_slice()
                || receipt.turn != step.local_turn
                || receipt.before != frontier
                || receipt.intent != ContentId::hash(&intent)
                || !matches!(&receipt.input,OriginalUnixTransitionInput::ForwardedFileStep{request,index:actual,..}
                    if request==&self.request && *actual==index as u32)
            {
                return Err(ReconcileError::Invariant(
                    "checkpoint complete original ordered chain",
                ));
            }
            frontier = receipt.after;
        }
        if frontier != record.rows {
            return Err(ReconcileError::Invariant("checkpoint exact rows frontier"));
        }
        Ok(())
    }
    pub(in crate::unix_node_archive::reacquire) fn verify_successor(
        &self,
        previous: &budget::Record,
        current: &budget::Record,
        read: &impl Fn(&Slot, usize) -> Result<Vec<u8>>,
    ) -> Result<()> {
        self.validate(previous)?;
        let delta = current
            .turns
            .checked_sub(previous.turns)
            .ok_or(ReconcileError::Invariant("checkpoint turn regression"))?
            as usize;
        let remaining = self.operations - self.completed;
        let consumed = if let Some(next) = current
            .pending_forwarded
            .as_ref()
            .filter(|next| next.request == self.request)
        {
            if self.envelope != next.envelope
                || self.request != next.request
                || self.before != next.before
                || self.operations != next.operations
                || self.generation != next.generation
                || self.first_turn != next.first_turn
                || self.first_local_turn != next.first_local_turn
                || next.steps.len() < self.steps.len()
                || next.steps[..self.steps.len()] != self.steps
                || next.completed != self.completed + delta
            {
                return Err(ReconcileError::Invariant(
                    "checkpoint successor exact original prefix",
                ));
            }
            delta
        } else {
            if delta < remaining {
                return Err(ReconcileError::Invariant(
                    "checkpoint disappeared before complete original page",
                ));
            }
            if current
                .pending_forwarded
                .as_ref()
                .is_some_and(|next| next.first_turn < previous.turns + remaining as u32)
            {
                return Err(ReconcileError::Invariant(
                    "successor page overlapped pending original page",
                ));
            }
            remaining
        };
        for offset in 0..consumed {
            let name = format!(
                "unix-ordered-{}-{}.receipt",
                previous.generation,
                previous.turns + offset as u32
            );
            let receipt: OriginalUnixTransitionRecord =
                serde_json::from_slice(&read(&Slot::new(true, &[&name]), 65536)?)?;
            if !matches!(&receipt.input,OriginalUnixTransitionInput::ForwardedFileStep{request,index,..}
                if request==&self.request && *index as usize==self.completed+offset)
            {
                return Err(ReconcileError::Invariant(
                    "checkpoint successor skipped original operation",
                ));
            }
        }
        Ok(())
    }
}

impl ReacquiredOriginalUnixNode<'_, '_> {
    /// Descriptive progress only; a pending page still excludes ordinary work.
    pub fn pending_forwarded_progress(&self) -> Option<(usize, usize)> {
        self.pending_forwarded
            .as_ref()
            .map(|pending| (pending.completed, pending.operations))
    }
    /// Continue an explicitly suspended or pre-intent-refused page using only
    /// this same live Journal, native descriptors, original intents and receipts.
    /// The input map covers exactly the remaining Put contents. A refused
    /// resume retains the pending page and poison; it produces no Applied.
    /// Resume on an already-live owner; closed generations must enter through
    /// OriginalUnixForwardedRequest::apply for pre-writer request validation.
    pub fn resume_forwarded_file_page(
        &mut self,
        envelope: &ForwardedPageEnvelope,
        contents: &BTreeMap<ContentId, Vec<u8>>,
        limits: &sync_extend_core_model::limits::LocalLimits,
        maximum_steps: usize,
    ) -> Result<Option<SignedOriginalPageAppliedReceipt>> {
        limits.validate()?;
        if !(1..=128).contains(&maximum_steps) {
            return Err(ReconcileError::Invariant(
                "Unix bounded original resume steps required",
            ));
        }
        let start = self.verify_forwarded_completed_prefix(envelope)?;
        // Only the exact safe prefix audit can temporarily reopen ordinary
        // methods. All errors below restore poison before returning control.
        self.poisoned = false;
        // The immutable old frame retains its checkpoint. Current planning
        // reserves the actual suffix and a newly selected close independently.
        self.record.pending_forwarded = None;
        let result = (|| -> Result<_> {
            let page = &envelope.signed_page.page;
            let origin = self.read_transport_peer(&page.origin_device)?;
            let forwarder = self.read_transport_peer(&page.forwarding_device)?;
            if origin != envelope.origin
                || forwarder != envelope.forwarder
                || self.transport_identity()?.peer_identity() != &envelope.receiver
            {
                return Err(ReconcileError::Invariant(
                    "Unix resumed original independent approvals differ",
                ));
            }
            self.journal
                .as_mut()
                .expect("same resumed Journal")
                .preflight_forwarded_file_suffix(
                    envelope,
                    &origin.public_key,
                    &forwarder.public_key,
                    limits.max_storage_entries,
                    start,
                )?;
            self.preflight_forwarded_native_page(envelope, contents, limits, start)?;
            self.run_forwarded_file_suffix(envelope, contents, limits, start, maximum_steps)
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn pending_original_bytes(&self, name: &str, role: &str, maximum: usize) -> Result<Vec<u8>> {
        let slot = Slot::new(true, &[name]);
        let object = self
            .record
            .objects
            .iter()
            .find(|object| object.role == role && object.path == name)
            .ok_or(ReconcileError::Invariant(
                "Unix pending original record member absent",
            ))?;
        let (bytes, key, parent) = if let Some(file) = self.created.get(&slot) {
            (file.read_bounded()?, file.key()?, file.parent_key()?)
        } else if let Some(file) = self.observed.get(&slot) {
            (file.read_bounded()?, file.key()?, file.parent_key()?)
        } else {
            return Err(ReconcileError::Invariant(
                "Unix pending actual original file absent",
            ));
        };
        if bytes.len() > maximum
            || bytes.len() as u64 != object.bytes
            || object.original.described() != key
            || object.parent.described() != parent
            || object.digest.as_ref() != Some(&ContentId::hash(&bytes))
        {
            return Err(ReconcileError::Invariant(
                "Unix pending original file binding differs",
            ));
        }
        Ok(bytes)
    }

    pub(in crate::unix_node_archive::reacquire) fn verify_forwarded_completed_prefix(
        &mut self,
        envelope: &ForwardedPageEnvelope,
    ) -> Result<usize> {
        envelope
            .validate()
            .map_err(|_| ReconcileError::Invariant("Unix resumed page signatures"))?;
        let pending = self
            .pending_forwarded
            .as_ref()
            .ok_or(ReconcileError::Invariant(
                "Unix same live pending page absent",
            ))?;
        let completed = pending.completed;
        if !self.poisoned
            || !pending.resumable
            || completed >= envelope.signed_page.page.operations.len()
            || pending.envelope != PendingForwardedPage::envelope_digest(envelope)?
            || pending.operations != envelope.signed_page.page.operations.len()
            || pending.steps.len() != completed
            || pending.first_turn.checked_add(completed as u32) != Some(self.record.turns)
            || completed == 0 && self.record.turns != pending.first_turn
            || pending
                .steps
                .last()
                .is_some_and(|step| step.turn.checked_add(1) != Some(self.record.turns))
        {
            return Err(ReconcileError::Invariant(
                "Unix exact resumable completed prefix required",
            ));
        }
        self.observe_forwarded_native()?;
        let observation = self
            .journal
            .as_mut()
            .expect("same pending Journal")
            .observe_original_session()?;
        if observation.root != self.record.root
            || observation.root != self.manifest.root()?
            || observation.rows != self.record.rows
        {
            return Err(ReconcileError::Invariant(
                "Unix pending actual Journal frontier differs",
            ));
        }
        let keys = observation.keys.map(|key| (key.device, key.inode, key.uid));
        let mut frontier = pending.before.clone();
        let mut current_session_turn = if pending.generation == self.record.generation {
            pending.first_local_turn
        } else {
            0
        };
        for (index, step) in pending.steps.iter().enumerate() {
            let turn = step.turn;
            let intent_name = format!("unix-forwarded-{}-{turn}.intent", step.generation);
            let receipt_name = format!("unix-ordered-{}-{turn}.receipt", step.generation);
            let intent = self.pending_original_bytes(&intent_name, "forwarded_intent", 4096)?;
            let receipt = self.pending_original_bytes(&receipt_name, "ordered_receipt", 65536)?;
            let record: OriginalUnixTransitionRecord = serde_json::from_slice(&receipt)?;
            if record.tag != "sync-extend.original-unix-ordered-transition.v2"
                || record.space != *self.archive.space()
                || record.keys != keys
                || record.turn != step.local_turn
                || record.before != frontier
                || record.intent != ContentId::hash(&intent)
                || !matches!(&record.input, OriginalUnixTransitionInput::ForwardedFileStep {request,index:step,..}
                    if request == &pending.request && *step == index as u32)
            {
                return Err(ReconcileError::Invariant(
                    "Unix pending original ordered prefix differs",
                ));
            }
            self.journal
                .as_mut()
                .expect("same pending Journal")
                .verify_original_transition_input(&record, &intent)?;
            frontier = record.after;
            if step.generation == self.record.generation {
                current_session_turn = step.local_turn + 1;
            }
        }
        if frontier != observation.rows || observation.local_turns != current_session_turn {
            return Err(ReconcileError::Invariant(
                "Unix pending original rows chain incomplete",
            ));
        }
        self.observe_forwarded_native()?;
        Ok(completed)
    }
    pub(super) fn remember_forwarded_completed_step(&mut self, index: usize) -> Result<()> {
        let turn = self
            .record
            .turns
            .checked_sub(1)
            .ok_or(ReconcileError::Invariant("completed prefix turn absent"))?;
        let name = format!("unix-ordered-{}-{turn}.receipt", self.record.generation);
        let receipt: OriginalUnixTransitionRecord = serde_json::from_slice(
            &self.pending_original_bytes(&name, "ordered_receipt", 65536)?,
        )?;
        let pending = self
            .pending_forwarded
            .as_mut()
            .ok_or(ReconcileError::Invariant(
                "same original pending page absent",
            ))?;
        let local_turn = pending
            .steps
            .last()
            .filter(|step| step.generation == self.record.generation)
            .map_or_else(
                || Some(if pending.generation == self.record.generation { pending.first_local_turn } else { 0 }),
                |step| step.local_turn.checked_add(1),
            );
        if pending.completed != index
            || pending.steps.len() != index
            || index >= sync_extend_core_model::operation_batch::MAX_OPERATION_BATCH
            || receipt.tag != "sync-extend.original-unix-ordered-transition.v2"
            || receipt.space != self.record.space
            || Some(receipt.turn) != local_turn
            || receipt.after != self.record.rows
            || pending.first_turn.checked_add(index as u32) != Some(turn)
            || index == 0 && receipt.before != pending.before
            || !matches!(&receipt.input, OriginalUnixTransitionInput::ForwardedFileStep {request,index:actual,..} if request==&pending.request && *actual==index as u32)
        {
            return Err(ReconcileError::Invariant(
                "actual completed original prefix step differs",
            ));
        }
        pending.steps.push(CompletedStep {
            generation: self.record.generation,
            turn,
            local_turn: receipt.turn,
        });
        pending.completed = index + 1;
        pending.resumable = true;
        self.record.pending_forwarded = None;
        Ok(())
    }
}
