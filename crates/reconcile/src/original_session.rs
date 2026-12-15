//! Finite explicitly supported originals, not general whole-space convergence.
use crate::original_session_store::SupportedOriginalSessionStore;
use crate::{LocalSpace, ReconcileError, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use sync_extend_core_model::{ContentId, Manifest, PROTOCOL_VERSION};
use sync_extend_transport::{
    Connection, ProducerKind, SignedSupportedOriginalObservation, SupportedOriginalObservation,
    SupportedOriginalSessionPlan,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    plan_id: ContentId,
    channel_binding: ContentId,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Turn {
    plan_id: ContentId,
    channel_binding: ContentId,
    coverage: [u64; 2],
    continue_work: bool,
}

#[derive(Debug, Serialize)]
pub struct SupportedOriginalScopedCompletion {
    pub local: SignedSupportedOriginalObservation,
    pub peer: SignedSupportedOriginalObservation,
}

#[derive(Debug, Serialize)]
pub struct SupportedOriginalSessionResult {
    pub plan_id: ContentId,
    pub status: &'static str,
    pub reason: String,
    pub proof_coverage: [u64; 2],
    pub durable_received: [u64; 2],
    pub durable_applied: [u64; 2],
    pub completed_rounds: u32,
    pub reserved_operation_work: u32,
    pub resumable: bool,
    pub original_native_lineage_pending: bool,
    pub scoped_completion: Option<SupportedOriginalScopedCompletion>,
    pub whole_space_converged: bool,
    pub remote_backup_complete: bool,
}

fn downgrade_expired_completion(
    result: &mut SupportedOriginalSessionResult,
    deadline: Instant,
    reason: &'static str,
) {
    if result.scoped_completion.is_some() && Instant::now() >= deadline {
        result.scoped_completion = None;
        result.status = "resumable_partial";
        result.reason = reason.into();
        result.resumable = true;
    }
}

impl LocalSpace {
    pub(crate) fn record_supported_original_attempt_failure(
        &self,
        plan: &SupportedOriginalSessionPlan,
        request: &ContentId,
        error: &ReconcileError,
        deadline_exhausted: bool,
    ) -> Result<()> {
        let store = SupportedOriginalSessionStore::open(&self.data_dir, plan)?;
        let mut text = error.to_string();
        while text.len() > 4096 { text.pop(); }
        store.record_terminal(&serde_json::json!({"status":"original_attempt_stopped", "plan_id":plan.id()?,
            "original_page_request":request,"error":text,"deadline_exhausted":deadline_exhausted,
            "scoped_completion":null,"whole_space_converged":false,"original_lineage_retained":true}))?;
        Ok(())
    }

    pub(crate) fn validate_supported_original_incoming_page(
        &self,
        plan: &SupportedOriginalSessionPlan,
        page: &sync_extend_transport::OriginalOperationPage,
    ) -> Result<()> {
        plan.validate_page(page)?;
        let mut existing = BTreeMap::new();
        for row in self.journal.original_session_history(&self.space_id, 8192, 64 * 1024 * 1024)? {
            if row.operation.payload.origin_device_id == page.origin_device {
                existing.insert(row.operation.payload.origin_seq, row.operation);
            }
        }
        for signed in &page.operations {
            let sequence = signed.operation.payload.origin_seq;
            if let Some(old) = existing.insert(sequence, signed.operation.clone()) {
                if old != signed.operation {
                    return Err(ReconcileError::Invariant("supported session incoming original differs from actual Journal"));
                }
            }
        }
        let mut bytes = 0u64;
        for operation in existing.values() {
            bytes = bytes.checked_add(plan.validate_operation(operation)?)
                .filter(|n| *n <= plan.budget.max_origin_content_bytes)
                .ok_or(ReconcileError::ResourceLimit("supported session cumulative content before admission"))?;
        }
        Ok(())
    }

    /// Current actual Journal identity, rows, provenance and applied frontier.
    /// Evidence files are observations, never authority to advance either cursor.
    fn supported_session_history(
        &self,
        store: &SupportedOriginalSessionStore,
        complete: bool,
    ) -> Result<(Manifest, [u64; 2])> {
        self.verify_root()?;
        let plan = &store.plan;
        let own = plan.index(self.transport_identity()?.peer_identity())?;
        if self.space_id != plan.space_id
            || self.journal.state("space_id")?.as_deref() != Some(self.space_id.as_str())
            || self.journal.state("device_id")?.as_deref() != Some(self.device_id.as_str())
            || self.read_transport_peer(&plan.origins[1 - own].peer.device_id)?
                != plan.origins[1 - own].peer
        {
            return Err(ReconcileError::Invariant(
                "supported session current Journal/approval identity",
            ));
        }
        let rows = self
            .journal
            .original_session_history(&self.space_id, 8192, 64 * 1024 * 1024)?;
        let mut operations = BTreeMap::new();
        let mut last = [0u64; 2];
        let mut content = [0u64; 2];
        for row in rows {
            let op = row.operation;
            let origin = plan
                .origins
                .iter()
                .position(|o| o.peer.device_id == op.payload.origin_device_id)
                .ok_or(ReconcileError::Invariant(
                    "supported session third origin refused",
                ))?;
            content[origin] = content[origin]
                .checked_add(plan.validate_operation(&op)?)
                .filter(|b| *b <= plan.budget.max_origin_content_bytes)
                .ok_or(ReconcileError::ResourceLimit(
                    "supported session actual history content bound",
                ))?;
            if op.payload.origin_seq != last[origin] + 1 || (complete && !row.materialized) {
                return Err(ReconcileError::Invariant(
                    "supported session gap/pending actual Journal row",
                ));
            }
            last[origin] = op.payload.origin_seq;
            operations.insert(op.op_id.clone(), op);
        }
        let manifest = self.manifest()?.ok_or(ReconcileError::Invariant(
            "supported session applied baseline absent",
        ))?;
        if manifest
            .version_vector
            .0
            .iter()
            .any(|(d, _)| !plan.origins.iter().any(|o| &o.peer.device_id == d))
        {
            return Err(ReconcileError::Invariant(
                "supported session third applied origin refused",
            ));
        }
        let mut received = [0; 2];
        for i in 0..2 {
            received[i] = self
                .journal
                .cursor(&self.space_id, &plan.origins[i].peer.device_id)?;
            let applied = manifest.version_vector.get(&plan.origins[i].peer.device_id);
            if received[i] > last[i]
                || received[i] > plan.origins[i].advertised_tip
                || applied > received[i]
                || (i == own
                    && (last[i] != plan.origins[i].advertised_tip || received[i] != last[i]))
                || (i != own && store.coverage[i] > applied)
                || (complete
                    && (last[i] != plan.origins[i].advertised_tip
                        || applied != last[i]
                        || received[i] != last[i]))
            {
                return Err(ReconcileError::Invariant(
                    "supported session current durable frontier differs",
                ));
            }
            for proof in &store.proofs[i] {
                proof.validate(plan, i)?;
                for signed in &proof.page.page.operations {
                    if operations.get(&signed.operation.op_id) != Some(&signed.operation) {
                        return Err(ReconcileError::Invariant(
                            "supported session evidence differs from actual Journal",
                        ));
                    }
                    if i != own
                        && self.journal.original_provenance(
                            &self.space_id,
                            &plan.origins[i].peer.device_id,
                            signed.operation.payload.origin_seq,
                        )? != Some(sync_extend_journal::RemotePublicationProof {
                            public_key: plan.origins[i].peer.public_key,
                            operation: signed.operation.clone(),
                            signature: signed.signature.clone(),
                        })
                    {
                        return Err(ReconcileError::Invariant(
                            "supported session actual original provenance differs",
                        ));
                    }
                }
            }
        }
        if complete {
            self.journal.require_no_conflict_resolution()?;
            if !self.conflict_resolution_admissions()?.is_empty()
                || self.original_worker_has_pending_native()?
            {
                return Err(ReconcileError::Invariant(
                    "supported session pending native/conflict lineage",
                ));
            }
            self.require_no_mutation()?;
            self.observe_original_native_baseline(&manifest)?;
            if self.read_transport_peer(&plan.origins[1-own].peer.device_id)? != plan.origins[1-own].peer
                || self.manifest()?.as_ref() != Some(&manifest)
            {
                return Err(ReconcileError::Unstable);
            }
            self.verify_root()?;
        }
        Ok((manifest, received))
    }

    fn supported_session_result(
        &self,
        store: &SupportedOriginalSessionStore,
        reason: String,
        rounds: u32,
        work: u32,
        completion: Option<SupportedOriginalScopedCompletion>,
    ) -> Result<SupportedOriginalSessionResult> {
        let (manifest, received) = self.supported_session_history(store, false)?;
        let complete = completion.is_some();
        let pending = self.original_worker_has_pending_native()?;
        if let Some(completion) = &completion {
            if pending || completion.local.observation.applied_snapshot != manifest.root()?
                || completion.local.observation.applied_vector != manifest.version_vector
                || completion.local.observation.received != received
            { return Err(ReconcileError::Unstable); }
        }
        Ok(SupportedOriginalSessionResult {
            plan_id: store.plan.id()?,
            status: if complete {
                "supported_scope_complete"
            } else {
                "resumable_partial"
            },
            reason,
            proof_coverage: store.coverage,
            durable_received: received,
            durable_applied: std::array::from_fn(|i| {
                manifest
                    .version_vector
                    .get(&store.plan.origins[i].peer.device_id)
            }),
            completed_rounds: rounds,
            reserved_operation_work: work,
            resumable: !complete,
            original_native_lineage_pending: pending,
            scoped_completion: completion,
            whole_space_converged: false,
            remote_backup_complete: false,
        })
    }

    pub async fn exchange_supported_original_session(
        &mut self,
        connection: &mut Connection,
        plan: &SupportedOriginalSessionPlan,
    ) -> Result<SupportedOriginalSessionResult> {
        self.supported_original_session(connection, plan, true)
            .await
    }

    pub async fn serve_supported_original_session(
        &mut self,
        connection: &mut Connection,
        plan: &SupportedOriginalSessionPlan,
    ) -> Result<SupportedOriginalSessionResult> {
        self.supported_original_session(connection, plan, false)
            .await
    }

    async fn supported_original_session(
        &mut self,
        connection: &mut Connection,
        plan: &SupportedOriginalSessionPlan,
        initiator: bool,
    ) -> Result<SupportedOriginalSessionResult> {
        plan.validate()?;
        let own = plan.index(self.transport_identity()?.peer_identity())?;
        if connection.peer_identity() != &plan.origins[1 - own].peer {
            return Err(ReconcileError::Invariant(
                "supported session connection is not approved plan peer",
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(u64::from(plan.budget.seconds));
        connection.restrict_application_deadline(deadline)?;
        let plan_id = plan.id()?;
        let mut store = SupportedOriginalSessionStore::open(&self.data_dir, plan)?;
        // Audit before reopening any retained native lineage. Recovery itself is
        // included in the typed bounded attempt below, not an unbudgeted preface.
        self.supported_session_history(&store, false)?;
        let mut rounds = 0;
        let mut work = 0;
        let attempt = self
            .supported_session_inner(
                connection,
                &mut store,
                initiator,
                deadline,
                &mut rounds,
                &mut work,
            )
            .await;
        let mut result = match attempt {
            Ok(result) => result,
            Err(error) => {
                let retryable = matches!(&error, ReconcileError::Transport(e)
                    if crate::original_worker_transport_retryable(e) || matches!(e, sync_extend_transport::TransportError::Protocol("supported session deadline")));
                if !retryable {
                    if let Err(audit_error) = store.record_terminal(&serde_json::json!({"status":"refused", "plan_id":&plan_id,
                        "error":error.to_string(),"scoped_completion":null,"whole_space_converged":false})) {
                        eprintln!("supported session secondary audit persistence failure: {audit_error}");
                    }
                    return Err(error);
                }
                self.supported_session_result(
                    &store,
                    format!("bounded invocation stopped: {error}"),
                    rounds,
                    work,
                    None,
                )?
            }
        };
        downgrade_expired_completion(
            &mut result,
            deadline,
            "time budget exhausted during final current-state validation",
        );
        store.record_terminal(&serde_json::json!({
            "phase": "pre_return_candidate",
            "terminal_api_decision": false,
            "returned_to_caller": false,
            "candidate": &result,
            "qualification": "evidence only; the later API return decides this invocation"
        }))?;
        // Include retained proof destruction in planned synchronous work.
        drop(store);
        drop(plan_id);
        downgrade_expired_completion(
            &mut result,
            deadline,
            "time budget exhausted during candidate persistence or finalization",
        );
        // No further planned filesystem/history/signature/native work.
        Ok(result)
    }

    async fn supported_session_inner(
        &mut self,
        connection: &mut Connection,
        store: &mut SupportedOriginalSessionStore,
        initiator: bool,
        deadline: Instant,
        rounds: &mut u32,
        work: &mut u32,
    ) -> Result<SupportedOriginalSessionResult> {
        let plan = store.plan.clone();
        let own = plan.index(self.transport_identity()?.peer_identity())?;
        if Instant::now() >= deadline {
            return self.supported_session_result(store, "time budget exhausted before original recovery".into(), *rounds, *work, None);
        }
        self.resume_supported_original_session(&plan, deadline, work)?;
        self.supported_session_history(store, false)?;
        let hello = Hello {
            plan_id: plan.id()?,
            channel_binding: connection.channel_binding().clone(),
        };
        let peer: Hello = exchange_control(connection, &hello, initiator).await?;
        if peer.plan_id != hello.plan_id || peer.channel_binding != hello.channel_binding {
            return Err(ReconcileError::Invariant(
                "supported session exact plan/barrier differs",
            ));
        }
        loop {
            self.supported_session_history(store, false)?;
            let local = Turn {
                plan_id: plan.id()?,
                channel_binding: connection.channel_binding().clone(),
                coverage: store.coverage,
                continue_work: *rounds < plan.budget.rounds
                    && *work + 128 <= plan.budget.operations
                    && Instant::now() < deadline,
            };
            let peer: Turn = exchange_control(connection, &local, initiator).await?;
            if peer.plan_id != local.plan_id
                || peer.channel_binding != local.channel_binding
                || (0..2).any(|i| peer.coverage[i] > plan.origins[i].advertised_tip)
            {
                return Err(ReconcileError::Invariant(
                    "supported session peer progress scope",
                ));
            }
            let after = std::array::from_fn(|i| {
                let cursor = local.coverage[i].min(peer.coverage[i]);
                (cursor < plan.origins[i].advertised_tip).then_some(cursor)
            });
            if after.iter().all(Option::is_none) {
                let (manifest, received) = self.supported_session_history(store, true)?;
                // A synchronous original native observation may exceed the admission
                // deadline. Never mint completion after that overrun.
                if Instant::now() >= deadline {
                    return self.supported_session_result(
                        store,
                        "time budget exhausted after actual native observation".into(),
                        *rounds,
                        *work,
                        None,
                    );
                }
                let observation = SignedSupportedOriginalObservation::sign(
                    &self.transport_identity()?,
                    &plan,
                    SupportedOriginalObservation {
                        protocol_version: PROTOCOL_VERSION,
                        plan_id: plan.id()?,
                        observer: self.device_id.clone(),
                        channel_binding: connection.channel_binding().clone(),
                        received,
                        applied: std::array::from_fn(|i| {
                            manifest.version_vector.get(&plan.origins[i].peer.device_id)
                        }),
                        proof_coverage: store.coverage,
                        applied_snapshot: manifest.root()?,
                        applied_vector: manifest.version_vector,
                        native_lineage_clear: true,
                        supported_scope_complete: true,
                    },
                )?;
                if Instant::now() >= deadline {
                    return self.supported_session_result(
                        store,
                        "time budget exhausted while signing completion candidate".into(),
                        *rounds,
                        *work,
                        None,
                    );
                }
                let peer_observation: SignedSupportedOriginalObservation =
                    exchange_control(connection, &observation, initiator).await?;
                peer_observation.verify(
                    &plan,
                    &plan.origins[1 - own].peer,
                    connection.channel_binding(),
                )?;
                if peer_observation.observation.applied_snapshot
                    != observation.observation.applied_snapshot
                    || peer_observation.observation.applied_vector
                        != observation.observation.applied_vector
                {
                    return Err(ReconcileError::Invariant(
                        "supported session terminal actual snapshots differ",
                    ));
                }
                // Recheck actual Journal, native tree, current approval and deadline
                // after the remote observation, not only before waiting for it.
                self.supported_session_history(store, true)?;
                if !peer_observation.observation.supported_scope_complete
                    || Instant::now() >= deadline
                {
                    return self.supported_session_result(
                        store,
                        "peer incomplete or deadline reached at terminal barrier".into(),
                        *rounds,
                        *work,
                        None,
                    );
                }
                return self.supported_session_result(store, "both advertised supported original prefixes received, Applied and native-observed".into(),
                    *rounds, *work, Some(SupportedOriginalScopedCompletion { local: observation, peer: peer_observation }));
            }
            if !local.continue_work || !peer.continue_work {
                return self.supported_session_result(
                    store,
                    "work/round/time admission budget exhausted; durable prefix retained".into(),
                    *rounds,
                    *work,
                    None,
                );
            }
            store.reserve_turn(after.iter().filter(|x| x.is_some()).count())?;
            // Reserve the full unchanged cap64 for each possible half, even if
            // a page is shorter or the following transport operation fails.
            *work += 128;
            self.supported_original_paired_turn(connection, initiator, deadline, after, store)
                .await?;
            *rounds += 1;
            if self.original_worker_has_pending_native()? {
                return Err(ReconcileError::Invariant(
                    "supported session original native cleanup remains pending",
                ));
            }
        }
    }
}

async fn exchange_control<T: Serialize + serde::de::DeserializeOwned>(
    connection: &mut Connection,
    local: &T,
    initiator: bool,
) -> Result<T> {
    let outgoing = connection.reserve_outgoing_json(ProducerKind::OriginalCycleControl)?;
    let incoming = connection.reserve_incoming_json(ProducerKind::OriginalCycleControl)?;
    if initiator {
        connection.send_json_with_permit(outgoing, local).await?;
        Ok(connection
            .receive_json_after_application_with_permit(incoming)
            .await?)
    } else {
        let peer = connection
            .receive_json_after_application_with_permit(incoming)
            .await?;
        connection.send_json_with_permit(outgoing, local).await?;
        Ok(peer)
    }
}
