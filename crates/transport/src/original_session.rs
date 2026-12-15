//! Explicit supported-scope plans and observations; never native or GC authority.
use crate::{OriginalOperationPage, PeerIdentity, Result, TransportError, TransportIdentity};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde::{Deserialize, Serialize};
use sync_extend_core_model::{
    Change, ContentId, EntryKind, SnapshotId, SpaceId, VersionVector, PROTOCOL_VERSION,
};

const PLAN_DOMAIN: &str = "SyncExtend supported original session plan v1";
const OBSERVATION_DOMAIN: &str = "SyncExtend supported original session observation v1";
pub const MAX_SESSION_ORIGIN_OPERATIONS: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportedOriginalCapability {
    FlatFilePut,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportedOriginalConflictPolicy {
    Refuse,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportedOriginalOrigin {
    pub peer: PeerIdentity,
    pub advertised_tip: u64,
}

/// Invocation bounds are reapplied only by another explicit caller invocation.
/// They are not an automatic retry, catch-up burst or kernel preemption promise.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportedOriginalBudget {
    pub rounds: u32,
    pub operations: u32,
    pub seconds: u32,
    pub max_file_bytes: u64,
    pub max_origin_content_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportedOriginalSessionPlan {
    pub protocol_version: u32,
    pub space_id: SpaceId,
    /// Canonically ordered by device ID; each peer is also its sole origin.
    pub origins: [SupportedOriginalOrigin; 2],
    pub capabilities: Vec<SupportedOriginalCapability>,
    pub conflict_policy: SupportedOriginalConflictPolicy,
    pub budget: SupportedOriginalBudget,
}

impl SupportedOriginalSessionPlan {
    pub fn validate(&self) -> Result<()> {
        for origin in &self.origins {
            origin.peer.validate()?;
            if origin.peer.space_id != self.space_id
                || origin.advertised_tip > MAX_SESSION_ORIGIN_OPERATIONS
            {
                return Err(TransportError::Authorization(
                    "supported session origin/space/tip",
                ));
            }
        }
        let b = self.budget;
        if self.protocol_version != PROTOCOL_VERSION
            || self.origins[0].peer.device_id >= self.origins[1].peer.device_id
            || self.capabilities != [SupportedOriginalCapability::FlatFilePut]
            || !(1..=64).contains(&b.rounds)
            || !(128..=8192).contains(&b.operations)
            || !(1..=600).contains(&b.seconds)
            || b.max_file_bytes == 0
            || b.max_file_bytes > 1024 * 1024
            || b.max_origin_content_bytes < b.max_file_bytes
            || b.max_origin_content_bytes > 32 * 1024 * 1024
        {
            return Err(TransportError::Limit(
                "supported session capability/policy/budgets",
            ));
        }
        if serde_json::to_vec(self)?.len() > 64 * 1024 {
            return Err(TransportError::Limit("supported session encoded plan bytes"));
        }
        Ok(())
    }

    pub fn id(&self) -> Result<ContentId> {
        self.validate()?;
        Ok(ContentId::hash(&serde_json::to_vec(&(PLAN_DOMAIN, self))?))
    }

    pub fn index(&self, peer: &PeerIdentity) -> Result<usize> {
        self.validate()?;
        self.origins
            .iter()
            .position(|o| o.peer == *peer)
            .ok_or(TransportError::Authorization(
                "supported session exact approved peer",
            ))
    }

    /// Validate before any corresponding content preparation or native admission.
    pub fn validate_page(&self, page: &OriginalOperationPage) -> Result<()> {
        self.validate()?;
        page.validate()?;
        let i = self
            .origins
            .iter()
            .position(|o| o.peer.device_id == page.origin_device)
            .ok_or(TransportError::Authorization(
                "supported session unknown origin",
            ))?;
        if page.space_id != self.space_id
            || page.receiver_device != self.origins[1 - i].peer.device_id
            || page.tip_sequence != self.origins[i].advertised_tip
        {
            return Err(TransportError::Authorization(
                "supported session advertised tip changed",
            ));
        }
        let mut bytes = 0u64;
        for signed in &page.operations {
            bytes = bytes
                .checked_add(self.validate_operation(&signed.operation)?)
                .ok_or(TransportError::Limit("supported session content sum"))?;
        }
        if bytes > self.budget.max_origin_content_bytes {
            return Err(TransportError::Limit(
                "supported session page content budget",
            ));
        }
        Ok(())
    }

    pub fn validate_operation(&self, op: &sync_extend_core_model::Operation) -> Result<u64> {
        op.validate()?;
        let p = &op.payload;
        if p.space_id != self.space_id
            || !self
                .origins
                .iter()
                .any(|o| o.peer.device_id == p.origin_device_id && p.origin_seq <= o.advertised_tip)
            || p.causal.0.iter().any(|(device, seq)| {
                !self
                    .origins
                    .iter()
                    .any(|o| &o.peer.device_id == device && *seq <= o.advertised_tip)
            })
        {
            return Err(TransportError::Authorization(
                "supported session operation outside exact scope",
            ));
        }
        let Change::Put { entry } = &p.change else {
            return Err(TransportError::Authorization(
                "supported session refuses mixed/rename/delete family",
            ));
        };
        let file = entry.content.as_ref().ok_or(TransportError::Authorization(
            "supported session file content required",
        ))?;
        if entry.kind != EntryKind::File
            || entry.path.parent().is_some()
            || file.length == 0
            || file.length > self.budget.max_file_bytes
        {
            return Err(TransportError::Authorization(
                "supported session refuses directory/subtree/empty/large file",
            ));
        }
        Ok(file.length)
    }
}

/// Only the native adapter can establish these observations. The signer checks
/// cryptographic scope; signing alone supplies neither filesystem nor ownership proof.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportedOriginalObservation {
    pub protocol_version: u32,
    pub plan_id: ContentId,
    pub observer: sync_extend_core_model::DeviceId,
    pub channel_binding: ContentId,
    pub received: [u64; 2],
    pub applied: [u64; 2],
    pub proof_coverage: [u64; 2],
    pub applied_snapshot: SnapshotId,
    pub applied_vector: VersionVector,
    pub native_lineage_clear: bool,
    pub supported_scope_complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSupportedOriginalObservation {
    pub observation: SupportedOriginalObservation,
    pub signature: Vec<u8>,
}

impl SupportedOriginalObservation {
    fn validate(
        &self,
        plan: &SupportedOriginalSessionPlan,
        peer: &PeerIdentity,
        binding: &ContentId,
    ) -> Result<()> {
        plan.index(peer)?;
        if self.protocol_version != PROTOCOL_VERSION
            || self.plan_id != plan.id()?
            || self.observer != peer.device_id
            || &self.channel_binding != binding
            || self.applied_vector.0.len() > 2
            || self.applied_vector.0.iter().any(|(d, n)| {
                *n == 0
                    || !plan
                        .origins
                        .iter()
                        .any(|o| &o.peer.device_id == d && *n <= o.advertised_tip)
            })
        {
            return Err(TransportError::Authorization(
                "supported session observation identity",
            ));
        }
        for i in 0..2 {
            let tip = plan.origins[i].advertised_tip;
            if self.applied[i] > self.received[i]
                || self.received[i] > tip
                || self.proof_coverage[i] > tip
                || self.applied_vector.get(&plan.origins[i].peer.device_id) != self.applied[i]
                || (self.supported_scope_complete
                    && (self.applied[i] != tip
                        || self.proof_coverage[i] != tip
                        || !self.native_lineage_clear))
            {
                return Err(TransportError::Authorization(
                    "supported session observation frontier",
                ));
            }
        }
        Ok(())
    }
}

impl SignedSupportedOriginalObservation {
    pub fn sign(
        identity: &TransportIdentity,
        plan: &SupportedOriginalSessionPlan,
        observation: SupportedOriginalObservation,
    ) -> Result<Self> {
        observation.validate(plan, identity.peer_identity(), &observation.channel_binding)?;
        let digest = blake3::derive_key(OBSERVATION_DOMAIN, &serde_json::to_vec(&observation)?);
        Ok(Self {
            observation,
            signature: identity.signing_key.sign(&digest).to_bytes().to_vec(),
        })
    }

    pub fn verify(
        &self,
        plan: &SupportedOriginalSessionPlan,
        peer: &PeerIdentity,
        binding: &ContentId,
    ) -> Result<()> {
        self.observation.validate(plan, peer, binding)?;
        let key = VerifyingKey::from_bytes(&peer.public_key)
            .map_err(|_| TransportError::Authorization("supported session observation key"))?;
        let signature = Signature::from_slice(&self.signature).map_err(|_| {
            TransportError::Authorization("supported session observation signature width")
        })?;
        let digest =
            blake3::derive_key(OBSERVATION_DOMAIN, &serde_json::to_vec(&self.observation)?);
        key.verify_strict(&digest, &signature)
            .map_err(|_| TransportError::Authorization("supported session observation signature"))
    }
}
