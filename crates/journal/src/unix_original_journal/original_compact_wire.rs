//! Readonly signed v6 framing shared by actual Journal and native consumers.
//! Bytes/decoding never construct a creator, session or mutation capability.
use super::*;
use serde::{Deserialize, Serialize};
use sync_extend_core_model::ContentId;

const MAGIC: &[u8; 8] = b"SECPFX06";
const HEADER: usize = 23;
const SIGNATURE: usize = 64;
pub const COMPACT_PAYLOAD_BYTES: usize = 393_216;
pub const COMPACT_NATIVE_BYTES: usize = 8192;
pub const COMPACT_PROGRESS_BYTES: usize = 8192;
pub const COMPACT_INTENT_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginalUnixCompactFrameKind { Plan, Ready, Native, Progress }
impl OriginalUnixCompactFrameKind {
    fn number(self) -> u8 { match self { Self::Plan => 1, Self::Ready => 2, Self::Native => 3, Self::Progress => 4 } }
    pub fn domain(self) -> &'static str { match self {
        Self::Plan => "sync-extend.original-prefix-plan.v6",
        Self::Ready => "sync-extend.original-prefix-ready.v6",
        Self::Native => "sync-extend.original-prefix-native.v6",
        Self::Progress => "sync-extend.original-prefix-ordered.v6",
    } }
    pub fn maximum_bytes(self) -> usize { match self {
        Self::Plan | Self::Ready => COMPACT_PAYLOAD_BYTES + SIGNATURE,
        Self::Native => COMPACT_NATIVE_BYTES,
        Self::Progress => COMPACT_PROGRESS_BYTES,
    } }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalUnixCompactMemberKey { pub device: u64, pub inode: u64, pub uid: u32 }
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalUnixCompactMemberIdentity {
    pub role: String, pub path: String,
    pub original: OriginalUnixCompactMemberKey, pub parent: OriginalUnixCompactMemberKey,
    pub bytes: u64, pub digest: ContentId,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalUnixCompactPlanMetadata {
    pub domain: String, pub request: ContentId, pub predecessor: ContentId, pub bounds: ContentId,
    // Native consumers decode each complete value to their strict original
    // Record/Member/Listing/Reservation schema; Journal independently audits
    // its exact original binding and complete SQL without inventing native IO.
    pub before: serde_json::Value, pub members: serde_json::Value,
    pub listings: serde_json::Value, pub additional: serde_json::Value,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalUnixCompactReadyMetadata {
    pub domain: String, pub plan: ContentId, pub request: ContentId,
    pub predecessor: ContentId, pub bounds: ContentId, pub sql: ContentId,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalUnixCompactNativeMetadata {
    pub domain: String, pub request: ContentId, pub plan: ContentId, pub ready: ContentId,
    pub index: u32, pub before: ContentId, pub after: ContentId, pub graph: ContentId,
    pub ready_member: OriginalUnixCompactMemberIdentity,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalUnixCompactProgressMetadata {
    pub domain: String, pub request: ContentId, pub plan: ContentId, pub ready: ContentId,
    pub native: ContentId, pub index: u32, pub receipt: OriginalUnixCompactMemberIdentity,
}

/// A borrowed authenticated frame is still only readonly descriptive evidence.
pub struct OriginalUnixCompactSignedFrame<'a> {
    kind: OriginalUnixCompactFrameKind, metadata: &'a [u8], sql: &'a [u8], native: &'a [u8],
}
impl<'a> OriginalUnixCompactSignedFrame<'a> {
    /// Exact maximum-width encodings of the two fixed per-step metadata
    /// schemas. All member names are fixed ASCII and all ContentIds are64hex.
    /// Native admission must call this before reserving these smaller caps.
    pub fn maximum_fixed_frame_bytes() -> Result<(usize, usize)> {
        let id = ContentId::hash(&[]);
        let key = OriginalUnixCompactMemberKey { device: u64::MAX, inode: u64::MAX, uid: u32::MAX };
        let member = |role: &str, path: String| OriginalUnixCompactMemberIdentity {
            role: role.into(), path, original: key.clone(), parent: key.clone(), bytes: u64::MAX, digest: id.clone(),
        };
        let native = OriginalUnixCompactNativeMetadata { domain: OriginalUnixCompactFrameKind::Native.domain().into(),
            request: id.clone(), plan: id.clone(), ready: id.clone(), index: u32::MAX,
            before: id.clone(), after: id.clone(), graph: id.clone(), ready_member: member("original_compact_ready",
                format!("unix-original-compact-{}-{}.ready.v6", u32::MAX, u32::MAX)) };
        let progress = OriginalUnixCompactProgressMetadata { domain: OriginalUnixCompactFrameKind::Progress.domain().into(),
            request: id.clone(), plan: id.clone(), ready: id.clone(), native: id.clone(), index: u32::MAX,
            receipt: member("ordered_receipt", format!("unix-ordered-{}-{}.receipt", u32::MAX, u32::MAX)) };
        let native = Self::signing_bytes(OriginalUnixCompactFrameKind::Native, &serde_json::to_vec(&native)?, &[], &[])?.len() + SIGNATURE;
        let progress = Self::signing_bytes(OriginalUnixCompactFrameKind::Progress, &serde_json::to_vec(&progress)?, &[], &[])?.len() + SIGNATURE;
        Ok((native, progress))
    }
    /// Finite unsigned bytes for the existing protected local signer; this
    /// helper contains no secret key, native authority or creator operation.
    pub fn signing_bytes(kind: OriginalUnixCompactFrameKind, metadata: &[u8], sql: &[u8], native: &[u8]) -> Result<Vec<u8>> {
        let length = lengths(kind, metadata.len(), sql.len(), native.len())?;
        let mut bytes = Vec::with_capacity(length);
        bytes.extend_from_slice(MAGIC); bytes.push(kind.number());
        bytes.extend_from_slice(&(kind.domain().len() as u16).to_le_bytes());
        for size in [metadata.len(), sql.len(), native.len()] {
            bytes.extend_from_slice(&u32::try_from(size).map_err(|_| JournalError::Invariant("compact v6 part width"))?.to_le_bytes());
        }
        bytes.extend_from_slice(kind.domain().as_bytes());
        bytes.extend_from_slice(metadata); bytes.extend_from_slice(sql); bytes.extend_from_slice(native);
        crate::backup_image::inspection_deadline::check()?;
        Ok(bytes)
    }
    pub fn decode(kind: OriginalUnixCompactFrameKind, bytes: &'a [u8], public: &[u8; 32]) -> Result<Self> {
        if bytes.len() < HEADER + SIGNATURE || bytes.len() > kind.maximum_bytes()
            || &bytes[..8] != MAGIC || bytes[8] != kind.number() {
            return Err(JournalError::Invariant("compact v6 exact frame/version/kind bound"));
        }
        let domain = u16::from_le_bytes([bytes[9], bytes[10]]) as usize;
        let part = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("fixed bounded header")) as usize;
        let (metadata, sql, native) = (part(11), part(15), part(19));
        let unsigned = lengths(kind, metadata, sql, native)?;
        if unsigned.checked_add(SIGNATURE) != Some(bytes.len()) || domain != kind.domain().len()
            || &bytes[HEADER..HEADER + domain] != kind.domain().as_bytes() {
            return Err(JournalError::Invariant("compact v6 exact domain/length/no trailing"));
        }
        let key = ed25519_dalek::VerifyingKey::from_bytes(public)
            .map_err(|_| JournalError::Invariant("compact v6 actual receiver key"))?;
        let signature = ed25519_dalek::Signature::from_slice(&bytes[unsigned..])
            .map_err(|_| JournalError::Invariant("compact v6 signature format"))?;
        crate::backup_image::inspection_deadline::check()?;
        key.verify_strict(&bytes[..unsigned], &signature)
            .map_err(|_| JournalError::Invariant("compact v6 signature/domain differs"))?;
        crate::backup_image::inspection_deadline::check()?;
        let at = HEADER + domain;
        Ok(Self { kind, metadata: &bytes[at..at + metadata], sql: &bytes[at + metadata..at + metadata + sql],
            native: &bytes[at + metadata + sql..unsigned] })
    }
    pub fn metadata<T: serde::de::DeserializeOwned + Serialize>(&self) -> Result<T> {
        let value: T = serde_json::from_slice(self.metadata)?;
        if serde_json::to_vec(&value)? != self.metadata {
            return Err(JournalError::Invariant("compact v6 canonical metadata"));
        }
        Ok(value)
    }
    pub fn kind(&self) -> OriginalUnixCompactFrameKind { self.kind }
    pub fn sql(&self) -> &[u8] { self.sql }
    pub fn native(&self) -> &[u8] { self.native }
}

fn lengths(kind: OriginalUnixCompactFrameKind, metadata: usize, sql: usize, native: usize) -> Result<usize> {
    if metadata == 0 || !match kind {
        OriginalUnixCompactFrameKind::Plan => sql > 0 && native == 0,
        OriginalUnixCompactFrameKind::Ready => sql == 0 && native > 0,
        OriginalUnixCompactFrameKind::Native | OriginalUnixCompactFrameKind::Progress => sql == 0 && native == 0,
    } { return Err(JournalError::Invariant("compact v6 exact allowed parts")); }
    let bytes = HEADER.checked_add(kind.domain().len()).and_then(|n| n.checked_add(metadata))
        .and_then(|n| n.checked_add(sql)).and_then(|n| n.checked_add(native))
        .filter(|n| *n <= COMPACT_PAYLOAD_BYTES)
        .ok_or(JournalError::Invariant("compact v6 aggregate raw parts/header payload cap"))?;
    if bytes.checked_add(SIGNATURE).is_none_or(|n| n > kind.maximum_bytes()) {
        return Err(JournalError::Invariant("compact v6 identical reader/writer finite frame cap"));
    }
    Ok(bytes)
}
