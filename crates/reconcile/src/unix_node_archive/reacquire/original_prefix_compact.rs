//! Read-only compact v6 description and deterministic complete graph replay.
//! The description type has no creator, SQL owner or FD issuer. Its dedicated
//! native child must retain the real owner through normal/recovery dispatch;
//! decoding alone cannot authorize native effects or an Applied receipt.
use super::*;
use serde::de::{DeserializeOwned, SeqAccess, Visitor};
use std::{collections::BTreeSet, fmt, marker::PhantomData};

const DOMAIN: &str = "sync-extend.original-prefix-description.v6";
const MAGIC: &[u8; 8] = b"SEORIG06";
const PREFIX: usize = 14; // magic8 + domain_length:u16 + body_length:u32
const SIGNATURE: usize = 64;
const MAX_OPS: usize = 128;
// Additional slice restriction, never an expansion of any caller budget.
const MAX_CREATIONS: usize = 2560;

#[path = "original_compact_native.rs"]
mod native;
pub(in crate::unix_node_archive::reacquire) use native::verify_compact_lineage;
pub(in crate::unix_node_archive::reacquire) use native::{PendingCompactDescription, CompactPlanOnly};

fn bounded<'de, D, T, const N: usize>(d: D) -> std::result::Result<Vec<T>, D::Error>
where D: serde::Deserializer<'de>, T: Deserialize<'de> {
    struct Values<T, const N: usize>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for Values<T, N> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "at most {N} values") }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
            if seq.size_hint().is_some_and(|n| n > N) { return Err(serde::de::Error::custom("compact count before allocation")); }
            let mut result = Vec::new();
            while let Some(value) = seq.next_element()? {
                if result.len() == N { return Err(serde::de::Error::custom("compact count bound")); }
                result.push(value);
            }
            Ok(result)
        }
    }
    d.deserialize_seq(Values::<T,N>(PhantomData))
}
fn steps<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<prefix::Member>, D::Error> {
    bounded::<D,_,MAX_OPS>(d)
}
fn frontiers<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<Frontier>, D::Error> {
    bounded::<D,_,129>(d)
}
fn listings<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<Listing>, D::Error> {
    bounded::<D,_,4098>(d)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frontier {
    // Complete Q digests, not operation-state flags or a sparse SQL projection.
    rows: ContentId,
    root: sync_extend_core_model::SnapshotId,
    graph: ContentId,
    listings: ContentId,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    domain: String,
    request: ContentId,
    predecessor: ContentId,
    bounds: ContentId,
    first_turn: u32,
    initial: budget::Record,
    #[serde(deserialize_with = "listings")]
    listings: Vec<Listing>,
    #[serde(deserialize_with = "steps")]
    steps: Vec<prefix::Member>,
    #[serde(deserialize_with = "frontiers")]
    frontiers: Vec<Frontier>,
}

/// No Deserialize, Clone, mutable record accessor, native holder or SQL API.
pub(super) struct ReadonlyCompactPrefix { description: Description }

fn digest<T: Serialize>(value: &T) -> Result<ContentId> {
    Ok(ContentId::hash(&serde_json::to_vec(value)?))
}
fn slot_checked(value: &(bool, Vec<String>)) -> Result<Slot> {
    if value.0 || value.1.is_empty() || value.1.iter().any(|part|
        part.is_empty() || matches!(part.as_str(), "." | "..") || part.contains('/') || part.contains('\\')) {
        return Err(ReconcileError::Invariant("compact canonical work slot"));
    }
    Ok(Slot { data: false, parts: value.1.clone() })
}
fn advance(graph: &budget::Record, listings: &mut [Listing], member: &prefix::Member) -> Result<budget::Record> {
    let stage = slot_checked(&member.staging)?; let target = slot_checked(&member.target)?;
    // The existing pure v4 graph operation preserves every unrelated object,
    // metadata field and actual original/parent key; no platform API is added.
    let next = prefix::next_graph(graph, member)?;
    if !member.replacing {
        let old = listings.iter_mut().find(|l| !l.data && l.parent == stage.parent().parts)
            .ok_or(ReconcileError::Invariant("compact complete staging listing"))?;
        let at = old.children.iter().position(|name| name == stage.name())
            .ok_or(ReconcileError::Invariant("compact exact original staging child"))?;
        old.children.remove(at);
        let new = listings.iter_mut().find(|l| !l.data && l.parent == target.parent().parts)
            .ok_or(ReconcileError::Invariant("compact complete target listing"))?;
        if new.children.iter().any(|name| name == target.name()) {
            return Err(ReconcileError::Invariant("compact absent destination child"));
        }
        new.children.push(target.name().into()); new.children.sort();
    }
    Ok(next)
}

impl ReadonlyCompactPrefix {
    /// Reconstruct one complete original graph/listing without retaining all
    /// N+1 graphs. This descriptive result never carries a creator or FD.
    fn frontier(&self, index: usize, mut checkpoint: impl FnMut() -> Result<()>)
        -> Result<(budget::Record, Vec<Listing>)> {
        if index > self.description.steps.len() {
            return Err(ReconcileError::Invariant("compact complete native frontier index"));
        }
        // Both private constructors validate all N+1 commitments before
        // returning this immutable, non-Deserialize value. Reconstruct only
        // this requested frontier; it must still match its complete G/listing
        // digest and pass the same record and inventory gates. No writer or
        // actual FD assertion is inferred from this descriptive cache.
        let mut graph = self.description.initial.clone();
        let mut listings = self.description.listings.clone();
        for member in self.description.steps.iter().take(index) {
            checkpoint()?;
            graph = advance(&graph, &mut listings, member)?;
        }
        checkpoint()?;
        budget::encode(&graph)?;
        validate_inventory_listings(&graph,&listings)?;
        let commitment=&self.description.frontiers[index];
        if digest(&graph)?!=commitment.graph || digest(&listings)?!=commitment.listings {
            return Err(ReconcileError::Invariant("compact immutable complete requested frontier differs"));
        }
        checkpoint()?;
        Ok((graph, listings))
    }
    /// Internal adapter input only. These owned values describe already-held
    /// resources; they neither transfer those holders nor create a writer.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_observed_parts(request: ContentId, predecessor: ContentId, bounds: ContentId,
        first_turn: u32, initial: budget::Record, mut listings: Vec<Listing>, steps: Vec<prefix::Member>,
        sql: Vec<(ContentId, sync_extend_core_model::SnapshotId)>,
        mut checkpoint: impl FnMut() -> Result<()>) -> Result<Self> {
        if !(2..=MAX_OPS).contains(&steps.len()) || sql.len() != steps.len() + 1 {
            return Err(ReconcileError::Invariant("compact constructor complete N+1 SQL commitments"));
        }
        listings.sort_by(|a,b| (a.data,&a.parent).cmp(&(b.data,&b.parent)));
        for listing in &mut listings { listing.children.sort(); }
        let mut graph = initial.clone(); let mut current = listings.clone();
        let mut frontiers = Vec::with_capacity(sql.len());
        for (index,(rows,root)) in sql.into_iter().enumerate() {
            checkpoint()?;
            budget::encode(&graph)?; validate_inventory_listings(&graph,&current)?;
            frontiers.push(Frontier { rows,root,graph:digest(&graph)?,listings:digest(&current)? });
            if let Some(member) = steps.get(index) { graph = advance(&graph,&mut current,member)?; }
        }
        let value = Self { description:Description { domain:DOMAIN.into(),request,predecessor,bounds,
            first_turn,initial,listings,steps,frontiers } };
        value.validate(checkpoint)?;
        // A valid semantic graph that does not fit the unchanged wire cap is
        // refused here, never after a future native creator has been requested.
        wire_length(serde_json::to_vec(&value.description)?.len())?;
        Ok(value)
    }

    fn validate(&self, mut checkpoint: impl FnMut() -> Result<()>) -> Result<()> {
        let d = &self.description; let n = d.steps.len();
        if d.domain != DOMAIN || !(2..=MAX_OPS).contains(&n) || d.frontiers.len() != n + 1
            || d.first_turn.checked_add(n as u32).is_none_or(|end| end > budget::MAX_TURNS)
            || d.first_turn != d.initial.turns
            || d.initial.database.len() != 5 || d.initial.pending_forwarded.is_some()
            || d.listings.windows(2).any(|p| (p[0].data,&p[0].parent) >= (p[1].data,&p[1].parent))
            || d.listings.iter().any(|l| l.children.windows(2).any(|p| p[0] >= p[1])) {
            return Err(ReconcileError::Invariant("compact exact version/N+1/turn/SQL family"));
        }
        let mut names = BTreeSet::new();
        for (index, member) in d.steps.iter().enumerate() {
            checkpoint()?;
            let stage = slot_checked(&member.staging)?; let target = slot_checked(&member.target)?;
            if stage.parts != [".sync-extend".to_string(), format!("unix-retained-prefix-{}-{}-{index}.bin", d.initial.generation, d.initial.turns)]
                || target.parts[0].eq_ignore_ascii_case(".sync-extend")
                || target.parts[0].eq_ignore_ascii_case(".git") || target.parts[0].eq_ignore_ascii_case(".sync-tmp")
                || !names.insert(stage) || !names.insert(target) {
                return Err(ReconcileError::Invariant("compact duplicate/reserved exact member slot"));
            }
        }
        if d.frontiers[0].rows != d.initial.rows || d.frontiers[0].root != d.initial.root
            || d.frontiers.windows(2).any(|pair| pair[0].rows == pair[1].rows) {
            return Err(ReconcileError::Invariant("compact complete Q0 and changed SQL frontiers"));
        }
        let mut graph = d.initial.clone(); let mut listings = d.listings.clone();
        for index in 0..=n {
            checkpoint()?;
            budget::encode(&graph)?;
            validate_inventory_listings(&graph, &listings)?;
            if digest(&graph)? != d.frontiers[index].graph || digest(&listings)? != d.frontiers[index].listings {
                return Err(ReconcileError::Invariant("compact complete reconstructed graph/listing differs"));
            }
            if let Some(member) = d.steps.get(index) { graph = advance(&graph, &mut listings, member)?; }
        }
        Ok(())
    }

    /// Observer callback receives every full graph and Q commitment; a consumer
    /// must still prove original FDs/locks/SQL/current approval independently.
    pub(super) fn visit(&self, mut checkpoint: impl FnMut() -> Result<()>,
        mut observer: impl FnMut(usize, &budget::Record, &[Listing], &ContentId,
            &sync_extend_core_model::SnapshotId) -> Result<()>) -> Result<()> {
        self.validate(&mut checkpoint)?;
        let d = &self.description; let mut graph = d.initial.clone(); let mut listings = d.listings.clone();
        for index in 0..=d.steps.len() {
            checkpoint()?;
            observer(index, &graph, &listings, &d.frontiers[index].rows, &d.frontiers[index].root)?;
            if let Some(member) = d.steps.get(index) { graph = advance(&graph, &mut listings, member)?; }
        }
        Ok(())
    }

    pub(super) fn encode_readonly(&self, archive: &VerifiedNodeStateArchive,
        checkpoint: impl FnMut() -> Result<()>) -> Result<Vec<u8>> {
        self.validate(checkpoint)?;
        let body = serde_json::to_vec(&self.description)?;
        encode_wire(archive, &body)
    }
    pub(super) fn decode_readonly(archive: &VerifiedNodeStateArchive, bytes: &[u8],
        checkpoint: impl FnMut() -> Result<()>) -> Result<Self> {
        let description: Description = decode_wire(archive, bytes)?;
        let value = Self { description }; value.validate(checkpoint)?; Ok(value)
    }
}

fn wire_length(body: usize) -> Result<usize> {
    if body == 0 || body > completion_frames::MAX_RECORD_BYTES {
        return Err(ReconcileError::ResourceLimit("compact existing canonical body cap"));
    }
    PREFIX.checked_add(DOMAIN.len()).and_then(|n| n.checked_add(body)).and_then(|n| n.checked_add(SIGNATURE))
        .filter(|n| *n <= LIMIT).ok_or(ReconcileError::ResourceLimit("compact existing signed frame cap"))
}
fn encode_wire(archive: &VerifiedNodeStateArchive, body: &[u8]) -> Result<Vec<u8>> {
    let length = wire_length(body.len())?;
    let mut bytes = Vec::with_capacity(length);
    bytes.extend_from_slice(MAGIC); bytes.extend_from_slice(&(DOMAIN.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&(body.len() as u32).to_le_bytes()); bytes.extend_from_slice(DOMAIN.as_bytes());
    bytes.extend_from_slice(body);
    let signature = signing_key(archive)?.sign(&bytes).to_bytes(); bytes.extend_from_slice(&signature);
    Ok(bytes)
}
fn decode_wire<T: DeserializeOwned + Serialize>(archive: &VerifiedNodeStateArchive, bytes: &[u8]) -> Result<T> {
    if bytes.len() < PREFIX + SIGNATURE || bytes.len() > LIMIT || &bytes[..8] != MAGIC {
        return Err(ReconcileError::Invariant("compact exact v6 wire header"));
    }
    let domain = u16::from_le_bytes([bytes[8],bytes[9]]) as usize;
    let length = u32::from_le_bytes([bytes[10],bytes[11],bytes[12],bytes[13]]) as usize;
    if domain != DOMAIN.len() || wire_length(length)? != bytes.len()
        || &bytes[PREFIX..PREFIX + domain] != DOMAIN.as_bytes() {
        return Err(ReconcileError::Invariant("compact domain/exact length/trailing bytes"));
    }
    let signature_at = bytes.len() - SIGNATURE;
    let signature = Signature::from_slice(&bytes[signature_at..])
        .map_err(|_| ReconcileError::Invariant("compact signature format"))?;
    signing_key(archive)?.verifying_key().verify_strict(&bytes[..signature_at], &signature)
        .map_err(|_| ReconcileError::Invariant("compact signature differs"))?;
    let body = &bytes[PREFIX + domain..signature_at];
    let value: T = serde_json::from_slice(body)?;
    if serde_json::to_vec(&value)? != body {
        return Err(ReconcileError::Invariant("compact exact canonical authenticated body"));
    }
    Ok(value)
}

/// Checked finite reservations for future pipeline integration, not an owner
/// admission token. Actual platform/SQL/caller preflights remain mandatory.
pub(super) fn reserve_counts(operations: usize, before_objects: usize, existing_creations: usize,
    caller_creations: usize, existing_held_bytes: u64, offered_bytes: u64, metadata_bytes: u64) -> Result<(usize, u64)> {
    let extra = operations.checked_mul(5).and_then(|n| n.checked_add(3))
        .ok_or(ReconcileError::ResourceLimit("compact creation count overflow"))?;
    let creations = existing_creations.checked_add(extra)
        .filter(|n| *n <= caller_creations.min(MAX_CREATIONS))
        .ok_or(ReconcileError::ResourceLimit("compact caller creation count"))?;
    let objects = before_objects.checked_add(extra)
        .filter(|n| *n <= budget::MAX_OBJECTS)
        .ok_or(ReconcileError::ResourceLimit("compact whole future object count"))?;
    let held = existing_held_bytes.checked_add(offered_bytes).and_then(|n| n.checked_add(metadata_bytes))
        .filter(|n| *n <= budget::MAX_HELD_BYTES)
        .ok_or(ReconcileError::ResourceLimit("compact original aggregate held bytes"))?;
    if !(2..=MAX_OPS).contains(&operations) || creations < extra {
        return Err(ReconcileError::Invariant("compact original operation bound"));
    }
    Ok((objects, held))
}
