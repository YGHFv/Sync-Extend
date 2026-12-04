use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, io::Write, path::Path};
use sync_extend_core_model::{ContentId, SpaceId};
use sync_extend_journal::RecoveredGcCustody;
use sync_extend_platform_fs::{FreshRecoveredMutationFile, LockedDirectory};

fn device_key(archive: &super::super::VerifiedNodeStateArchive) -> Result<SigningKey> {
    let stored = archive
        .archive
        .section(&super::super::ArchiveRole::DeviceSecret)
        .ok_or(ReconcileError::Invariant(
            "GC receipt archive device missing",
        ))?;
    let key = SigningKey::from_bytes(&crate::identity::decode_stored_backup(stored)?);
    if sync_extend_core_model::DeviceId::from_public_key(key.verifying_key().as_bytes())
        != *archive.device()
    {
        return Err(ReconcileError::Invariant(
            "GC receipt original device identity differs",
        ));
    }
    Ok(key)
}
pub(super) fn signed_receipt(
    archive: &super::super::VerifiedNodeStateArchive,
    domain: &str,
    payload: impl Serialize,
) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&(domain, payload))?;
    let signature = device_key(archive)?.sign(&bytes);
    Ok(serde_json::to_vec(&(bytes, signature.to_bytes().to_vec()))?)
}
pub(super) fn verified_receipt<T: serde::de::DeserializeOwned>(
    archive: &super::super::VerifiedNodeStateArchive,
    domain: &str,
    bytes: &[u8],
) -> Result<T> {
    let (payload, sig): (Vec<u8>, Vec<u8>) = serde_json::from_slice(bytes)?;
    let sig = Signature::from_slice(&sig)
        .map_err(|_| ReconcileError::Invariant("GC receipt signature format"))?;
    device_key(archive)?
        .verifying_key()
        .verify_strict(&payload, &sig)
        .map_err(|_| ReconcileError::Invariant("GC original device receipt signature differs"))?;
    let (label, body): (String, T) = serde_json::from_slice(&payload)?;
    if label != domain {
        return Err(ReconcileError::Invariant("GC receipt domain differs"));
    }
    Ok(body)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochWitness {
    version: u32,
    parent: SpaceId,
    archive: ContentId,
    fresh: SpaceId,
    step: RecoveredGcCustody,
    keys: [String; 4],
    main: ContentId,
    prior_shm: ContentId,
    opened_shm: ContentId,
    originals: [(String, ContentId); 3],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch_records: Option<(Vec<u8>, Vec<u8>)>,
}

fn artifact_names(fresh: &SpaceId) -> [String; 3] {
    [
        format!("node-recovered-wal-{fresh}.owner"),
        format!("node-recovered-wal-{fresh}.frames"),
        format!("node-recovered-shm-epoch-{fresh}.frames"),
    ]
}
fn witness_name(parent: &SpaceId, fresh: &SpaceId) -> String {
    format!("gc-opened-{parent}-{fresh}.json")
}

pub(super) fn verify_dml_epoch(archive:&super::super::VerifiedNodeStateArchive,dir:&LockedDirectory,parent:&HistoryChain8Record,fresh:&SpaceId,step:&RecoveredGcCustody,epoch:&HistoryRestartObject)->Result<()> {
    let file=dir.reacquire_existing_node_read_file(&witness_name(&parent.session,fresh))?;
    let w:EpochWitness=verified_receipt(archive,"recovered-gc-epoch-v1",&file.exact_bytes(65536)?)?;
    if w.version!=2 || w.parent!=parent.session || w.archive!=parent.archive || w.fresh!=*fresh || w.keys!=parent.native_keys || w.main!=parent.main || w.prior_shm!=parent.shm || w.originals[2].0!=epoch.key || w.step.execution!=step.execution || w.step.quarantine!=step.quarantine || w.step.phase!=step.phase || w.step.disposal!=step.disposal{return Err(ReconcileError::Invariant("GC SQL original signed epoch differs"));}
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_session_commit_intent(archive:&super::super::VerifiedNodeStateArchive,dir:&LockedDirectory,parent:&HistoryChain8Record,fresh:&SpaceId,phase:sync_extend_journal::RecoveredGcCustodyPhase,execution:&sync_extend_core_model::EntryId,content:&ContentId,max_bytes:u32)->Result<()> {
    let invalid=||ReconcileError::Invariant("GC session commit original epoch or request differs");
    let file=dir.reacquire_existing_node_read_file(&witness_name(&parent.session,fresh))?;
    let witness:EpochWitness=verified_receipt(archive,"recovered-gc-epoch-v1",&file.exact_bytes(64*1024)?)?;
    if witness.version!=2 || witness.parent!=parent.session || witness.archive!=parent.archive || witness.fresh!=*fresh || witness.keys!=parent.native_keys || witness.main!=parent.main || witness.prior_shm!=parent.shm || witness.step.phase!=phase || witness.step.execution.execution_id!=*execution || witness.step.execution.authorization.mark.content_id!=*content || witness.step.execution.authorization.mark.observation.length>max_bytes {return Err(invalid());}
    let (intent,tail)=witness.epoch_records.ok_or_else(invalid)?;
    for (index,name) in artifact_names(fresh).into_iter().enumerate(){
        let file=match dir.reacquire_existing_node_read_file(&name){
            Ok(file)=>file,
            Err(error) if error.kind()==std::io::ErrorKind::NotFound=>dir.reacquire_existing_node_read_file(&format!("gc-interrupted-{fresh}-{index}"))?,
            Err(error)=>return Err(error.into()),
        };
        if file.key()?.to_string()!=witness.originals[index].0{return Err(invalid());}
        let bytes=file.exact_bytes(65536)?;
        match index{
            0 if ContentId::hash(&bytes)==witness.originals[index].1=>(),
            1=>{
                let records=recovered_wal_v2_prefix(&bytes)?;
                let [r]=records.as_slice() else{return Err(invalid())};
                let header=b"SYNC-RECOVERED-WAL2\n".len();
                let length=u32::from_le_bytes(bytes[header..header+4].try_into().unwrap()) as usize;
                if bytes.get(..header+4+length).is_none_or(|i|ContentId::hash(i)!=witness.originals[index].1) || r.main!=parent.main || r.rows!=parent.rows || r.archive!=parent.archive || r.fresh!=*fresh || r.previous!=parent.session || r.keys!=parent.native_keys || r.shm!=witness.opened_shm || r.worktree!=parent.worktree || r.data!=parent.data {return Err(invalid());}
            },
            2 if bytes.strip_prefix(intent.as_slice())==Some(&tail) && ContentId::hash(&intent)==witness.originals[index].1=>(),
            _=>return Err(invalid())
        }
    }
    Ok(())
}

pub(super) fn deletion_witness(
    archive: &super::super::VerifiedNodeStateArchive,
    parent: &HistoryChain8Record,
    step: &RecoveredGcCustody,
) -> Result<(String, Vec<u8>)> {
    let name = format!(
        "gc-disposition-{}-{}.json",
        parent.session, step.execution.execution_id
    );
    let signed = signed_receipt(
        archive,
        "recovered-gc-disposition-intent-v1",
        (
            &parent.archive,
            &parent.session,
            &parent.main,
            &parent.shm,
            &parent.native_keys,
            step,
        ),
    )?;
    Ok((name, signed))
}

pub(super) fn disposition_identity(
    parent: &HistoryChain8Record,
    step: &RecoveredGcCustody,
) -> Result<sync_extend_platform_fs::FileKey> {
    let path = format!("cas/tmp/gc-{}.object", step.quarantine.plan_id);
    let item = parent
        .current_objects
        .iter()
        .find(|o| o.root == "data" && o.path == path && !o.directory)
        .ok_or(ReconcileError::Invariant(
            "GC original disposal record absent",
        ))?;
    let mark = &step.execution.authorization.mark;
    if item.digest.as_ref() != Some(&mark.content_id)
        || item.bytes != u64::from(mark.observation.length)
        || ContentId::hash(item.key.as_bytes()) != mark.observation.physical_identity
    {
        return Err(ReconcileError::Invariant(
            "GC disposal original held file ID differs",
        ));
    }
    let (volume, id) = item
        .key
        .strip_prefix("windows:")
        .and_then(|k| k.split_once(':'))
        .ok_or(ReconcileError::Invariant("GC original file ID encoding"))?;
    let key = sync_extend_platform_fs::FileKey {
        volume: volume
            .parse()
            .map_err(|_| ReconcileError::Invariant("GC original volume ID"))?,
        id: id
            .parse()
            .map_err(|_| ReconcileError::Invariant("GC original NTFS ID"))?,
    };
    if key.to_string() != item.key {
        return Err(ReconcileError::Invariant(
            "GC original file ID encoding differs",
        ));
    }
    Ok(key)
}

pub(super) fn record(
    archive: &super::super::VerifiedNodeStateArchive,
    dir: &LockedDirectory,
    parent: &HistoryChain8Record,
    fresh: &SpaceId,
    step: &RecoveredGcCustody,
    prior_bytes: &[u8],
    opened_shm: ContentId,
    originals: [(String, ContentId); 3],
    epoch_records: (Vec<u8>, Vec<u8>),
) -> Result<()> {
    if prior_bytes.len() != 1024 * 1024 || ContentId::hash(prior_bytes) != parent.shm {
        return Err(ReconcileError::Invariant(
            "GC interrupted SHM preimage differs",
        ));
    }
    let mut prior = dir.create_new_file(&format!("gc-opened-{}-{fresh}.shm", parent.session))?;
    prior.writer().write_all(prior_bytes)?;
    prior.writer().sync_all()?;
    let witness = EpochWitness {
        version: 2,
        parent: parent.session.clone(),
        archive: parent.archive.clone(),
        fresh: fresh.clone(),
        step: step.clone(),
        keys: parent.native_keys.clone(),
        main: parent.main.clone(),
        prior_shm: parent.shm.clone(),
        opened_shm,
        originals,
        epoch_records: Some(epoch_records),
    };
    let bytes = signed_receipt(archive, "recovered-gc-epoch-v1", &witness)?;
    if bytes.len() > 64 * 1024 {
        return Err(ReconcileError::ResourceLimit(
            "GC opened epoch receipt bound",
        ));
    }
    let mut file = dir.create_new_file(&witness_name(&parent.session, fresh))?;
    file.writer().write_all(&bytes)?;
    file.writer().sync_all()?;
    Ok(())
}

pub(super) struct InterruptedEpoch {
    pub opened_shm: ContentId,
    pub prior_bytes: Vec<u8>,
    native_clear_may_be_partial: bool,
    artifacts: Vec<(FreshRecoveredMutationFile, String, String)>,
    _witness: sync_extend_platform_fs::ReacquiredNodeFile,
}

impl InterruptedEpoch {
    pub fn admits_shm(&self, bytes: &[u8]) -> bool {
        if bytes.len() != self.prior_bytes.len() {
            return false;
        }
        let hash = ContentId::hash(bytes);
        if bytes == self.prior_bytes || hash == self.opened_shm {
            return true;
        }
        if self.opened_shm != ContentId::hash(&vec![0u8; bytes.len()]) {
            return false;
        }
        // Clearing and restoring both proceed from the beginning of the same
        // file. After either write is interrupted, only one contiguous span
        // can have been zeroed relative to the signed predecessor.
        let mut changed = bytes
            .iter()
            .zip(&self.prior_bytes)
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .map(|(i, _)| i);
        let Some(first) = changed.next() else {
            return true;
        };
        let last = changed.next_back().unwrap_or(first);
        let end = if self.native_clear_may_be_partial {
            last + 1
        } else {
            bytes.len()
        };
        bytes[first..end].iter().all(|b| *b == 0)
    }
    pub fn claim(
        archive: &super::super::VerifiedNodeStateArchive,
        dir: &LockedDirectory,
        parent: &HistoryChain8Record,
        step: &RecoveredGcCustody,
        unknown: &BTreeSet<String>,
        committed_session: Option<&SpaceId>,
    ) -> Result<Self> {
        let fresh: SpaceId = unknown
            .iter()
            .find_map(|n| {
                n.strip_prefix("node-recovered-wal-")
                    .and_then(|p| p.strip_suffix(".owner"))
                    .or_else(|| {
                        n.strip_prefix("node-recovered-wal-")
                            .and_then(|p| p.strip_suffix(".frames"))
                    })
            })
            .or_else(|| {
                unknown.iter().find_map(|n| {
                    n.strip_prefix("node-recovered-shm-epoch-")
                        .and_then(|p| p.strip_suffix(".frames"))
                })
            })
            .ok_or(ReconcileError::Invariant(
                "GC interrupted epoch exact owner absent",
            ))?
            .parse()?;
        let proof =
            dir.reacquire_existing_node_read_file(&witness_name(&parent.session, &fresh))?;
        let bytes = proof.exact_bytes(64 * 1024)?;
        let witness: EpochWitness = verified_receipt(archive, "recovered-gc-epoch-v1", &bytes)?;
        if !matches!(
            (witness.version, &witness.epoch_records),
            (1, None) | (2, Some(_))
        ) || witness.fresh != fresh
            || witness.parent != parent.session
            || witness.archive != parent.archive
            || witness.step != *step
            || witness.keys != parent.native_keys
            || witness.main != parent.main
            || witness.prior_shm != parent.shm
        {
            return Err(ReconcileError::Invariant(
                "GC interrupted epoch original predecessor differs",
            ));
        }
        let names = artifact_names(&fresh);
        if unknown.iter().any(|n| !names.contains(n)) {
            return Err(ReconcileError::Invariant(
                "GC interrupted epoch foreign attempt",
            ));
        }
        let mut artifacts = Vec::new();
        let mut native_clear_may_be_partial = false;
        for (i, name) in names.into_iter().enumerate() {
            let archived = format!("gc-interrupted-{fresh}-{i}");
            let slot = if unknown.contains(&name) {
                &name
            } else {
                &archived
            };
            let file = dir.reacquire_existing_node_mutation_file(slot)?;
            let observed = file.exact_bytes(64 * 1024)?;
            let bytes_match = if let (2, Some((intent, tail))) = (i, &witness.epoch_records) {
                native_clear_may_be_partial = observed == *intent;
                ContentId::hash(intent) == witness.originals[i].1
                    && observed
                        .strip_prefix(intent.as_slice())
                        .is_some_and(|rest| tail.starts_with(rest))
            } else if i == 1 && committed_session == Some(&fresh) {
                // The caller authenticated this exact owner and first WAL2 record.
                let records = recovered_wal_v2_prefix(&observed)?;
                let header = b"SYNC-RECOVERED-WAL2\n".len();
                let length = u32::from_le_bytes(observed[header..header+4].try_into().unwrap()) as usize;
                records.len() == 1 && observed.get(..header+4+length).is_some_and(|prefix| ContentId::hash(prefix)==witness.originals[i].1)
            } else {
                ContentId::hash(&observed) == witness.originals[i].1
            };
            if file.key()?.to_string() != witness.originals[i].0
                || file.parent_key()? != dir.key()?
                || !bytes_match
            {
                return Err(ReconcileError::Invariant(
                    "GC interrupted original evidence identity or bytes differ",
                ));
            }
            artifacts.push((file, slot.clone(), archived));
        }
        let prior = dir
            .reacquire_existing_node_read_file(&format!(
                "gc-opened-{}-{fresh}.shm",
                parent.session
            ))?
            .exact_bytes(1024 * 1024)?;
        if prior.len() != 1024 * 1024 || ContentId::hash(&prior) != parent.shm {
            return Err(ReconcileError::Invariant(
                "GC interrupted original SHM bytes differ",
            ));
        }
        Ok(Self {
            opened_shm: witness.opened_shm,
            native_clear_may_be_partial,
            prior_bytes: prior,
            artifacts,
            _witness: proof,
        })
    }
    pub fn archive(&mut self, dir: &LockedDirectory, path: &Path) -> Result<()> {
        for (file, current, target) in &mut self.artifacts {
            if current != target {
                file.rename_no_replace_to_parent(dir, target)?;
            }
            if !file.matches_path(&path.join(target.as_str()))? {
                return Err(ReconcileError::Invariant(
                    "GC interrupted evidence archive slot differs",
                ));
            }
        }
        sync_extend_cas::sync_directory(path)?;
        Ok(())
    }
}
