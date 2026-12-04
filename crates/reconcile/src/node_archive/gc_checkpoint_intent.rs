use super::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct MarkerIntent {
    handoff: ContentId,
    main: ContentId,
    shm: ContentId,
    rollback: ContentId,
    offset: usize,
    counter: u32,
    shm_header: Vec<u8>,
}

fn forward(observed: &[u8], source: &[u8], target: &[u8]) -> bool {
    if source.len() != target.len() || source.len() != observed.len() {
        return false;
    }
    let cut = observed
        .iter()
        .zip(target)
        .position(|(a, b)| a != b)
        .unwrap_or(observed.len());
    observed[cut..] == source[cut..]
}

impl MarkerIntent {
    pub(super) fn new(handoff: ContentId, images: &[Vec<u8>], fresh: &SpaceId) -> Result<Self> {
        let main = &images[0];
        let shm = &images[3];
        let offset = main
            .windows(32)
            .position(|s| s == fresh.as_str().as_bytes())
            .ok_or_else(invalid)?;
        if shm.len() != 1024 * 1024 {
            return Err(invalid());
        }
        Ok(Self {
            handoff,
            main: ContentId::hash(main),
            shm: ContentId::hash(shm),
            rollback: ContentId::hash(&images[2]),
            offset,
            counter: word(&main[24..]),
            shm_header: shm[..96].to_vec(),
        })
    }

    pub(super) fn reconstruct(
        &self,
        current: &[u8],
        record: &HistoryChain8Record,
        fresh: &SpaceId,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut source = current.to_vec();
        if source.len() < 512 || self.offset < 100 {
            return Err(invalid());
        }
        source
            .get_mut(self.offset..self.offset.checked_add(32).ok_or_else(invalid)?)
            .ok_or_else(invalid)?
            .copy_from_slice(fresh.as_str().as_bytes());
        for offset in [24, 92] {
            source[offset..offset + 4].copy_from_slice(&self.counter.to_be_bytes());
        }
        if ContentId::hash(&source) != self.main {
            return Err(invalid());
        }
        let previous = rewind::verify_checkpoint(&source, record, fresh)?;
        if !forward(current, &source, &previous) {
            return Err(invalid());
        }
        Ok((source, previous))
    }
    pub(super) fn admits_shm(&self, current: &[u8], previous: &[u8]) -> bool {
        if self.shm_header.len() != 96 || previous.len() != 1024 * 1024 {
            return false;
        }
        let mut source = previous.to_vec();
        source[..96].copy_from_slice(&self.shm_header);
        ContentId::hash(&source) == self.shm
            && checkpoint_shm(&source, previous)
            && forward(current, &source, previous)
    }
    pub(super) fn load(
        archive: &super::super::super::super::VerifiedNodeStateArchive,
        dir: &LockedDirectory,
        name: &str,
        max: u64,
        handoff: &ContentId,
        rollback: &[u8],
    ) -> Result<Option<Self>> {
        let file = match dir.reacquire_existing_node_read_file(name) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let proof: Self = super::super::super::gc_epoch_retry::verified_receipt(
            archive,
            "recovered-gc-marker-retry-v1",
            &file.exact_bytes(max)?,
        )?;
        if &proof.handoff != handoff || proof.rollback != ContentId::hash(rollback) {
            return Err(invalid());
        }
        Ok(Some(proof))
    }
    pub(super) fn publish(
        &self,
        archive: &super::super::super::super::VerifiedNodeStateArchive,
        dir: &LockedDirectory,
        path: &Path,
        name: &str,
        max: u64,
    ) -> Result<()> {
        let bytes = super::super::super::gc_epoch_retry::signed_receipt(
            archive,
            "recovered-gc-marker-retry-v1",
            self,
        )?;
        if bytes.len() as u64 > max {
            return Err(invalid());
        }
        if let Err(e) = dir.reacquire_existing_node_read_file(name) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e.into());
            }
            let mut out =
                dir.create_new_file(&format!("gc-native-commit-draft-{}", SpaceId::random()?))?;
            out.writer().write_all(&bytes)?;
            out.writer().sync_all()?;
            out.seal_original()?
                .rename_no_replace_to_parent(dir, name)?;
            sync_extend_cas::sync_directory(path)?;
        }
        if dir
            .reacquire_existing_node_read_file(name)?
            .exact_bytes(max)?
            != bytes
        {
            return Err(invalid());
        }
        Ok(())
    }
}
