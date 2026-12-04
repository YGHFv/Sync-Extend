use super::*;

fn object(
    dir: &LockedDirectory,
    name: &str,
    limit: u64,
) -> Result<(HistoryRestartObject, Vec<u8>)> {
    let file = dir.reacquire_existing_node_read_file(name)?;
    let bytes = file.exact_bytes(limit)?;
    let object = HistoryRestartObject {
        name: name.into(),
        key: file.key()?.to_string(),
        parent: file.parent_key()?.to_string(),
        digest: ContentId::hash(&bytes),
        bytes: bytes.len() as u64,
    };
    Ok((object, bytes))
}

fn append_wal(
    stream: &mut Vec<u8>,
    mut record: RecoveredWalV2Record,
    previous: ContentId,
    index: u32,
    rows: &ContentId,
    main: &ContentId,
    shm: &ContentId,
) -> Result<ContentId> {
    record.index = index;
    record.phase = if index == 2 {
        "close_intended"
    } else {
        "closed"
    }
    .into();
    record.rows = rows.clone();
    record.main = main.clone();
    record.shm = shm.clone();
    let encoded = serde_json::to_vec(&record)?;
    let mut bytes = index.to_le_bytes().to_vec();
    bytes.extend((encoded.len() as u32).to_le_bytes());
    bytes.extend(previous.as_str().as_bytes());
    bytes.extend(ContentId::hash(&encoded).as_str().as_bytes());
    bytes.extend(encoded);
    let hash = ContentId::hash(&bytes);
    stream.extend(bytes);
    Ok(hash)
}

fn create_complete(
    archive: &super::super::super::VerifiedNodeStateArchive,
    cap: u64,
    dir: &LockedDirectory,
    root: &Path,
    name: &str,
    header: &[u8],
    first: &[u8],
    last: &[u8],
) -> Result<HistoryRestartObject> {
    let mut bytes = super::super::super::completion_frames::intended(header, first)?;
    bytes.extend(super::super::super::completion_frames::terminal(
        first, last,
    )?);
    let tag = format!("gc-sql-publish-{name}.json");
    let domain = "recovered-gc-sql-publication-v1";
    let slot = match dir.reacquire_existing_node_read_file(&tag) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if root.join(name).try_exists()? {
                return Err(invalid());
            }
            let draft_name = format!("gc-sql-draft-{}", SpaceId::random()?);
            let mut draft = dir.create_new_file(&draft_name)?;
            draft.writer().write_all(&bytes)?;
            draft.writer().sync_all()?;
            let proof = (
                archive.digest(),
                dir.key()?.to_string(),
                name,
                &draft_name,
                draft.original_creation()?.key()?.to_string(),
                ContentId::hash(&bytes),
            );
            let signed = super::super::gc_epoch_retry::signed_receipt(archive, domain, &proof)?;
            if signed.len() as u64 > cap {
                return Err(invalid());
            }
            let mut proof_file =
                dir.create_new_file(&format!("gc-sql-draft-{}", SpaceId::random()?))?;
            proof_file.writer().write_all(&signed)?;
            proof_file.writer().sync_all()?;
            proof_file
                .seal_original()?
                .rename_no_replace_to_parent(dir, &tag)?;
            sync_extend_cas::sync_directory(root)?;
            drop(draft);
            dir.reacquire_existing_node_read_file(&tag)?
        }
        Err(e) => return Err(e.into()),
    };
    let (source, external, component, draft_name, key, digest): (
        ContentId,
        String,
        String,
        String,
        String,
        ContentId,
    ) = super::super::gc_epoch_retry::verified_receipt(archive, domain, &slot.exact_bytes(cap)?)?;
    if source != *archive.digest()
        || external != dir.key()?.to_string()
        || component != name
        || digest != ContentId::hash(&bytes)
        || draft_name
            .strip_prefix("gc-sql-draft-")
            .is_none_or(|s| s.parse::<SpaceId>().is_err())
    {
        return Err(invalid());
    }
    match dir.reacquire_existing_node_read_file(name) {
        Ok(file) if file.key()?.to_string() == key && file.exact_bytes(1024 * 1024)? == bytes => (),
        Ok(_) => return Err(invalid()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut file = dir.reacquire_existing_node_mutation_file(&draft_name)?;
            if file.key()?.to_string() != key
                || file.parent_key()? != dir.key()?
                || file.exact_bytes(1024 * 1024)? != bytes
            {
                return Err(invalid());
            }
            file.rename_no_replace_to_parent(dir, name)?;
        }
        Err(e) => return Err(e.into()),
    }
    sync_extend_cas::sync_directory(root)?;
    let (item, actual) = object(dir, name, 1024 * 1024)?;
    if actual != bytes || item.key != key {
        return Err(invalid());
    }
    Ok(item)
}

impl Committed {
    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn finish(
        &self,
        archive: &super::super::super::VerifiedNodeStateArchive,
        dir: &LockedDirectory,
        external: &Path,
        parent: &HistoryChain8Record,
        prepared: &RecoveredGcCustody,
        mut read: ReacquiredClosedNodeLockedReadScope,
        current_objects: Vec<HistoryCurrentObject>,
        scope: &OriginalWriteScope,
        bounds: sync_extend_journal::NodeInspectionBounds,
    ) -> Result<RecoveredHistoryOpen> {
        let p = &self.proof;
        let step = &p.step;
        let fresh = &p.session;
        if prepared.phase != step.phase
            || prepared.execution != step.execution
            || prepared.quarantine != step.quarantine
            || prepared.disposal != step.disposal
        {
            return Err(invalid());
        }
        live_retention::custody::verify_terminal(&read, step)?;
        if step.phase == sync_extend_journal::RecoveredGcCustodyPhase::Dispose {
            let original = super::super::gc_epoch_retry::disposition_identity(parent, step)?;
            live_retention::custody::confirm_disposition(&read, original)?;
        }
        live_retention::custody::verify_inventory_transition(
            &parent.current_objects,
            &current_objects,
            step,
        )?;
        let (baseline, base_bytes) = object(dir, &p.baseline.name, p.baseline.bytes)?;
        if serde_json::to_vec(&baseline)? != serde_json::to_vec(&p.baseline)? {
            return Err(invalid());
        }
        let before = sync_extend_journal::JournalBackupImage::from_current_node_image(
            base_bytes,
            baseline.digest.as_str(),
            baseline.bytes as usize,
            archive.space(),
            bounds,
        )?;
        let (epoch, epoch_bytes) = object(
            dir,
            &format!("node-recovered-shm-epoch-{fresh}.frames"),
            65536,
        )?;
        let (owner, _) = object(dir, &format!("node-recovered-wal-{fresh}.owner"), 65536)?;
        super::super::gc_epoch_retry::verify_dml_epoch(archive, dir, parent, fresh, step, &epoch)?;
        let (wal, observed_wal) = object(
            dir,
            &format!("node-recovered-wal-{fresh}.frames"),
            256 * 1024,
        )?;
        let (mut receipt, prefix) = object(
            dir,
            &format!("node-recovered-retention-{fresh}-0.frames"),
            256 * 1024,
        )?;
        if owner.key != p.owner
            || wal.key != p.wal.0
            || receipt.key != p.receipt.0
            || !self.end.starts_with(&prefix)
        {
            return Err(invalid());
        }
        let mut parsed =
            serde_json::Deserializer::from_slice(&epoch_bytes).into_iter::<serde_json::Value>();
        let first = parsed.next().ok_or_else(invalid)??;
        let second = parsed.next().ok_or_else(invalid)??;
        if parsed.next().is_some()
            || first
                != serde_json::json!([
                    1,
                    "shm_epoch_intended",
                    p.archive,
                    parent.original_frames,
                    p.previous,
                    fresh,
                    p.native,
                    parent.main,
                    parent.shm,
                    parent.rows
                ])
            || second
                != serde_json::json!([
                    1,
                    "shm_epoch_initialized",
                    fresh,
                    ContentId::hash(&vec![0; 1024 * 1024]),
                    p.native
                ])
        {
            return Err(invalid());
        }
        let data = read.read.data.clone();
        let mut files = Vec::new();
        for name in [
            "journal.sqlite",
            "journal.sqlite-wal",
            "journal.sqlite-journal",
            "journal.sqlite-shm",
        ] {
            let i = read
                .read
                .files
                .iter()
                .position(|f| f.path == data.join(name))
                .ok_or_else(invalid)?;
            let f = read.read.files.remove(i);
            if f.digest != self.observed[files.len()] {
                return Err(invalid());
            }
            let RecoveredFileProtection::Sqlite(file) = f.file else {
                return Err(invalid());
            };
            files.push(file);
        }
        let mut native = sync_extend_journal::FreshNativeWalConnection::open(
            &data.join("journal.sqlite"),
            files.try_into().map_err(|_| invalid())?,
            [
                scope.max_main_bytes,
                scope.max_wal_bytes,
                scope.max_rollback_bytes,
                1024 * 1024,
            ],
        )?;
        let bytes = native.exact_main_bytes()?;
        if ContentId::hash(&bytes) != self.observed[0]
            || native.all_native_keys()?.map(|id| id.to_string()) != p.native
        {
            return Err(invalid());
        }
        let image = sync_extend_journal::JournalBackupImage::from_current_node_image(
            bytes,
            self.observed[0].as_str(),
            scope.max_main_bytes as usize,
            archive.space(),
            bounds,
        )?;
        let rows = image.closed_node_complete_rows_digest(archive.space(), bounds)?;
        let main = &self.observed[0];
        let shm = &self.observed[3];
        receipt.digest = ContentId::hash(&self.end);
        receipt.bytes = self.end.len() as u64;
        let metadata = live_retention::dml_close_metadata(
            step,
            p.generation - 1,
            &p.parent,
            &before,
            &receipt,
            main,
            archive.space(),
            bounds,
        )?;
        let initial = signed_wal_prefix(&observed_wal, &p.wal.1)?.to_vec();
        let records = recovered_wal_v2_prefix(&initial)?;
        let last = records.last().ok_or_else(invalid)?;
        let payload = serde_json::to_vec(last)?;
        let prev = ContentId::hash(
            initial
                .get(
                    initial
                        .len()
                        .checked_sub(136 + payload.len())
                        .ok_or_else(invalid)?..,
                )
                .ok_or_else(invalid)?,
        );
        let mut complete = initial.clone();
        let hash = append_wal(&mut complete, last.clone(), prev, 2, &rows, main, shm)?;
        let close_intended = complete.clone();
        append_wal(&mut complete, last.clone(), hash, 3, &rows, main, shm)?;
        if !complete.starts_with(&observed_wal) {
            return Err(invalid());
        }
        dir.append_recovered_gc_frame(&receipt.name, &receipt.key, &prefix, &self.end)?;
        if observed_wal.len() < close_intended.len() {
            dir.append_recovered_gc_frame(&wal.name, &wal.key, &observed_wal, &close_intended)?;
        }
        crate::fault::checkpoint("gc_committed_sql_retry_close_intended");
        native.close_connection_retaining_native_objects()?;
        if ContentId::hash(&native.exact_closed_main_bytes()?) != *main
            || ContentId::hash(&native.held_shm_bytes()?) != *shm
            || !native.exact_sidecar_bytes(1)?.is_empty()
        {
            return Err(invalid());
        }
        recovered_wal_v2_records(&complete)?;
        dir.append_recovered_gc_frame(
            &wal.name,
            &wal.key,
            &complete[..observed_wal.len().max(close_intended.len())],
            &complete,
        )?;
        let (wal, actual) = object(dir, &wal.name, 256 * 1024)?;
        if actual != complete {
            return Err(invalid());
        }
        let mut inner = RecoveredMutationHistoryCloseRecord {
            version: 8,
            index: 0,
            phase: "close_intended".into(),
            archive: p.archive.clone(),
            original_frames: parent.original_frames.clone(),
            session: fresh.clone(),
            worktree: parent.worktree.clone(),
            data: parent.data.clone(),
            keys: p.native.clone(),
            root: parent.root.clone(),
            rows: rows.clone(),
            main: main.clone(),
            shm: shm.clone(),
            wal2_frames: None,
            receipts: vec![(receipt.name.clone(), receipt.digest.clone(), receipt.bytes)],
            history_count: 0,
            metadata: Some(metadata),
        };
        let first = serde_json::to_vec(&inner)?;
        inner.index = 1;
        inner.phase = "closed".into();
        inner.wal2_frames = Some(wal.digest.clone());
        let inner = create_complete(
            archive,
            self.cap,
            dir,
            external,
            &format!("node-recovered-mutation-history-close-{fresh}.frames"),
            b"SYNC-RECOVERED-MUTATION-HISTORY-CLOSE8\n",
            &first,
            &serde_json::to_vec(&inner)?,
        )?;
        crate::fault::checkpoint("gc_committed_sql_inner_published");
        let mut outer = HistoryChain8Record {
            version: 8,
            index: 0,
            phase: "close_intended".into(),
            archive: p.archive.clone(),
            original_frames: parent.original_frames.clone(),
            session: fresh.clone(),
            worktree: parent.worktree.clone(),
            data: parent.data.clone(),
            work_key: parent.work_key.clone(),
            data_key: parent.data_key.clone(),
            external_key: p.external.clone(),
            native_keys: p.native.clone(),
            predecessor: Some(p.parent.clone()),
            epoch: Some(epoch),
            root: parent.root.clone(),
            rows,
            main: main.clone(),
            shm: shm.clone(),
            owner,
            baseline,
            receipts: vec![receipt],
            retained_originals: parent.retained_originals.clone(),
            current_objects,
            history_close: None,
            wal2: None,
        };
        let first = history_close_budget::encode(&outer)?;
        outer.index = 1;
        outer.phase = "closed".into();
        outer.history_close = Some(inner);
        outer.wal2 = Some(wal);
        let name = format!("node-history-chain8-{fresh}.frames");
        create_complete(
            archive,
            self.cap,
            dir,
            external,
            &name,
            b"SYNC-HISTORY-CHAIN8\n",
            &first,
            &history_close_budget::encode(&outer)?,
        )?;
        Ok(RecoveredHistoryOpen::RecoveredGc(
            external.join(name),
            step.clone(),
        ))
    }
}
