//! Bounded explicit recovery. Fresh handles validate commit facts, never mint
//! a missing original close fact. Active/malformed/foreign records stay blocked.
use super::source::{Held, RecoveryInstall, close};
use super::*;
use sync_extend_core_model::deployment::decode_deployment_document;
use sync_extend_platform_fs::{
    WindowsExistingDirectory, WindowsPrivateConfig, WindowsPrivateOperationLock,
};
use sync_extend_reconcile::WindowsStoppedSpace;
fn identity(key: sync_extend_platform_fs::FileKey) -> [String; 2] {
    [key.volume.to_string(), key.id.to_string()]
}
fn inputs_equal(
    mut a: Vec<(String, [String; 2], String)>,
    mut b: Vec<(String, [String; 2], String)>,
) -> bool {
    a.sort_by(|a, b| a.0.cmp(&b.0));
    b.sort_by(|a, b| a.0.cmp(&b.0));
    a == b
}
pub(super) fn inspect(root: &Path, deployment: &Path, finish: bool) -> Result<Value> {
    let lock = Held::new(WindowsPrivateOperationLock::acquire(root)?, |v| {
        close(v.close_retaining())
    });
    let state = Held::new(
        WindowsPrivateConfig::open_under(&root.join("state.json"), Some(root))?,
        |v| close(v.close_retaining()),
    );
    let record: Value = decode_deployment_document(state.bytes(), 65536)?;
    match std::fs::symlink_metadata(root.join("pending-restore.json")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        _ => return Err("pending restore excludes relocation recovery".into()),
    }
    let marker = root.join("pending-configuration-relocation.json");
    let pending = Held::new(
        WindowsPrivateConfig::open_under(&marker, Some(root))?,
        |v| close(v.close_retaining()),
    );
    let shape: Value = decode_deployment_document(pending.bytes(), 65536)?;
    if shape["phase"] == "complete" {
        let relation = terminal::Validated::open_relation(
            &record,
            deployment,
            pending,
            serde_json::from_value(shape)?,
        )?;
        relation.verify()?;
        state.verify()?;
        lock.verify()?;
        let mut closed = relation.finish();
        closed &= state.finish();
        closed &= lock.finish();
        return Ok(
            json!({"format_version":1,"phase":"complete","stable_selection_verified":closed,
            "original_resources_closed":closed,"close_uncertain":!closed,"close_scope":"this_inspection_only","prior_publisher_or_operation_lock_close_recertified":false,"configuration_relocation_resolved":closed,"deployment":deployment,
            "owner_stopped":false,"stopped_authority_not_issued":true,"service_started":false,
            "source_public_copies_retained":true,"original_data_location_retained":true,"stage86b_data_relocation_complete":false}),
        );
    }
    if shape["phase"] != "source_closed" {
        // Even next-state bytes are insufficient when the old original close
        // fact was never persisted. Status never converts an active record.
        let mut closed = pending.finish();
        closed &= state.finish();
        closed &= lock.finish();
        return Ok(
            json!({"format_version":1,"phase":"unresolved","configuration_relocation_resolved":false,
            "original_resources_closed":closed,"close_uncertain":!closed,"close_scope":"this_inspection_only","prior_publisher_or_operation_lock_close_recertified":false,"old_source_close_not_proven":true,"requires_configuration_review":true,
            "active_or_malformed_record_not_completed":true,"service_started":false}),
        );
    }
    let proof: transaction::SourceClosed = serde_json::from_value(shape)?;
    if proof.format_version != PROTOCOL
        || proof.phase != "source_closed"
        || !proof.original_source_journal_writers_creators_explicitly_closed
        || proof.complete.phase != "complete"
        || proof.complete.initial_next_state_sha256 != sha256(state.bytes())
        || proof.authoritative_state_identity != identity(state.key())
        || proof.private_outputs.len() < 3
        || proof.private_outputs.len() > 5
    {
        return Err(
            "exact original source-closed proof and initial committed state required".into(),
        );
    }
    let install = RecoveryInstall::open(root, &record, &proof.source_binding)?;
    let sources =
        source::recovery_sources(Path::new(&proof.source_profile), &proof.source_binding)?;
    let relation =
        terminal::Validated::open_relation(&record, deployment, pending, proof.complete.clone())?;
    if !inputs_equal(relation.input_bindings(), proof.private_outputs.clone()) {
        return Err("source-closed private output identities differ".into());
    }
    let space = Held::new(
        WindowsStoppedSpace::open(
            Path::new(&proof.complete.original_data_directory),
            &proof.complete.original_space_id,
        )?,
        |v| v.close().is_ok(),
    );
    relation.verify_stopped_space(&space)?;
    if space
        .metadata_identities()
        .into_iter()
        .map(identity)
        .collect::<Vec<_>>()
        != proof.source_binding.data_identities
    {
        return Err("source-closed original data ancestor identities differ".into());
    }
    let worktree = Held::new(
        WindowsExistingDirectory::open(space.worktree_path(), None)?,
        |v| close(v.close_retaining()),
    );
    if worktree
        .identities()
        .into_iter()
        .map(identity)
        .collect::<Vec<_>>()
        != proof.source_binding.worktree_identities
    {
        return Err("source-closed original worktree ancestors differ".into());
    }
    sources.verify()?;
    install.verify()?;
    state.verify()?;
    lock.verify()?;
    relation.verify()?;
    worktree.verify()?;
    let mut closed = space.finish();
    closed &= worktree.finish();
    closed &= sources.finish();
    closed &= install.finish();
    closed &= relation.finish();
    closed &= state.finish();
    // All re-acquired originals explicitly end before finishing the receipt.
    // This preserves the prior original-close fact, rather than replacing it.
    let mut completed = false;
    let mut attempted = false;
    let mut may_have_committed = false;
    let mut close_uncertain = !closed;
    if finish && closed {
        let current = Held::new(
            WindowsPrivateConfig::open_under(&marker, Some(root))?,
            |v| close(v.close_retaining()),
        );
        let exact: transaction::SourceClosed = decode_deployment_document(current.bytes(), 65536)?;
        if serde_json::to_value(&exact)? != serde_json::to_value(&proof)? {
            return Err("source-closed exclusion changed before explicit completion".into());
        }
        let bytes = serde_json::to_vec_pretty(&proof.complete)?;
        attempted = true;
        match transaction::replace_marker(current, &bytes) {
            Ok(terminal) => {
                may_have_committed = true;
                let terminal_closed = terminal.finish();
                closed &= terminal_closed;
                close_uncertain |= !terminal_closed;
                completed = terminal_closed;
            }
            Err(failure) => {
                may_have_committed |= failure.may_have_committed;
                close_uncertain |= failure.close_uncertain;
                closed &= !failure.close_uncertain;
            }
        }
    }
    closed &= lock.finish();
    close_uncertain |= !closed;
    completed &= closed;
    Ok(
        json!({"format_version":1,"phase":if completed {"complete"} else {"source_closed"},
        "configuration_relocation_resolved":completed,"deployment":deployment,"source_closed_proof_verified":true,
        "original_resources_closed":closed,"close_uncertain":close_uncertain,"close_scope":"this_recovery_including_publisher","prior_publisher_or_operation_lock_close_recertified":false,"terminal_replace_attempted":attempted,"may_have_committed":may_have_committed && !completed,
        "requires_configuration_review":!completed,"stopped_authority_not_issued":true,"owner_stopped":false,
        "service_started":false,"requires_explicit_restart":true,"source_public_copies_retained":true,
        "original_data_location_retained":true,"stage86b_data_relocation_complete":false}),
    )
}
