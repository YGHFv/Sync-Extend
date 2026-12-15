//! CREATE-private copies followed by one authoritative state replacement.
//! Exclusions and failed new directories are retained; no fallback or rollback.
use super::source::{Context, Held, close};
use super::*;
use std::path::PathBuf;
use sync_extend_core_model::deployment::{
    DeploymentConfig, DeploymentRole, decode_deployment_document,
};
use sync_extend_core_model::management::ManagementConfig;
use sync_extend_platform_fs::{
    FileKey, WindowsPrivateConfig, WindowsPrivateProfile, WindowsProtectedArtifactParent,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Active {
    format_version: u32,
    phase: String,
    transaction_id: String,
    context_sha256: String,
    expected_old_state_sha256: String,
    expected_next_state_sha256: String,
    stable_selection_sha256: String,
    source_deployment: String,
    destination_deployment: String,
    source_public_copies_retained: bool,
    original_data_location_retained: bool,
    stage86b_data_relocation_complete: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SourceClosed {
    pub format_version: u32,
    pub phase: String,
    pub complete: terminal::Complete,
    pub source_binding: source::Binding,
    pub source_profile: String,
    pub authoritative_state_identity: [String; 2],
    pub private_outputs: Vec<(String, [String; 2], String)>,
    pub original_source_journal_writers_creators_explicitly_closed: bool,
}
// The original named marker and its actual backup are checked by the same
// single-operation publisher. A failed/uncertain publication is never retried.
pub(super) struct PublicationFailure {
    pub may_have_committed: bool,
    // This call cannot certify all originals it acquired. This is not a claim
    // that a native close necessarily failed; an acquisition audit can also
    // leave its internal cleanup without a returned explicit-close receipt.
    pub close_uncertain: bool,
}
pub(super) fn replace_marker(
    original: Held<WindowsPrivateConfig>,
    bytes: &[u8],
) -> std::result::Result<Held<WindowsPrivateConfig>, PublicationFailure> {
    let path = original.path().to_path_buf();
    let published = match original.replace(original.bytes(), bytes) {
        Ok(published) => published,
        Err(failure) => {
            let old_closed = original.finish();
            return Err(PublicationFailure {
                may_have_committed: failure.may_have_committed,
                close_uncertain: failure.original_close_uncertain || !old_closed,
            });
        }
    };
    let key = published.published_key();
    let verified = published.verify().is_ok();
    let published_closed = close(published.close_retaining());
    let old_closed = original.finish();
    if !verified || !published_closed || !old_closed {
        return Err(PublicationFailure {
            may_have_committed: true,
            close_uncertain: !published_closed || !old_closed,
        });
    }
    // The held source was already an absolute private file with a parent.
    let root = path.parent().expect("held private exclusion parent");
    let reopened =
        WindowsPrivateConfig::open_under(&path, Some(root)).map_err(|_| PublicationFailure {
            may_have_committed: true,
            close_uncertain: true,
        })?;
    let current = Held::new(reopened, |v| close(v.close_retaining()));
    if current.key() != key
        || current.bytes() != bytes
        || current.inherited_private_acl()
        || current.verify().is_err()
    {
        let current_closed = current.finish();
        return Err(PublicationFailure {
            may_have_committed: true,
            close_uncertain: !current_closed,
        });
    }
    Ok(current)
}
fn identity(key: FileKey) -> [String; 2] {
    [key.volume.to_string(), key.id.to_string()]
}
fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    if bytes.is_empty() || bytes.len() > 65536 {
        return Err("bounded relocation document required".into());
    }
    Ok(bytes)
}
fn child(destination: &Path, original: &Path) -> Result<PathBuf> {
    let name = original
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("source component absent")?;
    Ok(destination.join(name))
}
fn original<'a>(context: &'a Context, path: &Path) -> Result<&'a [u8]> {
    context
        .inputs
        .iter()
        .find(|f| f.path() == path)
        .map(|f| f.bytes())
        .ok_or("exact held source input absent".into())
}
fn create(path: &Path, bytes: &[u8]) -> Result<Held<WindowsPrivateConfig>> {
    let root = path.parent().ok_or("private parent absent")?;
    let parent = Held::new(WindowsProtectedArtifactParent::open_private(root)?, |v| {
        close(v.close_retaining())
    });
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("private component absent")?;
    let mut created = parent.create_new(name).map_err(|failure| {
        if let Some(original) = failure.original_created {
            let _ = close(original.close_retaining());
        }
        "private relocation CREATE refused"
    })?;
    let written = created.write_and_sync(bytes).is_ok();
    let key = created.key();
    let closed = close(created.close_retaining());
    if !written || !closed {
        return Err("private relocation creator write or original close uncertain".into());
    }
    let held = Held::new(WindowsPrivateConfig::open_under(path, Some(root))?, |v| {
        close(v.close_retaining())
    });
    if held.key() != key || held.bytes() != bytes || held.inherited_private_acl() {
        return Err("private relocation reopened creator identity/ACL/bytes differs".into());
    }
    held.verify()?;
    if !parent.finish() {
        return Err("private relocation creator parent close uncertain".into());
    }
    Ok(held)
}
struct Prepared {
    documents: Vec<(PathBuf, Vec<u8>)>,
    state: Value,
    terminal: terminal::Complete,
    active: Active,
}
fn prepare(context: &Context, request: &Request) -> Result<Prepared> {
    let destination = &context.destination;
    let mut management = context.management.clone();
    management.token_file = child(destination, &context.management.token_file)?;
    let mut management_json: Value = decode_deployment_document(
        original(
            context,
            context
                .deployment
                .management
                .as_ref()
                .ok_or("management absent")?,
        )?,
        65536,
    )?;
    management_json["token_file"] = json!(management.token_file);
    let managed = encoded(&management_json)?;
    let parsed: ManagementConfig = decode_deployment_document(&managed, 65536)?;
    parsed.validate()?;
    if parsed != management {
        return Err("typed management rebind differs".into());
    }
    let rebound = super::super::management_credentials::rebind_current_user_token(
        &context.management,
        &management,
        original(context, &context.management.token_file)?,
    )?;
    let management_path = destination.join("management.json");
    let deployment_path = destination.join("deployment.json");
    let mut deployed: Value = decode_deployment_document(context.inputs[0].bytes(), 65536)?;
    deployed["management"] = json!(management_path);
    let mut documents = vec![
        (management_path.clone(), managed),
        (management.token_file.clone(), rebound),
    ];
    let mut gateway_path = None;
    let mut credential_path = None;
    let mut credential_hash = None;
    if let Some(gateway) = &context.gateway {
        let DeploymentRole::WebdavClient {
            gateway_config,
            scan_interval_secs,
        } = &context.deployment.role
        else {
            return Err("gateway role differs".into());
        };
        let new_gateway = child(destination, gateway_config)?;
        let new_credential = child(destination, &gateway.credentials)?;
        let mut document: Value =
            decode_deployment_document(original(context, gateway_config)?, 65536)?;
        document["credentials"] = json!(new_credential);
        document["uploads"] = json!(child(destination, &gateway.uploads)?);
        let bytes = encoded(&document)?;
        let runtime = super::super::webdav::parse_original_bytes(&bytes)?;
        runtime.validate_polling(*scan_interval_secs)?;
        let mut expected = gateway.clone();
        expected.credentials = new_credential.clone();
        expected.uploads = child(destination, &gateway.uploads)?;
        if serde_json::to_value(runtime.deployment_document()?)? != serde_json::to_value(&expected)?
        {
            return Err("typed gateway rebind differs".into());
        }
        let credential = original(context, &gateway.credentials)?.to_vec();
        credential_hash = Some(sha256(&credential));
        credential_path = Some(new_credential.to_string_lossy().into_owned());
        gateway_path = Some(new_gateway.to_string_lossy().into_owned());
        documents.push((new_credential, credential));
        documents.push((new_gateway.clone(), bytes));
        deployed["role"]["gateway_config"] = json!(new_gateway);
    }
    let deployment_bytes = encoded(&deployed)?;
    let deployment: DeploymentConfig = decode_deployment_document(&deployment_bytes, 65536)?;
    deployment.validate()?;
    let mut expected = context.deployment.clone();
    expected.management = Some(management_path.clone());
    if let DeploymentRole::WebdavClient { gateway_config, .. } = &mut expected.role {
        *gateway_config = PathBuf::from(gateway_path.as_ref().ok_or("new gateway absent")?);
    }
    if deployment != expected {
        return Err("typed deployment rebind differs".into());
    }
    documents.push((deployment_path.clone(), deployment_bytes));
    // Reuse the established OS-random identifier API; no new daemon dependency.
    let tx = sync_extend_core_model::EntryId::random()?.to_string();
    let selected = Selection {
        format_version: PROTOCOL,
        transaction_id: tx.clone(),
        source_deployment: request.source_deployment.clone(),
        destination_deployment: deployment_path.to_string_lossy().into_owned(),
        source_state_sha256: sha256(context.private[1].bytes()),
        original_owner_generation: context.generation.clone(),
        selected_inputs_digest: sha256(&serde_json::to_vec(&request.binding)?),
        historical_running_gateway_sha256: context
            .record
            .get("gateway_sha256")
            .and_then(Value::as_str)
            .map(str::to_owned),
        source_public_copies_retained: true,
        original_data_location_retained: true,
        stage86b_data_relocation_complete: false,
    };
    let stable = sha256(&serde_json::to_vec(&selected)?);
    let find = |path: &Path| -> Result<String> {
        documents
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, b)| sha256(b))
            .ok_or("new private input absent".into())
    };
    let mut state = context.record.clone();
    state["configuration_relocation"] = serde_json::to_value(&selected)?;
    state["deployment"] = json!(deployment_path);
    state["deployment_sha256"] = json!(find(&deployment_path)?);
    state["management"] = json!(management_path);
    state["management_sha256"] = json!(find(&management_path)?);
    if let Some(path) = &gateway_path {
        state["gateway"] = json!(path);
        state["gateway_sha256"] = json!(find(Path::new(path))?);
    }
    let state_digest = sha256(&encoded(&state)?);
    let terminal = terminal::Complete {
        format_version: PROTOCOL,
        phase: "complete".into(),
        transaction_id: tx.clone(),
        stable_selection_sha256: stable.clone(),
        initial_next_state_sha256: state_digest.clone(),
        destination_directory_identity: [String::new(), String::new()],
        deployment_path: deployment_path.to_string_lossy().into_owned(),
        deployment_sha256: find(&deployment_path)?,
        management_path: management_path.to_string_lossy().into_owned(),
        management_sha256: find(&management_path)?,
        management_token_path: management.token_file.to_string_lossy().into_owned(),
        management_token_ciphertext_sha256: find(&management.token_file)?,
        gateway_upload_path: context
            .gateway
            .as_ref()
            .map(|g| child(destination, &g.uploads).map(|p| p.to_string_lossy().into_owned()))
            .transpose()?,
        gateway_path,
        gateway_credential_path: credential_path,
        gateway_credential_ciphertext_sha256: credential_hash,
        original_data_directory: context.data.to_string_lossy().into_owned(),
        original_space_id: context.space.space_id.clone(),
        original_data_identity: identity(
            *context
                .space
                .metadata_identities()
                .last()
                .ok_or("actual data directory absent")?,
        ),
        original_worktree_identity: identity(
            *context
                .worktree
                .identities()
                .last()
                .ok_or("actual worktree absent")?,
        ),
        source_public_copies_retained: true,
        original_data_location_retained: true,
        stage86b_data_relocation_complete: false,
        verified_original_source_and_data_close: true,
    };
    let active = Active {
        format_version: PROTOCOL,
        phase: "active".into(),
        transaction_id: tx,
        context_sha256: sha256(&serde_json::to_vec(request)?),
        expected_old_state_sha256: selected.source_state_sha256,
        expected_next_state_sha256: state_digest,
        stable_selection_sha256: stable,
        source_deployment: request.source_deployment.clone(),
        destination_deployment: terminal.deployment_path.clone(),
        source_public_copies_retained: true,
        original_data_location_retained: true,
        stage86b_data_relocation_complete: false,
    };
    Ok(Prepared {
        documents,
        state,
        terminal,
        active,
    })
}

pub(super) fn apply(
    root: &Path,
    deployment: &Path,
    generation: &str,
    path: &Path,
) -> Result<Value> {
    let request_file = Held::new(WindowsPrivateConfig::open_under(path, Some(root))?, |v| {
        close(v.close_retaining())
    });
    let request: Request = decode_deployment_document(request_file.bytes(), 32768)?;
    if request.format_version != PROTOCOL
        || request.source_deployment != deployment.to_string_lossy()
    {
        return Err("exact relocation request required".into());
    }
    let context = Context::open(
        root,
        deployment,
        generation,
        Path::new(&request.destination),
    )?;
    if request.binding != context.binding()? {
        return Err("relocation context is stale".into());
    }
    let mut prepared = prepare(&context, &request)?;
    context.verify()?;
    let marker_path = root.join("pending-configuration-relocation.json");
    let active_bytes = encoded(&prepared.active)?;
    let mut pending = Some(create(&marker_path, &active_bytes)?);
    let mut profile = None;
    let mut copies: Vec<Held<WindowsPrivateConfig>> = Vec::new();
    let mut attempted = false;
    let mut close_uncertain = false;
    let mut backup = None;
    let mut state_identity = None;
    let operation = (|| -> Result<()> {
        context.verify_originals(false)?;
        profile = Some(Held::new(
            WindowsPrivateProfile::create(&context.destination).map_err(|e| {
                // Failed acquisition does not return every original close
                // receipt. Do not certify all closes from fresh handles;
                // this is not a claim that native close necessarily failed.
                close_uncertain = true;
                e.retain_and_report()
            })?,
            |v| close(v.close_retaining()),
        ));
        prepared.terminal.destination_directory_identity = identity(
            profile
                .as_ref()
                .ok_or("created destination absent")?
                .key()?,
        );
        for (path, bytes) in &prepared.documents {
            context.verify_originals(false)?;
            profile
                .as_ref()
                .ok_or("created destination absent")?
                .verify()?;
            copies.push(create(path, bytes).map_err(|error| {
                // The failed helper can have created a staging original whose
                // explicit terminal is not exposed by this error contract.
                close_uncertain = true;
                error
            })?);
        }
        // Validate the rewrapped token against its new typed path before commit.
        let management: ManagementConfig = decode_deployment_document(copies[0].bytes(), 65536)?;
        super::super::management_credentials::validate_current_user_original(
            &management,
            copies[1].bytes(),
        )?;
        context.verify_originals(false)?;
        for file in &copies {
            file.verify()?;
        }
        pending
            .as_ref()
            .ok_or("active exclusion absent")?
            .verify()?;
        let next = encoded(&prepared.state)?;
        match context.private[1].replace(context.private[1].bytes(), &next) {
            Ok(published) => {
                attempted = true;
                backup = Some(published.backup().to_path_buf());
                let key = published.published_key();
                state_identity = Some(identity(key));
                let verified = published.verify().is_ok() && context.verify_originals(true).is_ok();
                let closed = close(published.close_retaining());
                close_uncertain |= !closed;
                if !verified || !closed {
                    return Err("authoritative selection publication terminal uncertain".into());
                }
                let reopened =
                    WindowsPrivateConfig::open_under(&root.join("state.json"), Some(root))
                        .map_err(|_| {
                            close_uncertain = true;
                            "authoritative selection reopen cleanup not certified"
                        })?;
                let current = Held::new(reopened, |v| close(v.close_retaining()));
                if current.key() != key
                    || current.bytes() != next
                    || current.inherited_private_acl()
                {
                    close_uncertain |= !current.finish();
                    return Err("authoritative selection postpublication audit differs".into());
                }
                if !current.finish() {
                    close_uncertain = true;
                    return Err("authoritative selection original close uncertain".into());
                }
            }
            Err(failure) => {
                attempted = failure.may_have_committed;
                close_uncertain |= failure.original_close_uncertain;
                backup = failure.backup;
                return Err("authoritative selection replace refused or uncertain".into());
            }
        }
        for file in &copies {
            file.verify()?;
        }
        profile
            .as_ref()
            .ok_or("created destination absent")?
            .verify()?;
        context.verify_originals(true)?;
        Ok(())
    })();
    let outputs = copies
        .iter()
        .map(|f| {
            (
                f.path().to_string_lossy().into_owned(),
                identity(f.key()),
                sha256(f.bytes()),
            )
        })
        .collect();
    let source_closed_binding = request.binding;
    let source_profile = context.source.to_string_lossy().into_owned();
    let mut originals_closed = !close_uncertain;
    for copy in copies {
        originals_closed &= copy.finish();
    }
    if let Some(profile) = profile {
        originals_closed &= profile.finish();
    }
    originals_closed &= request_file.finish();
    let (lock, context_closed) = context.finish_except_lock();
    originals_closed &= context_closed;
    let mut confirmed = false;
    let mut terminal_attempted = false;
    let mut source_closed_persisted = false;
    if operation.is_ok() && originals_closed {
        // Persist this fact only after the very originals in this apply have
        // actually closed. A later opener cannot manufacture that history.
        let closed = SourceClosed {
            format_version: PROTOCOL,
            phase: "source_closed".into(),
            complete: prepared.terminal.clone(),
            source_binding: source_closed_binding,
            source_profile,
            authoritative_state_identity: state_identity
                .ok_or("published state identity absent")?,
            private_outputs: outputs,
            original_source_journal_writers_creators_explicitly_closed: true,
        };
        if let Ok(bytes) = encoded(&closed) {
            if let Some(original) = pending.take() {
                match replace_marker(original, &bytes) {
                    Ok(current) => {
                        source_closed_persisted = true;
                        pending = Some(current);
                    }
                    Err(failure) => {
                        attempted |= failure.may_have_committed;
                        close_uncertain |= failure.close_uncertain;
                        originals_closed &= !failure.close_uncertain;
                    }
                }
            }
        }
        if source_closed_persisted {
            if let Ok(completed) = encoded(&prepared.terminal) {
                if let Some(original) = pending.take() {
                    terminal_attempted = true;
                    match replace_marker(original, &completed) {
                        Ok(current) => {
                            confirmed = true;
                            pending = Some(current);
                        }
                        Err(failure) => {
                            attempted |= failure.may_have_committed;
                            close_uncertain |= failure.close_uncertain;
                            originals_closed &= !failure.close_uncertain;
                        }
                    }
                }
            }
        }
    }
    // An old pending HANDLE no longer has its named slot after completion; it
    // still closes explicitly. Failure cannot turn an uncertain result into PASS.
    if let Some(original) = pending.take() {
        originals_closed &= original.finish();
    }
    originals_closed &= lock.finish();
    close_uncertain |= !originals_closed;
    confirmed &= originals_closed;
    Ok(
        json!({"format_version":1,"scope":"configuration_and_credentials_only","update_confirmed":confirmed,
        "may_have_committed":attempted && !confirmed,"selection_replace_attempted_or_uncertain":attempted,
        "terminal_replace_attempted":terminal_attempted,"source_closed_proof_persisted":source_closed_persisted,"requires_configuration_review":!confirmed,
        "original_resources_closed":originals_closed,"close_uncertain":close_uncertain,"close_scope":"this_apply_including_publishers","backup":backup,"deployment":prepared.terminal.deployment_path,
        "transaction_id":prepared.terminal.transaction_id,
        "management":prepared.terminal.management_path,"deployment_sha256":prepared.terminal.deployment_sha256,
        "management_sha256":prepared.terminal.management_sha256,"source_public_copies_retained":true,"original_data_location_retained":true,
        "stage86b_data_relocation_complete":false,"management_credential_rebound_to_new_location":confirmed,
        "credential_secret_rotated":false,"service_started":false,"requires_explicit_restart":true}),
    )
}
