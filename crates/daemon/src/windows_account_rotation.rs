//! One stopped-owner account change; the single gateway replace is the commit.
//! Secret creation is private CREATE, never an overwrite or automatic rollback.
use super::*;
use sync_extend_core_model::webdav::WebDavAccount;
use sync_extend_platform_fs::{WindowsProtectedArtifactParent, WindowsProtectedArtifactCreator,
    SealedWindowsProtectedArtifact, WindowsPrivateConfigReplacement};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountRequest {
    format_version: u32,
    binding: Binding,
    export_name: String,
    action: String,
    username: String,
}

fn scope(selected: &Selected) -> Result<()> {
    // The completed relocation receipt pins both credential paths and digests.
    if selected.relocation_terminal.is_some() {
        return Err("credential rotation would invalidate the completed configuration relocation receipt".into());
    }
    if selected.document.listener.exports.len() != 1 || selected.document.spaces.len() != 1 {
        return Err("account change requires one export and one metadata root".into());
    }
    let gateway = &selected.files[selected.gateway_index];
    let credential = &selected.files[7];
    if !same_path(gateway.path().parent().ok_or("gateway parent required")?,
        credential.path().parent().ok_or("credential parent required")?) {
        return Err("gateway and credential must share one private profile directory".into());
    }
    selected.verify(false)
}

pub fn context(root: &Path, deployment: &Path, generation: &str) -> Result<Value> {
    let selected = Selected::open(root, deployment, generation, None)?; scope(&selected)?;
    let export = &selected.document.listener.exports[0];
    let value = json!({"format_version":1,"scope":"stopped_current_user_single_export_account_change",
        "request":AccountRequest { format_version:1, binding:selected.binding()?, export_name:export.name.clone(),
            action:"rotate-one".into(),username:String::new() },
        "accounts":selected.document.listener.accounts.iter().map(|account| &account.username).collect::<Vec<_>>(),
        "owner_stopped":true,"configuration_changed":false,"service_started":false,
        "management_token_changed":false,"requires_explicit_restart":true,
        "plaintext_displayed":false,"old_secret_authentication_tested":false});
    selected.verify(false)?;
    if serde_json::to_vec(&value)?.len() > 32768 { return Err("bounded account context exceeded".into()); }
    selected.finish(value, false)
}

pub fn apply(root: &Path, deployment: &Path, generation: &str, request: &Path) -> Result<Value> {
    let input = WindowsPrivateConfig::open_under(request, Some(root))?;
    let operation = apply_bytes(root, deployment, generation, input.bytes());
    let closed = close_native(input.close_retaining());
    let mut value = operation?;
    if !closed {
        value["update_confirmed"] = json!(false); value["original_resources_closed"] = json!(false);
        value["original_close_uncertain"] = json!(true); value["requires_configuration_review"] = json!(true);
        if value["gateway_published"] == true { value["may_have_committed"] = json!(true); }
        if value["first_error"].is_null() { value["first_error"] = json!("request_original_close_uncertain"); }
    }
    Ok(value)
}

fn apply_bytes(root: &Path, deployment: &Path, generation: &str, bytes: &[u8]) -> Result<Value> {
    let request: AccountRequest = serde_json::from_value(decode_deployment_document::<Value>(bytes, 32768)?)?;
    if request.format_version != 1 || !matches!(request.action.as_str(), "rotate-one" | "add-one-readonly") {
        return Err("explicit account action/version required".into());
    }
    let selected = Selected::open(root, deployment, generation, Some(&request.export_name))?;
    scope(&selected)?;
    if request.binding != selected.binding()? { return Err("stopped account context is stale".into()); }
    let add = request.action == "add-one-readonly";
    let before = &selected.document.listener;
    let exists = before.accounts.iter().any(|account| account.username == request.username);
    if exists == add || request.username.is_empty() || request.username.len() > 64
        || !request.username.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte)) {
        return Err("exact existing or valid absent account required".into());
    }
    let gateway = &selected.files[selected.gateway_index];
    let mut next: Value = decode_deployment_document(gateway.bytes(), 65536)?;
    if add {
        let account = WebDavAccount { username:request.username.clone(),
            exports:std::iter::once(request.export_name.clone()).collect(), writable_exports:Default::default() };
        next["listener"]["accounts"].as_array_mut().ok_or("existing accounts required")?.push(serde_json::to_value(account)?);
    }
    let component = format!("webdav-credentials-{}.bin", sync_extend_core_model::EntryId::random()?);
    let parent_path = gateway.path().parent().ok_or("gateway parent required")?;
    let new_path = parent_path.join(&component);
    next["credentials"] = serde_json::to_value(&new_path)?;
    let mut replacement = serde_json::to_vec_pretty(&next)?; replacement.push(b'\n');
    let runtime = crate::webdav::parse_original_bytes(&replacement)?;
    let DeploymentRole::WebdavClient { scan_interval_secs, .. } = &selected.deployment.role else { unreachable!("validated role") };
    runtime.validate_polling(*scan_interval_secs)?;
    // Only account append and credential selector were changed in the original
    // JSON value; all other fields, account order and grants remain verbatim.
    let next_listener = runtime.deployment_document()?.listener;
    let encrypted = crate::webdav_credentials::changed_account_ciphertext(selected.files[7].bytes(),
        before, &next_listener, &request.username, add)?;
    if encrypted.is_empty() || encrypted.len() > 65536 { return Err("bounded protected credential required".into()); }
    let parent = WindowsProtectedArtifactParent::open_private(parent_path)?;
    let mut creator: Option<WindowsProtectedArtifactCreator> = None;
    let mut sealed: Option<SealedWindowsProtectedArtifact> = None;
    let mut publisher: Option<WindowsPrivateConfigReplacement> = None;
    let mut value = json!({"format_version":1,"scope":"stopped_current_user_single_export_account_change",
        "action":request.action,"username":request.username,"export_name":request.export_name,
        "configuration_changed":false,"gateway_replace_attempted":false,"gateway_published":false,
        "may_have_committed":false,"update_confirmed":false,"new_credential_created":false,
        "new_credential":null,"new_credential_identity":null,"new_credential_original_closed":null,
        "backup":null,"gateway_stage_custody":null,"gateway_backup_custody":null,"first_error":null,
        "original_close_uncertain":false,"requires_configuration_review":false,
        "owner_stopped":true,"service_started":false,"requires_explicit_restart":true,
        "management_token_changed":false,"plaintext_displayed":false,
        "old_secret_authentication_tested":false,"automatic_rollback":false});
    let mut phase = "precreate_verification_failed";
    let operation = (|| -> Result<()> {
        selected.verify(false)?; parent.verify_original()?; parent.require_absent(&component)?;
        phase = "private_credential_create_failed";
        let created = match parent.create_new(&component) {
            Ok(created) => created,
            Err(failure) => {
                if let Some(partial) = failure.original_created {
                    value["new_credential_created"] = json!(true); value["new_credential"] = json!(new_path);
                    value["new_credential_identity"] = partial.observed_key().ok().map(identity).map_or(Value::Null, |key| json!(key));
                    value["new_credential_original_closed"] = json!(close_native(partial.close_retaining()));
                    if value["new_credential_original_closed"] != true { value["original_close_uncertain"] = json!(true); }
                }
                return Err("private credential CREATE refused".into());
            }
        };
        value["new_credential_created"] = json!(true); value["new_credential"] = json!(new_path);
        value["new_credential_identity"] = json!(identity(created.key())); creator = Some(created);
        phase = "private_credential_write_sync_readback_failed";
        creator.as_mut().expect("retained creator").write_and_sync(&encrypted)?;
        phase = "private_credential_seal_failed";
        let original = creator.take().expect("retained creator");
        sealed = Some(match original.seal(&encrypted) { Ok(sealed) => sealed, Err(failure) => {
            creator = Some(failure.original_creator); return Err("private credential seal refused".into());
        }});
        phase = "private_credential_reopen_verification_failed";
        let current = config(&new_path)?;
        let checked = current.bytes() == encrypted && !current.inherited_private_acl()
            && current.key() == sealed.as_ref().expect("retained sealed").key()
            && current.parent_key().ok().zip(parent.key().ok()).is_some_and(|(left,right)| left == right);
        let decoded = crate::webdav_credentials::verify_account_ciphertext(selected.files[7].bytes(), current.bytes(),
            before, &next_listener, &request.username, add).is_ok();
        let current_closed = current.close();
        if !current_closed { value["original_close_uncertain"] = json!(true); }
        if !checked || !decoded || !current_closed { return Err("new credential reopen refused".into()); }
        sealed.as_ref().expect("retained sealed").verify_original(&encrypted)?; selected.verify(false)?;
        phase = "gateway_pointer_publication_failed";
        value["gateway_replace_attempted"] = json!(true);
        publisher = Some(match gateway.replace(gateway.bytes(), &replacement) {
            Ok(published) => published,
            Err(failure) => {
                value["may_have_committed"] = json!(failure.may_have_committed);
                if failure.may_have_committed { value["configuration_changed"] = Value::Null; }
                value["original_close_uncertain"] = json!(failure.original_close_uncertain);
                value["backup"] = json!(failure.backup);
                value["gateway_stage_custody"] = failure.staged_custody.map_or(Value::Null, |artifact|
                    json!({"created_at":artifact.created_at,"identity":artifact.original_key.map(identity),
                        "current_slot_claimed":false,"path_deletion_authorized":false}));
                value["gateway_backup_custody"] = failure.backup_custody.map_or(Value::Null, |artifact|
                    json!({"created_at":artifact.created_at,"identity":artifact.original_key.map(identity),
                        "current_slot_claimed":false,"path_deletion_authorized":false}));
                return Err("single gateway publication refused".into());
            }
        });
        value["gateway_published"] = json!(true); value["configuration_changed"] = json!(true);
        value["may_have_committed"] = json!(true);
        let published = publisher.as_ref().expect("retained publisher");
        value["backup"] = json!(published.backup());
        let published_key = published.published_key(); let backup_key = published.backup_key();
        phase = "published_gateway_verification_failed";
        selected.verify(true)?; published.verify()?; sealed.as_ref().expect("retained sealed").verify_original(&encrypted)?;
        let original = publisher.take().expect("retained publisher");
        if !close_native(original.close_retaining()) { value["original_close_uncertain"] = json!(true); return Err("publisher close uncertain".into()); }
        let current = config(gateway.path())?;
        let checked = current.bytes() == replacement && current.key() == published_key && !current.inherited_private_acl();
        let current_closed = current.close();
        if !current_closed { value["original_close_uncertain"] = json!(true); }
        let backup = config(Path::new(value["backup"].as_str().ok_or("backup path required")?))?;
        let backup_checked = backup.bytes() == gateway.bytes() && backup.key() == backup_key && !backup.inherited_private_acl();
        let backup_closed = backup.close();
        if !backup_closed { value["original_close_uncertain"] = json!(true); }
        if !checked || !current_closed || !backup_checked || !backup_closed { return Err("published gateway reopen refused".into()); }
        // Decode the original sealed, read-back bytes without opening another
        // legacy loader HANDLE whose Drop would lack an explicit close result.
        crate::webdav_credentials::verify_account_ciphertext(selected.files[7].bytes(), &encrypted,
            before, &next_listener, &request.username, add)?;
        selected.verify(true)?; sealed.as_ref().expect("retained sealed").verify_original(&encrypted)?;
        value["may_have_committed"] = json!(false); value["update_confirmed"] = json!(true);
        Ok(())
    })();
    if operation.is_err() { value["first_error"] = json!(phase); value["requires_configuration_review"] = json!(true); }
    let mut closed = true;
    if let Some(publisher) = publisher { closed &= close_native(publisher.close_retaining()); }
    if let Some(creator) = creator {
        let terminal = close_native(creator.close_retaining()); closed &= terminal;
        value["new_credential_original_closed"] = json!(terminal);
    }
    if let Some(sealed) = sealed {
        let terminal = close_native(sealed.close_retaining()); closed &= terminal;
        value["new_credential_original_closed"] = json!(terminal);
    }
    closed &= close_native(parent.close_retaining());
    let Selected { lock, files, program, space, original, .. } = selected;
    closed &= space.close(); closed &= original.close(); closed &= program.close();
    for file in files { closed &= file.close(); }
    closed &= lock.close();
    closed &= value["original_close_uncertain"] != true;
    value["original_resources_closed"] = json!(closed);
    if !closed {
        value["original_close_uncertain"] = json!(true); value["update_confirmed"] = json!(false);
        value["requires_configuration_review"] = json!(true);
        if value["gateway_published"] == true { value["may_have_committed"] = json!(true); }
        if value["first_error"].is_null() { value["first_error"] = json!("original_resource_close_uncertain"); }
    }
    // An orphan is retained and reported; there is no path deletion, secret
    // rollback or service restart on either success or partial failure.
    Ok(value)
}
