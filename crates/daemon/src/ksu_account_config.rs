//! One fixed stopped KSU account transaction. Only the gateway selector commits.
//! No worktree, management-token, service-start or native-write authority.
use super::ksu_gateway_config::{load, Inputs, Result, STATE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{io::{self, Write}, path::Path};
use sync_extend_core_model::{deployment::DeploymentGatewayConfig, webdav::WebDavAccount, ContentId, EntryId};
use sync_extend_platform_fs::{LocalControlListener, UnixOriginalCloseAttempt,
    UnixOriginalResourceCloseFailure, UnixProtectedArtifactParent, UnixProtectedArtifactCreator,
    SealedUnixProtectedArtifact, UnixPrivateConfig};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    module: ContentId, deployment: ContentId, gateway: ContentId, credential: ContentId,
    control_device: String, control_inode: String, control_uid: u32,
    original_files: [[String; 2]; 4], original_parents: [[String; 2]; 4],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    format_version: u32, binding: Binding, export_name: String, action: String, username: String,
}

/// Keep the actual typed first error through response emission. Public JSON
/// contains safe phase labels, never a Display(error) or credential bytes.
pub struct Terminal { value: Value, first: Option<Box<dyn std::error::Error>>, later: Vec<Box<dyn std::error::Error>> }
struct OutputFailure { first: Box<dyn std::error::Error>, prior_later: Vec<Box<dyn std::error::Error>>, later: io::Error }
struct AccountFailure { first: Box<dyn std::error::Error>, later: Vec<Box<dyn std::error::Error>> }
impl std::fmt::Debug for AccountFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { out.write_str("KsuAccountFailure") }
}
impl std::fmt::Display for AccountFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { out.write_str("KSU account operation unconfirmed; inspect current configuration before retry") }
}
impl std::error::Error for AccountFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(self.first.as_ref()) }
}
impl std::fmt::Debug for OutputFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { out.write_str("KsuAccountOutputFailure") }
}
impl std::fmt::Display for OutputFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { out.write_str("KSU account result delivery failed; inspect configuration before retry") }
}
impl std::error::Error for OutputFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(self.first.as_ref()) }
}
impl Terminal {
    pub fn write(self) -> Result<()> {
        let result = (|| -> io::Result<()> {
            let mut bytes = serde_json::to_vec(&self.value).map_err(io::Error::other)?; bytes.push(b'\n');
            let output = if bytes.len() > 32768 { Err(io::Error::other("account response bound exceeded")) }
                else { let mut out = io::stdout().lock(); out.write_all(&bytes).and_then(|_| out.flush()) };
            // Dedicated disclosure is the sole secret-bearing channel, never
            // the normal print/log/error path. Best-effort clear serialization.
            bytes.fill(0); output
        })();
        self.finish_output(result)
    }
    fn finish_output(self, result: io::Result<()>) -> Result<()> {
        match (self.first, result) {
            (Some(first), Err(later)) => Err(Box::new(OutputFailure { first, prior_later:self.later, later })),
            (Some(first), Ok(())) => Err(Box::new(AccountFailure { first, later:self.later })),
            (_, Err(error)) => Err(error.into()),
            (_, Ok(())) => Ok(()),
        }
    }
}

pub fn refused(first: Box<dyn std::error::Error>) -> Box<dyn std::error::Error> {
    Box::new(AccountFailure { first, later:Vec::new() })
}

fn binding(inputs: &Inputs) -> Result<Binding> {
    inputs.verify()?;
    let files = [&inputs.module, &inputs.deployment, &inputs.gateway, &inputs.credential_guard];
    Ok(Binding { module: ContentId::hash(&inputs.module_bytes),
        deployment: ContentId::hash(&inputs.deployment_bytes), gateway: ContentId::hash(&inputs.gateway_bytes),
        credential: ContentId::hash(&inputs.credential_guard.read()?),
        control_device: inputs.control.0.to_string(), control_inode: inputs.control.1.to_string(), control_uid: inputs.control.2,
        original_files: files.map(|file| { let key = file.identity(); [key.device.to_string(), key.inode.to_string()] }),
        original_parents: files.map(|file| { let key = file.parent_identity(); [key.device.to_string(), key.inode.to_string()] }) })
}

fn decode_request(hex: &str) -> Result<Request> {
    if hex.is_empty() || hex.len() > 16384 || hex.len() % 2 != 0
        || !hex.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
        return Err("bounded lowercase account request required".into());
    }
    let bytes = hex.as_bytes().chunks_exact(2).map(|pair|
        u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII checked"), 16))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let request: Request = serde_json::from_value(
        sync_extend_core_model::deployment::decode_deployment_document(&bytes, 8192)?)?;
    if request.format_version != 1 || !matches!(request.action.as_str(), "add-one-readonly" | "rotate-one" | "disclose-one") {
        return Err("explicit KSU account action required".into());
    }
    Ok(request)
}

/// Pure preparation shares the actual production checks with behavior tests.
fn changed_document(original: &[u8], document: &DeploymentGatewayConfig, request: &Request, path: &Path) -> Result<Vec<u8>> {
    if request.username.is_empty() || request.username.len() > 64
        || !request.username.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        || document.listener.exports.len() != 1 || document.spaces.len() != 1
        || document.listener.exports[0].name != request.export_name {
        return Err("one existing export and valid account name required".into());
    }
    let add = request.action == "add-one-readonly";
    if !matches!(request.action.as_str(), "add-one-readonly" | "rotate-one")
        || document.listener.accounts.iter().any(|account| account.username == request.username) == add {
        return Err("select one absent addition or existing rotation account".into());
    }
    let mut next: Value = sync_extend_core_model::deployment::decode_deployment_document(original, 65536)?;
    if add {
        next["listener"]["accounts"].as_array_mut().ok_or("existing accounts required")?.push(
            serde_json::to_value(WebDavAccount { username: request.username.clone(),
                exports: std::iter::once(request.export_name.clone()).collect(), writable_exports: Default::default() })?);
    }
    next["credentials"] = serde_json::to_value(path)?;
    let mut bytes = serde_json::to_vec_pretty(&next)?; bytes.push(b'\n');
    if bytes.len() > 65536 { return Err("bounded gateway required".into()); }
    // Full runtime parsing retains the existing platform/TLS/native checks.
    super::webdav::parse_original_bytes(&bytes)?;
    Ok(bytes)
}

fn close_result(result: std::result::Result<sync_extend_platform_fs::ClosedUnixOriginalResources, UnixOriginalResourceCloseFailure>,
    first: &mut Option<Box<dyn std::error::Error>>, later: &mut Vec<Box<dyn std::error::Error>>, value: &mut Value) -> bool {
    match result {
        Ok(_) => true,
        Err(failure) => {
            value["original_close_uncertain"] = json!(true);
            let error = failure.retain_and_report();
            if first.is_none() { *first = Some(error.into()); } else { later.push(error.into()); }
            false
        }
    }
}

// Temporary verification descriptors can fail before the owned terminal closes.
// Inspect typed IO diagnostics without Display, reopening or retrying any FD.
fn operation_close_uncertain(error: &(dyn std::error::Error + 'static), depth: usize) -> bool {
    if depth == 0 { return true; }
    if let Some(io) = error.downcast_ref::<io::Error>() {
        if let Some(chain) = UnixOriginalCloseAttempt::error_chain(io) {
            return chain.uncertain_close_attempts != 0 || chain.retained_parent_scopes != 0
                || operation_close_uncertain(&chain.first, depth - 1)
                || chain.later.iter().any(|later| operation_close_uncertain(later, depth - 1));
        }
    }
    error.source().is_some_and(|source| operation_close_uncertain(source, depth - 1))
}

fn record_operation_error(error: Box<dyn std::error::Error>,
    first: &mut Option<Box<dyn std::error::Error>>, later: &mut Vec<Box<dyn std::error::Error>>, value: &mut Value) {
    if operation_close_uncertain(error.as_ref(), 32) {
        value["original_close_uncertain"] = json!(true);
    }
    if first.is_none() { *first = Some(error); } else { later.push(error); }
}

pub fn run(context: bool, disclose: bool, request_hex: Option<&str>) -> Result<Terminal> {
    if context && (disclose || request_hex.is_some()) || !context && request_hex.is_none() {
        return Err("select one account context, change or explicit disclosure".into());
    }
    let owner = LocalControlListener::bind(&Path::new(STATE).join("control"))?;
    let inputs = match load() {
        Ok(inputs) => inputs,
        Err(error) => {
            // No CREATE or publication happened. Still collect the acquired
            // actual control owner and retain a secondary close failure.
            if let Err(failure) = owner.close_retaining() {
                return Err(Box::new(OutputFailure { first:error, prior_later:Vec::new(), later:failure.retain_and_report() }));
            }
            return Err(error);
        }
    };
    let mut value = json!({"format_version":1,"scope":"fixed_ksu_stopped_account_v1",
        "configuration_changed":false,"gateway_replace_attempted":false,"gateway_published":false,
        "may_have_committed":false,"update_confirmed":false,"new_credential_created":false,
        "new_credential":null,"new_credential_identity":null,"backup":null,"staged":null,"first_error":null,
        "path_deletion_authorized":false,
        "original_close_uncertain":false,"original_resources_closed":false,"requires_configuration_review":false,
        "owner_stopped":true,"service_started":false,"requires_explicit_restart":true,
        "management_token_changed":false,"remote_backup_complete":false,"plaintext_displayed":false,
        "old_secret_authentication_tested":false,"automatic_rollback":false});
    let mut first = None;
    let mut later = Vec::new();
    let mut parent: Option<UnixProtectedArtifactParent> = None;
    let mut creator: Option<UnixProtectedArtifactCreator> = None;
    let mut sealed: Option<SealedUnixProtectedArtifact> = None;
    let mut secret: Option<String> = None;
    let mut phase = "account_preflight_refused";
    let operation = (|| -> Result<()> {
        owner.verify_original()?;
        let runtime = super::webdav::parse_original_bytes(&inputs.gateway_bytes)?;
        let document = runtime.deployment_document()?;
        if document.listener.exports.len() != 1 || document.spaces.len() != 1 {
            return Err("one fixed existing export and metadata root required".into());
        }
        if runtime.credentials.parent() != inputs.gateway_path.parent() {
            return Err("credential and gateway must share their original private parent".into());
        }
        let current_binding = binding(&inputs)?;
        if context {
            value["request"] = serde_json::to_value(Request { format_version:1, binding:current_binding,
                export_name:document.listener.exports[0].name.clone(), action:"rotate-one".into(), username:String::new() })?;
            value["accounts"] = json!(document.listener.accounts.iter().map(|account| &account.username).collect::<Vec<_>>());
            value["context_confirmed"] = json!(true);
            owner.verify_original()?; inputs.verify()?; return Ok(());
        }
        let request = decode_request(request_hex.expect("checked request"))?;
        if request.binding != current_binding || request.export_name != document.listener.exports[0].name
            || disclose != (request.action == "disclose-one") {
            return Err("account context stale or explicit disclosure mode differs".into());
        }
        value["action"] = json!(request.action); value["username"] = json!(request.username);
        let old_bytes = inputs.credential_guard.read()?;
        if disclose {
            phase = "explicit_secret_disclosure_refused";
            let credentials = super::webdav_credentials::Credentials::decode_original_bytes(&old_bytes, &document.listener)?;
            let password = credentials.password(&request.username).ok_or("select one existing account")?;
            secret = Some(password.to_owned());
            owner.verify_original()?; inputs.verify()?;
            value["disclosure_confirmed"] = json!(true);
            return Ok(());
        }
        let component = format!("webdav-credentials-{}.json", EntryId::random()?);
        let path = inputs.gateway_path.parent().ok_or("private parent required")?.join(&component);
        let replacement = changed_document(&inputs.gateway_bytes, &document, &request, &path)?;
        let next_listener = super::webdav::parse_original_bytes(&replacement)?.deployment_document()?.listener;
        let encrypted = super::webdav_credentials::changed_account_ciphertext(&old_bytes, &document.listener,
            &next_listener, &request.username, request.action == "add-one-readonly")?;
        if encrypted.is_empty() || encrypted.len() > 65536 { return Err("credential byte bound".into()); }
        parent = Some(UnixProtectedArtifactParent::open_private(path.parent().expect("parent"))?);
        owner.verify_original()?; inputs.verify()?;
        let original_parent = parent.as_ref().expect("retained parent");
        original_parent.require_absent(&component)?;
        phase = "private_credential_create_failed";
        creator = Some(match original_parent.create_new(&component) {
            Ok(created) => created,
            Err(failure) => {
                record_operation_error(failure.error.into(), &mut first, &mut later, &mut value);
                if let Some(partial) = failure.original_created {
                    value["new_credential_created"] = json!(true); value["new_credential"] = json!(path);
                    if let Ok(key) = partial.observed_key() {
                        value["new_credential_identity"] = json!([key.device.to_string(),key.inode.to_string(),key.uid.to_string()]);
                    }
                    close_result(partial.close_retaining(), &mut first, &mut later, &mut value);
                }
                return Err("original credential CREATE failed".into());
            }
        });
        value["new_credential_created"] = json!(true); value["new_credential"] = json!(path);
        let key = creator.as_ref().expect("retained creator").key();
        value["new_credential_identity"] = json!([key.device.to_string(),key.inode.to_string(),key.uid.to_string()]);
        phase = "private_credential_write_sync_readback_failed";
        creator.as_mut().expect("retained creator").write_and_sync(&encrypted)?;
        phase = "private_credential_seal_failed";
        sealed = Some(match creator.take().expect("creator").seal(&encrypted) {
            Ok(sealed) => sealed,
            Err(failure) => { creator = Some(failure.original_creator); return Err(failure.error.into()); }
        });
        sealed.as_ref().expect("sealed").verify_original(&encrypted)?;
        super::webdav_credentials::verify_account_ciphertext(&old_bytes, &encrypted, &document.listener,
            &next_listener, &request.username, request.action == "add-one-readonly")?;
        owner.verify_original()?; inputs.verify()?;
        phase = "single_gateway_pointer_publication_failed";
        value["gateway_replace_attempted"] = json!(true);
        let published = match inputs.gateway.replace_closed(&inputs.gateway_bytes, &replacement) {
            Ok(published) => published,
            Err(failure) => {
                value["may_have_committed"] = json!(failure.may_have_committed);
                // replace_closed sets this only after actual renameat success;
                // later sync/readback/close failure cannot erase that effect.
                value["gateway_published"] = json!(failure.may_have_committed);
                if failure.may_have_committed { value["configuration_changed"] = Value::Null; }
                value["backup"] = json!(failure.backup); value["staged"] = json!(failure.staged);
                if UnixOriginalCloseAttempt::error_chain(&failure.error).is_some_and(|chain| chain.uncertain_close_attempts != 0) {
                    value["original_close_uncertain"] = json!(true);
                }
                return Err(failure.error.into());
            }
        };
        value["gateway_published"] = json!(true); value["configuration_changed"] = json!(true);
        value["may_have_committed"] = json!(true); value["backup"] = json!(published.backup);
        phase = "published_account_review_failed";
        owner.verify_original()?; inputs.verify_unchanged_bindings()?;
        sealed.as_ref().expect("sealed").verify_original(&encrypted)?;
        let current = UnixPrivateConfig::open(&inputs.gateway_path)?;
        let reviewed = (|| -> Result<()> {
            if current.identity() != published.identity || current.read()? != replacement { return Err("published gateway differs".into()); }
            Ok(())
        })();
        let review_failed = if let Err(error) = reviewed {
            record_operation_error(error, &mut first, &mut later, &mut value); true
        } else { false };
        let current_closed = close_result(current.close_retaining(), &mut first, &mut later, &mut value);
        if review_failed { return Err("published original gateway review failed".into()); }
        if !current_closed { return Err("published gateway close uncertain".into()); }
        owner.verify_original()?; inputs.verify_unchanged_bindings()?;
        value["gateway_digest"] = json!(ContentId::hash(&replacement));
        value["update_confirmed"] = json!(true); value["may_have_committed"] = json!(false);
        Ok(())
    })();
    if let Err(error) = operation {
        record_operation_error(error, &mut first, &mut later, &mut value);
        value["first_error"] = json!(phase); value["requires_configuration_review"] = json!(!context && !disclose);
    }
    let mut closed = true;
    if let Some(creator) = creator { closed &= close_result(creator.close_retaining(), &mut first, &mut later, &mut value); }
    if let Some(sealed) = sealed { closed &= close_result(sealed.close_retaining(), &mut first, &mut later, &mut value); }
    if let Some(parent) = parent { closed &= close_result(parent.close_retaining(), &mut first, &mut later, &mut value); }
    let Inputs { module, deployment, gateway, credential_guard, .. } = inputs;
    for original in [credential_guard, gateway, deployment, module] {
        closed &= close_result(original.close_retaining(), &mut first, &mut later, &mut value);
    }
    // Retain the actual service gate until all file/resource closes finish.
    closed &= close_result(owner.close_retaining(), &mut first, &mut later, &mut value);
    closed &= value["original_close_uncertain"] != true;
    value["original_resources_closed"] = json!(closed);
    if !closed {
        value["update_confirmed"] = json!(false); value["context_confirmed"] = json!(false);
        value["disclosure_confirmed"] = json!(false); value["requires_configuration_review"] = json!(true);
        if value["gateway_published"] == true { value["may_have_committed"] = json!(true); }
        if value["first_error"].is_null() { value["first_error"] = json!("original_resource_close_uncertain"); }
    }
    if first.is_some() {
        value["update_confirmed"] = json!(false);
        value["context_confirmed"] = json!(false); value["disclosure_confirmed"] = json!(false);
    }
    if disclose && closed && first.is_none() {
        value["secret"] = json!(secret.take().expect("successful explicit disclosure"));
        value["plaintext_displayed"] = json!(true);
    }
    if let Some(secret) = secret { let mut bytes = secret.into_bytes(); bytes.fill(0); }
    value["secondary_error_count"] = json!(later.len());
    Ok(Terminal { value, first, later })
}
