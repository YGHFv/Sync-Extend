//! Existing exports of one genuinely stopped current-user managed deployment.
//! The sole authoritative mutation is gateway.json. Historical running state is
//! retained verbatim; starting again is a separate explicit lifecycle operation.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{io::{Read, Seek, SeekFrom}, path::{Path, PathBuf}};
use sync_extend_core_model::{deployment::{decode_deployment_document, DeploymentConfig, DeploymentRole,
    DeploymentGatewayConfig}, management::{ManagementConfig, TokenProtection}, ContentId, PortablePath};
use sync_extend_platform_fs::{current_process_user_sid, verify_windows_stopped_process, FileKey,
    WindowsExistingDirectory, WindowsPrivateConfig, WindowsPrivateOperationLock, WindowsPrivateProgram};
use sync_extend_reconcile::WindowsStoppedSpace;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[path = "windows_account_rotation.rs"]
mod account_rotation;
pub use account_rotation::{context as account_context, apply as account_apply};
#[path = "windows_management_rotation.rs"]
mod management_rotation;
pub use management_rotation::{context as token_context, apply as token_apply, resume_context as token_resume_context};

// All early refusals use the same consuming original close path as successful
// commands. No Drop of an unclosed writer/Journal is reported as terminal proof.
struct Closing<T> { value: Option<T>, terminal: fn(T) -> bool }
impl<T> Closing<T> {
    fn new(value: T, terminal: fn(T) -> bool) -> Self { Self { value: Some(value), terminal } }
    fn close(mut self) -> bool { self.value.take().is_none_or(|value| (self.terminal)(value)) }
}
impl<T> std::ops::Deref for Closing<T> { type Target = T;
    fn deref(&self) -> &T { self.value.as_ref().expect("original resource retained") } }
impl<T> Drop for Closing<T> { fn drop(&mut self) {
    if let Some(value) = self.value.take() { let _ = (self.terminal)(value); }
} }
fn close_native(result: std::result::Result<sync_extend_platform_fs::ClosedWindowsOriginalResources,
    sync_extend_platform_fs::WindowsOriginalResourceCloseFailure>) -> bool {
    match result { Ok(_) => true, Err(original) => { let _ = original.retain_and_report(); false } }
}
fn config(path: &Path) -> Result<Closing<WindowsPrivateConfig>> {
    Ok(Closing::new(WindowsPrivateConfig::open(path)?, |value| close_native(value.close_retaining())))
}
fn config_under(path: &Path, root: &Path) -> Result<Closing<WindowsPrivateConfig>> {
    Ok(Closing::new(WindowsPrivateConfig::open_under(path, Some(root))?, |value| close_native(value.close_retaining())))
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant { username: String, access: bool, writable: bool }

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    owner_generation: String,
    inputs: Vec<(ContentId, [String; 2], [String; 2])>,
    program_identity: [String; 2],
    metadata_directories: Vec<[String; 2]>,
    original_directories: Vec<[String; 2]>,
    export_digest: ContentId,
    grants_digest: ContentId,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    format_version: u32,
    binding: Binding,
    export_name: String,
    path: String,
    writable: bool,
    accounts: Vec<Grant>,
}

fn identity(key: FileKey) -> [String; 2] { [key.volume.to_string(), key.id.to_string()] }
fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().filter(|value| !value.is_empty() && value.len() <= 32768)
        .ok_or_else(|| "required managed binding field absent".into())
}
fn same_path(left: &Path, right: &Path) -> bool {
    let left = left.as_os_str().to_string_lossy(); let right = right.as_os_str().to_string_lossy();
    left.strip_prefix(r"\\?\").unwrap_or(&left).eq_ignore_ascii_case(right.strip_prefix(r"\\?\").unwrap_or(&right))
}
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() }
fn sha256(bytes: &[u8]) -> String { hex(&Sha256::digest(bytes)) }
fn digest_matches(bytes: &[u8], value: &Value, name: &str) -> Result<()> {
    let expected = field(value, name)?;
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !sha256(bytes).eq_ignore_ascii_case(expected) { return Err("managed configuration binding changed".into()); }
    Ok(())
}

struct Selected {
    lock: Closing<WindowsPrivateOperationLock>,
    files: Vec<Closing<WindowsPrivateConfig>>,
    program: Closing<WindowsPrivateProgram>,
    relocation_script: Option<Closing<WindowsPrivateProgram>>,
    relocation_terminal: Option<Closing<super::windows_configuration_relocation::CompletedRelation>>,
    root: PathBuf,
    generation: String,
    historical_gateway_sha256: String,
    deployment: DeploymentConfig,
    document: DeploymentGatewayConfig,
    gateway_index: usize,
    index: usize,
    space: Closing<WindowsStoppedSpace>,
    original: Closing<WindowsExistingDirectory>,
}

impl Selected {
    fn open(root: &Path, deployment_path: &Path, generation: &str, name: Option<&str>) -> Result<Self> {
        Self::open_with_management(root, deployment_path, generation, name, None)
    }
    // Only the dedicated prepared-proof consumer supplies this exact old/new
    // digest pair. Other callers retain the historical management requirement.
    fn open_with_management(root: &Path, deployment_path: &Path, generation: &str,
        name: Option<&str>, management_rotation: Option<(&str, &str)>) -> Result<Self> {
        if generation.len() != 32 || !generation.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
            return Err("exact stopped managed owner generation required".into());
        }
        let lock = Closing::new(WindowsPrivateOperationLock::acquire(root)?, |value| close_native(value.close_retaining()));
        // The native command takes the same actual operation.lock as all
        // managed lifecycle calls. The PowerShell bridge lends no Boolean lock.
        match std::fs::symlink_metadata(root.join("pending-restore.json")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("finish the pending restoration before editing exports".into()),
        }
        let marker = config(&root.join("owner.json"))?;
        let state = config(&root.join("state.json"))?;
        let marker_value: Value = decode_deployment_document(marker.bytes(), 4096)?;
        let record: Value = decode_deployment_document(state.bytes(), 65536)?;
        let relocation_selection = super::windows_configuration_relocation::selection(&record, deployment_path)?;
        let relocation_terminal = super::windows_configuration_relocation::completed_relation(root,&record,deployment_path)?
            .map(|terminal|Closing::new(terminal,|v|v.finish()));
        let sid = current_process_user_sid()?;
        if marker_value.as_object().map(|value| value.len()) != Some(3)
            || marker_value["format_version"] != 1 || marker_value["application"] != "SyncExtend"
            || marker_value["owner_sid"] != sid || record["format_version"] != 1 || record["owner_sid"] != sid
            || record["state"] != "stopped" || record["process_exit_verified"] != true
            || record["exit_code"] != 0 || record["owner_generation"] != generation {
            return Err("successfully stopped current-user managed installation required".into());
        }
        let process = &record["process"]; let receipt = &record["exit_receipt"];
        if receipt["actual_wait"] != true || receipt["exit_code"] != 0
            || receipt["pid"] != process["pid"] || receipt["birth"] != process["birth"] || receipt["image"] != process["image"] {
            return Err("actual original process exit receipt required".into());
        }
        if !same_path(Path::new(field(&record, "deployment")?), deployment_path) {
            return Err("selected managed deployment differs".into());
        }
        let selected = &record["selected"];
        let version = field(selected, "version_id")?;
        if version.len() > 64 || !version.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte))
            || version.starts_with('.') || version.ends_with('.') || matches!(version, "." | "..") {
            return Err("exact installed package version required".into());
        }
        let version_root = root.join("versions").join(version);
        let package = config_under(&version_root.join("package.json"), root)?;
        let package_value: Value = decode_deployment_document(package.bytes(), 65536)?;
        if package_value != *selected || selected["application"] != "SyncExtend"
            || selected["target"] != "x86_64-pc-windows-msvc" || selected["binary"] != "syncd.exe"
            || selected["format_version"] != 2 {
            return Err("source-bound installed package differs from stopped record".into());
        }
        let relocation_script = if relocation_selection.is_some() {
            Some(Closing::new(super::windows_configuration_relocation::supported_package(root,&version_root,selected)?,
                |value|close_native(value.close_retaining())))
        } else { None };
        let image_path = version_root.join("syncd.exe");
        if !same_path(&image_path, Path::new(field(process, "image")?))
            || !same_path(&image_path, &std::env::current_exe()?) {
            return Err("run the selected installed version to edit its existing exports".into());
        }
        let program = Closing::new(WindowsPrivateProgram::open(&image_path, root)?, |value| close_native(value.close_retaining()));
        let expected_bytes = selected["bytes"].as_u64().filter(|bytes| (1..=536_870_912).contains(bytes))
            .ok_or("bounded installed program bytes required")?;
        if program.reader().metadata()?.len() != expected_bytes { return Err("installed program length differs".into()); }
        let mut hasher = Sha256::new(); let mut reader = program.reader(); reader.seek(SeekFrom::Start(0))?;
        let mut buffer = [0u8; 65536]; let mut total = 0u64;
        loop { let count = reader.read(&mut buffer)?; if count == 0 { break; } total += count as u64;
            if total > expected_bytes { return Err("installed program grew while checking".into()); } hasher.update(&buffer[..count]); }
        if total != expected_bytes || !hex(&hasher.finalize()).eq_ignore_ascii_case(field(selected, "sha256")?) {
            return Err("installed program content differs from selected package".into());
        }
        let pid = process["pid"].as_u64().and_then(|value| u32::try_from(value).ok()).ok_or("recorded PID required")?;
        let birth = field(process, "birth")?.parse::<u64>()?;
        // Absent PID is admitted only after exact actual-wait receipt binding;
        // the real data/worktree writer proof below is additionally mandatory.
        let _ = verify_windows_stopped_process(pid, birth, &image_path, 0)?;
        let deployment_input = config(deployment_path)?;
        digest_matches(deployment_input.bytes(), &record, "deployment_sha256")?;
        let deployment: DeploymentConfig = decode_deployment_document(deployment_input.bytes(), 65536)?;
        deployment.validate()?;
        let management_path = deployment.management.as_ref().ok_or("existing managed control configuration required")?;
        if !same_path(management_path, Path::new(field(&record, "management")?)) { return Err("managed control path differs".into()); }
        let management = config(management_path)?;
        if let Some((historical, current)) = management_rotation {
            if !field(&record, "management_sha256")?.eq_ignore_ascii_case(historical)
                || !sha256(management.bytes()).eq_ignore_ascii_case(current) {
                return Err("prepared rotation historical/current management digest differs".into());
            }
        } else { digest_matches(management.bytes(), &record, "management_sha256")?; }
        let management_document: ManagementConfig = decode_deployment_document(management.bytes(), 65536)?;
        management_document.validate()?;
        if management_document.token_protection != TokenProtection::WindowsUser {
            return Err("current-user protected management credential required".into());
        }
        let token = config(&management_document.token_file)?;
        super::management_credentials::load(&management_document).map_err(|_| "current-user management credential could not be verified")?;
        let DeploymentRole::WebdavClient { gateway_config, scan_interval_secs } = &deployment.role else {
            return Err("existing managed WebDAV client profile required".into());
        };
        if !same_path(gateway_config, Path::new(field(&record, "gateway")?)) { return Err("managed gateway path differs".into()); }
        let gateway = config(gateway_config)?;
        let runtime = super::webdav::parse_original_bytes(gateway.bytes())?;
        runtime.validate_polling(*scan_interval_secs)?;
        let document = runtime.deployment_document()?;
        let credentials = config(&document.credentials)?;
        super::webdav_credentials::Credentials::load(&document.credentials, &document.listener)
            .map_err(|_| "current-user gateway credential could not be verified")?;
        let index = match name {
            Some(name) => document.listener.exports.iter().position(|export| export.name == name),
            None => (!document.listener.exports.is_empty()).then_some(0),
        }.ok_or("select an existing managed export")?;
        let export = &document.listener.exports[index];
        let data = document.spaces.get(&export.space_id).ok_or("existing local export data root required")?;
        let space = Closing::new(WindowsStoppedSpace::open(data, &export.space_id)?, |value| value.close().is_ok());
        if let Some(terminal)=&relocation_terminal {terminal.verify_stopped_space(&space)?;}
        let original = Closing::new(WindowsExistingDirectory::open(space.worktree_path(), export.subtree.as_ref().map(PortablePath::as_str))?, |value| close_native(value.close_retaining()));
        // The historical digest is deliberately not compared with current
        // gateway bytes: an earlier stopped edit must remain restartable.
        let historical_gateway_sha256 = field(&record, "gateway_sha256")?.to_owned();
        if historical_gateway_sha256.len() != 64 || !historical_gateway_sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("historical running gateway binding required".into());
        }
        let result = Self { lock, files: vec![marker, state, package, deployment_input, management, token, gateway, credentials],
            program, relocation_script, relocation_terminal, root: root.into(), generation: generation.into(), historical_gateway_sha256,
            deployment, document, gateway_index: 6, index, space, original };
        result.verify(false)?;
        Ok(result)
    }
    fn grants(&self) -> Vec<Grant> {
        let name = &self.document.listener.exports[self.index].name;
        self.document.listener.accounts.iter().map(|account| Grant { username: account.username.clone(),
            access: account.exports.contains(name), writable: account.writable_exports.contains(name) }).collect()
    }
    fn binding(&self) -> Result<Binding> {
        Ok(Binding { owner_generation: self.generation.clone(), inputs: self.files.iter().map(|file| {
            Ok((ContentId::hash(file.bytes()), identity(file.key()), identity(file.parent_key()?)))
        }).collect::<Result<Vec<_>>>()?, program_identity: identity(self.program.key()),
            metadata_directories: self.space.metadata_identities().into_iter().map(identity).collect(),
            original_directories: self.original.identities().into_iter().map(identity).collect(),
            export_digest: ContentId::hash(&serde_json::to_vec(&self.document.listener.exports[self.index])?),
            grants_digest: ContentId::hash(&serde_json::to_vec(&self.grants())?) })
    }
    fn verify(&self, published: bool) -> Result<()> {
        self.verify_except(if published { Some(self.gateway_index) } else { None })
    }
    fn verify_management_published(&self) -> Result<()> { self.verify_except(Some(4)) }
    fn verify_except(&self, changed: Option<usize>) -> Result<()> {
        if let Some(terminal)=&self.relocation_terminal {terminal.verify_current(changed == Some(self.gateway_index))?;}
        else {
            match std::fs::symlink_metadata(self.root.join("pending-configuration-relocation.json")) {
                Err(error) if error.kind()==std::io::ErrorKind::NotFound=>(),
                _=>return Err("configuration relocation exclusion changed".into()),
            }
        }
        self.lock.verify()?; self.program.verify()?; self.space.verify()?; self.original.verify()?;
        if let Some(script)=&self.relocation_script {script.verify()?;}
        for (index, file) in self.files.iter().enumerate() {
            if Some(index) != changed { file.verify()?; }
        }
        match std::fs::symlink_metadata(self.root.join("pending-restore.json")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("restoration context changed".into()),
        }
        Ok(())
    }
    fn finish(self, mut value: Value, published: bool) -> Result<Value> {
        let Self { lock, files, program, relocation_script, relocation_terminal, space, original, .. } = self;
        let space_closed = space.close();
        let mut handles_closed = original.close(); handles_closed &= program.close();
        if let Some(script)=relocation_script {handles_closed &= script.close();}
        if let Some(terminal)=relocation_terminal {handles_closed &= terminal.close();}
        for file in files { handles_closed &= file.close(); }
        handles_closed &= lock.close();
        if !space_closed || !handles_closed || value["original_close_uncertain"] == true {
            value["update_confirmed"] = json!(false);
            value["original_resources_closed"] = json!(false);
            value["requires_configuration_review"] = json!(true);
            if published { value["configuration_changed"] = Value::Null; value["may_have_committed"] = json!(true); }
            else { return Err("original stopped export resources did not close cleanly".into()); }
        } else { value["original_resources_closed"] = json!(true); }
        Ok(value)
    }
}

pub fn context(root: &Path, deployment: &Path, generation: &str, name: Option<&str>) -> Result<Value> {
    let selected = Selected::open(root, deployment, generation, name)?;
    let export = &selected.document.listener.exports[selected.index];
    let request = Request { format_version: 1, binding: selected.binding()?, export_name: export.name.clone(),
        path: export.subtree.as_ref().map_or_else(String::new, |path| path.as_str().to_owned()),
        writable: export.writable, accounts: selected.grants() };
    let value = json!({ "format_version": 1, "scope": "stopped_current_user_managed_install",
        "export_names": selected.document.listener.exports.iter().map(|export| &export.name).collect::<Vec<_>>(),
        "request": request, "empty_path_means_worktree_root": true, "owner_stopped": true,
        "historical_running_gateway_sha256": selected.historical_gateway_sha256,
        "current_gateway_sha256": sha256(selected.files[selected.gateway_index].bytes()),
        "native_windows_writes_enabled": export.allow_native_windows_writes,
        "configuration_changed": false, "service_started": false, "requires_explicit_restart": true });
    selected.verify(false)?;
    if serde_json::to_vec(&value)?.len() > 32768 { return Err("bounded managed export context exceeded".into()); }
    selected.finish(value, false)
}

pub fn apply(root: &Path, deployment: &Path, generation: &str, path: &Path) -> Result<Value> {
    // Avoid Windows command-line truncation: the existing-only request is a
    // bounded sole-user private file below the same held install root.
    let input = WindowsPrivateConfig::open_under(path, Some(root))?;
    let operation = apply_bytes(root, deployment, generation, input.bytes());
    let input_closed = input.close_retaining().map_err(|original| original.retain_and_report()).is_ok();
    let mut value = operation?;
    if !input_closed {
        value["update_confirmed"] = json!(false); value["original_resources_closed"] = json!(false);
        value["requires_configuration_review"] = json!(true);
        if value["configuration_changed"] != false || value["may_have_committed"] == true {
            value["configuration_changed"] = Value::Null; value["may_have_committed"] = json!(true);
        }
    }
    Ok(value)
}

fn apply_bytes(root: &Path, deployment: &Path, generation: &str, bytes: &[u8]) -> Result<Value> {
    let request: Request = serde_json::from_value(decode_deployment_document::<Value>(bytes, 32768)?)?;
    if request.format_version != 1 { return Err("managed export request version refused".into()); }
    let selected = Selected::open(root, deployment, generation, Some(&request.export_name))?;
    if request.binding != selected.binding()? { return Err("managed export context is stale".into()); }
    let target_path = if request.path.is_empty() { None } else { Some(PortablePath::new(&request.path)?) };
    let target = WindowsExistingDirectory::open(selected.space.worktree_path(), target_path.as_ref().map(PortablePath::as_str))?;
    let operation = (|| -> Result<Value> {
        if request.accounts.len() != selected.document.listener.accounts.len()
            || !request.accounts.iter().zip(&selected.document.listener.accounts).all(|(grant, account)| {
                grant.username == account.username && (!grant.writable || grant.access)
            }) || !request.accounts.iter().any(|grant| grant.access) {
            return Err("exact existing account order and at least one explicit read grant required".into());
        }
        let gateway = &selected.files[selected.gateway_index];
        let mut next: Value = decode_deployment_document(gateway.bytes(), 65536)?;
        next["listener"]["exports"][selected.index]["subtree"] = serde_json::to_value(&target_path)?;
        next["listener"]["exports"][selected.index]["writable"] = json!(request.writable);
        for (index, grant) in request.accounts.iter().enumerate() {
            for (field, enabled) in [("exports", grant.access), ("writable_exports", grant.writable)] {
                let account = next["listener"]["accounts"][index].as_object_mut().ok_or("existing account object required")?;
                if !account.contains_key(field) && !enabled { continue; }
                let values = account.entry(field).or_insert_with(|| json!([])).as_array_mut().ok_or("existing account grants required")?;
                if enabled {
                    if !values.iter().any(|value| value.as_str() == Some(&request.export_name)) { values.push(json!(request.export_name)); }
                } else { values.retain(|value| value.as_str() != Some(&request.export_name)); }
            }
        }
        let mut replacement = serde_json::to_vec_pretty(&next)?; replacement.push(b'\n');
        let runtime = super::webdav::parse_original_bytes(&replacement)?;
        let DeploymentRole::WebdavClient { scan_interval_secs, .. } = selected.deployment.role else { unreachable!("role validated") };
        runtime.validate_polling(scan_interval_secs)?;
        if runtime.listener == selected.document.listener { return Err("explicit existing export change required".into()); }
        selected.verify(false)?; target.verify()?;
        let published = match gateway.replace(gateway.bytes(), &replacement) {
            Ok(published) => published,
            Err(failure) => return Ok(json!({ "format_version": 1, "scope": "stopped_current_user_managed_install",
                "update_confirmed": false, "configuration_changed": if failure.may_have_committed { Value::Null } else { json!(false) },
                "may_have_committed": failure.may_have_committed, "backup": failure.backup,
                "original_close_uncertain": failure.original_close_uncertain, "requires_configuration_review": true,
                "service_started": false, "requires_explicit_restart": true })),
        };
        let backup = published.backup().to_path_buf();
        let published_key = published.published_key();
        let backup_key = published.backup_key();
        let reviewed = selected.verify(true).is_ok() && target.verify().is_ok() && published.verify().is_ok();
        let published_closed = match published.close_retaining() {
            Ok(_) => true, Err(original) => { let _ = original.retain_and_report(); false }
        };
        if !reviewed || !published_closed {
            return Ok(json!({ "format_version": 1, "scope": "stopped_current_user_managed_install", "update_confirmed": false,
                "configuration_changed": null, "may_have_committed": true, "backup": backup,
                "requires_configuration_review": true, "service_started": false, "requires_explicit_restart": true }));
        }
        // Reopen the exact new private file only after ending its original
        // exclusive CREATE HANDLE. This additional audit does not replace the
        // original creator's prior identity/slot/backup audit.
        let current = WindowsPrivateConfig::open(gateway.path());
        let reopened = if let Ok(current) = current {
            let same = current.bytes() == replacement && !current.inherited_private_acl()
                && current.key() == published_key && current.parent_key().ok() == gateway.parent_key().ok();
            let closed = current.close_retaining().map_err(|original| original.retain_and_report()).is_ok(); same && closed
        } else { false };
        let backup_reopened = if let Ok(current) = WindowsPrivateConfig::open(&backup) {
            let same = current.bytes() == gateway.bytes() && !current.inherited_private_acl()
                && current.key() == backup_key && current.parent_key().ok() == gateway.parent_key().ok();
            let closed = current.close_retaining().map_err(|original| original.retain_and_report()).is_ok(); same && closed
        } else { false };
        let reopened = reopened && backup_reopened && selected.verify(true).is_ok() && target.verify().is_ok();
        Ok(json!({ "format_version": 1, "scope": "stopped_current_user_managed_install", "update_confirmed": reopened,
            "configuration_changed": if reopened { json!(true) } else { Value::Null }, "may_have_committed": !reopened,
            "requires_configuration_review": !reopened, "gateway_sha256": sha256(&replacement), "backup": backup,
            "export_name": request.export_name, "path": request.path, "writable": request.writable,
            "owner_stopped": true, "service_started": false, "requires_explicit_restart": true }))
    })();
    let target_closed = match target.close_retaining() { Ok(_) => true, Err(original) => { let _ = original.retain_and_report(); false } };
    let mut value = match operation {
        Ok(value) => value,
        Err(error) => { let _ = selected.finish(json!({}), false); return Err(error); }
    };
    let attempted = value["configuration_changed"] != false || value["may_have_committed"] == true;
    if !target_closed {
        value["update_confirmed"] = json!(false); value["requires_configuration_review"] = json!(true);
        if attempted { value["configuration_changed"] = Value::Null; value["may_have_committed"] = json!(true); }
    }
    selected.finish(value, attempted)
}
