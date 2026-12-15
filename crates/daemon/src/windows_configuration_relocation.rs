//! Explicit configuration relocation; LocalSpace data is not relocated/private.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use sync_extend_platform_fs::WindowsPrivateProgram;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
mod source;
mod terminal;
pub(crate) use terminal::Validated as CompletedRelation;
mod lifecycle;
mod recovery;
mod transaction;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    format_version: u32,
    binding: source::Binding,
    source_deployment: String,
    destination: String,
}

pub(crate) fn context(
    root: &Path,
    deployment: &Path,
    generation: &str,
    destination: &Path,
) -> Result<Value> {
    let selected = source::Context::open(root, deployment, generation, destination)?;
    let result = (|| -> Result<Value> {
        selected.verify()?;
        let request = Request {
            format_version: PROTOCOL,
            binding: selected.binding()?,
            source_deployment: deployment.to_string_lossy().into_owned(),
            destination: destination.to_string_lossy().into_owned(),
        };
        let view = json!({"format_version":1,"scope":"configuration_and_credentials_only",
            "request":request,"original_data_directory":selected.data,"worktree":selected.space.worktree_path(),
            "space_id":selected.space.space_id,"source_public_copies_retained":true,
            "original_data_location_retained":true,"stage86b_data_relocation_complete":false,
            "management_credential_rebind_planned":true,"management_credential_rebound_to_new_location":false,"credential_secret_rotated":false,
            "owner_stopped":true,"service_started":false,"requires_explicit_restart":true});
        if serde_json::to_vec(&view)?.len() > 32768 {
            return Err("bounded configuration relocation context exceeded".into());
        }
        Ok(view)
    })();
    let closed = selected.finish();
    if !closed {
        return Err(
            "original configuration relocation context resources did not close cleanly".into(),
        );
    }
    let mut value = result?;
    value["original_resources_closed"] = json!(true);
    Ok(value)
}

pub(crate) const PROTOCOL: u32 = 1;
// Reviewed source compatibility, not signed publisher/build identity. Different
// debug/release PEs must still bind their own complete actual package below.
const PREDECESSOR_SOURCE_TREE: &str = "75933fc1a7359790902d6c037bcd0acf8fbe4265";
const PREDECESSOR_SCRIPT_LF_SHA256: &str =
    "04f790f5eb368eab73a0540d45d341b63bd0feab51f0d603f35ed8e9b6bfc792";
fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn script_digest(bytes: &[u8]) -> String {
    // Git attributes can materialize CRLF without changing the reviewed script.
    // Only that exact EOL transformation is accepted; no general normalization.
    sha256(
        &bytes
            .windows(2)
            .enumerate()
            .filter_map(|(i, pair)| (pair != b"\r\n").then_some(bytes[i]))
            .chain(bytes.last().copied())
            .collect::<Vec<_>>(),
    )
}
pub(crate) fn capabilities() -> Value {
    json!({"format_version":1,"configuration_relocation_protocol":PROTOCOL,
        "managed_script_lf_sha256":script_digest(include_bytes!("../../../packaging/windows/manage-user.ps1")),
        "lifecycle_predecessor_package":{
            "source_tree":PREDECESSOR_SOURCE_TREE,
            "managed_script_lf_sha256":PREDECESSOR_SCRIPT_LF_SHA256},
        "scope":"configuration_and_credentials_only","original_data_location_retained":true,
        "source_public_copies_retained":true,"stage86b_data_relocation_complete":false})
}

/// Caller retains this actual script HANDLE through its whole transaction.
/// A text capability field or an older similarly named executable is not proof.
pub(crate) fn supported_package(
    root: &Path,
    version_root: &Path,
    selected: &Value,
) -> Result<WindowsPrivateProgram> {
    checked_package_script(root, version_root, selected, false)
}

/// Only the bounded lifecycle guard may bridge this one complete predecessor.
/// Context/apply continue to require the exact current compiled script.
pub(crate) fn supported_lifecycle_package(
    root: &Path,
    version_root: &Path,
    selected: &Value,
) -> Result<WindowsPrivateProgram> {
    checked_package_script(root, version_root, selected, true)
}

fn checked_package_script(
    root: &Path,
    version_root: &Path,
    selected: &Value,
    allow_predecessor: bool,
) -> Result<WindowsPrivateProgram> {
    let script = WindowsPrivateProgram::open(&version_root.join("manage-user.ps1"), root)?;
    let checked = (|| -> Result<()> {
        let entries = selected["package_files"]
            .as_array()
            .ok_or("source-bound package inventory required")?;
        let matched: Vec<_> = entries
            .iter()
            .filter(|entry| entry["path"] == "manage-user.ps1")
            .collect();
        if matched.len() != 1 {
            return Err("relocation-aware package script inventory required".into());
        }
        let entry = matched[0];
        let length = script.reader().metadata()?.len();
        if !(1..=131072).contains(&length) || entry["bytes"].as_u64() != Some(length) {
            return Err("bounded selected relocation script required".into());
        }
        let mut reader = script.reader();
        reader.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        reader.take(131073).read_to_end(&mut bytes)?;
        let digest = script_digest(&bytes);
        let current = digest == capabilities()["managed_script_lf_sha256"].as_str().unwrap_or("");
        let predecessor = allow_predecessor && known_lifecycle_predecessor(selected, &digest)?;
        if bytes.len() as u64 != length
            || entry["sha256"].as_str() != Some(sha256(&bytes).as_str())
            || !(current || predecessor)
        {
            return Err("selected package lacks this exact relocation lifecycle protocol".into());
        }
        script.verify()?;
        Ok(())
    })();
    if let Err(error) = checked {
        if let Err(original) = script.close_retaining() {
            let _ = original.retain_and_report();
        }
        return Err(error);
    }
    Ok(script)
}

fn known_lifecycle_predecessor(selected: &Value, script_hash: &str) -> Result<bool> {
    if script_hash != PREDECESSOR_SCRIPT_LF_SHA256
        || selected.as_object().map(|v| v.len()) != Some(12)
        || selected["format_version"] != 2
        || selected["application"] != "SyncExtend"
        || selected["source_tree"] != PREDECESSOR_SOURCE_TREE
        || !selected["source_commit"].as_str().is_some_and(|v| fixed_hex(v, 40))
        || selected["target"] != "x86_64-pc-windows-msvc"
        || selected["binary"] != "syncd.exe"
        || selected["binary_validation"] != "PE32+ x86-64 structure; producer identity is not certified"
        || !matches!(selected["binary_build_provenance"].as_str(),
            Some("unverified_external_input" | "local_cargo_build_in_this_invocation"))
    {
        return Ok(false);
    }
    let Some(entries) = selected["package_files"].as_array() else { return Ok(false) };
    let allowed = ["Start-SyncExtend.cmd", "client-view.ps1", "client.ps1", "configure-client.ps1",
        "launch-client.ps1", "manage-user.ps1", "map-webdav.ps1", "protected-deployment-client.ps1",
        "protected-deployment-owner.ps1", "register-service.ps1", "run.ps1", "syncd.exe",
        "windows-common.ps1", "windows-native-launch.cs", "windows-owner-channel.cs"];
    if entries.len() != allowed.len() { return Ok(false); }
    let mut sorted: Vec<(&str, &str, u64)> = Vec::with_capacity(allowed.len());
    let mut total = 0u64;
    for entry in entries {
        let (Some(name), Some(hash), Some(bytes)) =
            (entry["path"].as_str(), entry["sha256"].as_str(), entry["bytes"].as_u64())
        else { return Ok(false) };
        if entry.as_object().map(|v| v.len()) != Some(3)
            || !allowed.contains(&name) || !fixed_hex(hash, 64) || bytes == 0
            || bytes > (if name == "syncd.exe" {536870912} else {1048576})
            || sorted.iter().any(|(prior, _, _)| *prior == name)
        { return Ok(false); }
        total += bytes;
        if total > 551550976 { return Ok(false); }
        if name == "syncd.exe"
            && (selected["sha256"].as_str() != Some(hash) || selected["bytes"].as_u64() != Some(bytes))
        { return Ok(false); }
        sorted.push((name, hash, bytes));
    }
    sorted.sort_by_key(|(name, _, _)| *name);
    // Exact existing Get-WindowsPackageVersionId projection; package fields
    // stay unchanged. Components cross-check the actual PS function vectors.
    let mut identity = format!("SyncExtend-Windows-Package-v2\n{}\n{}\n{}\n{}\n",
        selected["source_commit"].as_str().unwrap_or(""), PREDECESSOR_SOURCE_TREE,
        "x86_64-pc-windows-msvc", selected["binary_build_provenance"].as_str().unwrap_or(""));
    for (name, hash, bytes) in sorted {
        use std::fmt::Write;
        writeln!(&mut identity, "{name}\t{hash}\t{bytes}")?;
    }
    let version = format!("windows-v2-{}", &sha256(identity.as_bytes())[..48]);
    Ok(selected["version_id"].as_str() == Some(version.as_str()))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
    pub format_version: u32,
    pub transaction_id: String,
    pub source_deployment: String,
    pub destination_deployment: String,
    pub source_state_sha256: String,
    pub original_owner_generation: String,
    pub selected_inputs_digest: String,
    pub historical_running_gateway_sha256: Option<String>,
    pub source_public_copies_retained: bool,
    pub original_data_location_retained: bool,
    pub stage86b_data_relocation_complete: bool,
}
fn fixed_hex(value: &str, width: usize) -> bool {
    value.len() == width
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
pub(crate) fn selection(record: &Value, deployment: &Path) -> Result<Option<Selection>> {
    let Some(value) = record.get("configuration_relocation") else {
        return Ok(None);
    };
    let selected: Selection = serde_json::from_value(value.clone())?;
    if selected.format_version != PROTOCOL
        || !fixed_hex(&selected.transaction_id, 32)
        || !fixed_hex(&selected.original_owner_generation, 32)
        || !fixed_hex(&selected.source_state_sha256, 64)
        || !fixed_hex(&selected.selected_inputs_digest, 64)
        || selected
            .historical_running_gateway_sha256
            .as_ref()
            // The managed installer records Get-FileHash's uppercase SHA256.
            // Keep the original spelling: it is part of the stable selection
            // digest. Only this historical digest admits either hex case;
            // transaction identifiers and native-produced hashes stay strict.
            .is_some_and(|value| {
                value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        || !selected.source_public_copies_retained
        || !selected.original_data_location_retained
        || selected.stage86b_data_relocation_complete
        || !Path::new(&selected.source_deployment).is_absolute()
        || !Path::new(&selected.destination_deployment).is_absolute()
        || !selected
            .destination_deployment
            .eq_ignore_ascii_case(&deployment.to_string_lossy())
        || record["deployment"].as_str() != Some(selected.destination_deployment.as_str())
    {
        return Err("explicit configuration relocation selection differs".into());
    }
    Ok(Some(selected))
}

pub(crate) fn apply(
    root: &Path,
    deployment: &Path,
    generation: &str,
    request: &Path,
) -> Result<Value> {
    transaction::apply(root, deployment, generation, request)
}
pub(crate) fn inspect(root: &Path, deployment: &Path, complete: bool) -> Result<Value> {
    recovery::inspect(root, deployment, complete)
}

pub(crate) fn guard(root: &Path, deployment: &Path) -> Result<()> {
    lifecycle::run(root, deployment)
}

pub(crate) fn completed_relation(
    root: &Path,
    state: &Value,
    deployment: &Path,
) -> Result<Option<CompletedRelation>> {
    terminal::Validated::open(root, state, deployment)
}

pub(crate) fn stopped(root: &Path, deployment: &Path) -> Result<Value> {
    lifecycle::stopped(root, deployment)
}
