//! Single-file edits of an existing fixed KSU export, under its stopped owner.
use super::ksu_gateway_config::{load, Inputs, Result, STATE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use sync_extend_core_model::{
    deployment::DeploymentGatewayConfig, webdav::WebDavExport, ContentId, PortablePath,
};
use sync_extend_platform_fs::{LocalControlListener, UnixExistingDirectory};
use sync_extend_reconcile::LocalSpace;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    username: String,
    access: bool,
    writable: bool,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    module_config_digest: ContentId,
    deployment_digest: ContentId,
    gateway_digest: ContentId,
    control_device: String,
    control_inode: String,
    control_uid: u32,
    export_digest: ContentId,
    grants_digest: ContentId,
    directories: [[String; 4]; 3],
    metadata_directories: [[String; 4]; 3],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    format_version: u32,
    binding: Binding,
    export_name: String,
    // Empty text explicitly means the complete configured worktree root.
    path: String,
    writable: bool,
    accounts: Vec<Grant>,
}

struct Selected {
    inputs: Inputs,
    document: DeploymentGatewayConfig,
    index: usize,
    local: LocalSpace,
    metadata: UnixExistingDirectory,
    original: UnixExistingDirectory,
}

fn identities(value: &UnixExistingDirectory) -> [[String; 4]; 3] {
    value
        .identities()
        .map(|row| row.map(|value| value.to_string()))
}

impl Selected {
    fn open(name: &str) -> Result<Self> {
        let inputs = load()?;
        let document =
            super::webdav::parse_original_bytes(&inputs.gateway_bytes)?.deployment_document()?;
        let index = document
            .listener
            .exports
            .iter()
            .position(|export| export.name == name)
            .ok_or("select one existing KSU export")?;
        let export = &document.listener.exports[index];
        let data = document
            .spaces
            .get(&export.space_id)
            .ok_or("existing export metadata root missing")?;
        let metadata = UnixExistingDirectory::open(data, None)?;
        // Holds both actual metadata and worktree writers. An arbitrary empty
        // control directory is never used as a substitute for this ownership.
        let local = LocalSpace::open(data)?;
        if local.space_id != export.space_id {
            return Err("export local space identity differs".into());
        }
        let original = UnixExistingDirectory::open(
            local.worktree_path(),
            export.subtree.as_ref().map(PortablePath::as_str),
        )?;
        let selected = Self {
            inputs,
            document,
            index,
            local,
            metadata,
            original,
        };
        selected.verify()?;
        Ok(selected)
    }

    fn export(&self) -> &WebDavExport {
        &self.document.listener.exports[self.index]
    }

    fn grants(&self) -> Vec<Grant> {
        self.document
            .listener
            .accounts
            .iter()
            .map(|account| Grant {
                username: account.username.clone(),
                access: account.exports.contains(&self.export().name),
                writable: account.writable_exports.contains(&self.export().name),
            })
            .collect()
    }

    fn binding(&self) -> Result<Binding> {
        Ok(Binding {
            module_config_digest: ContentId::hash(&self.inputs.module_bytes),
            deployment_digest: ContentId::hash(&self.inputs.deployment_bytes),
            gateway_digest: ContentId::hash(&self.inputs.gateway_bytes),
            control_device: self.inputs.control.0.to_string(),
            control_inode: self.inputs.control.1.to_string(),
            control_uid: self.inputs.control.2,
            export_digest: ContentId::hash(&serde_json::to_vec(self.export())?),
            grants_digest: ContentId::hash(&serde_json::to_vec(&self.grants())?),
            directories: identities(&self.original),
            metadata_directories: identities(&self.metadata),
        })
    }

    fn verify(&self) -> Result<()> {
        self.inputs.verify()?;
        self.metadata.verify()?;
        self.original.verify()?;
        Ok(())
    }
}

pub fn context(export_name: &str) -> Result<Value> {
    let _owner = LocalControlListener::bind(&Path::new(STATE).join("control"))?;
    let selected = Selected::open(export_name)?;
    let export = selected.export();
    let request = Request {
        format_version: 1,
        binding: selected.binding()?,
        export_name: export.name.clone(),
        path: export
            .subtree
            .as_ref()
            .map_or_else(String::new, |path| path.as_str().to_owned()),
        writable: export.writable,
        accounts: selected.grants(),
    };
    let value = json!({ "format_version": 1, "scope": "fixed_ksu_instance", "export_names": selected.document.listener.exports.iter().map(|export| &export.name).collect::<Vec<_>>(),
        "request": request, "empty_path_means_worktree_root": true, "control_owner_stopped": true,
        "configuration_changed": false, "service_started": false, "requires_explicit_restart": true,
        "remote_backup_complete": false });
    selected.verify()?;
    if serde_json::to_vec(&value)?.len() > 32_768 {
        return Err("export context exceeds fixed response bound".into());
    }
    Ok(value)
}

pub fn apply(request_hex: &str) -> Result<Value> {
    if request_hex.is_empty()
        || request_hex.len() > 65_536
        || request_hex.len() % 2 != 0
        || !request_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("bounded lowercase hexadecimal KSU export request required".into());
    }
    let bytes = request_hex
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII checked"), 16))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let request: Request = serde_json::from_value(
        sync_extend_core_model::deployment::decode_deployment_document(&bytes, 32_768)?,
    )?;
    if request.format_version != 1 {
        return Err("KSU export request version refused".into());
    }
    let _owner = LocalControlListener::bind(&Path::new(STATE).join("control"))?;
    let selected = Selected::open(&request.export_name)?;
    if request.binding != selected.binding()? {
        return Err("original export configuration or directory identity differs".into());
    }
    let subtree = if request.path.is_empty() {
        None
    } else {
        Some(PortablePath::new(&request.path)?)
    };
    let target = UnixExistingDirectory::open(
        selected.local.worktree_path(),
        subtree.as_ref().map(PortablePath::as_str),
    )?;
    if request.accounts.len() != selected.document.listener.accounts.len()
        || !request
            .accounts
            .iter()
            .zip(&selected.document.listener.accounts)
            .all(|(grant, account)| {
                grant.username == account.username && (!grant.writable || grant.access)
            })
        // This editing batch requires at least one existing target account.
        || !request.accounts.iter().any(|grant| grant.access)
    {
        return Err(
            "exact existing account order and explicit valid export grants required".into(),
        );
    }
    // Preserve original JSON fields and vector order, including all non-target
    // grants, TLS/bind/limits/native flags, credentials and worktree mappings.
    let mut next: Value = sync_extend_core_model::deployment::decode_deployment_document(
        &selected.inputs.gateway_bytes,
        65_536,
    )?;
    next["listener"]["exports"][selected.index]["subtree"] = serde_json::to_value(&subtree)?;
    next["listener"]["exports"][selected.index]["writable"] = Value::Bool(request.writable);
    for (index, grant) in request.accounts.iter().enumerate() {
        for (field, enabled) in [
            ("exports", grant.access),
            ("writable_exports", grant.writable),
        ] {
            let account = next["listener"]["accounts"][index]
                .as_object_mut()
                .ok_or("existing account object required")?;
            // Missing optional writable_exports remains absent when unchanged.
            if !account.contains_key(field) && !enabled {
                continue;
            }
            let values = account
                .entry(field)
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or("existing grant array required")?;
            if enabled {
                if !values
                    .iter()
                    .any(|value| value.as_str() == Some(&request.export_name))
                {
                    values.push(Value::String(request.export_name.clone()));
                }
            } else {
                values.retain(|value| value.as_str() != Some(&request.export_name));
            }
        }
    }
    let mut replacement = serde_json::to_vec_pretty(&next)?;
    replacement.push(b'\n');
    let candidate = super::webdav::parse_original_bytes(&replacement)?;
    if candidate.listener == selected.document.listener {
        return Err("explicit export change required".into());
    }
    selected.verify()?;
    target.verify()?;
    let mut result = selected.inputs.publish(&replacement, &_owner)?;
    // Failure after publication can never claim old configuration remained in
    // place, even when the new directory was renamed before this final check.
    if selected.metadata.verify().is_err()
        || selected.original.verify().is_err()
        || target.verify().is_err()
    {
        result["update_confirmed"] = Value::Bool(false);
        if result["configuration_changed"] != false || result["may_have_committed"] == true {
            result["configuration_changed"] = Value::Null;
            result["may_have_committed"] = Value::Bool(true);
        }
        result["requires_configuration_review"] = Value::Bool(true);
    }
    if result["update_confirmed"] == true {
        result["export_name"] = Value::String(request.export_name);
        result["path"] = Value::String(request.path);
        result["writable"] = Value::Bool(request.writable);
    }
    Ok(result)
}
