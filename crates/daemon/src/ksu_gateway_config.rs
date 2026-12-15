//! Explicit stopped-instance toggle for the one fixed KernelSU deployment.
//! No live daemon mutation, secret response, identity creation or restart.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};
use sync_extend_core_model::{deployment::DeploymentRole, ContentId};
use sync_extend_platform_fs::{LocalControlListener, UnixPrivateConfig};

pub(super) const STATE: &str = "/data/adb/sync-extend";
pub(super) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToggleRequest {
    format_version: u32,
    module_config_digest: ContentId,
    deployment_digest: ContentId,
    gateway_digest: ContentId,
    control_device: String,
    control_inode: String,
    control_uid: u32,
    expected_enabled: bool,
    enable: bool,
}

pub(super) struct Inputs {
    pub(super) module: UnixPrivateConfig,
    pub(super) module_bytes: Vec<u8>,
    pub(super) deployment: UnixPrivateConfig,
    pub(super) deployment_bytes: Vec<u8>,
    pub(super) gateway: UnixPrivateConfig,
    pub(super) gateway_bytes: Vec<u8>,
    pub(super) credential_guard: UnixPrivateConfig,
    pub(super) gateway_path: PathBuf,
    pub(super) enabled: bool,
    pub(super) control: (u64, u64, u32),
}

fn private_path(value: &Path) -> Result<()> {
    let relative = value
        .strip_prefix(STATE)
        .map_err(|_| "KSU configuration left fixed private state")?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err("exact KSU private configuration path required".into());
    }
    Ok(())
}

pub(super) fn load() -> Result<Inputs> {
    let mut originals = Vec::with_capacity(4);
    let loaded = (|| -> Result<_> {
    // These fixed locations are also used by common.sh/service.sh. An arbitrary
    // caller-selected empty control directory cannot establish stopped state.
    let root = Path::new(STATE);
    let _ = UnixPrivateConfig::observe_directory(root)?;
    originals.push(UnixPrivateConfig::open(&root.join("config"))?);
    let module_bytes = originals[0].read()?;
    if module_bytes.len() > 4096 {
        return Err("KSU module config exceeds existing bound".into());
    }
    let text = std::str::from_utf8(&module_bytes)?;
    let mut fields = std::collections::BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or("invalid KSU module config line")?;
        if !matches!(
            key,
            "enabled"
                | "worktree"
                | "scan_interval_secs"
                | "mode"
                | "peer_device"
                | "listen"
                | "address"
                | "metadata_rounds"
                | "deployment_config"
        ) || fields.insert(key, value).is_some()
        {
            return Err("unknown or repeated KSU config field".into());
        }
    }
    if fields.get("enabled") != Some(&"true") || fields.get("mode") != Some(&"deployment") {
        return Err("enabled explicit KSU deployment required".into());
    }
    for (key, default, maximum, digits) in [
        ("scan_interval_secs", "", 86400u64, 5usize),
        ("metadata_rounds", "16", 64, 2),
    ] {
        let value = fields.get(key).copied().unwrap_or(default);
        if value.is_empty()
            || value.len() > digits
            || !value.bytes().all(|byte| byte.is_ascii_digit())
            || !(1..=maximum).contains(&value.parse::<u64>()?)
        {
            return Err("KSU module interval/rounds invalid".into());
        }
    }
    let deployment_path = Path::new(
        fields
            .get("deployment_config")
            .ok_or("KSU deployment path missing")?,
    );
    private_path(deployment_path)?;
    originals.push(UnixPrivateConfig::open(deployment_path)?);
    let deployment_bytes = originals[1].read()?;
    let document: sync_extend_core_model::deployment::DeploymentConfig =
        sync_extend_core_model::deployment::decode_deployment_document(&deployment_bytes, 65536)?;
    document.validate()?;
    let DeploymentRole::WebdavClient {
        gateway_config,
        scan_interval_secs,
    } = document.role
    else {
        return Err("existing KSU WebDAV client deployment required".into());
    };
    // Without polling a disabled gateway would terminate immediately. Refuse
    // rather than claim that sync continues after a gateway-only role stops.
    if scan_interval_secs.is_none() {
        return Err("KSU gateway toggle requires an existing polling interval".into());
    }
    private_path(&gateway_config)?;
    if gateway_config == deployment_path || gateway_config == root.join("config") {
        return Err("KSU gateway must have its own existing configuration file".into());
    }
    originals.push(UnixPrivateConfig::open(&gateway_config)?);
    let gateway_bytes = originals[2].read()?;
    let runtime = super::webdav::parse_original_bytes(&gateway_bytes)?;
    runtime.validate_polling(scan_interval_secs)?;
    if runtime.listener.exports.is_empty() || runtime.listener.accounts.is_empty() {
        return Err("existing KSU exports and accounts required".into());
    }
    // Credential validity is checked on enable too; disabling never rotates or
    // returns credentials. Reject platform-specific gateway settings as usual.
    private_path(&runtime.credentials)?;
    originals.push(UnixPrivateConfig::open(&runtime.credentials)?);
    super::webdav_credentials::Credentials::decode_original_bytes(&originals[3].read()?, &runtime.listener)
        .map_err(|_| "existing KSU credential validity could not be verified")?;
    originals[3].verify()?;
    let control = UnixPrivateConfig::observe_directory(&root.join("control"))?;
    if originals[1].read()? != deployment_bytes || originals[0].read()? != module_bytes {
        return Err("KSU deployment changed while loading".into());
    }
    Ok((module_bytes, deployment_bytes, gateway_bytes, gateway_config, runtime.listener.enabled, control))
    })();
    let (module_bytes, deployment_bytes, gateway_bytes, gateway_path, enabled, control) = match loaded {
        Ok(value) => value,
        Err(error) => {
            let mut close = sync_extend_platform_fs::UnixOriginalCloseAttempt::new();
            for original in originals.into_iter().rev() { close.append_result(original.close_retaining()); }
            if let Err(failure) = close.finish() {
                return Err(Box::new(InputsLoadFailure { first:error, close:failure.retain_and_report() }));
            }
            return Err(error);
        }
    };
    let credential_guard = originals.pop().expect("loaded original credential");
    let gateway = originals.pop().expect("loaded original gateway");
    let deployment = originals.pop().expect("loaded original deployment");
    let module = originals.pop().expect("loaded original module");
    Ok(Inputs { module,
        module_bytes,
        deployment,
        deployment_bytes,
        gateway,
        gateway_bytes,
        credential_guard,
        gateway_path,
        enabled,
        control,
    })
}

#[derive(Debug)]
struct InputsLoadFailure { first:Box<dyn std::error::Error>, close:std::io::Error }
impl std::fmt::Display for InputsLoadFailure {
    fn fmt(&self, out:&mut std::fmt::Formatter<'_>) -> std::fmt::Result { out.write_str("KSU private input acquisition and close failed") }
}
impl std::error::Error for InputsLoadFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(self.first.as_ref()) }
}

impl Inputs {
    pub(super) fn verify(&self) -> Result<()> {
        self.credential_guard.verify()?;
        if self.module.read()? != self.module_bytes
            || self.deployment.read()? != self.deployment_bytes
            || self.gateway.read()? != self.gateway_bytes
            || UnixPrivateConfig::observe_directory(&Path::new(STATE).join("control"))?
                != self.control
        {
            return Err("KSU original configuration or control directory changed".into());
        }
        Ok(())
    }

    fn request(&self, enable: bool) -> ToggleRequest {
        ToggleRequest {
            format_version: 1,
            module_config_digest: ContentId::hash(&self.module_bytes),
            deployment_digest: ContentId::hash(&self.deployment_bytes),
            gateway_digest: ContentId::hash(&self.gateway_bytes),
            control_device: self.control.0.to_string(),
            control_inode: self.control.1.to_string(),
            control_uid: self.control.2,
            expected_enabled: self.enabled,
            enable,
        }
    }
}

pub fn context() -> Result<Value> {
    let inputs = load()?;
    inputs.verify()?;
    Ok(
        json!({ "format_version": 1, "scope": "fixed_ksu_instance", "enabled": inputs.enabled,
        "request": inputs.request(!inputs.enabled), "configuration_changed": false,
        "control_owner_stopped": false, "requires_explicit_stop": true, "requires_explicit_restart": true,
        "remote_backup_complete": false }),
    )
}

pub fn apply(request_hex: &str) -> Result<Value> {
    if request_hex.is_empty()
        || request_hex.len() > 4096
        || request_hex.len() % 2 != 0
        || !request_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("bounded lowercase hexadecimal KSU toggle request required".into());
    }
    let bytes = request_hex
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII checked"), 16))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let value: Value =
        sync_extend_core_model::deployment::decode_deployment_document(&bytes, 2048)?;
    let request: ToggleRequest = serde_json::from_value(value)?;
    if request.format_version != 1 || request.enable == request.expected_enabled {
        return Err("KSU toggle must explicitly change its expected enabled state".into());
    }
    let inputs = load()?;
    if serde_json::to_vec(&request)? != serde_json::to_vec(&inputs.request(request.enable))? {
        return Err(
            "KSU toggle request differs from original deployment/gateway/control identity".into(),
        );
    }
    // A live fixed-instance daemon holds both this directory flock and abstract
    // socket. Holding the same gate prevents startup or concurrent toggles until
    // the complete configuration publication and response are finished.
    let _stopped_owner = LocalControlListener::bind(&Path::new(STATE).join("control"))?;
    inputs.verify()?;
    let mut next: Value = sync_extend_core_model::deployment::decode_deployment_document(
        &inputs.gateway_bytes,
        65536,
    )?;
    next["listener"]["enabled"] = Value::Bool(request.enable);
    let mut replacement = serde_json::to_vec_pretty(&next)?;
    replacement.push(b'\n');
    let _ = super::webdav::parse_original_bytes(&replacement)?;
    inputs.verify()?;
    let mut result = inputs.publish(&replacement, &_stopped_owner)?;
    if result["update_confirmed"] == true {
        result["enabled"] = Value::Bool(request.enable);
    }
    Ok(result)
}

impl Inputs {
    pub(super) fn verify_unchanged_bindings(&self) -> Result<()> {
        self.credential_guard.verify()?;
        if self.module.read()? != self.module_bytes
            || self.deployment.read()? != self.deployment_bytes
            || UnixPrivateConfig::observe_directory(&Path::new(STATE).join("control"))?
                != self.control
        {
            return Err("KSU original deployment/control binding changed".into());
        }
        Ok(())
    }

    /// The caller retains the real fixed control owner and any selected
    /// LocalSpace writer/root guards through publication and post-review.
    pub(super) fn publish(
        &self,
        replacement: &[u8],
        _stopped_owner: &LocalControlListener,
    ) -> Result<Value> {
        let _ = super::webdav::parse_original_bytes(replacement)?;
        self.verify()?;
        let published = match self.gateway.replace(&self.gateway_bytes, replacement) {
            Ok(published) => published,
            Err(failure) => {
                return Ok(json!({ "format_version": 1, "scope": "fixed_ksu_instance",
            "configuration_changed": if failure.may_have_committed { Value::Null } else { Value::Bool(false) }, "update_confirmed": false,
            "may_have_committed": failure.may_have_committed, "backup": failure.backup,
            "staged": failure.staged, "requires_configuration_review": true,
            "service_started": false, "remote_backup_complete": false }))
            }
        };
        // Once rename occurred, later errors are not automatically rolled back.
        let reviewed = (|| -> Result<bool> {
            let current = UnixPrivateConfig::open(&self.gateway_path)?;
            let backup = UnixPrivateConfig::open(&published.backup)?;
            Ok(current.identity() == published.identity
                && backup.read()? == self.gateway_bytes
                && self.verify_unchanged_bindings().is_ok()
                && current.read()? == replacement)
        })()
        .unwrap_or(false);
        if !reviewed {
            return Ok(json!({ "format_version": 1, "scope": "fixed_ksu_instance",
        "update_confirmed": false, "configuration_changed": null, "may_have_committed": true,
        "backup": published.backup, "requires_configuration_review": true,
        "service_started": false, "remote_backup_complete": false }));
        }
        Ok(
            json!({ "format_version": 1, "scope": "fixed_ksu_instance", "update_confirmed": true,
        "configuration_changed": true, "gateway_digest": ContentId::hash(replacement),
        "backup": published.backup, "bytes": published.bytes, "control_owner_stopped": true,
        "service_started": false, "requires_explicit_restart": true, "remote_backup_complete": false }),
        )
    }
}
