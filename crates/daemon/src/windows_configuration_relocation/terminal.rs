//! Stable completed exclusion receipt. This never selects another deployment,
//! certifies a stopped owner, or repairs an active/malformed pending record.
use super::source::{Held, close};
use super::*;
use sync_extend_core_model::deployment::{
    DeploymentConfig, DeploymentGatewayConfig, DeploymentRole, decode_deployment_document,
};
use sync_extend_core_model::management::ManagementConfig;
use sync_extend_platform_fs::{WindowsExistingDirectory, WindowsPrivateConfig};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Complete {
    pub format_version: u32,
    pub phase: String,
    pub transaction_id: String,
    pub stable_selection_sha256: String,
    pub initial_next_state_sha256: String,
    pub destination_directory_identity: [String; 2],
    pub deployment_path: String,
    pub deployment_sha256: String,
    pub management_path: String,
    pub management_sha256: String,
    pub management_token_path: String,
    pub management_token_ciphertext_sha256: String,
    pub gateway_path: Option<String>,
    pub gateway_credential_path: Option<String>,
    pub gateway_upload_path: Option<String>,
    pub gateway_credential_ciphertext_sha256: Option<String>,
    pub original_data_directory: String,
    pub original_space_id: sync_extend_core_model::SpaceId,
    pub original_data_identity: [String; 2],
    pub original_worktree_identity: [String; 2],
    pub source_public_copies_retained: bool,
    pub original_data_location_retained: bool,
    pub stage86b_data_relocation_complete: bool,
    pub verified_original_source_and_data_close: bool,
}
fn id(key: sync_extend_platform_fs::FileKey) -> [String; 2] {
    [key.volume.to_string(), key.id.to_string()]
}
fn open(path: &str, root: &Path) -> Result<Held<WindowsPrivateConfig>> {
    Ok(Held::new(
        WindowsPrivateConfig::open_under(Path::new(path), Some(root))?,
        |v| close(v.close_retaining()),
    ))
}
fn digest(file: &WindowsPrivateConfig, expected: &str) -> Result<()> {
    if !fixed_hex(expected, 64) || sha256(file.bytes()) != expected {
        return Err("completed relocation private input differs".into());
    }
    Ok(())
}

/// The native caller already holds operation.lock. Keep every input HANDLE
/// until its own lifecycle decision is finished, then explicitly close.
pub(crate) struct Validated {
    pub receipt: Complete,
    files: Vec<Held<WindowsPrivateConfig>>,
    directory: Held<WindowsExistingDirectory>,
    data: Held<WindowsExistingDirectory>,
    scan_interval: Option<u64>,
}
impl Validated {
    pub fn open(root: &Path, state: &Value, deployment_path: &Path) -> Result<Option<Self>> {
        let selected = selection(state, deployment_path)?;
        let marker = root.join("pending-configuration-relocation.json");
        let Some(_selected) = selected else {
            match std::fs::symlink_metadata(marker) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                _ => return Err("pending relocation excludes this lifecycle operation".into()),
            }
        };
        let terminal = Held::new(
            WindowsPrivateConfig::open_under(&marker, Some(root))?,
            |v| close(v.close_retaining()),
        );
        let receipt: Complete = decode_deployment_document(terminal.bytes(), 65536)?;
        Self::open_relation(state, deployment_path, terminal, receipt).map(Some)
    }
    pub(super) fn open_relation(
        state: &Value,
        deployment_path: &Path,
        terminal: Held<WindowsPrivateConfig>,
        receipt: Complete,
    ) -> Result<Self> {
        let selected = selection(state, deployment_path)?.ok_or("completed selection absent")?;
        if receipt.format_version != PROTOCOL
            || receipt.phase != "complete"
            || receipt.transaction_id != selected.transaction_id
            || receipt.stable_selection_sha256 != sha256(&serde_json::to_vec(&selected)?)
            || !fixed_hex(&receipt.initial_next_state_sha256, 64)
            || !receipt.source_public_copies_retained
            || !receipt.original_data_location_retained
            || receipt.stage86b_data_relocation_complete
            || !receipt.verified_original_source_and_data_close
            || receipt.deployment_path != selected.destination_deployment
        {
            return Err("exact completed relocation receipt required".into());
        }
        let destination = deployment_path
            .parent()
            .ok_or("selected private destination absent")?;
        let directory = Held::new(WindowsExistingDirectory::open(destination, None)?, |v| {
            close(v.close_retaining())
        });
        if directory.identities().last().copied().map(id)
            != Some(receipt.destination_directory_identity.clone())
        {
            return Err("completed private destination identity differs".into());
        }
        let deployed = open(&receipt.deployment_path, destination)?;
        digest(&deployed, &receipt.deployment_sha256)?;
        let deployment: DeploymentConfig = decode_deployment_document(deployed.bytes(), 65536)?;
        deployment.validate()?;
        if deployment.management.as_deref() != Some(Path::new(&receipt.management_path)) {
            return Err("completed management selection differs".into());
        }
        let managed = open(&receipt.management_path, destination)?;
        digest(&managed, &receipt.management_sha256)?;
        let management: ManagementConfig = decode_deployment_document(managed.bytes(), 65536)?;
        management.validate()?;
        if management.token_file != Path::new(&receipt.management_token_path) {
            return Err("completed protected token pathname differs".into());
        }
        let token = open(&receipt.management_token_path, destination)?;
        digest(&token, &receipt.management_token_ciphertext_sha256)?;
        super::super::management_credentials::validate_current_user_original(
            &management,
            token.bytes(),
        )?;
        let mut files = vec![terminal, deployed, managed, token];
        let mut scan_interval = None;
        let data = match &deployment.role {
            DeploymentRole::LocalPolling { data_dir, .. } => {
                if receipt.gateway_path.is_some()
                    || receipt.gateway_credential_path.is_some()
                    || receipt.gateway_credential_ciphertext_sha256.is_some()
                    || receipt.gateway_upload_path.is_some()
                {
                    return Err("completed polling layout has unexpected gateway".into());
                }
                data_dir.clone()
            }
            DeploymentRole::WebdavClient {
                gateway_config,
                scan_interval_secs,
            } => {
                if receipt.gateway_path.as_deref()
                    != Some(gateway_config.to_string_lossy().as_ref())
                {
                    return Err("completed gateway pathname differs".into());
                }
                let gateway = open(
                    receipt
                        .gateway_path
                        .as_deref()
                        .ok_or("completed gateway path absent")?,
                    destination,
                )?;
                let runtime = super::super::webdav::parse_original_bytes(gateway.bytes())?;
                runtime.validate_polling(*scan_interval_secs)?;
                scan_interval = *scan_interval_secs;
                let document: DeploymentGatewayConfig = runtime.deployment_document()?;
                if document.spaces.len() != 1
                    || !document.spaces.contains_key(&receipt.original_space_id)
                    || document.host_loopback_tls.is_some()
                    || document.listener_tls.is_some()
                    || receipt.gateway_upload_path.as_deref()
                        != Some(document.uploads.to_string_lossy().as_ref())
                    || receipt.gateway_credential_path.as_deref()
                        != Some(document.credentials.to_string_lossy().as_ref())
                {
                    return Err(
                        "current relocated gateway changed its fixed credential/data layout".into(),
                    );
                }
                let credential = open(
                    receipt
                        .gateway_credential_path
                        .as_deref()
                        .ok_or("completed gateway credential absent")?,
                    destination,
                )?;
                digest(
                    &credential,
                    receipt
                        .gateway_credential_ciphertext_sha256
                        .as_deref()
                        .ok_or("completed credential digest absent")?,
                )?;
                super::super::webdav_credentials::Credentials::validate_original_bytes(
                    credential.bytes(),
                    &document.listener,
                )?;
                let data = document
                    .spaces
                    .values()
                    .next()
                    .ok_or("completed gateway space absent")?
                    .clone();
                files.push(gateway);
                files.push(credential);
                data
            }
            _ => return Err("completed configuration-only role differs".into()),
        };
        if data != Path::new(&receipt.original_data_directory) {
            return Err("original public data selection changed".into());
        }
        // Every selected private input is a direct member of the exact new
        // destination. A receipt cannot nominate an unrelated private file.
        for file in files.iter().skip(1) {
            if file.parent_key()?
                != directory
                    .identities()
                    .last()
                    .copied()
                    .ok_or("destination absent")?
            {
                return Err("completed private input left its exact destination".into());
            }
        }
        let data = Held::new(WindowsExistingDirectory::open(&data, None)?, |v| {
            close(v.close_retaining())
        });
        if data.identities().last().copied().map(id) != Some(receipt.original_data_identity.clone())
        {
            return Err("original public LocalSpace directory identity changed".into());
        }
        let checked = Self {
            receipt,
            files,
            directory,
            data,
            scan_interval,
        };
        checked.verify()?;
        Ok(checked)
    }
    pub(super) fn input_bindings(&self) -> Vec<(String, [String; 2], String)> {
        self.files
            .iter()
            .skip(1)
            .map(|f| {
                (
                    f.path().to_string_lossy().into_owned(),
                    id(f.key()),
                    sha256(f.bytes()),
                )
            })
            .collect()
    }
    pub fn verify(&self) -> Result<()> {
        self.verify_current(false)
    }
    pub fn verify_current(&self, gateway_replaced: bool) -> Result<()> {
        self.directory.verify()?;
        self.data.verify()?;
        for file in &self.files {
            if !(gateway_replaced && self.receipt.gateway_path.as_deref() == file.path().to_str()) {
                file.verify()?;
            }
        }
        if gateway_replaced {
            let path = self
                .receipt
                .gateway_path
                .as_deref()
                .ok_or("relocated gateway absent")?;
            let file = open(
                path,
                Path::new(&self.receipt.deployment_path)
                    .parent()
                    .ok_or("destination absent")?,
            )?;
            let checked = (|| -> Result<()> {
                let runtime = super::super::webdav::parse_original_bytes(file.bytes())?;
                runtime.validate_polling(self.scan_interval)?;
                let document = runtime.deployment_document()?;
                if document.spaces.len() != 1
                    || document.spaces.get(&self.receipt.original_space_id)
                        != Some(&std::path::PathBuf::from(
                            &self.receipt.original_data_directory,
                        ))
                    || document.listener_tls.is_some()
                    || document.host_loopback_tls.is_some()
                    || document.credentials.to_str()
                        != self.receipt.gateway_credential_path.as_deref()
                    || document.uploads.to_str() != self.receipt.gateway_upload_path.as_deref()
                {
                    return Err("edited gateway changed fixed relocation layout".into());
                }
                file.verify()?;
                Ok(())
            })();
            let closed = file.finish();
            checked?;
            if !closed {
                return Err("edited gateway original close uncertain".into());
            }
        }
        Ok(())
    }
    /// Only a caller retaining both real writers and the original stopped
    /// Journal may turn this descriptor relation into a stopped-space proof.
    pub fn verify_stopped_space(
        &self,
        space: &sync_extend_reconcile::WindowsStoppedSpace,
    ) -> Result<()> {
        self.verify()?;
        space.verify()?;
        if space.space_id != self.receipt.original_space_id
            || space.metadata_identities().last().copied().map(id)
                != Some(self.receipt.original_data_identity.clone())
        {
            return Err("completed relocation does not bind this actual stopped LocalSpace".into());
        }
        let root = Held::new(
            WindowsExistingDirectory::open(space.worktree_path(), None)?,
            |v| close(v.close_retaining()),
        );
        let checked = root.identities().last().copied().map(id)
            == Some(self.receipt.original_worktree_identity.clone());
        let closed = root.finish();
        if !checked || !closed {
            return Err("completed relocation worktree identity or close differs".into());
        }
        Ok(())
    }
    pub fn finish(self) -> bool {
        let mut finished = true;
        for file in self.files {
            finished &= file.finish();
        }
        finished &= self.data.finish();
        finished &= self.directory.finish();
        finished
    }
}
