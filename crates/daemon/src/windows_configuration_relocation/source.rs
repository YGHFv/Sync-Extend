//! Actual stopped installation and explicitly public source input acquisition.
use super::*;
use serde_json::Value;
use std::{
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use sync_extend_core_model::{
    ContentId,
    deployment::{
        DeploymentConfig, DeploymentGatewayConfig, DeploymentRole, decode_deployment_document,
    },
    management::ManagementConfig,
};
use sync_extend_platform_fs::{
    FileKey, WindowsExistingDirectory, WindowsPrivateConfig, WindowsPrivateOperationLock,
    WindowsPrivateProgram, WindowsPublicConfigurationSource, current_process_user_sid,
    verify_windows_stopped_process,
};
use sync_extend_reconcile::WindowsStoppedSpace;

pub(super) struct Held<T> {
    value: Option<T>,
    close: fn(T) -> bool,
}
impl<T> Held<T> {
    pub fn new(value: T, close: fn(T) -> bool) -> Self {
        Self {
            value: Some(value),
            close,
        }
    }
    pub fn finish(mut self) -> bool {
        self.value.take().is_none_or(|v| (self.close)(v))
    }
}
impl<T> std::ops::Deref for Held<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.value.as_ref().expect("original resource held")
    }
}
impl<T> Drop for Held<T> {
    fn drop(&mut self) {
        if let Some(v) = self.value.take() {
            let _ = (self.close)(v);
        }
    }
}
pub(super) fn close(
    result: std::result::Result<
        sync_extend_platform_fs::ClosedWindowsOriginalResources,
        sync_extend_platform_fs::WindowsOriginalResourceCloseFailure,
    >,
) -> bool {
    match result {
        Ok(_) => true,
        Err(original) => {
            let _ = original.retain_and_report();
            false
        }
    }
}
fn private(path: &Path, root: Option<&Path>) -> Result<Held<WindowsPrivateConfig>> {
    Ok(Held::new(
        WindowsPrivateConfig::open_under(path, root)?,
        |v| close(v.close_retaining()),
    ))
}
fn public(root: &Path, path: &Path) -> Result<Held<WindowsPublicConfigurationSource>> {
    let name = component(root, path)?;
    Ok(Held::new(
        WindowsPublicConfigurationSource::open(root, &name)?,
        |v| close(v.close_retaining()),
    ))
}
fn id(key: FileKey) -> [String; 2] {
    [key.volume.to_string(), key.id.to_string()]
}
pub(super) fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name]
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= 32768)
        .ok_or("required managed binding field absent".into())
}
pub(super) fn same(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .trim_start_matches(r"\\?\")
        .eq_ignore_ascii_case(b.to_string_lossy().trim_start_matches(r"\\?\"))
}
fn nested(path: &Path, ancestor: &Path) -> bool {
    // A conservative lexical refusal complements, never replaces, the actual
    // retained NTFS ancestor identity exclusion (including short-name aliases).
    let normalize = |path: &Path| {
        path.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_uppercase()
    };
    let path = normalize(path);
    let ancestor = normalize(ancestor);
    path == ancestor || path.starts_with(&(ancestor + "\\"))
}
fn component(root: &Path, path: &Path) -> Result<String> {
    if !path.is_absolute() || path.parent().is_none_or(|p| !same(p, root)) {
        return Err("configuration source must be a direct original profile member".into());
    }
    Ok(path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("Unicode source filename required")?
        .into())
}
fn absent(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("required relocation absence not proven".into()),
    }
}
fn digest(bytes: &[u8], record: &Value, name: &str) -> Result<()> {
    if !sha256(bytes).eq_ignore_ascii_case(field(record, name)?) {
        return Err("managed configuration digest changed".into());
    }
    Ok(())
}
pub(super) fn program_hash(program: &WindowsPrivateProgram, selected: &Value) -> Result<()> {
    let length = selected["bytes"]
        .as_u64()
        .filter(|n| (1..=536870912).contains(n))
        .ok_or("bounded source-bound package image required")?;
    if program.reader().metadata()?.len() != length {
        return Err("installed image size differs".into());
    }
    let mut reader = program.reader();
    reader.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    let mut count = 0;
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        if count > length {
            return Err("installed image grew".into());
        }
        hash.update(&buffer[..n]);
    }
    let actual: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if count != length || !actual.eq_ignore_ascii_case(field(selected, "sha256")?) {
        return Err("installed image bytes differ".into());
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InputBinding {
    pub name: String,
    pub sha256: String,
    pub identity: [String; 2],
    pub parents: Vec<[String; 2]>,
    pub security_sha256: String,
    pub ancestor_security_sha256: Vec<String>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub owner_generation: String,
    pub private_inputs: Vec<(String, [String; 2], [String; 2])>,
    pub source_inputs: Vec<InputBinding>,
    pub program_identity: [String; 2],
    pub script_identity: [String; 2],
    pub data_identities: Vec<[String; 2]>,
    pub worktree_identities: Vec<[String; 2]>,
    pub destination_parent_identities: Vec<[String; 2]>,
    pub destination_parent_security_sha256: Vec<String>,
    pub upload_identities: Option<Vec<[String; 2]>>,
    pub source_directory_names: Vec<String>,
}

pub(super) struct Context {
    pub root: PathBuf,
    pub source: PathBuf,
    pub destination: PathBuf,
    pub generation: String,
    pub record: Value,
    pub lock: Held<WindowsPrivateOperationLock>,
    pub private: Vec<Held<WindowsPrivateConfig>>,
    pub inputs: Vec<Held<WindowsPublicConfigurationSource>>,
    pub image: Held<WindowsPrivateProgram>,
    pub script: Held<WindowsPrivateProgram>,
    pub space: Held<WindowsStoppedSpace>,
    pub worktree: Held<WindowsExistingDirectory>,
    pub destination_parent: Held<WindowsExistingDirectory>,
    pub upload_directory: Option<Held<WindowsExistingDirectory>>,
    pub deployment: DeploymentConfig,
    pub management: ManagementConfig,
    pub gateway: Option<DeploymentGatewayConfig>,
    pub data: PathBuf,
    pub destination_parent_security: Vec<Vec<u8>>,
    pub source_directory_names: Vec<String>,
}
impl Context {
    pub fn open(
        root: &Path,
        deployment_path: &Path,
        generation: &str,
        destination: &Path,
    ) -> Result<Self> {
        if !fixed_hex(generation, 32) {
            return Err("exact stopped owner generation required".into());
        }
        let lock = Held::new(WindowsPrivateOperationLock::acquire(root)?, |v| {
            close(v.close_retaining())
        });
        absent(&root.join("pending-restore.json"))?;
        absent(&root.join("pending-configuration-relocation.json"))?;
        let marker = private(&root.join("owner.json"), Some(root))?;
        let state = private(&root.join("state.json"), Some(root))?;
        let m: Value = decode_deployment_document(marker.bytes(), 4096)?;
        let record: Value = decode_deployment_document(state.bytes(), 65536)?;
        let sid = current_process_user_sid()?;
        if m.as_object().map(|o| o.len()) != Some(3)
            || m["format_version"] != 1
            || m["application"] != "SyncExtend"
            || m["owner_sid"] != sid
            || record["format_version"] != 1
            || record["owner_sid"] != sid
            || record["state"] != "stopped"
            || record["process_exit_verified"] != true
            || record["exit_code"] != 0
            || record["owner_generation"] != generation
            || record.get("configuration_relocation").is_some()
        {
            return Err(
                "unrelocated successfully stopped current-user installation required".into(),
            );
        }
        let process = &record["process"];
        let receipt = &record["exit_receipt"];
        if receipt["actual_wait"] != true
            || receipt["exit_code"] != 0
            || receipt["pid"] != process["pid"]
            || receipt["birth"] != process["birth"]
            || receipt["image"] != process["image"]
            || !same(Path::new(field(&record, "deployment")?), deployment_path)
        {
            return Err("exact original exit/deployment receipt required".into());
        }
        let selected = &record["selected"];
        let version = field(selected, "version_id")?;
        if version.len() > 64
            || version.starts_with('.')
            || version.ends_with('.')
            || !version
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        {
            return Err("source-bound installed package version required".into());
        }
        let version_root = root.join("versions").join(version);
        let package = private(&version_root.join("package.json"), Some(root))?;
        let actual: Value = decode_deployment_document(package.bytes(), 65536)?;
        if actual != *selected
            || selected["format_version"] != 2
            || selected["application"] != "SyncExtend"
            || selected["target"] != "x86_64-pc-windows-msvc"
            || selected["binary"] != "syncd.exe"
        {
            return Err("exact source-bound package required".into());
        }
        let image_path = version_root.join("syncd.exe");
        if !same(Path::new(field(process, "image")?), &image_path)
            || !same(&std::env::current_exe()?, &image_path)
        {
            return Err("run the exact selected installed relocation-aware image".into());
        }
        let image = Held::new(WindowsPrivateProgram::open(&image_path, root)?, |v| {
            close(v.close_retaining())
        });
        program_hash(&image, selected)?;
        let script = Held::new(supported_package(root, &version_root, selected)?, |v| {
            close(v.close_retaining())
        });
        let pid = process["pid"]
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .ok_or("recorded process identity required")?;
        let birth = field(process, "birth")?.parse::<u64>()?;
        let _ = verify_windows_stopped_process(pid, birth, &image_path, 0)?;
        let source = deployment_path
            .parent()
            .ok_or("original profile required")?
            .to_path_buf();
        if component(&source, deployment_path)? != "deployment.json" {
            return Err("ordinary configured deployment source required".into());
        }
        let deployed = public(&source, deployment_path)?;
        digest(deployed.bytes(), &record, "deployment_sha256")?;
        let deployment: DeploymentConfig = decode_deployment_document(deployed.bytes(), 65536)?;
        deployment.validate()?;
        if deployment.transport_attempt_policy.is_some()
            || deployment.transport_attempt_budget_dir.is_some()
        {
            return Err(
                "transport policy relocation is outside this configuration-only scope".into(),
            );
        }
        let management_path = deployment
            .management
            .as_ref()
            .ok_or("current-user management required")?;
        if !same(management_path, Path::new(field(&record, "management")?))
            || component(&source, management_path)? != "management.json"
        {
            return Err("original managed control binding differs".into());
        }
        let managed = public(&source, management_path)?;
        digest(managed.bytes(), &record, "management_sha256")?;
        let management: ManagementConfig = decode_deployment_document(managed.bytes(), 65536)?;
        management.validate()?;
        if component(&source, &management.token_file)? != "management.token" {
            return Err("ordinary management token location required".into());
        }
        let token = public(&source, &management.token_file)?;
        super::super::management_credentials::validate_current_user_original(
            &management,
            token.bytes(),
        )?;
        let mut inputs = vec![deployed, managed, token];
        let mut upload_directory = None;
        let (gateway, data) = match &deployment.role {
            DeploymentRole::LocalPolling { data_dir, .. } => (None, data_dir.clone()),
            DeploymentRole::WebdavClient {
                gateway_config,
                scan_interval_secs,
            } => {
                if !same(gateway_config, Path::new(field(&record, "gateway")?)) {
                    return Err("original managed gateway path differs".into());
                }
                let gateway = public(&source, gateway_config)?;
                let runtime = super::super::webdav::parse_original_bytes(gateway.bytes())?;
                runtime.validate_polling(*scan_interval_secs)?;
                let document = runtime.deployment_document()?;
                if document.spaces.len() != 1
                    || document.host_loopback_tls.is_some()
                    || document.listener_tls.is_some()
                {
                    return Err("one existing LocalSpace without TLS required for configuration-only relocation".into());
                }
                let data = document
                    .spaces
                    .values()
                    .next()
                    .ok_or("existing LocalSpace required")?
                    .clone();
                let credentials = public(&source, &document.credentials)?;
                super::super::webdav_credentials::Credentials::validate_original_bytes(
                    credentials.bytes(),
                    &document.listener,
                )?;
                component(&source, &document.uploads)?;
                match std::fs::symlink_metadata(&document.uploads) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Ok(_) => {
                        let held = Held::new(
                            WindowsExistingDirectory::open(&document.uploads, None)?,
                            |v| close(v.close_retaining()),
                        );
                        if std::fs::read_dir(&document.uploads)?.next().is_some() {
                            return Err(
                                "nonempty original uploads require explicit recovery".into()
                            );
                        }
                        held.verify()?;
                        upload_directory = Some(held)
                    }
                    Err(e) => return Err(e.into()),
                }
                inputs.push(gateway);
                inputs.push(credentials);
                (Some(document), data)
            }
            _ => return Err("ordinary configured polling/WebDAV client required".into()),
        };
        if !same(&data, &source.join("data")) {
            return Err("original profile-owned data location must remain unchanged".into());
        }
        let space = Held::new(WindowsStoppedSpace::open_existing(&data)?, |v| {
            v.close().is_ok()
        });
        if gateway
            .as_ref()
            .is_some_and(|g| !g.spaces.contains_key(&space.space_id))
        {
            return Err("actual stopped LocalSpace differs from gateway".into());
        }
        let worktree = Held::new(
            WindowsExistingDirectory::open(space.worktree_path(), None)?,
            |v| close(v.close_retaining()),
        );
        let parent = destination
            .parent()
            .ok_or("new private destination parent required")?;
        if !destination.is_absolute()
            || destination.to_string_lossy().len() > 4096
            || same(destination, &source)
            || nested(destination, &source)
            || nested(&source, destination)
            || nested(destination, space.worktree_path())
            || nested(space.worktree_path(), destination)
        {
            return Err(
                "distinct new private configuration destination outside source/worktree required"
                    .into(),
            );
        }
        let destination_parent = Held::new(WindowsExistingDirectory::open(parent, None)?, |v| {
            close(v.close_retaining())
        });
        let destination_ancestors = destination_parent.identities();
        for protected in [
            inputs[0].parent_identities(),
            space.metadata_identities(),
            worktree.identities(),
        ] {
            let original = protected.last().ok_or("held protected directory absent")?;
            if destination_ancestors.contains(original) {
                return Err(
                    "destination parent aliases the original source/data/worktree subtree".into(),
                );
            }
        }
        component(parent, destination)?;
        absent(destination)?;
        let destination_parent_security =
            destination_parent.configuration_source_security_descriptors()?;
        let source_directory_names = layout(&source, &inputs, gateway.as_ref())?;
        let result = Self {
            root: root.into(),
            source,
            destination: destination.into(),
            generation: generation.into(),
            record,
            lock,
            private: vec![marker, state, package],
            inputs,
            image,
            script,
            space,
            worktree,
            destination_parent,
            upload_directory,
            deployment,
            management,
            gateway,
            data,
            destination_parent_security,
            source_directory_names,
        };
        result.verify()?;
        Ok(result)
    }
    pub fn binding(&self) -> Result<Binding> {
        Ok(Binding {
            owner_generation: self.generation.clone(),
            private_inputs: self
                .private
                .iter()
                .map(|f| Ok((sha256(f.bytes()), id(f.key()), id(f.parent_key()?))))
                .collect::<Result<_>>()?,
            source_inputs: self
                .inputs
                .iter()
                .map(|f| {
                    Ok(InputBinding {
                        name: component(&self.source, f.path())?,
                        sha256: sha256(f.bytes()),
                        identity: id(f.key()),
                        parents: f.parent_identities().into_iter().map(id).collect(),
                        security_sha256: sha256(f.security_descriptor()),
                        ancestor_security_sha256: f
                            .parent_security_descriptors()
                            .iter()
                            .map(|b| sha256(b))
                            .collect(),
                    })
                })
                .collect::<Result<_>>()?,
            program_identity: id(self.image.key()),
            script_identity: id(self.script.key()),
            data_identities: self
                .space
                .metadata_identities()
                .into_iter()
                .map(id)
                .collect(),
            destination_parent_security_sha256: self
                .destination_parent_security
                .iter()
                .map(|bytes| sha256(bytes))
                .collect(),
            upload_identities: self
                .upload_directory
                .as_ref()
                .map(|directory| directory.identities().into_iter().map(id).collect()),
            source_directory_names: self.source_directory_names.clone(),
            worktree_identities: self.worktree.identities().into_iter().map(id).collect(),
            destination_parent_identities: self
                .destination_parent
                .identities()
                .into_iter()
                .map(id)
                .collect(),
        })
    }
    pub fn verify(&self) -> Result<()> {
        self.verify_originals(false)?;
        absent(&self.root.join("pending-configuration-relocation.json"))?;
        absent(&self.destination)?;
        Ok(())
    }
    /// Once this transaction owns its exclusion and CREATE-only destination,
    /// verify all originals without pretending those paths are still absent.
    /// After the state switch only its original old FD has lost the named slot;
    /// the publisher and exact next-state audit verify that replacement instead.
    pub fn verify_originals(&self, state_replaced: bool) -> Result<()> {
        self.lock.verify()?;
        self.image.verify()?;
        self.script.verify()?;
        self.space.verify()?;
        self.worktree.verify()?;
        self.destination_parent.verify()?;
        if self
            .destination_parent
            .configuration_source_security_descriptors()?
            != self.destination_parent_security
        {
            return Err("original destination parent security changed".into());
        }
        let destination_ancestors = self.destination_parent.identities();
        for protected in [
            self.inputs[0].parent_identities(),
            self.space.metadata_identities(),
            self.worktree.identities(),
        ] {
            if destination_ancestors
                .contains(protected.last().ok_or("held protected directory absent")?)
            {
                return Err("destination parent entered an original protected subtree".into());
            }
        }
        if let Some(directory) = &self.upload_directory {
            directory.verify()?;
            if let Some(gateway) = &self.gateway {
                if std::fs::read_dir(&gateway.uploads)?.next().is_some() {
                    return Err("original upload directory is no longer empty".into());
                }
            }
        } else if let Some(gateway) = &self.gateway {
            absent(&gateway.uploads)?;
        }
        for (index, file) in self.private.iter().enumerate() {
            if !(state_replaced && index == 1) {
                file.verify()?;
            }
        }
        for file in &self.inputs {
            file.verify()?
        }
        if layout(&self.source, &self.inputs, self.gateway.as_ref())? != self.source_directory_names
        {
            return Err("original source directory layout changed".into());
        }
        absent(&self.root.join("pending-restore.json"))?;
        Ok(())
    }
    pub fn finish(self) -> bool {
        let (lock, finished) = self.finish_except_lock();
        let lock_closed = lock.finish();
        finished && lock_closed
    }
    pub fn finish_except_lock(self) -> (Held<WindowsPrivateOperationLock>, bool) {
        let Self {
            lock,
            private,
            inputs,
            image,
            script,
            space,
            worktree,
            destination_parent,
            upload_directory,
            ..
        } = self;
        let mut finished = space.finish();
        if let Some(directory) = upload_directory {
            finished &= directory.finish();
        }
        finished &= worktree.finish();
        for f in inputs {
            finished &= f.finish()
        }
        for f in private {
            finished &= f.finish()
        }
        finished &= image.finish();
        finished &= script.finish();
        finished &= destination_parent.finish();
        (lock, finished)
    }
}

fn layout(
    root: &Path,
    inputs: &[Held<WindowsPublicConfigurationSource>],
    gateway: Option<&DeploymentGatewayConfig>,
) -> Result<Vec<String>> {
    let mut allowed = vec!["data".to_owned()];
    for input in inputs {
        allowed.push(component(root, input.path())?);
    }
    if let Some(gateway) = gateway {
        allowed.push(component(root, &gateway.uploads)?);
    }
    let mut actual = Vec::new();
    for entry in std::fs::read_dir(root)? {
        if actual.len() == 64 {
            return Err("bounded ordinary source profile layout required".into());
        }
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| "Unicode source layout required")?;
        if !allowed
            .iter()
            .any(|known| known.eq_ignore_ascii_case(&name))
        {
            return Err("unexpected source profile member requires explicit recovery".into());
        }
        actual.push(name);
    }
    actual.sort();
    Ok(actual)
}

/// Recovery never creates a new stopped receipt from PID absence alone. It
/// retains the selected actual image/script/package and persisted actual wait.
pub(super) struct RecoveryInstall {
    files: Vec<Held<WindowsPrivateConfig>>,
    programs: Vec<Held<WindowsPrivateProgram>>,
}
impl RecoveryInstall {
    pub fn open(root: &Path, record: &Value, binding: &Binding) -> Result<Self> {
        let sid = current_process_user_sid()?;
        let marker = private(&root.join("owner.json"), Some(root))?;
        let owner: Value = decode_deployment_document(marker.bytes(), 4096)?;
        if owner.as_object().map(|v| v.len()) != Some(3)
            || owner["format_version"] != 1
            || owner["application"] != "SyncExtend"
            || owner["owner_sid"] != sid
            || record["format_version"] != 1
            || record["owner_sid"] != sid
            || record["state"] != "stopped"
            || record["owner_generation"] != binding.owner_generation
            || record["process_exit_verified"] != true
            || record["exit_code"] != 0
        {
            return Err(
                "recovery requires the exact original successfully stopped installation".into(),
            );
        }
        let process = &record["process"];
        let receipt = &record["exit_receipt"];
        if receipt["actual_wait"] != true
            || receipt["exit_code"] != 0
            || receipt["pid"] != process["pid"]
            || receipt["birth"] != process["birth"]
            || receipt["image"] != process["image"]
        {
            return Err("recovery original actual exit receipt differs".into());
        }
        let selected = &record["selected"];
        let version = field(selected, "version_id")?;
        if version.len() > 64
            || version.starts_with('.')
            || version.ends_with('.')
            || !version
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        {
            return Err("recovery selected version invalid".into());
        }
        let version_root = root.join("versions").join(version);
        let package = private(&version_root.join("package.json"), Some(root))?;
        let actual: Value = decode_deployment_document(package.bytes(), 65536)?;
        if actual != *selected
            || selected["format_version"] != 2
            || selected["application"] != "SyncExtend"
            || selected["target"] != "x86_64-pc-windows-msvc"
            || selected["binary"] != "syncd.exe"
        {
            return Err("recovery package differs".into());
        }
        if binding.private_inputs.len() != 3
            || binding.private_inputs[0]
                != (
                    sha256(marker.bytes()),
                    id(marker.key()),
                    id(marker.parent_key()?),
                )
            || binding.private_inputs[2]
                != (
                    sha256(package.bytes()),
                    id(package.key()),
                    id(package.parent_key()?),
                )
        {
            return Err("recovery original install identities differ".into());
        }
        let image_path = version_root.join("syncd.exe");
        if !same(&std::env::current_exe()?, &image_path)
            || !same(Path::new(field(process, "image")?), &image_path)
        {
            return Err("recovery exact installed image required".into());
        }
        let image = Held::new(WindowsPrivateProgram::open(&image_path, root)?, |v| {
            close(v.close_retaining())
        });
        program_hash(&image, selected)?;
        let script = Held::new(supported_package(root, &version_root, selected)?, |v| {
            close(v.close_retaining())
        });
        if id(image.key()) != binding.program_identity
            || id(script.key()) != binding.script_identity
        {
            return Err("recovery actual installed program identity changed".into());
        }
        let pid = process["pid"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or("original PID absent")?;
        let birth = field(process, "birth")?.parse::<u64>()?;
        let _ = verify_windows_stopped_process(pid, birth, &image_path, 0)?;
        Ok(Self {
            files: vec![marker, package],
            programs: vec![image, script],
        })
    }
    pub fn verify(&self) -> Result<()> {
        for f in &self.files {
            f.verify()?;
        }
        for p in &self.programs {
            p.verify()?;
        }
        Ok(())
    }
    pub fn finish(self) -> bool {
        let mut ok = true;
        for f in self.files {
            ok &= f.finish();
        }
        for p in self.programs {
            ok &= p.finish();
        }
        ok
    }
}
pub(super) struct RecoverySources {
    profile: PathBuf,
    binding: Binding,
    files: Vec<Held<WindowsPublicConfigurationSource>>,
    gateway: Option<DeploymentGatewayConfig>,
    upload: Option<Held<WindowsExistingDirectory>>,
}
impl RecoverySources {
    pub fn verify(&self) -> Result<()> {
        for file in &self.files {
            file.verify()?;
        }
        if layout(&self.profile, &self.files, self.gateway.as_ref())?
            != self.binding.source_directory_names
        {
            return Err("recovery source layout changed".into());
        }
        if let Some(gateway) = &self.gateway {
            if let Some(upload) = &self.upload {
                upload.verify()?;
                if std::fs::read_dir(&gateway.uploads)?.next().is_some() {
                    return Err("recovery original upload no longer empty".into());
                }
            } else {
                absent(&gateway.uploads)?;
            }
        }
        Ok(())
    }
    pub fn finish(self) -> bool {
        let mut closed = true;
        for file in self.files {
            closed &= file.finish();
        }
        if let Some(upload) = self.upload {
            closed &= upload.finish();
        }
        closed
    }
}
pub(super) fn recovery_sources(profile: &Path, binding: &Binding) -> Result<RecoverySources> {
    let mut files = Vec::new();
    if binding.source_inputs.is_empty() || binding.source_inputs.len() > 5 {
        return Err("bounded original source binding required".into());
    }
    for expected in &binding.source_inputs {
        let file = public(profile, &profile.join(&expected.name))?;
        let actual = InputBinding {
            name: component(profile, file.path())?,
            sha256: sha256(file.bytes()),
            identity: id(file.key()),
            parents: file.parent_identities().into_iter().map(id).collect(),
            security_sha256: sha256(file.security_descriptor()),
            ancestor_security_sha256: file
                .parent_security_descriptors()
                .iter()
                .map(|s| sha256(s))
                .collect(),
        };
        if actual != *expected {
            return Err("recovery original public source identity/security/bytes differs".into());
        }
        files.push(file);
    }
    let deployed: DeploymentConfig = decode_deployment_document(files[0].bytes(), 65536)?;
    deployed.validate()?;
    let gateway = match &deployed.role {
        DeploymentRole::LocalPolling { .. } => None,
        DeploymentRole::WebdavClient {
            gateway_config,
            scan_interval_secs,
        } => {
            let original = files
                .iter()
                .find(|f| same(f.path(), gateway_config))
                .ok_or("original recovery gateway absent")?;
            let runtime = super::super::webdav::parse_original_bytes(original.bytes())?;
            runtime.validate_polling(*scan_interval_secs)?;
            Some(runtime.deployment_document()?)
        }
        _ => return Err("original recovery role differs".into()),
    };
    if layout(profile, &files, gateway.as_ref())? != binding.source_directory_names {
        return Err("recovery source directory layout differs".into());
    }
    let upload = if let Some(gateway) = &gateway {
        if let Some(expected) = &binding.upload_identities {
            let held = Held::new(
                WindowsExistingDirectory::open(&gateway.uploads, None)?,
                |v| close(v.close_retaining()),
            );
            if held.identities().into_iter().map(id).collect::<Vec<_>>() != *expected {
                return Err("recovery original upload identity differs".into());
            }
            Some(held)
        } else {
            absent(&gateway.uploads)?;
            None
        }
    } else {
        if binding.upload_identities.is_some() {
            return Err("unexpected recovery upload binding".into());
        }
        None
    };
    let result = RecoverySources {
        profile: profile.into(),
        binding: binding.clone(),
        files,
        gateway,
        upload,
    };
    result.verify()?;
    Ok(result)
}
