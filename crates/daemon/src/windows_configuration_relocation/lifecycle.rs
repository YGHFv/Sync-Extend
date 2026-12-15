//! Bounded descriptor guard for a management script retaining operation.lock.
//! It selects nothing, issues no stopped-owner authority, and never starts work.
use super::source::{Held, close};
use super::*;
use std::{
    io::{self, Read, Write},
    sync::mpsc,
    time::{Duration, Instant},
};
use sync_extend_core_model::deployment::decode_deployment_document;
use sync_extend_platform_fs::{WindowsPrivateConfig, WindowsPrivateProgram};
struct Guard {
    state: Held<WindowsPrivateConfig>,
    owner: Held<WindowsPrivateConfig>,
    package: Held<WindowsPrivateConfig>,
    program: Held<WindowsPrivateProgram>,
    script: Held<WindowsPrivateProgram>,
    relation: terminal::Validated,
    selection: Selection,
}
impl Guard {
    fn open(root: &Path, deployment: &Path) -> Result<Self> {
        let owner = Held::new(
            WindowsPrivateConfig::open_under(&root.join("owner.json"), Some(root))?,
            |v| close(v.close_retaining()),
        );
        let marker: Value = decode_deployment_document(owner.bytes(), 4096)?;
        let state = Held::new(
            WindowsPrivateConfig::open_under(&root.join("state.json"), Some(root))?,
            |v| close(v.close_retaining()),
        );
        let record: Value = decode_deployment_document(state.bytes(), 65536)?;
        let sid = sync_extend_platform_fs::current_process_user_sid()?;
        if marker.as_object().map(|m| m.len()) != Some(3)
            || marker["format_version"] != 1
            || marker["application"] != "SyncExtend"
            || marker["owner_sid"] != sid
            || record["format_version"] != 1
            || record["owner_sid"] != sid
        {
            return Err("exact private current-user installation required".into());
        }
        let selection =
            selection(&record, deployment)?.ok_or("relocated authoritative selection required")?;
        let version = source::field(&record["selected"], "version_id")?;
        if version.len() > 64
            || version.starts_with('.')
            || version.ends_with('.')
            || !version
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        {
            return Err("relocation-aware selected package required".into());
        }
        let version_root = root.join("versions").join(version);
        let package = Held::new(
            WindowsPrivateConfig::open_under(&version_root.join("package.json"), Some(root))?,
            |v| close(v.close_retaining()),
        );
        let actual: Value = decode_deployment_document(package.bytes(), 65536)?;
        if actual != record["selected"]
            || actual["format_version"] != 2
            || actual["application"] != "SyncExtend"
            || actual["target"] != "x86_64-pc-windows-msvc"
            || actual["binary"] != "syncd.exe"
        {
            return Err("selected actual relocation package differs".into());
        }
        let program = Held::new(
            WindowsPrivateProgram::open(&version_root.join("syncd.exe"), root)?,
            |v| close(v.close_retaining()),
        );
        source::program_hash(&program, &actual)?;
        let script = Held::new(supported_lifecycle_package(root, &version_root, &actual)?, |v| {
            close(v.close_retaining())
        });
        let relation = terminal::Validated::open(root, &record, deployment)?
            .ok_or("completed relocation relation required")?;
        relation.verify()?;
        owner.verify()?;
        state.verify()?;
        package.verify()?;
        program.verify()?;
        script.verify()?;
        Ok(Self {
            owner,
            state,
            package,
            program,
            script,
            relation,
            selection,
        })
    }
    fn finish(self) -> bool {
        let mut closed = self.relation.finish();
        closed &= self.state.finish();
        closed &= self.owner.finish();
        closed &= self.package.finish();
        closed &= self.program.finish();
        closed &= self.script.finish();
        closed
    }
}
fn line(value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > 8192 {
        return Err("bounded relocation guard reply exceeded".into());
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(&bytes)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}
pub(super) fn run(root: &Path, deployment: &Path) -> Result<()> {
    let started = Instant::now();
    let original = Guard::open(root, deployment)?;
    let stable = sha256(&serde_json::to_vec(&original.selection)?);
    line(
        &json!({"format_version":1,"state":"configuration_relocation_guard_ready","stable_selection_sha256":stable,
        "original_state_sha256":sha256(original.state.bytes()),
        "input_handles_retained":true,"owner_stopped":false,"finish_deadline_secs":300}),
    )?;
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut bytes = Vec::with_capacity(8);
        let valid =
            io::stdin().lock().take(8).read_to_end(&mut bytes).is_ok() && bytes == b"finish\n";
        let _ = send.send(valid);
    });
    let accepted = started
        .elapsed()
        .checked_sub(Duration::ZERO)
        .and_then(|elapsed| Duration::from_secs(300).checked_sub(elapsed))
        .is_some_and(|remaining| receive.recv_timeout(remaining) == Ok(true));
    // PID/state and gateway JSON may legitimately change under the caller's
    // lifecycle lock. Reacquire the current terminal relation and same stable
    // selection instead of permanently hashing mutable running state.
    let current = if accepted {
        Guard::open(root, deployment).ok()
    } else {
        None
    };
    let same = current.as_ref().is_some_and(|v| {
        serde_json::to_value(&v.selection).ok() == serde_json::to_value(&original.selection).ok()
    });
    let mut closed = original.finish();
    if let Some(current) = current {
        closed &= current.finish();
    }
    if !accepted || !same || !closed {
        return Err(
            "configuration relocation guard finish refused or original close uncertain".into(),
        );
    }
    line(
        &json!({"format_version":1,"state":"configuration_relocation_guard_complete","stable_selection_sha256":stable,
        "original_resources_closed":true,"selection_relation_verified":true,"owner_stopped":false,"service_started":false}),
    )
}

pub(super) fn stopped(root: &Path, deployment: &Path) -> Result<Value> {
    let guard = Guard::open(root, deployment)?;
    let record: Value = decode_deployment_document(guard.state.bytes(), 65536)?;
    let process = &record["process"];
    let exit = &record["exit_receipt"];
    if record["state"] != "stopped"
        || record["process_exit_verified"] != true
        || record["exit_code"] != 0
        || exit["actual_wait"] != true
        || exit["exit_code"] != 0
        || exit["pid"] != process["pid"]
        || exit["birth"] != process["birth"]
        || exit["image"] != process["image"]
    {
        return Err("actual successfully stopped lifecycle receipt required".into());
    }
    let expected_image = root
        .join("versions")
        .join(source::field(&record["selected"], "version_id")?)
        .join("syncd.exe");
    if !source::same(Path::new(source::field(process, "image")?), &expected_image) {
        return Err("stopped process image differs from selected installed package".into());
    }
    let pid = process["pid"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or("actual stopped PID required")?;
    let birth = source::field(process, "birth")?.parse::<u64>()?;
    let _ = sync_extend_platform_fs::verify_windows_stopped_process(
        pid,
        birth,
        Path::new(source::field(process, "image")?),
        0,
    )?;
    let space = Held::new(
        sync_extend_reconcile::WindowsStoppedSpace::open(
            Path::new(&guard.relation.receipt.original_data_directory),
            &guard.relation.receipt.original_space_id,
        )?,
        |v| v.close().is_ok(),
    );
    guard.relation.verify_stopped_space(&space)?;
    guard.state.verify()?;
    let mut closed = space.finish();
    closed &= guard.finish();
    if !closed {
        return Err("original stopped relocation lifecycle close uncertain".into());
    }
    Ok(
        json!({"format_version":1,"owner_stopped":true,"original_resources_closed":true,"service_started":false}),
    )
}
