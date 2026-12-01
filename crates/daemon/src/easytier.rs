//! Explicit bounded sidecar owner; no implicit network or version upgrades.
use std::{
    fs,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use sync_extend_core_model::{
    easytier::{compatible_version, peer_observations, EasyTierConfig},
    ContentId,
};
use sync_extend_platform_fs::{ManagedChild, ManagedRpcOwner, SidecarConfig};

mod budget;
mod observation;
#[cfg(windows)]
mod recovered;
mod terminal;
use budget::Budget;
pub(crate) use observation::{clear as clear_observations, latest as latest_observation};
#[cfg(windows)]
pub(crate) use recovered::{ActiveRecoveredEasyTier, RecoveredEasyTierFailure};
use terminal::Terminal;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn load(path: &Path) -> Result<EasyTierConfig> {
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > 65536 {
        return Err("EasyTier configuration limit".into());
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("EasyTier configuration limit".into());
    }
    let config: EasyTierConfig = serde_json::from_slice(&bytes)?;
    config.validate()?;
    Ok(config)
}

struct Binary {
    program: Option<sync_extend_platform_fs::PinnedProgram>,
    terminal: Terminal,
}

impl Drop for Binary {
    fn drop(&mut self) {
        if let Some(original) = self.program.take() {
            #[cfg(windows)]
            {
                let mut close = sync_extend_platform_fs::WindowsOriginalCloseAttempt::new();
                original.close_into_attempt(&mut close);
                self.terminal.handles(close);
            }
            #[cfg(not(windows))]
            drop(original);
        }
    }
}

struct ChildScope {
    original: Option<ManagedChild>,
    terminal: Terminal,
}
impl ChildScope {
    fn new(original: ManagedChild, terminal: Terminal) -> Self {
        Self {
            original: Some(original),
            terminal,
        }
    }
    fn child(&mut self) -> &mut std::process::Child {
        self.original.as_mut().expect("same managed child").child()
    }
}
impl Drop for ChildScope {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            self.terminal.child(original);
        }
    }
}

struct PipeScope {
    original: Option<std::process::ChildStdout>,
    terminal: Terminal,
}
impl Drop for PipeScope {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            #[cfg(windows)]
            self.terminal.pipe(original);
            #[cfg(not(windows))]
            drop(original);
        }
    }
}

struct RpcScope {
    original: Option<ManagedRpcOwner>,
    terminal: Terminal,
}
impl std::ops::Deref for RpcScope {
    type Target = ManagedRpcOwner;
    fn deref(&self) -> &Self::Target {
        self.original.as_ref().expect("same actual RPC owner")
    }
}
impl Drop for RpcScope {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            self.terminal.rpc(original);
        }
    }
}

struct PrivateConfig {
    original: Option<SidecarConfig>,
    terminal: Terminal,
}
impl std::ops::Deref for PrivateConfig {
    type Target = SidecarConfig;
    fn deref(&self) -> &Self::Target {
        self.original
            .as_ref()
            .expect("original private sidecar configuration")
    }
}
impl Drop for PrivateConfig {
    fn drop(&mut self) {
        if let Some(original) = self.original.take() {
            #[cfg(windows)]
            {
                let mut close = sync_extend_platform_fs::WindowsOriginalCloseAttempt::new();
                original.close_into_attempt(&mut close);
                self.terminal.handles(close);
            }
            #[cfg(not(windows))]
            drop(original);
        }
    }
}

impl Binary {
    fn open(
        path: &Path,
        expected: &ContentId,
        terminal: Terminal,
        budget: &Budget,
    ) -> Result<Self> {
        budget.check(None)?;
        let program = sync_extend_platform_fs::PinnedProgram::open(path, 256 * 1024 * 1024)?;
        Self::from_program(program, expected, terminal, budget)
    }

    fn from_program(
        program: sync_extend_platform_fs::PinnedProgram,
        expected: &ContentId,
        terminal: Terminal,
        budget: &Budget,
    ) -> Result<Self> {
        let binary = Self {
            program: Some(program),
            terminal,
        };
        let file = binary.program().reader();
        if !file.metadata()?.is_file() || file.metadata()?.len() > 256 * 1024 * 1024 {
            return Err("EasyTier binary file limit".into());
        }
        let mut hasher = blake3::Hasher::new();
        let mut buffer = [0; 65536];
        let mut offset = 0;
        loop {
            budget.check(None)?;
            #[cfg(windows)]
            let count = {
                use std::os::windows::fs::FileExt;
                file.seek_read(&mut buffer, offset)?
            };
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let count = {
                use std::os::unix::fs::FileExt;
                file.read_at(&mut buffer, offset)?
            };
            #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
            let count = return Err("pinned program reads unavailable on this platform".into());
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
            offset += count as u64;
        }
        if hasher.finalize().to_hex().as_str() != expected.as_str() {
            return Err("EasyTier pinned binary hash differs".into());
        }
        budget.check(None)?;
        Ok(binary)
    }

    fn program(&self) -> &sync_extend_platform_fs::PinnedProgram {
        self.program.as_ref().expect("retained original binary")
    }

    fn command(&self) -> Command {
        let mut command = self.program().command();
        // EasyTier CLI also consumes environment values independently of TOML parsing.
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("ET_") {
                command.env_remove(key);
            }
        }
        command
    }
}

fn command_exit_status(status: std::process::ExitStatus, terminal: &Terminal) -> Result<()> {
    if !status.success() {
        let reason = format!("EasyTier command failed: {status}");
        terminal.error(reason.clone());
        return Err(reason.into());
    }
    Ok(())
}

fn capture_cancel(
    command: &mut Command,
    budget: &Budget,
    earlier_deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
    terminal: &Terminal,
) -> Result<Vec<u8>> {
    let outcome = (|| -> Result<Vec<u8>> {
        // Reserve before spawn; a cancelled or exhausted invocation cannot start a child.
        let deadline = budget.begin_command(earlier_deadline, cancel)?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = ChildScope::new(terminal.spawn(command)?, terminal.clone());
        let mut stdout = PipeScope {
            original: child.child().stdout.take(),
            terminal: terminal.clone(),
        };
        if stdout.original.is_none() {
            return Err("managed stdout absent".into());
        }
        let mut bytes = Vec::new();
        let mut buffer = [0; 65536];
        let mut eof = false;
        let mut status = None;
        loop {
            budget.check_command(deadline, cancel)?;
            while !eof {
                budget.check_command(deadline, cancel)?;
                let Some(count) = sync_extend_platform_fs::read_available(
                    stdout.original.as_mut().expect("same stdout"),
                    &mut buffer,
                )?
                else {
                    break;
                };
                if count == 0 {
                    eof = true;
                    break;
                }
                budget.consume_output(count)?;
                if bytes.len().saturating_add(count) > 1024 * 1024 {
                    return Err("EasyTier command output limit".into());
                }
                bytes.extend_from_slice(&buffer[..count]);
            }
            if status.is_none() {
                status = child.child().try_wait()?;
                if let Some(observed) = status {
                    // Preserve an observed original failure before any later stop
                    // or deadline can replace it. Only success requires pipe EOF.
                    command_exit_status(observed, terminal)?;
                }
            }
            if let Some(status) = status.filter(|_| eof) {
                budget.check_command(deadline, cancel)?;
                debug_assert!(status.success());
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        // The original process wait and pipe custody still use the existing terminal.
        drop(stdout);
        drop(child);
        budget.check_command(deadline, cancel)?;
        Ok(bytes)
    })();
    if let Err(error) = &outcome {
        if !error
            .downcast_ref::<budget::Exhausted>()
            .is_some_and(|error| error.stopping())
        {
            terminal.error(error.to_string());
        }
    }
    // Keep the primary operation error; closing errors remain retained alongside it.
    match outcome {
        Ok(_) if !terminal.succeeded() => Err("original EasyTier command terminal failed".into()),
        outcome => outcome,
    }
}

fn check_version_cancel(
    binary: &Binary,
    program: &str,
    budget: &Budget,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let output = capture_cancel(
        binary.command().arg("--version"),
        budget,
        None,
        cancel,
        &binary.terminal,
    )?;
    if !compatible_version(std::str::from_utf8(&output)?, program) {
        return Err("EasyTier pinned version differs or has dirty build suffix".into());
    }
    Ok(())
}

pub fn check(config: &EasyTierConfig) -> Result<()> {
    let started = Instant::now();
    config.validate()?;
    let terminal = Terminal::default();
    let budget = Budget::new(
        config,
        started,
        Duration::from_secs(config.command_timeout_secs),
        Arc::new(AtomicBool::new(false)),
        terminal.clone(),
    );
    let core = Binary::open(
        &config.core_binary,
        &config.core_blake3,
        terminal.clone(),
        &budget,
    )?;
    let cli = Binary::open(
        &config.cli_binary,
        &config.cli_blake3,
        terminal.clone(),
        &budget,
    )?;
    check_version_cancel(&core, "easytier-core", &budget, None)?;
    check_version_cancel(&cli, "easytier-cli", &budget, None)?;
    drop(cli);
    drop(core);
    budget.check(None)?;
    println!(
        "{}",
        serde_json::json!({
            "pinned_version":"2.6.4","binary_hashes_verified":true,
            "network_started":false,"runtime_compatibility_verified":false,
        })
    );
    Ok(())
}

pub fn observe(config: &EasyTierConfig) -> Result<()> {
    let started = Instant::now();
    config.validate()?;
    let terminal = Terminal::default();
    let budget = Budget::new(
        config,
        started,
        Duration::from_secs(config.command_timeout_secs),
        Arc::new(AtomicBool::new(false)),
        terminal.clone(),
    );
    let cli = Binary::open(
        &config.cli_binary,
        &config.cli_blake3,
        terminal.clone(),
        &budget,
    )?;
    check_version_cancel(&cli, "easytier-cli", &budget, None)?;
    let output = capture_cancel(
        cli.command()
            .arg("--rpc-portal")
            .arg(config.rpc_portal.to_string())
            .arg("--instance-name")
            .arg(format!("SyncExtend-{}", config.instance_id))
            .args(["--output", "json", "peer", "list"]),
        &budget,
        None,
        None,
        &terminal,
    )?;
    let time = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    let peers = peer_observations(&output, time)?;
    drop(cli);
    budget.check(None)?;
    println!("{}", serde_json::to_string(&peers)?);
    Ok(())
}

struct Sampler {
    cancel: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
    watcher: Option<thread::JoinHandle<()>>,
    terminal: Terminal,
}

enum SampleError {
    Stopping,
    Failed(&'static str),
}

fn finish_sample(
    terminal: &Terminal,
    budget: &Budget,
    stopping: &AtomicBool,
    producer: &observation::Producer,
    result: std::result::Result<
        Vec<sync_extend_core_model::easytier::EasyTierPeerObservation>,
        SampleError,
    >,
) -> bool {
    let result = match result {
        Ok(peers) => Ok(peers),
        Err(SampleError::Stopping) => return false,
        Err(SampleError::Failed(reason)) => {
            terminal.error(reason);
            Err(reason)
        }
    };
    if !budget.stopping(Some(stopping)) {
        producer.record(result);
    }
    terminal.succeeded() && budget.check(Some(stopping)).is_ok()
}

fn sample_error(
    terminal: &Terminal,
    reason: &'static str,
    error: impl std::fmt::Display,
) -> SampleError {
    terminal.error(format!("{reason}: {error}"));
    SampleError::Failed(reason)
}

fn sample_budget_error(
    terminal: &Terminal,
    reason: &'static str,
    error: budget::Exhausted,
) -> SampleError {
    if error.stopping() {
        SampleError::Stopping
    } else {
        sample_error(terminal, reason, error)
    }
}

fn listener_before_query(
    owner: &ManagedRpcOwner,
    endpoint: std::net::SocketAddr,
    first_query: bool,
    budget: &Budget,
    deadline: Instant,
    stopping: &AtomicBool,
) -> Result<sync_extend_platform_fs::ManagedRpcBinding> {
    loop {
        budget.check_command(deadline, Some(stopping))?;
        match owner.verify_listener(endpoint) {
            Ok(binding) => {
                budget.check_command(deadline, Some(stopping))?;
                return Ok(binding);
            }
            Err(error) if first_query && error.kind() == std::io::ErrorKind::WouldBlock => {
                budget.check_command(deadline, Some(stopping))?;
                thread::sleep(
                    Duration::from_millis(20)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            Err(error) => return Err(error.into()),
        }
    }
}

impl Sampler {
    fn start(
        config: EasyTierConfig,
        cli: Arc<Binary>,
        owner: RpcScope,
        private: Arc<PrivateConfig>,
        config_bytes: Arc<Vec<u8>>,
        producer: observation::Producer,
        budget: Budget,
    ) -> std::io::Result<Self> {
        let cancel = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&cancel);
        let mut sampler = Self {
            cancel,
            thread: None,
            watcher: None,
            terminal: cli.terminal.clone(),
        };
        let owner = Arc::new(owner);
        let watching = Arc::clone(&sampler.cancel);
        let process = Arc::clone(&owner);
        let observed = producer.clone();
        let watched_terminal = cli.terminal.clone();
        sampler.watcher = Some(
            thread::Builder::new()
                .name("syncd-easytier-owner".to_owned())
                .spawn(move || {
                    while !watching.load(Ordering::Acquire) {
                        let ended = process.wait_ended(Duration::from_millis(50));
                        if !matches!(ended, Ok(false)) {
                            if let Err(error) = ended {
                                watched_terminal.error(format!(
                                    "EasyTier original RPC owner wait failed: {error}"
                                ));
                            }
                            observed.invalidate();
                            super::shutdown::set_resources_ready(false);
                            watching.store(true, Ordering::Release);
                            break;
                        }
                    }
                })?,
        );
        sampler.thread = Some(
            thread::Builder::new()
                .name("syncd-easytier-observe".to_owned())
                .spawn(move || {
                    let mut first_query = true;
                    while !stopping.load(Ordering::Acquire) {
                        let result = (|| {
                            let deadline = budget.command_deadline();
                            let within_query = || {
                                budget
                                    .check_command(deadline, Some(&stopping))
                                    .map_err(|error| {
                                        sample_budget_error(
                                            &cli.terminal,
                                            "rpc_window_expired",
                                            error,
                                        )
                                    })
                            };
                            within_query()?;
                            private.verify_content(&config_bytes).map_err(|error| {
                                sample_error(&cli.terminal, "configuration_pin_unavailable", error)
                            })?;
                            let before = listener_before_query(
                                &owner,
                                config.rpc_portal,
                                first_query,
                                &budget,
                                deadline,
                                &stopping,
                            )
                            .map_err(|error| {
                                if error
                                    .downcast_ref::<budget::Exhausted>()
                                    .is_some_and(|error| error.stopping())
                                {
                                    SampleError::Stopping
                                } else {
                                    sample_error(&cli.terminal, "rpc_ownership_unavailable", error)
                                }
                            })?;
                            first_query = false;
                            private.verify_content(&config_bytes).map_err(|error| {
                                sample_error(&cli.terminal, "configuration_pin_unavailable", error)
                            })?;
                            within_query()?;
                            let output = capture_cancel(
                                cli.command()
                                    .arg("--rpc-portal")
                                    .arg(config.rpc_portal.to_string())
                                    .arg("--instance-name")
                                    .arg(format!("SyncExtend-{}", config.instance_id))
                                    .args(["--output", "json", "peer", "list"]),
                                &budget,
                                Some(deadline),
                                Some(&stopping),
                                &cli.terminal,
                            )
                            .map_err(|error| {
                                if error
                                    .downcast_ref::<budget::Exhausted>()
                                    .is_some_and(|error| error.stopping())
                                {
                                    SampleError::Stopping
                                } else {
                                    sample_error(&cli.terminal, "rpc_query_unavailable", error)
                                }
                            })?;
                            let after =
                                owner.verify_listener(config.rpc_portal).map_err(|error| {
                                    sample_error(&cli.terminal, "rpc_ownership_changed", error)
                                })?;
                            if before != after {
                                return Err(sample_error(
                                    &cli.terminal,
                                    "rpc_listener_changed",
                                    "original binding changed during query",
                                ));
                            }
                            private.verify_content(&config_bytes).map_err(|error| {
                                sample_error(&cli.terminal, "configuration_pin_changed", error)
                            })?;
                            within_query()?;
                            let time =
                                SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map_err(|error| {
                                        sample_error(
                                            &cli.terminal,
                                            "observation_clock_unavailable",
                                            error,
                                        )
                                    })?;
                            let time = u64::try_from(time.as_millis()).map_err(|error| {
                                sample_error(&cli.terminal, "observation_clock_unavailable", error)
                            })?;
                            let peers = peer_observations(&output, time).map_err(|error| {
                                sample_error(&cli.terminal, "invalid_peer_output", error)
                            })?;
                            within_query()?;
                            Ok(peers)
                        })();
                        if !finish_sample(&cli.terminal, &budget, &stopping, &producer, result) {
                            super::shutdown::set_resources_ready(false);
                            break;
                        }
                        let next = Instant::now() + Duration::from_secs(2);
                        while !stopping.load(Ordering::Acquire) && Instant::now() < next {
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                })?,
        );
        Ok(sampler)
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(worker) = self.thread.take() {
            if worker.join().is_err() {
                self.terminal.error("original sampler thread failed");
            }
        }
        if let Some(watcher) = self.watcher.take() {
            if watcher.join().is_err() {
                self.terminal.error("original watcher thread failed");
            }
        }
    }
}

/// Configuration lifetime is bound to its original CREATE handle, including owner kill.
pub fn run(config: EasyTierConfig, seconds: u64, shutdown: Arc<AtomicBool>) -> Result<()> {
    let started = Instant::now();
    config.validate()?;
    if !config.enabled || seconds == 0 || seconds > 86400 {
        return Err("EasyTier requires explicit enable and bounded runtime".into());
    }
    let terminal = Terminal::default();
    let budget = Budget::new(
        &config,
        started,
        Duration::from_secs(seconds),
        Arc::clone(&shutdown),
        terminal.clone(),
    );
    budget.check(None)?;
    let config_bytes = Arc::new(config.native_config()?.into_bytes());
    let private = Arc::new(PrivateConfig {
        original: Some(SidecarConfig::create(
            &config.state_dir,
            config.instance_id.as_str(),
            &config_bytes,
        )?),
        terminal: terminal.clone(),
    });
    let core = Binary::from_program(
        sync_extend_platform_fs::PinnedProgram::open(&config.core_binary, 256 * 1024 * 1024)?,
        &config.core_blake3,
        terminal.clone(),
        &budget,
    )?;
    let cli = Arc::new(Binary::from_program(
        sync_extend_platform_fs::PinnedProgram::open(&config.cli_binary, 256 * 1024 * 1024)?,
        &config.cli_blake3,
        terminal.clone(),
        &budget,
    )?);
    let result = run_resources(
        config,
        shutdown,
        config_bytes,
        private,
        core,
        cli,
        None,
        budget,
    );
    if !terminal.succeeded() {
        let errors = terminal.failure_summary();
        terminal.retain_until_process_exit();
        return Err(errors.into());
    }
    result
}

fn run_resources(
    config: EasyTierConfig,
    shutdown: Arc<AtomicBool>,
    config_bytes: Arc<Vec<u8>>,
    private: Arc<PrivateConfig>,
    core: Binary,
    cli: Arc<Binary>,
    recovered_ready: Option<Arc<AtomicBool>>,
    budget: Budget,
) -> Result<()> {
    let config_pin = blake3::hash(&config_bytes)
        .to_hex()
        .as_str()
        .parse::<ContentId>()?;
    {
        for (binary, program) in [(&core, "easytier-core"), (&*cli, "easytier-cli")] {
            let checked = check_version_cancel(binary, program, &budget, Some(&shutdown));
            if checked.as_ref().err().is_some_and(|error| {
                error
                    .downcast_ref::<budget::Exhausted>()
                    .is_some_and(|error| error.stopping())
            }) && shutdown.load(Ordering::Acquire)
                && core.terminal.succeeded()
            {
                return Ok(());
            }
            checked?;
        }
        let arguments = [
            "--disable-env-parsing".to_owned(),
            "--config-file".to_owned(),
            private.path()?.to_string_lossy().into_owned(),
            "--rpc-portal".to_owned(),
            config.rpc_portal.to_string(),
            "--rpc-portal-whitelist".to_owned(),
            if config.rpc_portal.is_ipv4() {
                "127.0.0.1/32"
            } else {
                "::1/128"
            }
            .to_owned(),
        ];
        let checked = capture_cancel(
            core.command().args(&arguments).arg("--check-config"),
            &budget,
            None,
            Some(&shutdown),
            &core.terminal,
        );
        if checked.as_ref().err().is_some_and(|error| {
            error
                .downcast_ref::<budget::Exhausted>()
                .is_some_and(|error| error.stopping())
        }) && shutdown.load(Ordering::Acquire)
            && core.terminal.succeeded()
        {
            return Ok(());
        }
        checked?;
        let mut restart = 0;
        loop {
            if !core.terminal.succeeded() {
                return Err("original EasyTier runtime terminal failed".into());
            }
            if shutdown.load(Ordering::Acquire) || budget.expired() {
                return Ok(());
            }
            private.verify_content(&config_bytes)?;
            budget.begin_process(None)?;
            let mut command = core.command();
            command
                .args(&arguments)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let mut child =
                ChildScope::new(core.terminal.spawn(&mut command)?, core.terminal.clone());
            budget.check(None)?;
            let generation = sync_extend_core_model::EntryId::random()?;
            let rpc_owner = core
                .terminal
                .rpc_owner(child.original.as_ref().expect("same child"), core.program())
                .map(|original| RpcScope {
                    original: Some(original),
                    terminal: core.terminal.clone(),
                });
            if let Err(error) = &rpc_owner {
                core.terminal
                    .error(format!("EasyTier original RPC owner unavailable: {error}"));
                return Err("EasyTier original RPC owner unavailable".into());
            }
            let process_start = rpc_owner
                .as_ref()
                .map(|owner| owner.process_start())
                .unwrap_or_else(|_| "0000000000000000".to_owned());
            let observation = observation::Owner::new(
                &config,
                generation.clone(),
                child.child().id(),
                process_start,
                config_pin.clone(),
            );
            let sampler = match (rpc_owner, observation.as_ref()) {
                (Ok(owner), Some(observation)) => {
                    // Readiness describes retained process resources. A route
                    // or peer is available only after the separately bound RPC query.
                    super::shutdown::started(true)?;
                    match Sampler::start(
                        config.clone(),
                        Arc::clone(&cli),
                        owner,
                        Arc::clone(&private),
                        Arc::clone(&config_bytes),
                        observation.producer(),
                        budget.clone(),
                    ) {
                        Ok(sampler) => Some(sampler),
                        Err(_) => {
                            core.terminal.error("EasyTier sampler startup failed");
                            observation.producer().record(Err("sampler_unavailable"));
                            None
                        }
                    }
                }
                (_, Some(observation)) => {
                    observation
                        .producer()
                        .record(Err("process_owner_unavailable"));
                    super::shutdown::started(false)?;
                    None
                }
                _ => {
                    super::shutdown::started(false)?;
                    None
                }
            };
            if let Some(ready) = &recovered_ready {
                if sampler.is_none() || !core.terminal.succeeded() {
                    return Err("original recovered EasyTier child ownership unavailable".into());
                }
                ready.store(true, Ordering::Release);
            } else {
                println!(
                    "{}",
                    serde_json::json!({
                        "sidecar_pid":child.child().id(),"instance_id":config.instance_id,
                        "state":"started","restart":restart,"child_generation":generation,
                        "path_observed":false,
                        "sync_device_authenticated":false,
                    })
                );
            }
            let exit = loop {
                if !core.terminal.succeeded() {
                    super::shutdown::set_resources_ready(false);
                    drop(observation);
                    drop(sampler);
                    return Err("original EasyTier command or terminal failed".into());
                }
                if shutdown.load(Ordering::Acquire) || budget.expired() {
                    super::shutdown::set_resources_ready(false);
                    drop(observation);
                    drop(sampler);
                    return Ok(());
                }
                if let Some(status) = child.child().try_wait()? {
                    super::shutdown::set_resources_ready(false);
                    drop(observation);
                    drop(sampler);
                    break status;
                }
                thread::sleep(Duration::from_millis(50));
            };
            drop(child);
            if !core.terminal.succeeded() {
                return Err("original EasyTier child terminal failed before restart".into());
            }
            if exit.success() || restart >= config.max_restarts {
                return Err("EasyTier sidecar stopped before requested runtime".into());
            }
            restart += 1;
            let delay = Duration::from_secs(
                config
                    .restart_delay_secs
                    .saturating_mul(1u64 << restart.min(8)),
            );
            let retry_at = Instant::now() + delay.min(Duration::from_secs(3600));
            while Instant::now() < retry_at {
                if !core.terminal.succeeded() {
                    return Err(
                        "original EasyTier child terminal failed during restart delay".into(),
                    );
                }
                if shutdown.load(Ordering::Acquire) || budget.expired() {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}
