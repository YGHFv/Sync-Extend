//! Explicit operator-selected storage retirement actions.
use clap::Subcommand;
use std::path::Path;
use sync_extend_reconcile::StorageNode;

#[cfg(target_os = "linux")]
#[derive(Subcommand)]
pub enum LinuxOwnerAction {
    /// Receive one signed page containing no content, then close that same graph.
    /// This does not create a listener or run a general Storage service.
    ContentFreeReceive {
        #[arg(long)]
        page: std::path::PathBuf,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1048576))]
        max_output_bytes: u32,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1048575))]
        terminal_output_reserve_bytes: u32,
    },
    /// Receive one finite plan on the same registered node, then close once.
    /// No socket/listener, async session or content-bearing CAS is selected.
    ContentFreeReceivePlan {
        #[arg(long)]
        plan: std::path::PathBuf,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1048576))]
        max_output_bytes: u32,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1048575))]
        terminal_output_reserve_bytes: u32,
    },
    /// Run the actual acquired ordinary owner on its acquiring thread. This does
    /// not import a sealed installation or enable recovered Storage admission.
    Run {
        #[arg(long)]
        forwarder: std::path::PathBuf,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1000000))]
        max_sessions: u32,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86400))]
        session_timeout_secs: u64,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86400))]
        max_lifetime_secs: u64,
        /// Cumulative bytes across actual stdout and stderr pipes.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1048576))]
        max_output_bytes: u32,
        /// Part of max-output-bytes reserved for actual terminal diagnostics.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1048575))]
        terminal_output_reserve_bytes: u32,
    },
    /// Stop the actual listener, export its retained Storage graph to a fresh private archive, then close it.
    Capture {
        #[arg(long)]
        forwarder: std::path::PathBuf,
        #[arg(long)]
        output: std::path::PathBuf,
        #[arg(long = "migration-limits", id = "migration_limits")]
        limits: std::path::PathBuf,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86400))]
        max_lifetime_secs: u64,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1048576))]
        max_output_bytes: u32,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1048575))]
        terminal_output_reserve_bytes: u32,
    },
    /// Observe exact production bootstrap minima without opening a native owner.
    BootstrapBudget,
    /// Initialize a fresh empty metadata root with exactly three storage identity rows.
    Init,
    /// Read storage status through its reacquired original full-FD Journal.
    Status,
    /// Audit original metadata and retained storage history without native actions.
    Audit,
    /// Inspect one retired original and report its complete stable expectations.
    Inspect {
        #[arg(long)]
        storage_id: String,
        #[arg(long)]
        content_id: String,
    },
    /// Admit a versioned fresh intent after actual exclusive original inspection.
    Admit {
        #[arg(long)]
        intent: std::path::PathBuf,
    },
    /// Replay an already stored complete request using only verified metadata.
    Replay {
        #[arg(long)]
        request: std::path::PathBuf,
    },
    /// Read immutable Unix retirement requests and cancellation history.
    History,
    /// Read immutable original native activations, event prefixes and releases.
    NativeHistory,
    /// Execute a fresh intent through this process's original creator.
    Execute {
        #[arg(long)]
        intent: std::path::PathBuf,
        #[arg(long, value_enum)]
        disposition: LinuxRetirementDisposition,
        /// Independently release the terminal using its still-live original witnesses.
        #[arg(long)]
        release: bool,
    },
    /// Cancel a Unix fence before native activation.
    Cancel {
        #[arg(long)]
        request_id: String,
    },
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum LinuxRetirementDisposition {
    Delete,
    Restore,
}

#[cfg(target_os = "linux")]
enum ParsedLinuxOwnerAction {
    BootstrapBudget,
    Init,
    Status,
    Audit,
    Inspect(
        sync_extend_core_model::ContentId,
        sync_extend_core_model::ContentId,
    ),
    Admit(Box<sync_extend_core_model::storage_retirement_unix::UnixStorageRetirementIntent>),
    Replay(Box<sync_extend_core_model::storage_retirement_unix::UnixStorageRetirementRequest>),
    History,
    NativeHistory,
    Execute(
        Box<sync_extend_core_model::storage_retirement_unix::UnixStorageRetirementIntent>,
        sync_extend_journal::UnixStorageRetirementNativeDisposition,
        bool,
    ),
    Cancel(sync_extend_core_model::EntryId),
}

#[cfg(target_os = "linux")]
fn bounded_unix_input<T: serde::de::DeserializeOwned>(
    path: &Path,
    parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
) -> Result<T, Box<dyn std::error::Error>> {
    use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt};
    let limit =
        sync_extend_core_model::storage_retirement_unix::UNIX_STORAGE_RETIREMENT_REQUEST_BYTES;
    let mut bytes = Vec::new();
    check_owner_invocation(parent)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() > limit as u64 {
        return Err("bounded regular Unix retirement input required".into());
    }
    let mut reader = file.take(limit as u64 + 1);
    let mut chunk = [0u8; 8192];
    loop {
        check_owner_invocation(parent)?;
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    check_owner_invocation(parent)?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err("bounded nonempty Unix retirement input required".into());
    }
    let input = serde_json::from_slice(&bytes)?;
    check_owner_invocation(parent)?;
    Ok(input)
}

/// Dedicated before-threads storage routing. A fresh intent is materialized
/// inside this one live owner; complete requests have a separate replay mode.
#[cfg(target_os = "linux")]
pub fn run_linux_owner_before_threads(
    config_path: &Path,
    action: &LinuxOwnerAction,
    owner_timeout_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let entered = std::time::Instant::now();
    if !(1..=60_000).contains(&owner_timeout_ms) { return Err("owner-timeout-ms must be in 1..=60000".into()); }
    use std::sync::Arc;
    use sync_extend_reconcile::{read_linux_storage_owner_config_until, LinuxStorageOwner};
    use super::storage::owner_acquire::RetainedPreServiceStorage;
    if let LinuxOwnerAction::Run { forwarder, max_sessions, session_timeout_secs,
        max_lifetime_secs, max_output_bytes, terminal_output_reserve_bytes } = action {
        return run_acquired_linux_service(config_path, forwarder, *max_sessions,
            *session_timeout_secs, *max_lifetime_secs, *max_output_bytes, *terminal_output_reserve_bytes, None);
    }
    if let LinuxOwnerAction::Capture { forwarder, output, limits, max_lifetime_secs, max_output_bytes, terminal_output_reserve_bytes } = action {
        return run_acquired_linux_service(config_path, forwarder, 0, 1, *max_lifetime_secs,
            *max_output_bytes, *terminal_output_reserve_bytes, Some((output.as_path(), limits.as_path())));
    }
    if let LinuxOwnerAction::ContentFreeReceive { page, max_output_bytes, terminal_output_reserve_bytes } = action {
        return super::storage_content_free_owner::run(config_path, page, entered, owner_timeout_ms,
            *max_output_bytes, *terminal_output_reserve_bytes);
    }
    if let LinuxOwnerAction::ContentFreeReceivePlan { plan, max_output_bytes, terminal_output_reserve_bytes } = action {
        return super::storage_content_free_owner::run_plan(config_path, plan, entered, owner_timeout_ms,
            *max_output_bytes, *terminal_output_reserve_bytes);
    }
    // The ordinary operator branch has one absolute command budget. Bootstrap,
    // initialization, node loans and owner release never restart that clock.
    let budget=sync_extend_platform_fs::LinuxStorageCloseBudget::from_deadline(
        entered+std::time::Duration::from_millis(owner_timeout_ms),std::time::Duration::from_millis(40));
    check_owner_invocation(budget)?;
    // Parse both complete typed inputs and IDs before owner/native acquisition.
    let parsed = match action {
        LinuxOwnerAction::Run { .. } | LinuxOwnerAction::Capture { .. } | LinuxOwnerAction::ContentFreeReceive { .. } | LinuxOwnerAction::ContentFreeReceivePlan { .. } => unreachable!("handled before ordinary owner inspection"),
        LinuxOwnerAction::BootstrapBudget => ParsedLinuxOwnerAction::BootstrapBudget,
        LinuxOwnerAction::Init => ParsedLinuxOwnerAction::Init,
        LinuxOwnerAction::Status => ParsedLinuxOwnerAction::Status,
        LinuxOwnerAction::Audit => ParsedLinuxOwnerAction::Audit,
        LinuxOwnerAction::Inspect {
            storage_id,
            content_id,
        } => ParsedLinuxOwnerAction::Inspect(storage_id.parse()?, content_id.parse()?),
        LinuxOwnerAction::Admit { intent } => {
            ParsedLinuxOwnerAction::Admit(Box::new(bounded_unix_input(intent,budget)?))
        }
        LinuxOwnerAction::Replay { request } => {
            ParsedLinuxOwnerAction::Replay(Box::new(bounded_unix_input(request,budget)?))
        }
        LinuxOwnerAction::History => ParsedLinuxOwnerAction::History,
        LinuxOwnerAction::NativeHistory => ParsedLinuxOwnerAction::NativeHistory,
        LinuxOwnerAction::Execute {
            intent,
            disposition,
            release,
        } => ParsedLinuxOwnerAction::Execute(
            Box::new(bounded_unix_input(intent,budget)?),
            match disposition {
                LinuxRetirementDisposition::Delete => {
                    sync_extend_journal::UnixStorageRetirementNativeDisposition::Delete
                }
                LinuxRetirementDisposition::Restore => {
                    sync_extend_journal::UnixStorageRetirementNativeDisposition::Restore
                }
            },
            *release,
        ),
        LinuxOwnerAction::Cancel { request_id } => {
            ParsedLinuxOwnerAction::Cancel(request_id.parse()?)
        }
    };
    let initialize = matches!(&parsed, ParsedLinuxOwnerAction::Init);
    let config = read_linux_storage_owner_config_until(config_path,budget)?;
    if matches!(&parsed, ParsedLinuxOwnerAction::BootstrapBudget) {
        config.storage.validate()?;
        let bootstrap = sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(budget.deadline(),||sync_extend_journal::Journal::storage_bootstrap_physical_budget(
            &config.storage.space_id,
            config.storage.max_metadata_entries,
        ))?;
        let configured: sync_extend_platform_fs::LinuxMetadataLimits =
            config.metadata_limits.into();
        let liabilities = sync_extend_platform_fs::LinuxMetadataLimits {
            total_physical: u64::MAX,
            ..configured
        }
        .storage_only_physical_liabilities()?;
        let configured_total = liabilities.into_iter().try_fold(0u64, |sum, value| {
            sum.checked_add(value)
                .ok_or("configured physical liability overflow")
        })?;
        let within = configured.main >= bootstrap.main_bytes_minimum
            && configured.wal >= bootstrap.wal_bytes_minimum
            && configured.shm >= bootstrap.shm_bytes_minimum
            && configured.rollback_journal >= bootstrap.rollback_journal_bytes_minimum
            && configured.owner_record >= bootstrap.owner_record_bytes_minimum
            && configured.total_physical >= bootstrap.total_physical_bytes_minimum
            && configured.total_physical >= configured_total;
        check_owner_invocation(budget)?;
        super::print(&serde_json::json!({
            "exact_production_bootstrap_minima":bootstrap,
            "explicit_configured_limits":config.metadata_limits,
            "configured_class_physical_liabilities":liabilities,
            "configured_total_physical_liability":configured_total,
            "configured_bootstrap_budget_sufficient":within,
            "user_explicit_caps_changed":false,
            "native_owner_acquired":false,
        }))?;
        return Ok(());
    }
    config.validate(initialize)?;
    let storage_config = config.storage.clone();
    if matches!(
        &parsed,
        ParsedLinuxOwnerAction::Inspect(..)
            | ParsedLinuxOwnerAction::Admit(..)
            | ParsedLinuxOwnerAction::Execute(..)
            | ParsedLinuxOwnerAction::Cancel(..)
    ) && config.format_version != 2
    {
        return Err(
            "original Unix inspection and fresh admission require an explicit v2 owner".into(),
        );
    }
    match &parsed {
        ParsedLinuxOwnerAction::Admit(intent) | ParsedLinuxOwnerAction::Execute(intent, ..) => {
            intent.validate(
                &storage_config,
                config
                    .expected_device
                    .as_ref()
                    .ok_or("actual storage device expectation required")?,
            )?
        }
        ParsedLinuxOwnerAction::Replay(request) => request.validate(
            &storage_config,
            config
                .expected_device
                .as_ref()
                .ok_or("actual storage device expectation required")?,
        )?,
        _ => {}
    }
    let owner = if initialize {
        LinuxStorageOwner::prepare_new_retaining(config,budget)
    } else {
        LinuxStorageOwner::reopen_existing_retaining(config,budget)
    }.map_err(|failure| failure.close_remaining_with_budget(budget))?;
    let metadata_before_journal_open=match owner.bind_parent_close_budget(budget).and_then(|_|owner.observation()){
        Ok(observation)=>observation.metadata,
        Err(error)=>return Err(Box::new(RetainedPreServiceStorage::owner_refused(error.into(),owner,budget).close_remaining(budget))),
    };
    let owner=Arc::new(owner);
    let opened = if initialize {
        StorageNode::initialize_with_linux_storage_owner_retaining(storage_config.clone(), Arc::clone(&owner),budget)
    } else {
        StorageNode::open_with_linux_storage_owner_retaining(storage_config.clone(), Arc::clone(&owner),budget)
    };
    let node=match opened{
        Ok(node)=>node,
        Err(failure)=>return Err(Box::new(RetainedPreServiceStorage::node_refused(failure,owner,budget).close_remaining(budget))),
    };
    let report = sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(budget.deadline(),|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
            let result = match &parsed {
                ParsedLinuxOwnerAction::BootstrapBudget => {
                    unreachable!("handled before owner acquisition")
                }
                ParsedLinuxOwnerAction::Init | ParsedLinuxOwnerAction::Status => {
                    serde_json::Value::Null
                }
                ParsedLinuxOwnerAction::Audit => serde_json::json!({
                    "admissions":node.storage_retirement_admissions()?,
                    "owners":node.storage_retirement_owner_receipts()?,
                    "payloads":node.storage_retirement_payloads()?,
                    "disposals":node.storage_retirement_disposals()?,
                    "terminals":node.storage_retirement_terminals()?,
                    "unix_admissions":node.unix_storage_retirement_admissions()?,
                    "unix_native_prefixes":node.unix_storage_retirement_native_states()?,
                }),
                ParsedLinuxOwnerAction::Inspect(storage_id, content_id) => {
                    let inspection =
                        node.inspect_unix_retired_storage_object(storage_id, content_id)?;
                    let observed = serde_json::to_value(inspection.observation()?);
                    let closed = inspection.close();
                    match (observed, closed) {
                        (Ok(observation), Ok(())) => serde_json::json!({
                            "observation":observation, "original_inspection_closed":true,
                        }),
                        (Err(error), Ok(())) => return Err(error.into()),
                        (Ok(_), Err(error)) => return Err(error.into()),
                        (Err(error), Err(closed)) => {
                            return Err(format!(
                                "{error}; original inspection closure refused: {closed}"
                            )
                            .into())
                        }
                    }
                }
                ParsedLinuxOwnerAction::Admit(intent) => {
                    serde_json::to_value(node.admit_unix_storage_retirement_intent(intent)?)?
                }
                ParsedLinuxOwnerAction::Replay(request) => {
                    serde_json::to_value(node.replay_unix_storage_retirement(request)?)?
                }
                ParsedLinuxOwnerAction::History => {
                    serde_json::to_value(node.unix_storage_retirement_admissions()?)?
                }
                ParsedLinuxOwnerAction::NativeHistory => {
                    serde_json::to_value(node.unix_storage_retirement_native_states()?)?
                }
                ParsedLinuxOwnerAction::Execute(intent, disposition, release) => {
                    let terminal =
                        node.execute_unix_storage_retirement_intent(intent, *disposition)?;
                    let observed = terminal.observation();
                    if *release {
                        let released = terminal.release();
                        match (observed, released) {
                            (Ok(terminal), Ok(release)) => serde_json::json!({
                                "terminal_before_explicit_release":terminal,
                                "explicit_release":release,
                                "original_terminal_witnesses_closed":true,
                            }),
                            (Err(error), Ok(_)) | (Ok(_), Err(error)) => return Err(error.into()),
                            (Err(error), Err(closed)) => {
                                return Err(format!(
                            "{error}; independent original terminal release/close refused: {closed}"
                        )
                                .into())
                            }
                        }
                    } else {
                        let closed = terminal.close();
                        match (observed, closed) {
                            (Ok(terminal), Ok(())) => serde_json::json!({
                                "terminal":terminal,
                                "explicit_release_requested":false,
                                "content_fence_retained":true,
                                "original_terminal_witnesses_closed":true,
                            }),
                            (Err(error), Ok(())) | (Ok(_), Err(error)) => return Err(error.into()),
                            (Err(error), Err(closed)) => {
                                return Err(format!(
                                    "{error}; original terminal witness closure refused: {closed}"
                                )
                                .into())
                            }
                        }
                    }
                }
                ParsedLinuxOwnerAction::Cancel(request_id) => {
                    serde_json::to_value(node.cancel_unix_storage_retirement(request_id)?)?
                }
            };
            let inventory = node.linux_storage_journal_inventory()?;
            let status = if matches!(
                &parsed,
                ParsedLinuxOwnerAction::Init
                    | ParsedLinuxOwnerAction::Status
                    | ParsedLinuxOwnerAction::Audit
            ) {
                Some(node.status()?)
            } else {
                None
            };
            let history = if matches!(&parsed, ParsedLinuxOwnerAction::Audit) {
                result.clone()
            } else {
                serde_json::Value::Null
            };
            Ok(serde_json::json!({
                "status":status,
                "owner":owner.observation()?,
                "metadata_before_journal_open":metadata_before_journal_open,
                "journal":{
                    "schema_version":inventory.schema_version(),
                    "tables":inventory.tables().len(),
                    "stored_rows":inventory.rows().len(),
                    "logical_bytes":inventory.logical_bytes(),
                    "fingerprint":inventory.fingerprint(),
                    "local_state_rows":inventory.rows().iter().filter(|row| row.table()=="local_state").count(),
                },
                "retirement_result":result,
                "retirement_history":history,
                "restore_authority":false,
                "native_authority":false,
                "cleanup_authority":false,
                "pending_resume_authority":false,
            }))
    });
    match RetainedPreServiceStorage::finish_operation(report,node,owner,budget) {
        Ok((report,node_closed,closed)) => {
            let value=serde_json::json!({"result":report,"closed":closed.observation()});
            check_owner_invocation(budget).and_then(|_|super::print(&value)).map_err(|error|
                Box::new(super::storage::owner_acquire::ClosedOwnerActionOutputFailure::new(error,node_closed,closed)) as Box<dyn std::error::Error>)
        }
        Err(failure)=>Err(Box::new(failure)),
    }
}

#[cfg(target_os = "linux")]
fn check_owner_invocation(
    parent: sync_extend_platform_fs::LinuxStorageCloseBudget,
) -> Result<(), Box<dyn std::error::Error>> {
    if parent.remaining().is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "original storage owner invocation deadline",
        )
        .into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_acquired_linux_service(
    config_path: &Path, forwarder_path: &Path, max_sessions: u32,
    session_timeout_secs: u64, max_lifetime_secs: u64,
    max_output_bytes: u32, terminal_output_reserve_bytes: u32,
    capture: Option<(&Path, &Path)>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::{sync::Arc, time::{Duration, Instant}};
    use sync_extend_reconcile::{read_linux_storage_owner_config_until, LinuxStorageOwner};
    use super::storage::owner_output::{BoundedStorageOutput, OutputFailure};
    let born = Instant::now();
    if (capture.is_none() && !(1..=1_000_000).contains(&max_sessions))
        || !(1..=86_400).contains(&session_timeout_secs)
        || !(1..=86_400).contains(&max_lifetime_secs) {
        return Err("explicit bounded acquired Storage service limits required".into());
    }
    let budget = sync_extend_platform_fs::LinuxStorageCloseBudget::from_deadline(
        born + Duration::from_secs(max_lifetime_secs), Duration::from_millis(100));
    // Both real inherited pipes are validated/reopened before any native owner.
    // Their independent descriptions never change shared inherited OFD flags.
    let mut output = BoundedStorageOutput::acquire(budget,max_output_bytes,terminal_output_reserve_bytes)?;
    let result = (|| -> Result<(),Box<dyn std::error::Error>> {
        if let Err(error) = output.preflight() {
            let diagnostic = output.preflight_refused(error.as_ref());
            return Err(OutputFailure::append(error,diagnostic));
        }
        let capture = capture.map(|(path, limits)| super::storage_migration_cli::StorageMigrationLimits::load(limits,budget)
            .map(|bounds| (path,bounds))).transpose()?;
        let config = read_linux_storage_owner_config_until(config_path,budget)?;
        config.validate(false)?;
        let (forwarder_bytes, _) = super::storage_migration_cli::read_input_closed(forwarder_path,65_536,budget)?;
        let forwarder: sync_extend_transport::PeerIdentity = serde_json::from_slice(&forwarder_bytes)?;
        forwarder.validate()?;
        sync_extend_transport::ApplicationBudget::require_unselected_ledger_absent(&config.storage.data_dir)?;
        let storage = config.storage.clone();
        let owner = LinuxStorageOwner::reopen_existing_retaining(config,budget)
            .map_err(|failure|failure.close_remaining_with_budget(budget))?;
        use super::storage::owner_acquire::RetainedPreServiceStorage;
        // Bind the original absolute budget before any post-owner check or
        // child acquisition. Even a binding refusal keeps this exact owner.
        let prepared = owner.bind_parent_close_budget(budget).map_err(|error|->Box<dyn std::error::Error>{error.into()})
            .and_then(|_|output.verify());
        if let Err(error) = prepared {
            let mut retained=RetainedPreServiceStorage::owner_refused(error,owner,budget).close_remaining(budget);
            if let Err(error)=output.diagnostic_sync(&retained.report()){retained.note(error)}
            return Err(Box::new(retained));
        }
        let owner = Arc::new(owner);
        let node = match StorageNode::open_with_linux_storage_owner_retaining(storage.clone(), Arc::clone(&owner),budget) {
            Ok(node) => node,
            Err(failure) => {
                let mut retained=RetainedPreServiceStorage::node_refused(failure,owner,budget).close_remaining(budget);
                if let Err(error)=output.diagnostic_sync(&retained.report()){retained.note(error)}
                return Err(Box::new(retained));
            }
        };
        // The original same acquiring thread drives every output wait and
        // exact driver/owner terminal. No blocking writer task is created.
        let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime,
            Err(error) => {
                let mut retained=RetainedPreServiceStorage::runtime_refused(error,node,owner,budget).close_remaining(budget);
                if let Err(error)=output.diagnostic_sync(&retained.report()){retained.note(error)}
                return Err(Box::new(retained));
            }
        };
        if let Some((path, bounds)) = capture {
            let retained = super::storage::owner_runtime::RetainedStoppedStorageService::quiesce_for_capture(
                runtime, node, owner, storage, forwarder, 0, 1, budget, bounds, &mut output)
                .capture().write_archive(path, budget).report_capture(&mut output);
            return retained.finish_capture(budget, &mut output).map_err(|retained| Box::new(retained) as Box<dyn std::error::Error>);
        }
        let result = runtime.block_on(super::storage::owner_runtime::run_acquired(
            node, owner, storage, forwarder, max_sessions, session_timeout_secs, budget, &mut output));
        match result {
            Ok(closed) => {
                let written = runtime.block_on(output.write(&closed.report(),true));
                let result = match written {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        let diagnostic = runtime.block_on(output.diagnostic(&closed.output_failure_report(error.as_ref())));
                        Err(closed.output_refused(OutputFailure::append(error,diagnostic)))
                    }
                };
                runtime.shutdown_background(); result
            }
            Err(failure) => {
                let mut retained = super::storage::owner_runtime::RetainedAcquiredStorageService::new(failure,runtime);
                retained.report_bounded(&mut output);
                Err(Box::new(retained))
            }
        }
    })();
    let output_closed = output.finish();
    match result {
        Ok(()) => output_closed,
        Err(error) => {
            // Keep the consuming retry type directly recoverable by downcast,
            // including a later output-close error. Formatting never consumes it.
            let error=match error.downcast::<super::storage::owner_acquire::RetainedPreServiceStorage>() {
                Ok(mut retained)=>{if let Err(error)=output_closed{retained.note(error)}return Err(retained)},
                Err(error)=>error,
            };
            let error = match error.downcast::<super::storage::owner_runtime::RetainedStoppedStorageService>() {
                Ok(mut retained) => { if let Err(error) = output_closed { retained.note_output_failure(error); } return Err(retained); }
                Err(error) => error,
            };
            match error.downcast::<super::storage::owner_runtime::RetainedAcquiredStorageService>() {
                Ok(mut retained)=>{if let Err(error)=output_closed{retained.note_output_failure(error)}Err(retained)},
                Err(error)=>Err(OutputFailure::append(error,output_closed)),
            }
        }
    }
}

#[derive(Subcommand)]
pub enum Action {
    /// Read retained admission, original owner, payload and terminal history.
    Audit,
    /// Create the original owner marker for one admitted request.
    #[cfg(windows)]
    CreateOwner {
        #[arg(long)]
        request_id: String,
    },
    /// Move one exact admitted payload into quarantine without overwrite.
    #[cfg(windows)]
    Quarantine {
        #[arg(long)]
        request_id: String,
    },
    /// Restore one exact quarantined payload without overwrite.
    #[cfg(windows)]
    Restore {
        #[arg(long)]
        request_id: String,
    },
    /// Delete one exact quarantined payload and close its original owner marker.
    #[cfg(windows)]
    Dispose {
        #[arg(long)]
        request_id: String,
    },
    /// Close the original owner marker after exact payload restoration.
    #[cfg(windows)]
    CloseRestored {
        #[arg(long)]
        request_id: String,
    },
    /// Release one content fence after its exact native closure is recorded.
    Release {
        #[arg(long)]
        request_id: String,
    },
}

pub fn run(config: &Path, action: Action) -> Result<(), Box<dyn std::error::Error>> {
    // Reject malformed IDs before provisioning or opening storage.
    let id = match &action {
        Action::Audit => None,
        Action::Release { request_id } => {
            Some(request_id.parse::<sync_extend_core_model::EntryId>()?)
        }
        #[cfg(windows)]
        Action::CreateOwner { request_id }
        | Action::Quarantine { request_id }
        | Action::Restore { request_id }
        | Action::Dispose { request_id }
        | Action::CloseRestored { request_id } => {
            Some(request_id.parse::<sync_extend_core_model::EntryId>()?)
        }
    };
    let node = StorageNode::open(super::storage::load(config)?)?;
    match action {
        Action::Audit => super::print(&serde_json::json!({
            "admissions":node.storage_retirement_admissions()?,
            "owners":node.storage_retirement_owner_receipts()?,
            "payloads":node.storage_retirement_payloads()?,
            "disposals":node.storage_retirement_disposals()?,
            "terminals":node.storage_retirement_terminals()?,
        }))?,
        #[cfg(windows)]
        Action::CreateOwner { .. } => {
            let owner =
                node.create_storage_retirement_owner(id.as_ref().ok_or("request ID required")?)?;
            owner.verify_original()?;
            super::print(owner.receipt())?;
        }
        #[cfg(windows)]
        Action::Quarantine { .. } => super::print(
            &node
                .quarantine_storage_retirement_payload(id.as_ref().ok_or("request ID required")?)?,
        )?,
        #[cfg(windows)]
        Action::Restore { .. } => super::print(
            &node.restore_storage_retirement_payload(id.as_ref().ok_or("request ID required")?)?,
        )?,
        #[cfg(windows)]
        Action::Dispose { .. } => super::print(
            &node.dispose_storage_retirement_payload(id.as_ref().ok_or("request ID required")?)?,
        )?,
        #[cfg(windows)]
        Action::CloseRestored { .. } => super::print(
            &node.close_restored_storage_retirement(id.as_ref().ok_or("request ID required")?)?,
        )?,
        Action::Release { .. } => super::print(
            &node.release_storage_retirement_terminal(id.as_ref().ok_or("request ID required")?)?,
        )?,
    }
    Ok(())
}
