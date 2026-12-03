//! Explicit bounded stopped Storage export and immutable offline inspection.
use serde::Deserialize;
use std::path::Path;
use sync_extend_journal::{JournalCapacityLimits, NodeInspectionBounds};
use sync_extend_reconcile::{ArchiveBounds, FramedNodeArchive, StorageCaptureBounds};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageMigrationLimits {
    pub archive: ArchiveBounds,
    pub max_entries: usize,
    pub capacity: JournalCapacityLimits,
    pub max_vm_instructions: u64,
    pub max_query_millis: u64,
    pub max_content_hash_bytes: u64,
}
impl StorageMigrationLimits {
    pub(crate) fn load(path: &Path, budget: sync_extend_platform_fs::LinuxStorageCloseBudget) -> Result<StorageCaptureBounds, Box<dyn std::error::Error>> {
        let (bytes, _) = read_input_closed(path, 65_536, budget)?;
        let value: Self = serde_json::from_slice(&bytes)?;
        value.bounds()
    }
    fn bounds(self)->Result<StorageCaptureBounds,Box<dyn std::error::Error>> {
        let value=self;
        let inspection = NodeInspectionBounds {
            max_entries: value.max_entries,
            capacity: value.capacity,
            max_vm_instructions: value.max_vm_instructions,
            max_query_time: std::time::Duration::from_millis(value.max_query_millis),
        };
        value.archive.validate()?;
        inspection.validate()?;
        if value.max_content_hash_bytes == 0 || value.max_content_hash_bytes > 1024 * 1024 * 1024 {
            return Err("explicit bounded Storage full content hash work required".into());
        }
        Ok(StorageCaptureBounds {
            archive: value.archive,
            inspection,
            max_content_hash_bytes: value.max_content_hash_bytes,
        })
    }
}

fn read_verified(
    path:&Path,expected:&str,limits_path:&Path,
)->Result<sync_extend_reconcile::VerifiedStorageArchive,Box<dyn std::error::Error>> {
    use std::time::{Duration, Instant};
    let budget = sync_extend_platform_fs::LinuxStorageCloseBudget::from_deadline(
        Instant::now() + Duration::from_secs(60), Duration::from_millis(100));
    let expected: sync_extend_core_model::ContentId = expected.parse()?;
    let bounds = StorageMigrationLimits::load(limits_path, budget)?;
    let (bytes, _) = read_input_closed(path, usize::try_from(bounds.archive.archive_bytes)?, budget)?;
    let archive = sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(budget.deadline(), || {
        FramedNodeArchive::verify_framing(bytes, &expected, bounds.archive)?
            .verify_storage_state(bounds.archive, bounds.inspection, bounds.max_content_hash_bytes)
    })?;
    Ok(archive)
}

pub(crate) fn inspect(path:&Path,expected:&str,limits_path:&Path)->Result<(),Box<dyn std::error::Error>> {
    let archive=read_verified(path,expected,limits_path)?;
    super::print(
        &serde_json::json!({"storage_archive":"verified","archive_digest":archive.digest(),
        "space_id":archive.space(),"device_id":archive.device(),"schema":archive.schema(),
        "journal_rows":archive.journal_rows().len(),"physical_cas_bytes":archive.physical_cas_bytes(),
        "charged_traffic_bytes":archive.charged_traffic_bytes(),"native_target_issuer":false,"worktree":null}),
    )?;
    Ok(())
}

/// Runs on the sole original thread. The explicit installer command limit is
/// 60 seconds with a 100ms terminal reserve, selected independently of native
/// acceptance case/session budgets. Acquisition and close never restart it.
pub(crate) fn install_before_threads(path:&Path,expected:&str,limits_path:&Path,config_path:&Path)
    ->Result<(),Box<dyn std::error::Error>> {
    use super::storage::owner_output::{BoundedStorageOutput,OutputFailure};
    let entered=std::time::Instant::now();
    let budget=sync_extend_platform_fs::LinuxStorageCloseBudget::from_deadline(
        entered+std::time::Duration::from_secs(60),std::time::Duration::from_millis(100));
    let mut output=BoundedStorageOutput::acquire(budget,1_048_576,262_144)?;
    let mut actual_closed=None;
    let result=(||->Result<(),Box<dyn std::error::Error>> {
        output.preflight()?;
        let (limits_bytes,limits_closed)=read_input_closed(limits_path,65_536,budget)?;
        let bounds=serde_json::from_slice::<StorageMigrationLimits>(&limits_bytes)?.bounds()?;
        let (config_bytes,config_closed)=read_input_closed(config_path,65_536,budget)?;
        let config:sync_extend_reconcile::LinuxStorageOwnerConfig=serde_json::from_slice(&config_bytes)?;
        let maximum=usize::try_from(bounds.archive.archive_bytes)?;
        let (archive_bytes,archive_closed)=read_input_closed(path,maximum,budget)?;
        let expected:sync_extend_core_model::ContentId=expected.parse()?;
        let archive=sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(
            budget.deadline(),||FramedNodeArchive::verify_framing(archive_bytes,&expected,bounds.archive)?
                .verify_storage_state(bounds.archive,bounds.inspection,bounds.max_content_hash_bytes))?;
        let prepared=sync_extend_journal::JournalBackupImage::with_original_inspection_deadline(
            budget.deadline(),||archive.prepare_fresh_target(config))?;
        let input_closed_descriptors=limits_closed.actual_closed_descriptors()
            +config_closed.actual_closed_descriptors()+archive_closed.actual_closed_descriptors();
        if budget.remaining().is_zero(){return Err("Storage install explicit command limit exhausted before target effect".into());}
        // All serialized policy, archive content and mapping are verified before
        // the first native target effect. Unsupported history refuses here.
        let sealed=prepared.install_fresh_linux(budget).map_err(|failure|
            Box::new(failure.close_remaining_with_budget(budget)) as Box<dyn std::error::Error>)?;
        let source=sealed.source_archive_digest().clone();
        let policy=sealed.target_policy_fingerprint().clone();
        let status=sealed.status();
        let close=sealed.close_retaining(budget);
        let terminal=match (status,close) {
            (Ok(status),Ok(closed))=>{actual_closed=Some(closed);status},
            (Err(first),Ok(closed))=>{actual_closed=Some(closed);return Err(first.into());},
            (Ok(_),Err(failure))=>return Err(failure.retain_and_report().into()),
            (Err(first),Err(failure))=>return Err(sync_extend_reconcile::ReconcileError::Terminal {
                first:Box::new(first),later:vec![failure.retain_and_report()],
            }.into()),
        };
        output.write_sync(&serde_json::json!({"storage_archive_install":"closed",
            "source_archive":source,"target_policy":policy,"status":terminal,
            "owner_closed":actual_closed.as_ref().expect("actual closed owner").observation(),
            "actual_input_descriptors_closed":input_closed_descriptors,
            "successful_terminal":true,"worktree":null}),true)?;
        Ok(())
    })();
    let result=match result {
        Ok(()) => Ok(()),
        Err(first) => {
            let diagnostic = output.diagnostic_sync(&serde_json::json!({
                "storage_archive_install":"failed", "successful_terminal":false,
                "first_error":first.to_string().chars().take(1024).collect::<String>(),
                "actual_owner_closed_prefix":actual_closed.as_ref().map(|closed|closed.observation())
            }));
            Err(OutputFailure::append(first, diagnostic))
        }
    };
    let finish=output.finish();
    match (result,finish) {
        (Ok(()),Ok(()))=>Ok(()),
        (Err(first),later)=>Err(OutputFailure::append(first,later)),
        (Ok(()),Err(error))=>Err(error),
    }
}

/// Both reads use the same held original and anchored parent chain. The actual
/// close receipt is required before the installer may begin target effects.
pub(super) fn read_input_closed(path:&Path,maximum:usize,budget:sync_extend_platform_fs::LinuxStorageCloseBudget)
    ->Result<(Vec<u8>,sync_extend_platform_fs::ClosedUnixOriginalResources),Box<dyn std::error::Error>> {
    use sync_extend_platform_fs::UnixProtectedArtifactSource;
    if budget.remaining().is_zero(){return Err("Storage install input original deadline exhausted".into());}
    let source=UnixProtectedArtifactSource::open_original(path,maximum,true)?;
    let read=(||->Result<Vec<u8>,Box<dyn std::error::Error>> {
        let bytes=source.read_bounded_until(budget.deadline())?;
        if budget.remaining().is_zero(){return Err("Storage install input deadline after first read".into());}
        if bytes.is_empty()||source.read_bounded_until(budget.deadline())?!=bytes {
            return Err("Storage install original input reread differs or empty".into());
        }
        if budget.remaining().is_zero(){return Err("Storage install input deadline after reread".into());}
        Ok(bytes)
    })();
    if budget.remaining().is_zero(){
        return Err(Box::new(InstallInputFailure {
            first:read.err().unwrap_or_else(||"Storage install input parent deadline exhausted before close".into()),
            retained:Some(source),closed:None,native:None,budget,
        }));
    }
    let closed=source.close_retaining();
    match (read,closed) {
        (Ok(bytes),Ok(closed))=>{
            if budget.remaining().is_zero(){return Err(Box::new(InstallInputFailure {
                first:"Storage install input deadline after actual close".into(),retained:None,
                closed:Some(closed),native:None,budget,
            }));}
            Ok((bytes,closed))
        },
        (Err(first),Ok(closed))=>Err(Box::new(InstallInputFailure {
            first,retained:None,closed:Some(closed),native:None,budget,
        })),
        (read,Err(native))=>{
            let (error,native)=native.into_error_pair();
            Err(Box::new(InstallInputFailure {
                first:read.err().unwrap_or_else(||error.into()),
                retained:None,closed:None,native:Some(native),budget,
            }))
        },
    }
}

/// A deadline/read/native-close failure owns the exact original input or its
/// actual closed prefix. Destruction never implicitly releases a retained FD.
struct InstallInputFailure {
    first:Box<dyn std::error::Error>,
    retained:Option<sync_extend_platform_fs::UnixProtectedArtifactSource>,
    closed:Option<sync_extend_platform_fs::ClosedUnixOriginalResources>,
    native:Option<sync_extend_platform_fs::UnixOriginalResourceCloseFailure>,
    budget:sync_extend_platform_fs::LinuxStorageCloseBudget,
}
impl std::fmt::Debug for InstallInputFailure {
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        out.debug_struct("InstallInputFailure").field("first",&self.first)
            .field("same_input_retained",&self.retained.is_some())
            .field("closed_descriptors",&self.closed.as_ref().map(|closed|closed.actual_closed_descriptors()))
            .field("native",&self.native).field("same_parent_budget",&self.budget).finish()
    }
}
impl std::fmt::Display for InstallInputFailure {
    fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        std::fmt::Display::fmt(&self.first,out)?;
        if let Some(native)=&self.native {write!(out,"; input native close: {}",native.error)?;}
        Ok(())
    }
}
impl std::error::Error for InstallInputFailure {
    fn source(&self)->Option<&(dyn std::error::Error+'static)> {Some(self.first.as_ref())}
}
impl Drop for InstallInputFailure {
    fn drop(&mut self) {
        if let Some(source)=self.retained.take(){let _=Box::leak(Box::new(source));}
        if let Some(native)=self.native.take(){let _=Box::leak(Box::new(native));}
    }
}
