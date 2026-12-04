//! Keep one local writer per configured space, shared by polling and HTTP.
use super::Runtime;
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use sync_extend_core_model::{limits::LocalLimits, SpaceId};
use sync_extend_reconcile::{LocalSpace, ReconcileError};

// The listener permits up to 64 exports; multiple exports can share a space.
pub(super) const MAX_SPACES: usize = 64;

pub(super) struct Polling {
    spaces: BTreeMap<SpaceId, Space>,
    interval: Option<Duration>,
}

struct Space {
    local: LocalSpace,
    ready: bool,
    observation_pending: bool,
    next_scan: Instant,
    #[cfg(target_os = "linux")]
    linux_owned: bool,
}

impl Polling {
    pub(super) fn open(
        runtime: &Runtime,
        limits: &LocalLimits,
        interval_secs: Option<u64>,
        #[cfg(target_os = "linux")] linux_owner: Option<
            &super::super::linux_namespace::LinuxDaemonOwner,
        >,
    ) -> Result<Self, ReconcileError> {
        let mut spaces = BTreeMap::new();
        for (id, path) in &runtime.spaces {
            let local = {
                #[cfg(target_os = "linux")]
                if let Some(owner) = linux_owner.filter(|owner| owner.owns_metadata_root(path)) {
                    owner.open(path, limits.clone())?
                } else {
                    LocalSpace::open_with_limits(path, limits.clone())?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    LocalSpace::open_with_limits(path, limits.clone())?
                }
            };
            if &local.space_id != id {
                return Err(ReconcileError::Invariant(
                    "WebDAV polling space identity differs from configuration",
                ));
            }
            spaces.insert(
                id.clone(),
                Space {
                    local,
                    ready: interval_secs.is_none(),
                    observation_pending: false,
                    next_scan: Instant::now(),
                    #[cfg(target_os = "linux")]
                    linux_owned: linux_owner.is_some_and(|owner| owner.owns_metadata_root(path)),
                },
            );
        }
        for space in spaces.values_mut().filter(|space| space.ready) {
            super::super::management::register_restore_preview_context(&mut space.local);
        }
        Ok(Self {
            spaces,
            interval: interval_secs.map(Duration::from_secs),
        })
    }

    pub(super) fn service_previews(&mut self, shutdown: &AtomicBool) {
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        // Service the registered preview owners even when polling is disabled
        // or the next scan is distant. Preview registration never restricts
        // the deployment's existing resource initialization or scan range.
        for (id, space) in self.spaces.iter_mut() {
            if shutdown.load(Ordering::Acquire) {
                return;
            }
            if space.ready && super::super::management::restore_preview_space_registered(id) {
                super::super::management::process_restore_preview(&mut space.local);
            }
        }
    }

    pub(super) fn resources_ready(&self) -> bool {
        self.spaces.values().all(|space| space.ready)
    }

    /// True only after a due scheduling turn (including a publisher refusal).
    /// An idle check must not reset the serve loop's bounded request counter.
    pub(super) fn scan_due(
        &mut self,
        shutdown: &AtomicBool,
        #[cfg(target_os = "linux")] linux_owner: Option<
            &super::super::linux_namespace::LinuxDaemonOwner,
        >,
    ) -> bool {
        if shutdown.load(Ordering::Acquire) {
            return false;
        }
        let Some(interval) = self.interval else {
            return false;
        };
        let Some((id, space)) = self
            .spaces
            .iter_mut()
            .min_by_key(|(_, space)| space.next_scan)
        else {
            return false;
        };
        if space.next_scan > Instant::now() {
            return false;
        }
        #[cfg(target_os = "linux")]
        if space.linux_owned && linux_owner.is_none_or(|owner| !owner.publication_ready_for_scan())
        {
            space.next_scan = Instant::now() + interval;
            return true;
        }
        // One complete due scan per turn, retaining every original scan gate.
        // The serve loop bounds queued connections before forcing this turn.
        space.ready = match space.local.scan() {
            Ok(scan) => {
                super::super::management::observe_local_space(&mut space.local);
                if let Ok(report) = serde_json::to_string(&scan) {
                    println!("{report}");
                }
                true
            }
            Err(error) => {
                eprintln!("syncd: WebDAV polling deferred for {id}: {error}");
                false
            }
        };
        space.next_scan = Instant::now() + interval;
        super::super::shutdown::set_resources_ready(self.spaces.values().all(|space| space.ready));
        true
    }

    pub(super) fn local(&mut self, id: &SpaceId) -> Result<&mut LocalSpace, u16> {
        self.spaces
            .get_mut(id)
            .filter(|space| space.ready)
            .map(|space| {
                space.observation_pending = true;
                &mut space.local
            })
            .ok_or(503)
    }

    /// Same retained owner, after the original HTTP connection has returned.
    /// A bool per configured space cannot grow with requests. The serve loop
    /// bounds ready connections between due scan turns, preserving fairness.
    pub(super) fn observe_after_connection(&mut self, shutdown: &AtomicBool) {
        for space in self.spaces.values_mut() {
            if !std::mem::take(&mut space.observation_pending) {
                continue;
            }
            // Preview's existing stop/cancel checks remain authoritative. Do
            // not start optional dashboard work after stop has been requested.
            if shutdown.load(Ordering::Acquire)
                || super::super::management::control_stop_requested()
            {
                // Invalidate the existing preview generation and deliver its
                // bounded pending refusal before skipping optional observation.
                super::super::management::resources_deferred();
                continue;
            }
            super::super::management::process_restore_preview(&mut space.local);
            if shutdown.load(Ordering::Acquire)
                || super::super::management::control_stop_requested()
            {
                super::super::management::resources_deferred();
                continue;
            }
            super::super::management::observe_local_dashboard(&space.local);
        }
    }
}
