use super::handle::{WasmPluginHandleSlot, WasmPluginObserver};
use super::helpers::contextualize_wasmtime_error;
use crate::abi::WasmConfigEntry;
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{
    OutboundHostMatcher, PluginResourceRegistry, SharedWasmEvent, VersionedPlugin,
    VersionedPluginPre, WasmFsScope, WasmStoreState, to_wit_config_entries,
};
use crate::limits::WasmResourceLimits;
use cordis_core::{Context, Inject};
use cordis_logger::LoggerService;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{Semaphore, mpsc};
use wasmtime::{Engine, Store, UpdateDeadline};

pub(super) struct LivePluginInstance {
    pub(super) store: Store<WasmStoreState>,
    pub(super) bindings: VersionedPlugin,
    pub(super) limits: WasmResourceLimits,
    pub(super) aborted: Arc<AtomicBool>,
    pub(super) tick_epoch: Arc<AtomicU64>,
    pub(super) deadline_tick: Arc<AtomicU64>,
    pub(super) disposed: bool,
}

impl LivePluginInstance {
    pub(super) fn arm_epoch_deadline(&mut self) {
        arm_store_epoch_deadline(
            &mut self.store,
            &self.tick_epoch,
            &self.deadline_tick,
            self.limits.epoch_deadline,
        );
    }
}

pub(super) fn arm_store_epoch_deadline(
    store: &mut Store<WasmStoreState>,
    tick_epoch: &AtomicU64,
    deadline_tick: &AtomicU64,
    budget: Option<u64>,
) {
    let deadline = match budget {
        Some(ticks) => tick_epoch.load(Ordering::Acquire).saturating_add(ticks),
        None => u64::MAX,
    };
    deadline_tick.store(deadline, Ordering::Release);
    store.set_epoch_deadline(1);
}

pub(super) struct InstanceFactory {
    pub(super) engine: Engine,
    pub(super) plugin_pre: Arc<VersionedPluginPre>,
    pub(super) plugin_name: Arc<str>,
    pub(super) ctx: Context,
    pub(super) inject: Inject,
    pub(super) limits: WasmResourceLimits,
    pub(super) fs_scope: Option<WasmFsScope>,
    pub(super) logger: Option<Arc<LoggerService>>,
    pub(super) allowed_events: Arc<HashSet<String>>,
    pub(super) allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
    pub(super) allowed_env: Option<Arc<HashSet<String>>>,
    pub(super) allowed_kv_stores: Option<Arc<HashSet<String>>>,
    pub(super) allowed_variables: Option<Arc<HashSet<String>>>,
    pub(super) event_tx: mpsc::Sender<SharedWasmEvent>,
    pub(super) observer: Option<WasmPluginObserver>,
    pub(super) handle_slot: WasmPluginHandleSlot,
    pub(super) resources: Arc<PluginResourceRegistry>,
    pub(super) tick_epoch: Arc<AtomicU64>,
    pub(super) aborted: Arc<AtomicBool>,
    pub(super) config_bytes: Arc<[u8]>,
    pub(super) config_entries: Arc<[WasmConfigEntry]>,
}

pub(super) fn effective_fuel_async_yield_interval(limits: &WasmResourceLimits) -> Option<u64> {
    match limits.fuel_async_yield_interval {
        Some(0) => Some(1),
        Some(interval) => Some(interval),
        None if limits.epoch_tick_interval.is_none() => {
            Some(crate::limits::DEFAULT_FUEL_ASYNC_YIELD_INTERVAL)
        }
        None => None,
    }
}

impl InstanceFactory {
    pub(super) async fn instantiate_and_init(
        &self,
    ) -> Result<(LivePluginInstance, Vec<u8>), WasmHostError> {
        let state = WasmStoreState::new(
            Arc::clone(&self.plugin_name),
            self.ctx.clone(),
            self.inject.clone(),
            &self.limits,
            self.fs_scope.clone(),
            Arc::clone(&self.allowed_events),
            self.allowed_outbound_hosts.clone(),
            self.allowed_env.clone(),
            self.allowed_kv_stores.clone(),
            self.allowed_variables.clone(),
            self.event_tx.clone(),
            self.observer.clone(),
            Some(self.handle_slot.clone()),
            Arc::clone(&self.resources),
            self.observer.as_ref().map(WasmPluginObserver::drop_tracker),
            self.logger.clone(),
        );
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);

        store
            .set_fuel(self.limits.initial_fuel.unwrap_or(u64::MAX))
            .map_err(|err| {
                contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    err,
                    None,
                )
            })?;
        store
            .fuel_async_yield_interval(effective_fuel_async_yield_interval(&self.limits))
            .map_err(|err| {
                contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    err,
                    None,
                )
            })?;

        // Isolate epoch traps per plugin store: only trap when this plugin's
        // abort flag is set or its own tick deadline expires.
        let deadline_tick = Arc::new(AtomicU64::new(u64::MAX));
        let aborted_for_cb = Arc::clone(&self.aborted);
        let tick_epoch_for_cb = Arc::clone(&self.tick_epoch);
        let deadline_tick_for_cb = Arc::clone(&deadline_tick);
        store.epoch_deadline_callback(move |_store_ctx| {
            if aborted_for_cb.load(Ordering::Acquire) {
                return Ok(UpdateDeadline::Interrupt);
            }
            let deadline = deadline_tick_for_cb.load(Ordering::Acquire);
            if deadline != u64::MAX && tick_epoch_for_cb.load(Ordering::Acquire) >= deadline {
                return Ok(UpdateDeadline::Interrupt);
            }
            Ok(UpdateDeadline::Yield(1))
        });
        arm_store_epoch_deadline(
            &mut store,
            &self.tick_epoch,
            &deadline_tick,
            self.limits.epoch_deadline,
        );

        let bindings = match self.plugin_pre.as_ref() {
            VersionedPluginPre::V0_1_0(pre) => match pre.instantiate_async(&mut store).await {
                Ok(plugin) => VersionedPlugin::V0_1_0(plugin),
                Err(err) => {
                    let stderr_excerpt = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                    return Err(contextualize_wasmtime_error(
                        &self.plugin_name,
                        WasmLifecycleStage::Instantiate,
                        None,
                        &self.limits,
                        err,
                        stderr_excerpt,
                    ));
                }
            },
            VersionedPluginPre::V0_2_0(pre) => match pre.instantiate_async(&mut store).await {
                Ok(plugin) => VersionedPlugin::V0_2_0(plugin),
                Err(err) => {
                    let stderr_excerpt = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                    return Err(contextualize_wasmtime_error(
                        &self.plugin_name,
                        WasmLifecycleStage::Instantiate,
                        None,
                        &self.limits,
                        err,
                        stderr_excerpt,
                    ));
                }
            },
        };

        let init_result = match &bindings {
            VersionedPlugin::V0_1_0(plugin) => {
                plugin
                    .cordis_plugin_lifecycle()
                    .call_init(&mut store, &self.config_bytes)
                    .await
            }
            VersionedPlugin::V0_2_0(plugin) => {
                let wit_entries = to_wit_config_entries(&self.config_entries);
                plugin
                    .cordis_plugin_lifecycle()
                    .call_init(&mut store, &wit_entries)
                    .await
            }
        };

        let init_output =
            match init_result {
                Ok(Ok(output)) => {
                    store.data_mut().flush_stdio();
                    output
                }
                Ok(Err(msg)) => {
                    store.data_mut().flush_stdio();
                    return Err(WasmHostError::GuestError(msg).with_context(
                        WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Init),
                    ));
                }
                Err(err) => {
                    let stderr_excerpt = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                    return Err(contextualize_wasmtime_error(
                        &self.plugin_name,
                        WasmLifecycleStage::Init,
                        None,
                        &self.limits,
                        err,
                        stderr_excerpt,
                    ));
                }
            };

        Ok((
            LivePluginInstance {
                store,
                bindings,
                limits: self.limits.clone(),
                aborted: Arc::clone(&self.aborted),
                tick_epoch: Arc::clone(&self.tick_epoch),
                deadline_tick,
                disposed: false,
            },
            init_output,
        ))
    }
}

pub(super) struct InstancePool {
    pub(super) max_instances: usize,
    pub(super) permits: Arc<Semaphore>,
    pub(super) idle: Mutex<VecDeque<LivePluginInstance>>,
    pub(super) disposed: AtomicBool,
    pub(super) resources: Arc<PluginResourceRegistry>,
    pub(super) factory: InstanceFactory,
}

impl InstancePool {
    pub(super) fn lock_idle(&self) -> MutexGuard<'_, VecDeque<LivePluginInstance>> {
        self.idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
