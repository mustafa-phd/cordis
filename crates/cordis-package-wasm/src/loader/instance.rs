use super::cache::GuestSchemaCell;
use super::handle::{WasmPluginHandleSlot, WasmPluginObserver};
use super::helpers::contextualize_wasmtime_error;
use crate::abi::{WasmConfigEntry, WasmPluginAbiVersion, decode_postcard};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{
    CapabilitySource, Plugin, PluginResourceRegistry, SharedWasmEvent, VersionedPlugin,
    VersionedPluginPre, WasmCapabilitySet, WasmFsScope, WasmStoreState,
    estimate_wit_config_schema_bytes, from_wit_config_schema, to_wit_config_entries, v2,
};
use crate::limits::WasmResourceLimits;
use crate::manifest::{WasmConfigSchema, WasmWasiPolicy};
use cordis_core::{Blake3Hash, Context, Inject};
use cordis_logger::LoggerService;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{Semaphore, mpsc};
use wasmtime::component::Instance;
use wasmtime::{Engine, Store, UpdateDeadline};

pub(super) struct LivePluginInstance {
    pub(super) store: Store<WasmStoreState>,
    pub(super) bindings: VersionedPlugin,
    pub(super) limits: WasmResourceLimits,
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

pub(super) async fn probe_guest_schema_on_instance(
    store: &mut Store<WasmStoreState>,
    instance: &Instance,
    abi_version: WasmPluginAbiVersion,
    plugin_name: &str,
    limits: &WasmResourceLimits,
) -> Result<Option<Arc<WasmConfigSchema>>, WasmHostError> {
    let schema_interface = match abi_version {
        WasmPluginAbiVersion::V0_1_0 => "cordis:plugin/config-schema@0.1.0",
        WasmPluginAbiVersion::V0_2_0 => "cordis:plugin/config-schema@0.2.0",
    };
    let Some(iface_idx) = instance.get_export_index(&mut *store, None, schema_interface) else {
        return Ok(None);
    };
    let Some(func_idx) = instance.get_export_index(&mut *store, Some(&iface_idx), "schema") else {
        return Ok(None);
    };

    match abi_version {
        WasmPluginAbiVersion::V0_1_0 => {
            let func = instance
                .get_typed_func::<(), (Result<Vec<u8>, String>,)>(&mut *store, func_idx)
                .map_err(|err| {
                    contextualize_wasmtime_error(
                        plugin_name,
                        WasmLifecycleStage::Init,
                        Some("config-schema.schema"),
                        limits,
                        err,
                        None,
                    )
                })?;

            let (guest_res,) = match func.call_async(&mut *store, ()).await {
                Ok(res) => {
                    store.data_mut().flush_stdio();
                    res
                }
                Err(err) => {
                    let stderr_excerpt = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                    return Err(contextualize_wasmtime_error(
                        plugin_name,
                        WasmLifecycleStage::Init,
                        Some("config-schema.schema"),
                        limits,
                        err,
                        stderr_excerpt,
                    ));
                }
            };

            let bytes = guest_res.map_err(|msg| {
                WasmHostError::GuestError(msg)
                    .with_context(WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init))
            })?;
            if bytes.len() > limits.max_payload_bytes {
                return Err(WasmHostError::InvalidManifest(format!(
                    "guest config schema payload ({} bytes) exceeds max_payload_bytes ({})",
                    bytes.len(),
                    limits.max_payload_bytes
                )));
            }
            if bytes.is_empty() {
                return Ok(None);
            }
            let schema: WasmConfigSchema = decode_postcard(&bytes)?;
            schema.validate()?;
            Ok(Some(Arc::new(schema)))
        }
        WasmPluginAbiVersion::V0_2_0 => {
            type WitConfigSchema =
                v2::config_schema_bindings::exports::cordis::plugin::config_schema::ConfigSchema;

            let func = instance
                .get_typed_func::<(), (Result<Option<WitConfigSchema>, String>,)>(
                    &mut *store,
                    func_idx,
                )
                .map_err(|err| {
                    contextualize_wasmtime_error(
                        plugin_name,
                        WasmLifecycleStage::Init,
                        Some("config-schema.schema"),
                        limits,
                        err,
                        None,
                    )
                })?;

            let (guest_res,) = match func.call_async(&mut *store, ()).await {
                Ok(res) => {
                    store.data_mut().flush_stdio();
                    res
                }
                Err(err) => {
                    let stderr_excerpt = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                    return Err(contextualize_wasmtime_error(
                        plugin_name,
                        WasmLifecycleStage::Init,
                        Some("config-schema.schema"),
                        limits,
                        err,
                        stderr_excerpt,
                    ));
                }
            };

            let Some(wit_schema) = guest_res.map_err(|msg| {
                WasmHostError::GuestError(msg)
                    .with_context(WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init))
            })?
            else {
                return Ok(None);
            };
            let estimated = estimate_wit_config_schema_bytes(&wit_schema);
            if estimated > limits.max_payload_bytes {
                return Err(WasmHostError::InvalidManifest(format!(
                    "guest config schema payload ({estimated} bytes) exceeds max_payload_bytes ({})",
                    limits.max_payload_bytes
                )));
            }
            let schema = from_wit_config_schema(wit_schema);
            schema.validate()?;
            Ok(Some(Arc::new(schema)))
        }
    }
}

pub(super) struct InstanceFactory {
    pub(super) engine: Engine,
    pub(super) plugin_pre: Arc<VersionedPluginPre>,
    #[allow(dead_code)]
    pub(super) digest: Blake3Hash,
    pub(super) guest_schema: GuestSchemaCell,
    pub(super) manifest_schema: Option<Arc<WasmConfigSchema>>,
    pub(super) plugin_name: Arc<str>,
    pub(super) ctx: Context,
    pub(super) inject: Inject,
    pub(super) limits: WasmResourceLimits,
    pub(super) wasi_policy: WasmWasiPolicy,
    pub(super) fs_scope: Option<WasmFsScope>,
    pub(super) logger: Option<Arc<LoggerService>>,
    pub(super) capabilities: WasmCapabilitySet,
    pub(super) capability_source: CapabilitySource,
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
        let abi_version = self.plugin_pre.abi_version();
        if let Some(schema) = self.manifest_schema.as_deref() {
            match abi_version {
                WasmPluginAbiVersion::V0_1_0 => {
                    schema.validate_postcard_config(&self.plugin_name, &self.config_bytes)?;
                }
                WasmPluginAbiVersion::V0_2_0 => {
                    schema.validate_config_entries(&self.plugin_name, &self.config_entries)?;
                }
            }
        }

        let state = WasmStoreState::new_with_capabilities(
            Arc::clone(&self.plugin_name),
            self.ctx.clone(),
            self.inject.clone(),
            &self.limits,
            &self.wasi_policy,
            self.fs_scope.clone(),
            &self.capabilities,
            self.capability_source,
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
            .set_fuel(self.limits.effective_init_fuel().unwrap_or(u64::MAX))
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

        let instance = match self
            .plugin_pre
            .instance_pre()
            .instantiate_async(&mut store)
            .await
        {
            Ok(instance) => instance,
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
        };

        let guest_schema = if let Some(cached) = self.guest_schema.get() {
            cached.clone()
        } else {
            let probed = probe_guest_schema_on_instance(
                &mut store,
                &instance,
                abi_version,
                &self.plugin_name,
                &self.limits,
            )
            .await?;
            let _ = self.guest_schema.set(probed.clone());
            self.guest_schema.get().cloned().unwrap_or(probed)
        };

        if let Some(schema) = guest_schema.as_deref() {
            match abi_version {
                WasmPluginAbiVersion::V0_1_0 => {
                    schema.validate_postcard_config(&self.plugin_name, &self.config_bytes)?;
                }
                WasmPluginAbiVersion::V0_2_0 => {
                    schema.validate_config_entries(&self.plugin_name, &self.config_entries)?;
                }
            }
        }

        let bindings = match self.plugin_pre.as_ref() {
            VersionedPluginPre::V0_1_0(_) => {
                Plugin::new(&mut store, &instance).map(VersionedPlugin::V0_1_0)
            }
            VersionedPluginPre::V0_2_0(_) => {
                v2::Plugin::new(&mut store, &instance).map(VersionedPlugin::V0_2_0)
            }
        }
        .map_err(|err| {
            let stderr_excerpt = store.data_mut().flush_stdio_and_take_stderr_excerpt();
            contextualize_wasmtime_error(
                &self.plugin_name,
                WasmLifecycleStage::Instantiate,
                None,
                &self.limits,
                err,
                stderr_excerpt,
            )
        })?;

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
    pub(super) idle: Mutex<Vec<LivePluginInstance>>,
    pub(super) disposed: AtomicBool,
    pub(super) resources: Arc<PluginResourceRegistry>,
    pub(super) factory: InstanceFactory,
}

impl InstancePool {
    pub(super) fn lock_idle(&self) -> MutexGuard<'_, Vec<LivePluginInstance>> {
        self.idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
