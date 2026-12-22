use super::cache::CompiledWasmPlugin;
use super::handle::{WasmPluginHandle, WasmPluginHandleSlot, WasmPluginObserver};
use super::helpers::{
    contextualize_wasmtime_error, extract_postcard_config, extract_typed_config,
    record_wasm_ledger_event, report_delivery_error,
};
use super::instance::{
    InstanceFactory, InstancePool, LivePluginInstance, arm_store_epoch_deadline,
    effective_fuel_async_yield_interval,
};
use super::runtime::WasmPluginLoader;
use crate::abi::{WasmConfigEntry, WasmPluginAbiVersion, decode_postcard};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{
    OutboundHostMatcher, PluginResourceRegistry, SharedWasmEvent, VersionedPlugin, WasmFsScope,
    WasmStoreState,
};
use crate::limits::WasmResourceLimits;
use crate::manifest::{WasmConfigSchema, WasmPluginManifest, WasmWasiPolicy};
use cordis_core::{Component, ComponentRegistry, Context, CoreError, EffectOutput, Fiber, Inject};
use futures_util::future::join_all;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{Semaphore, mpsc};
use wasmtime::{Store, UpdateDeadline};

impl WasmPluginLoader {
    /// Probes the optional `cordis:plugin/config-schema@0.1.0` WIT export on a compiled plugin
    /// using a capability-empty, resource-bounded Wasmtime store.
    ///
    /// Returns `Ok(None)` when the plugin omits `config-schema` or returns empty bytes, and
    /// `Ok(Some(schema))` after decoding the `postcard` payload into [`WasmConfigSchema`] and
    /// running [`WasmConfigSchema::validate`].
    pub async fn inspect_guest_schema(
        &self,
        compiled: &CompiledWasmPlugin,
    ) -> Result<Option<WasmConfigSchema>, WasmHostError> {
        let (event_tx, _event_rx) = mpsc::channel(1);
        let schema_ctx = Context::new();
        let schema_resources =
            PluginResourceRegistry::new(&schema_ctx, self.limits.max_subscriptions);
        let state = WasmStoreState::new(
            Arc::from(compiled.name()),
            schema_ctx,
            Inject::default(),
            &self.limits,
            &WasmWasiPolicy::default(),
            None,
            Arc::new(HashSet::new()),
            None,
            None,
            Some(Arc::new(HashSet::new())),
            Some(Arc::new(HashSet::new())),
            event_tx,
            None,
            None,
            schema_resources,
            None,
            self.logger.clone(),
        );
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(self.limits.initial_fuel.unwrap_or(u64::MAX))
            .map_err(|err| {
                contextualize_wasmtime_error(
                    compiled.name(),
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
                    compiled.name(),
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    err,
                    None,
                )
            })?;

        let deadline_tick = Arc::new(AtomicU64::new(u64::MAX));
        let tick_epoch_for_cb = Arc::clone(&self.tick_epoch);
        let deadline_tick_for_cb = Arc::clone(&deadline_tick);
        store.epoch_deadline_callback(move |_store_ctx| {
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

        let instance = match compiled
            .plugin_pre
            .instance_pre()
            .instantiate_async(&mut store)
            .await
        {
            Ok(instance) => instance,
            Err(err) => {
                let stderr_excerpt = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                return Err(contextualize_wasmtime_error(
                    compiled.name(),
                    WasmLifecycleStage::Instantiate,
                    None,
                    &self.limits,
                    err,
                    stderr_excerpt,
                ));
            }
        };

        let schema_interface = match compiled.abi_version() {
            WasmPluginAbiVersion::V0_1_0 => "cordis:plugin/config-schema@0.1.0",
            WasmPluginAbiVersion::V0_2_0 => "cordis:plugin/config-schema@0.2.0",
        };
        let Some(iface_idx) = instance.get_export_index(&mut store, None, schema_interface) else {
            return Ok(None);
        };
        let Some(func_idx) = instance.get_export_index(&mut store, Some(&iface_idx), "schema")
        else {
            return Ok(None);
        };

        let func = instance
            .get_typed_func::<(), (Result<Vec<u8>, String>,)>(&mut store, func_idx)
            .map_err(|err| {
                contextualize_wasmtime_error(
                    compiled.name(),
                    WasmLifecycleStage::Init,
                    Some("config-schema.schema"),
                    &self.limits,
                    err,
                    None,
                )
            })?;

        let (guest_res,) = match func.call_async(&mut store, ()).await {
            Ok(res) => {
                store.data_mut().flush_stdio();
                res
            }
            Err(err) => {
                let stderr_excerpt = store.data_mut().flush_stdio_and_take_stderr_excerpt();
                return Err(contextualize_wasmtime_error(
                    compiled.name(),
                    WasmLifecycleStage::Init,
                    Some("config-schema.schema"),
                    &self.limits,
                    err,
                    stderr_excerpt,
                ));
            }
        };

        let bytes = guest_res.map_err(|msg| {
            WasmHostError::GuestError(msg).with_context(WasmErrorContext::new(
                compiled.name(),
                WasmLifecycleStage::Init,
            ))
        })?;
        if bytes.len() > self.limits.max_payload_bytes {
            return Err(WasmHostError::InvalidManifest(format!(
                "guest config schema payload ({} bytes) exceeds max_payload_bytes ({})",
                bytes.len(),
                self.limits.max_payload_bytes
            )));
        }
        if bytes.is_empty() {
            return Ok(None);
        }
        let schema: WasmConfigSchema = decode_postcard(&bytes)?;
        schema.validate()?;
        Ok(Some(schema))
    }

    /// Wraps a [`CompiledWasmPlugin`] into a `cordis-core::Component` compatible with
    /// [`ComponentRegistry::use_component_with`] and [`ComponentRegistry::replace`].
    pub fn into_component(&self, compiled: CompiledWasmPlugin, inject: Inject) -> Component {
        self.into_component_with_observer(compiled, inject, None)
    }

    /// Same as [`WasmPluginLoader::into_component`], attaching an optional
    /// [`WasmPluginObserver`] to inspect live handles and store drop counts.
    pub fn into_component_with_observer(
        &self,
        compiled: CompiledWasmPlugin,
        inject: Inject,
        observer: Option<WasmPluginObserver>,
    ) -> Component {
        self.build_component(
            compiled,
            inject,
            self.limits.clone(),
            self.wasi_policy.clone(),
            self.fs_scope.clone(),
            Arc::clone(&self.allowed_events),
            None,
            None,
            Some(Arc::new(HashSet::new())),
            Some(Arc::new(HashSet::new())),
            observer,
        )
    }

    /// Wraps a [`CompiledWasmPlugin`] into a `cordis-core::Component` bound to its own
    /// per-plugin [`WasmPluginManifest`] rather than cloning loader-wide globals.
    ///
    /// - `allowed_events`, `allowed_outbound_hosts`, `allowed_env`, `allowed_kv_stores`,
    ///   and `allowed_variables` are strictly taken from `manifest` (deny-by-default).
    /// - `limits` is clamped against this loader's host-level ceilings.
    /// - `fs_root` (if specified) is confined strictly inside this loader's workspace `WasmFsScope`.
    pub fn into_component_with_manifest(
        &self,
        mut compiled: CompiledWasmPlugin,
        manifest: &WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
    ) -> Result<Component, WasmHostError> {
        manifest.validate()?;
        let limits = self.resolve_manifest_limits(manifest)?;
        let wasi_policy = self.resolve_manifest_wasi_policy_with_limits(manifest, &limits)?;
        let fs_scope = self.resolve_manifest_fs_scope(manifest)?;
        let allowed_events = Arc::new(manifest.allowed_events.clone());
        let allowed_outbound_hosts = Arc::new(OutboundHostMatcher::compile(
            manifest.allowed_outbound_hosts.iter().map(String::as_str),
        )?);
        let allowed_env = Arc::new(manifest.allowed_env.clone());
        let allowed_kv_stores = Arc::new(manifest.allowed_kv_stores.clone());
        let allowed_variables = Arc::new(manifest.allowed_variables.clone());
        let inject = manifest.to_inject();
        if !manifest.name.trim().is_empty() {
            compiled.name = manifest.name.clone();
        }
        Ok(self.build_component(
            compiled,
            inject,
            limits,
            wasi_policy,
            fs_scope,
            allowed_events,
            Some(allowed_outbound_hosts),
            Some(allowed_env),
            Some(allowed_kv_stores),
            Some(allowed_variables),
            observer,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_component(
        &self,
        compiled: CompiledWasmPlugin,
        inject: Inject,
        limits: WasmResourceLimits,
        wasi_policy: WasmWasiPolicy,
        fs_scope: Option<WasmFsScope>,
        allowed_events: Arc<HashSet<String>>,
        allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
        allowed_env: Option<Arc<HashSet<String>>>,
        allowed_kv_stores: Option<Arc<HashSet<String>>>,
        allowed_variables: Option<Arc<HashSet<String>>>,
        observer: Option<WasmPluginObserver>,
    ) -> Component {
        let engine = self.engine.clone();
        let logger = self.logger.clone();
        let tick_epoch = Arc::clone(&self.tick_epoch);
        let ledger = Arc::clone(&self.ledger);
        let plugin_name: Arc<str> = Arc::from(compiled.name.as_str());
        let component_name = compiled.name;
        let plugin_digest = compiled.digest;
        let plugin_signer_key_id = compiled.signer_key_id;
        let plugin_pre = compiled.plugin_pre;
        let inject_for_exec = inject.clone();

        Component::from_executor(Arc::new(move |ctx, raw_config| {
            let engine = engine.clone();
            let logger = logger.clone();
            let limits = limits.clone();
            let wasi_policy = wasi_policy.clone();
            let fs_scope = fs_scope.clone();
            let allowed_events = Arc::clone(&allowed_events);
            let allowed_outbound_hosts = allowed_outbound_hosts.clone();
            let allowed_env = allowed_env.clone();
            let allowed_kv_stores = allowed_kv_stores.clone();
            let allowed_variables = allowed_variables.clone();
            let tick_epoch = Arc::clone(&tick_epoch);
            let ledger = Arc::clone(&ledger);
            let plugin_name = Arc::clone(&plugin_name);
            let plugin_pre = Arc::clone(&plugin_pre);
            let inject_for_exec = inject_for_exec.clone();
            let observer = observer.clone();

            Box::pin(async move {
                let (config_bytes, config_entries): (Arc<[u8]>, Arc<[WasmConfigEntry]>) =
                    match plugin_pre.abi_version() {
                        WasmPluginAbiVersion::V0_1_0 => (
                            Arc::from(extract_postcard_config(&raw_config)?),
                            Arc::from([]),
                        ),
                        WasmPluginAbiVersion::V0_2_0 => (
                            Arc::from([]),
                            Arc::from(extract_typed_config(&raw_config, limits.max_payload_bytes)?),
                        ),
                    };
                let queue_capacity = limits.event_queue_capacity.max(1);
                let (event_tx, mut event_rx) = mpsc::channel(queue_capacity);

                let aborted = Arc::new(AtomicBool::new(false));
                // Tie epoch interruption directly to the owning Fiber's AbortSignal so
                // disposal or hot-reload interrupts only this plugin without trapping
                // healthy sibling plugins sharing the Engine.
                let engine_for_abort = engine.clone();
                let aborted_for_signal = Arc::clone(&aborted);
                ctx.fiber().signal().on_abort(move || {
                    aborted_for_signal.store(true, Ordering::Release);
                    engine_for_abort.increment_epoch();
                });

                let handle_slot = WasmPluginHandleSlot::new();
                let resources = PluginResourceRegistry::new(&ctx, limits.max_subscriptions);

                let factory = InstanceFactory {
                    engine,
                    plugin_pre,
                    plugin_name: Arc::clone(&plugin_name),
                    ctx: ctx.clone(),
                    inject: inject_for_exec,
                    limits: limits.clone(),
                    wasi_policy,
                    fs_scope,
                    logger,
                    allowed_events,
                    allowed_outbound_hosts,
                    allowed_env,
                    allowed_kv_stores,
                    allowed_variables,
                    event_tx,
                    observer: observer.clone(),
                    handle_slot: handle_slot.clone(),
                    resources: Arc::clone(&resources),
                    tick_epoch,
                    aborted,
                    config_bytes,
                    config_entries,
                };

                let (initial_instance, init_output) = factory.instantiate_and_init().await?;
                let max_instances = limits.max_concurrent_instances.max(1);
                let mut idle = Vec::with_capacity(max_instances);
                idle.push(initial_instance);

                let pool = Arc::new(InstancePool {
                    max_instances,
                    permits: Arc::new(Semaphore::new(max_instances)),
                    idle: Mutex::new(idle),
                    disposed: AtomicBool::new(false),
                    resources,
                    factory,
                });

                let handle = WasmPluginHandle {
                    plugin_name: Arc::clone(&plugin_name),
                    init_output: Arc::from(init_output),
                    pool: Arc::clone(&pool),
                };
                handle_slot.set(handle.clone());

                if let Some(obs) = &observer {
                    obs.record_handle(handle.clone());
                }

                let load_kind = if plugin_signer_key_id.is_some() {
                    "wasm.load"
                } else {
                    "wasm.load.unsigned"
                };
                record_wasm_ledger_event(
                    &ledger,
                    load_kind,
                    &plugin_name,
                    plugin_digest,
                    plugin_signer_key_id,
                );

                // Spawn a fiber-scoped delivery task draining subscribed WasmEvent frames
                // into guest `lifecycle.on-event` asynchronously to avoid re-entrant Store locks.
                // When `max_instances > 1`, drives up to `max_instances` concurrent deliveries
                // via a bounded `JoinSet` while preserving channel backpressure and clean draining.
                // Every `Err(WasmHostError)` while the handle remains alive is surfaced to
                // `WasmPluginObserver` and emitted via `ErrorEvent` (with stderr fallback).
                let delivery_handle = handle.clone();
                let delivery_ctx = ctx.clone();
                let delivery_observer = observer.clone();
                let delivery_task = tokio::spawn(async move {
                    if max_instances == 1 {
                        while let Some(envelope) = event_rx.recv().await {
                            if !delivery_handle.is_alive().await {
                                break;
                            }
                            let dispatch_res = if let Some(fs_event) = &envelope.fs_watch_event {
                                delivery_handle
                                    .call_fs_watch(&envelope.event_name, fs_event)
                                    .await
                                    .map(|()| Vec::new())
                            } else {
                                delivery_handle
                                    .call_event_with_hops(
                                        &envelope.event_name,
                                        &envelope.payload,
                                        envelope.hops,
                                    )
                                    .await
                            };
                            if let Err(err) = dispatch_res {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                if let Some(obs) = &delivery_observer {
                                    obs.record_error(&err);
                                }
                                report_delivery_error(&delivery_ctx, &err);
                            }
                        }
                        return;
                    }

                    enum DeliveryStep {
                        Event(Option<SharedWasmEvent>),
                        Completed(Result<Result<Vec<u8>, WasmHostError>, tokio::task::JoinError>),
                    }

                    let mut in_flight: tokio::task::JoinSet<Result<Vec<u8>, WasmHostError>> =
                        tokio::task::JoinSet::new();
                    let mut rx_closed = false;

                    loop {
                        if !delivery_handle.is_alive().await {
                            break;
                        }

                        if rx_closed {
                            let Some(res) = in_flight.join_next().await else {
                                break;
                            };
                            if let Ok(Err(err)) = res {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                if let Some(obs) = &delivery_observer {
                                    obs.record_error(&err);
                                }
                                report_delivery_error(&delivery_ctx, &err);
                            }
                            continue;
                        }

                        if in_flight.len() >= max_instances {
                            // Backpressure: wait for an in-flight slot before polling `event_rx`.
                            if let Some(res) = in_flight.join_next().await
                                && let Ok(Err(err)) = res
                            {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                if let Some(obs) = &delivery_observer {
                                    obs.record_error(&err);
                                }
                                report_delivery_error(&delivery_ctx, &err);
                            }
                            continue;
                        }

                        let step = std::future::poll_fn(|cx| {
                            if !in_flight.is_empty()
                                && let std::task::Poll::Ready(Some(res)) =
                                    in_flight.poll_join_next(cx)
                            {
                                return std::task::Poll::Ready(DeliveryStep::Completed(res));
                            }
                            match event_rx.poll_recv(cx) {
                                std::task::Poll::Ready(ev) => {
                                    std::task::Poll::Ready(DeliveryStep::Event(ev))
                                }
                                std::task::Poll::Pending => std::task::Poll::Pending,
                            }
                        })
                        .await;

                        match step {
                            DeliveryStep::Event(Some(envelope)) => {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                let handle = delivery_handle.clone();
                                in_flight.spawn(async move {
                                    if let Some(fs_event) = &envelope.fs_watch_event {
                                        handle
                                            .call_fs_watch(&envelope.event_name, fs_event)
                                            .await
                                            .map(|()| Vec::new())
                                    } else {
                                        handle
                                            .call_event_with_hops(
                                                &envelope.event_name,
                                                &envelope.payload,
                                                envelope.hops,
                                            )
                                            .await
                                    }
                                });
                            }
                            DeliveryStep::Event(None) => {
                                rx_closed = true;
                            }
                            DeliveryStep::Completed(Ok(Err(err))) => {
                                if !delivery_handle.is_alive().await {
                                    break;
                                }
                                if let Some(obs) = &delivery_observer {
                                    obs.record_error(&err);
                                }
                                report_delivery_error(&delivery_ctx, &err);
                            }
                            DeliveryStep::Completed(Ok(Ok(_)))
                            | DeliveryStep::Completed(Err(_)) => {}
                        }
                    }
                });

                // Register the live pool in an async disposer so Fiber teardown or
                // `ComponentRegistry::replace` stops event delivery, drains all in-flight
                // and idle slots, calls `lifecycle.dispose()` on every live instance,
                // drops all `wasmtime::Store` values unconditionally, and propagates any
                // disposal failure as a contextualized `CoreError`.
                let dispose_plugin_name = Arc::clone(&plugin_name);
                let dispose_handle_slot = handle_slot.clone();
                let dispose_ledger = Arc::clone(&ledger);
                Ok(EffectOutput::async_disposer(move || {
                    let dispose_plugin_name = Arc::clone(&dispose_plugin_name);
                    let dispose_handle_slot = dispose_handle_slot.clone();
                    let dispose_ledger = Arc::clone(&dispose_ledger);
                    let pool = Arc::clone(&pool);
                    Box::pin(async move {
                        pool.disposed.store(true, Ordering::Release);
                        dispose_handle_slot.clear();
                        pool.resources.drain_all();
                        delivery_task.abort();
                        let _ = delivery_task.await;

                        // Wait for any in-flight calls to finish or abort and release their permits,
                        // then close the semaphore so no further checkouts can occur.
                        let max_permits = u32::try_from(pool.max_instances).unwrap_or(u32::MAX);
                        let drained_permits = pool.permits.acquire_many(max_permits).await.ok();
                        pool.permits.close();
                        drop(drained_permits);

                        let instances: Vec<LivePluginInstance> = {
                            let mut idle = pool.lock_idle();
                            std::mem::take(&mut *idle)
                        };

                        // Clear the abort flag once so all concurrent `lifecycle.dispose()` calls
                        // run with their dedicated fuel and epoch budgets.
                        pool.factory.aborted.store(false, Ordering::Release);

                        let dispose_futures = instances.into_iter().map(|mut live| {
                            let dispose_plugin_name = Arc::clone(&dispose_plugin_name);
                            async move {
                                let mut err_out: Option<WasmHostError> = None;
                                if !live.disposed {
                                    live.disposed = true;
                                    if let Err(err) = live
                                        .store
                                        .set_fuel(live.limits.dispose_fuel.unwrap_or(u64::MAX))
                                    {
                                        err_out = Some(contextualize_wasmtime_error(
                                            &dispose_plugin_name,
                                            WasmLifecycleStage::Dispose,
                                            None,
                                            &live.limits,
                                            err,
                                            None,
                                        ));
                                    } else {
                                        live.arm_epoch_deadline();
                                        let dispose_result = match &live.bindings {
                                            VersionedPlugin::V0_1_0(plugin) => {
                                                plugin
                                                    .cordis_plugin_lifecycle()
                                                    .call_dispose(&mut live.store)
                                                    .await
                                            }
                                            VersionedPlugin::V0_2_0(plugin) => {
                                                plugin
                                                    .cordis_plugin_lifecycle()
                                                    .call_dispose(&mut live.store)
                                                    .await
                                            }
                                        };
                                        match dispose_result {
                                            Ok(Ok(())) => {
                                                live.store.data_mut().flush_stdio();
                                            }
                                            Ok(Err(msg)) => {
                                                live.store.data_mut().flush_stdio();
                                                err_out = Some(
                                                    WasmHostError::GuestError(msg).with_context(
                                                        WasmErrorContext::new(
                                                            dispose_plugin_name.as_ref(),
                                                            WasmLifecycleStage::Dispose,
                                                        ),
                                                    ),
                                                );
                                            }
                                            Err(err) => {
                                                let stderr_excerpt = live
                                                    .store
                                                    .data_mut()
                                                    .flush_stdio_and_take_stderr_excerpt();
                                                err_out = Some(contextualize_wasmtime_error(
                                                    &dispose_plugin_name,
                                                    WasmLifecycleStage::Dispose,
                                                    None,
                                                    &live.limits,
                                                    err,
                                                    stderr_excerpt,
                                                ));
                                            }
                                        }
                                    }
                                }
                                // `live` (and its `wasmtime::Store<WasmStoreState>`) drops
                                // unconditionally BEFORE returning so `StoreDropTracker::all_dropped()`
                                // stays deterministic.
                                drop(live);
                                err_out
                            }
                        });

                        let dispose_err =
                            join_all(dispose_futures).await.into_iter().flatten().next();

                        record_wasm_ledger_event(
                            &dispose_ledger,
                            "wasm.unload",
                            &dispose_plugin_name,
                            plugin_digest,
                            plugin_signer_key_id,
                        );

                        if let Some(err) = dispose_err {
                            return Err(CoreError::from(err));
                        }
                        Ok(())
                    })
                }))
            })
        }))
        .with_name(component_name)
        .with_inject(inject)
    }

    /// Hot-reloads a live `.wasm` plugin in place by compiling the replacement
    /// into a new `cordis-core::Component` and invoking [`ComponentRegistry::replace`].
    pub fn reload(
        &self,
        registry: &ComponentRegistry,
        old_component: &Component,
        new_compiled: CompiledWasmPlugin,
        new_inject: Inject,
        observer: Option<WasmPluginObserver>,
    ) -> (Component, Vec<Fiber>) {
        let plugin_name = new_compiled.name.clone();
        let digest = new_compiled.digest;
        let signer_key_id = new_compiled.signer_key_id;
        let new_component = self.into_component_with_observer(new_compiled, new_inject, observer);
        let fibers = registry.replace(old_component, new_component.clone());
        let kind = if signer_key_id.is_some() {
            "wasm.reload"
        } else {
            "wasm.reload.unsigned"
        };
        self.record_ledger_event(kind, &plugin_name, digest, signer_key_id);
        (new_component, fibers)
    }

    /// Cycle-safe hot reload of a live `.wasm` plugin using [`ComponentRegistry::try_replace`].
    ///
    /// If replacing `old_component` with `new_compiled` would introduce a circular dependency
    /// in the `cordis-core` dependency graph, returns `Err(WasmHostError::Core(CoreError::CircularDependency { .. }))`
    /// while leaving all live fibers and stores untouched.
    pub fn try_reload(
        &self,
        registry: &ComponentRegistry,
        old_component: &Component,
        new_compiled: CompiledWasmPlugin,
        new_inject: Inject,
        observer: Option<WasmPluginObserver>,
    ) -> Result<(Component, Vec<Fiber>), WasmHostError> {
        let plugin_name = new_compiled.name.clone();
        let digest = new_compiled.digest;
        let signer_key_id = new_compiled.signer_key_id;
        let new_component = self.into_component_with_observer(new_compiled, new_inject, observer);
        let fibers = registry.try_replace(old_component, new_component.clone())?;
        let kind = if signer_key_id.is_some() {
            "wasm.reload"
        } else {
            "wasm.reload.unsigned"
        };
        self.record_ledger_event(kind, &plugin_name, digest, signer_key_id);
        Ok((new_component, fibers))
    }

    /// Atomically hot-reloads a batch of `.wasm` plugins using [`ComponentRegistry::try_replace_batch`].
    ///
    /// If the combined batch would introduce a circular dependency, returns
    /// `Err(WasmHostError::Core(CoreError::CircularDependency { .. }))` without mutating any
    /// live fibers or recording ledger reload events.
    pub fn reload_batch<I>(
        &self,
        registry: &ComponentRegistry,
        replacements: I,
    ) -> Result<(Vec<Component>, Vec<Fiber>), WasmHostError>
    where
        I: IntoIterator<
            Item = (
                Component,
                CompiledWasmPlugin,
                Inject,
                Option<WasmPluginObserver>,
            ),
        >,
    {
        let mut pairs = Vec::new();
        let mut new_components = Vec::new();
        let mut ledger_entries = Vec::new();

        for (old_component, new_compiled, new_inject, observer) in replacements {
            let plugin_name = new_compiled.name.clone();
            let digest = new_compiled.digest;
            let signer_key_id = new_compiled.signer_key_id;
            let new_component =
                self.into_component_with_observer(new_compiled, new_inject, observer);
            new_components.push(new_component.clone());
            pairs.push((old_component, new_component));
            ledger_entries.push((plugin_name, digest, signer_key_id));
        }

        let fibers = registry.try_replace_batch(pairs)?;
        for (plugin_name, digest, signer_key_id) in ledger_entries {
            let kind = if signer_key_id.is_some() {
                "wasm.reload"
            } else {
                "wasm.reload.unsigned"
            };
            self.record_ledger_event(kind, &plugin_name, digest, signer_key_id);
        }
        Ok((new_components, fibers))
    }

    /// Hot-reloads a live `.wasm` plugin in place while preserving its per-plugin
    /// [`WasmPluginManifest`] (`inject`, `allowed_events`, `fs_scope`, and clamped `limits`).
    ///
    /// Validates and resolves the manifest and checks for dependency cycles via
    /// [`ComponentRegistry::try_replace`] BEFORE mutating live fibers so any manifest
    /// or cycle error leaves `old_component` running untouched.
    pub fn reload_with_manifest(
        &self,
        registry: &ComponentRegistry,
        old_component: &Component,
        new_compiled: CompiledWasmPlugin,
        manifest: &WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
    ) -> Result<(Component, Vec<Fiber>), WasmHostError> {
        let plugin_name = if manifest.name.trim().is_empty() {
            new_compiled.name.clone()
        } else {
            manifest.name.clone()
        };
        let digest = new_compiled.digest;
        let signer_key_id = new_compiled.signer_key_id;
        let new_component = self.into_component_with_manifest(new_compiled, manifest, observer)?;
        let fibers = registry.try_replace(old_component, new_component.clone())?;
        let kind = if signer_key_id.is_some() {
            "wasm.reload"
        } else {
            "wasm.reload.unsigned"
        };
        self.record_ledger_event(kind, &plugin_name, digest, signer_key_id);
        Ok((new_component, fibers))
    }
}
