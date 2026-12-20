use crate::abi::{decode_postcard, encode_postcard, WasmPluginConfig};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
use crate::host::{Plugin, WasmFsScope, WasmStoreState};
use crate::limits::{StoreDropTracker, WasmResourceLimits, DEFAULT_EVENT_QUEUE_CAPACITY};
use cordis_core::{Component, ComponentRegistry, CoreError, EffectOutput, Fiber, Inject};
use serde::{de::DeserializeOwned, Serialize};
use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use wasmtime::component::{Component as WasmComponent, Linker};
use wasmtime::{Config, Engine, Store, Trap, UpdateDeadline};

/// File extensions forbidden across all Cordis plugin loaders (native addons).
pub const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] = &["node", "so", "dylib", "dll", "pyd", "sl"];

/// Rejects forbidden native addon file paths.
fn reject_native_addon_path(path: &Path) -> Result<(), WasmHostError> {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if FORBIDDEN_NATIVE_EXTENSIONS.contains(&lower.as_str()) {
            return Err(WasmHostError::NativeAddonForbidden {
                path: path.to_path_buf(),
            });
        }
    }
    Ok(())
}

/// Compiled WebAssembly Component Model artifact ready for instantiation inside
/// one or more `cordis-core` fibers.
#[derive(Clone)]
pub struct CompiledWasmPlugin {
    name: String,
    component: WasmComponent,
}

impl CompiledWasmPlugin {
    /// Returns the logical plugin name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the underlying compiled [`wasmtime::component::Component`].
    pub fn wasm_component(&self) -> &WasmComponent {
        &self.component
    }
}

struct LivePluginInstance {
    store: Store<WasmStoreState>,
    bindings: Plugin,
    limits: WasmResourceLimits,
    aborted: Arc<AtomicBool>,
    tick_epoch: Arc<AtomicU64>,
    deadline_tick: Arc<AtomicU64>,
    disposed: bool,
}

impl LivePluginInstance {
    fn arm_epoch_deadline(&mut self) {
        arm_store_epoch_deadline(
            &mut self.store,
            &self.tick_epoch,
            &self.deadline_tick,
            self.limits.epoch_deadline,
        );
    }
}

fn arm_store_epoch_deadline(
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

/// Handle to a running WASM plugin instance inside a `cordis-core` [`Fiber`].
///
/// Allows host code (such as the `ntex` HTTP bridge or tests) to inspect the
/// `postcard`-encoded initialization output and invoke `lifecycle.on-event`
/// with binary `postcard` payloads.
#[derive(Clone)]
pub struct WasmPluginHandle {
    plugin_name: String,
    init_output: Vec<u8>,
    instance: Arc<AsyncMutex<Option<LivePluginInstance>>>,
}

impl WasmPluginHandle {
    /// Returns the plugin name.
    pub fn name(&self) -> &str {
        &self.plugin_name
    }

    /// Returns the raw `postcard`-encoded bytes returned by `lifecycle.init`.
    pub fn init_output_bytes(&self) -> &[u8] {
        &self.init_output
    }

    /// Decodes the `postcard`-encoded output returned by `lifecycle.init`.
    pub fn decode_init_output<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
        decode_postcard(&self.init_output).map_err(|err| {
            err.with_context(WasmErrorContext::new(
                &self.plugin_name,
                WasmLifecycleStage::Decode,
            ))
        })
    }

    /// Invokes guest `lifecycle.on-event` with raw `postcard` payload bytes.
    pub async fn call_event(
        &self,
        event_name: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, WasmHostError> {
        self.call_event_with_hops(event_name, payload, 0).await
    }

    async fn call_event_with_hops(
        &self,
        event_name: &str,
        payload: Vec<u8>,
        hops: u8,
    ) -> Result<Vec<u8>, WasmHostError> {
        let mut guard = self.instance.lock().await;
        let live = guard.as_mut().ok_or_else(|| {
            WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name))
                .with_context(
                    WasmErrorContext::new(&self.plugin_name, WasmLifecycleStage::Event)
                        .with_event(event_name),
                )
        })?;
        if live.aborted.load(Ordering::Acquire) {
            return Err(WasmHostError::GuestError(format!(
                "plugin \"{}\" has been aborted",
                self.plugin_name
            ))
            .with_context(
                WasmErrorContext::new(&self.plugin_name, WasmLifecycleStage::Event)
                    .with_event(event_name),
            ));
        }
        live.store
            .set_fuel(live.limits.initial_fuel.unwrap_or(u64::MAX))
            .map_err(|err| {
                contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Event,
                    Some(event_name),
                    &live.limits,
                    err,
                )
            })?;
        live.arm_epoch_deadline();
        live.store.data_mut().set_active_event_hops(hops);
        let result = live
            .bindings
            .cordis_plugin_lifecycle()
            .call_on_event(&mut live.store, event_name, &payload)
            .await;
        live.store.data_mut().set_active_event_hops(0);
        let guest_result = result.map_err(|err| {
            contextualize_wasmtime_error(
                &self.plugin_name,
                WasmLifecycleStage::Event,
                Some(event_name),
                &live.limits,
                err,
            )
        })?;
        guest_result.map_err(|msg| {
            WasmHostError::GuestError(msg).with_context(
                WasmErrorContext::new(&self.plugin_name, WasmLifecycleStage::Event)
                    .with_event(event_name),
            )
        })
    }

    /// Invokes guest `lifecycle.on-event` with a typed `Serialize` payload and
    /// decodes the `postcard` response into `Res`.
    pub async fn call_event_typed<Req, Res>(
        &self,
        event_name: &str,
        request: &Req,
    ) -> Result<Res, WasmHostError>
    where
        Req: Serialize + ?Sized,
        Res: DeserializeOwned,
    {
        let encoded = encode_postcard(request)?;
        let response_bytes = self.call_event(event_name, encoded).await?;
        decode_postcard(&response_bytes).map_err(|err| {
            err.with_context(
                WasmErrorContext::new(&self.plugin_name, WasmLifecycleStage::Decode)
                    .with_event(event_name),
            )
        })
    }

    /// Returns `true` if the underlying Wasmtime store is still live.
    pub async fn is_alive(&self) -> bool {
        self.instance.lock().await.is_some()
    }
}

/// Observer attached to a [`WasmPluginLoader`] component to capture live handles
/// and observe Wasmtime `Store` drops across hot reloads and disposal.
#[derive(Clone, Default)]
pub struct WasmPluginObserver {
    drop_tracker: Arc<StoreDropTracker>,
    latest_handle: Arc<Mutex<Option<WasmPluginHandle>>>,
}

impl WasmPluginObserver {
    /// Creates a new [`WasmPluginObserver`].
    pub fn new() -> Self {
        Self {
            drop_tracker: StoreDropTracker::new(),
            latest_handle: Arc::new(Mutex::new(None)),
        }
    }

    /// Returns the [`StoreDropTracker`] observing all stores created for this observer.
    pub fn drop_tracker(&self) -> &Arc<StoreDropTracker> {
        &self.drop_tracker
    }

    /// Returns the most recently initialized [`WasmPluginHandle`], if any.
    pub fn latest_handle(&self) -> Option<WasmPluginHandle> {
        self.latest_handle.lock().unwrap().clone()
    }

    fn record_handle(&self, handle: WasmPluginHandle) {
        *self.latest_handle.lock().unwrap() = Some(handle);
    }
}

/// Compiles and loads sandboxed WebAssembly Component Model plugins into
/// `cordis-core::Component` values compatible with `ComponentRegistry::use_component_with`
/// and `ComponentRegistry::replace`.
#[derive(Clone)]
pub struct WasmPluginLoader {
    engine: Engine,
    linker: Arc<Linker<WasmStoreState>>,
    limits: WasmResourceLimits,
    fs_scope: Option<WasmFsScope>,
    allowed_events: Arc<HashSet<String>>,
    component_cache: Arc<Mutex<HashMap<[u8; 32], WasmComponent>>>,
    tick_epoch: Arc<AtomicU64>,
}

impl WasmPluginLoader {
    /// Creates a new [`WasmPluginLoader`] with the given [`WasmResourceLimits`].
    pub fn new(limits: WasmResourceLimits) -> Result<Self, WasmHostError> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.epoch_interruption(true);
        config.max_wasm_stack(limits.max_wasm_stack_bytes);

        let engine = Engine::new(&config)?;
        let mut linker = Linker::<WasmStoreState>::new(&engine);
        Plugin::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker, |state| state)?;

        let tick_epoch = Arc::new(AtomicU64::new(0));
        if let Some(interval) = limits.epoch_tick_interval {
            spawn_epoch_ticker(&engine, Arc::clone(&tick_epoch), interval);
        }

        Ok(Self {
            engine,
            linker: Arc::new(linker),
            limits,
            fs_scope: None,
            allowed_events: Arc::new(HashSet::new()),
            component_cache: Arc::new(Mutex::new(HashMap::new())),
            tick_epoch,
        })
    }

    /// Creates a new [`WasmPluginLoader`] with default resource limits.
    pub fn with_defaults() -> Result<Self, WasmHostError> {
        Self::new(WasmResourceLimits::default())
    }

    /// Attaches a capability-scoped [`WasmFsScope`] mediated by `cordis-fs`.
    pub fn with_fs_scope(mut self, fs_scope: WasmFsScope) -> Self {
        self.fs_scope = Some(fs_scope);
        self
    }

    /// Grants event capability for the given allowed event topics.
    ///
    /// Event `emit` and `subscribe` are deny-by-default unless topics are explicitly
    /// permitted via this builder method.
    pub fn with_allowed_events<I, S>(mut self, topics: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut allowed = (*self.allowed_events).clone();
        allowed.extend(topics.into_iter().map(Into::into));
        self.allowed_events = Arc::new(allowed);
        self
    }

    /// Returns the number of compiled components currently stored in the content-addressed cache.
    pub fn cached_component_count(&self) -> usize {
        self.lock_cache().len()
    }

    fn lock_cache(&self) -> MutexGuard<'_, HashMap<[u8; 32], WasmComponent>> {
        self.component_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns the shared Wasmtime [`Engine`].
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Returns the configured [`WasmResourceLimits`].
    pub fn limits(&self) -> &WasmResourceLimits {
        &self.limits
    }

    /// Advances the Wasmtime engine epoch by 1 tick, interrupting any stores
    /// whose epoch deadline has been reached.
    pub fn increment_epoch(&self) {
        self.tick_epoch.fetch_add(1, Ordering::Release);
        self.engine.increment_epoch();
    }

    /// Compiles a `.wasm` binary (or `.wat` component text in tests) into a [`CompiledWasmPlugin`],
    /// reusing any previously compiled component matching the same content hash.
    pub fn compile_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let key = content_hash(bytes);
        if let Some(component) = self.lock_cache().get(&key).cloned() {
            return Ok(CompiledWasmPlugin { name, component });
        }
        let component = WasmComponent::new(&self.engine, bytes).map_err(|err| {
            WasmHostError::from(err)
                .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
        })?;
        let component = self
            .lock_cache()
            .entry(key)
            .or_insert_with(|| component.clone())
            .clone();
        Ok(CompiledWasmPlugin { name, component })
    }

    /// Async version of [`WasmPluginLoader::compile_bytes`] that checks the content-addressed
    /// component cache first and offloads Cranelift JIT compilation onto Tokio's blocking pool
    /// with zero extra buffer copies.
    pub async fn compile_bytes_async(
        &self,
        name: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let name = name.into();
        let key = content_hash(&bytes);
        if let Some(component) = self.lock_cache().get(&key).cloned() {
            return Ok(CompiledWasmPlugin { name, component });
        }

        let engine = self.engine.clone();
        let component = tokio::task::spawn_blocking(move || WasmComponent::new(&engine, &bytes))
            .await
            .map_err(|err| {
                WasmHostError::from(err)
                    .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
            })?
            .map_err(|err| {
                WasmHostError::from(err)
                    .with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile))
            })?;

        let component = self
            .lock_cache()
            .entry(key)
            .or_insert_with(|| component.clone())
            .clone();
        Ok(CompiledWasmPlugin { name, component })
    }

    /// Reads and compiles a `.wasm` plugin artifact from disk.
    ///
    /// Rejects native addons (`.node`, `.so`, `.dylib`, `.dll`) and non-`.wasm` files.
    pub fn compile_file(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = path.as_ref();
        reject_native_addon_path(path)?;

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if ext.as_deref() != Some("wasm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!("expected a .wasm component file, got {}", path.display()),
            });
        }

        let bytes = std::fs::read(path).map_err(|source| WasmHostError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !bytes.starts_with(b"\0asm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!(
                    "file {} does not start with WebAssembly magic header",
                    path.display()
                ),
            });
        }

        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("wasm-plugin")
            .to_owned();
        self.compile_bytes(name, &bytes)
    }

    /// Async version of [`WasmPluginLoader::compile_file`] using `tokio::fs`.
    pub async fn compile_file_async(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let path = path.as_ref();
        reject_native_addon_path(path)?;

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if ext.as_deref() != Some("wasm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!("expected a .wasm component file, got {}", path.display()),
            });
        }

        let bytes = tokio::fs::read(path)
            .await
            .map_err(|source| WasmHostError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if !bytes.starts_with(b"\0asm") {
            return Err(WasmHostError::InvalidArtifact {
                message: format!(
                    "file {} does not start with WebAssembly magic header",
                    path.display()
                ),
            });
        }

        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("wasm-plugin")
            .to_owned();
        self.compile_bytes_async(name, bytes).await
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
        let engine = self.engine.clone();
        let linker = Arc::clone(&self.linker);
        let limits = self.limits.clone();
        let fs_scope = self.fs_scope.clone();
        let allowed_events = Arc::clone(&self.allowed_events);
        let tick_epoch = Arc::clone(&self.tick_epoch);
        let plugin_name = compiled.name.clone();
        let wasm_component = compiled.component;
        let inject_for_exec = inject.clone();

        Component::from_executor(Arc::new(move |ctx, raw_config| {
            let engine = engine.clone();
            let linker = Arc::clone(&linker);
            let limits = limits.clone();
            let fs_scope = fs_scope.clone();
            let allowed_events = Arc::clone(&allowed_events);
            let tick_epoch = Arc::clone(&tick_epoch);
            let plugin_name = plugin_name.clone();
            let wasm_component = wasm_component.clone();
            let inject_for_exec = inject_for_exec.clone();
            let observer = observer.clone();

            Box::pin(async move {
                let config_bytes = extract_postcard_config(&raw_config)?;
                let (event_tx, mut event_rx) = mpsc::channel(DEFAULT_EVENT_QUEUE_CAPACITY);

                let state = WasmStoreState::new(
                    ctx.clone(),
                    inject_for_exec,
                    &limits,
                    fs_scope,
                    allowed_events,
                    event_tx,
                    observer.as_ref().map(WasmPluginObserver::drop_tracker),
                );
                let mut store = Store::new(&engine, state);
                store.limiter(|s| &mut s.limits);

                store
                    .set_fuel(limits.initial_fuel.unwrap_or(u64::MAX))
                    .map_err(|err| {
                        contextualize_wasmtime_error(
                            &plugin_name,
                            WasmLifecycleStage::Instantiate,
                            None,
                            &limits,
                            err,
                        )
                    })?;

                // Isolate epoch traps per plugin store: only trap when this plugin's
                // abort flag is set or its own tick deadline expires.
                let aborted = Arc::new(AtomicBool::new(false));
                let deadline_tick = Arc::new(AtomicU64::new(u64::MAX));
                let aborted_for_cb = Arc::clone(&aborted);
                let tick_epoch_for_cb = Arc::clone(&tick_epoch);
                let deadline_tick_for_cb = Arc::clone(&deadline_tick);
                store.epoch_deadline_callback(move |_store_ctx| {
                    if aborted_for_cb.load(Ordering::Acquire) {
                        return Ok(UpdateDeadline::Interrupt);
                    }
                    let deadline = deadline_tick_for_cb.load(Ordering::Acquire);
                    if deadline != u64::MAX && tick_epoch_for_cb.load(Ordering::Acquire) >= deadline
                    {
                        return Ok(UpdateDeadline::Interrupt);
                    }
                    Ok(UpdateDeadline::Continue(1))
                });
                arm_store_epoch_deadline(
                    &mut store,
                    &tick_epoch,
                    &deadline_tick,
                    limits.epoch_deadline,
                );

                // Tie epoch interruption directly to the owning Fiber's AbortSignal so
                // disposal or hot-reload interrupts only this plugin without trapping
                // healthy sibling plugins sharing the Engine.
                let engine_for_abort = engine.clone();
                let aborted_for_signal = Arc::clone(&aborted);
                ctx.fiber().signal().on_abort(move || {
                    aborted_for_signal.store(true, Ordering::Release);
                    engine_for_abort.increment_epoch();
                });

                let bindings = Plugin::instantiate_async(&mut store, &wasm_component, &linker)
                    .await
                    .map_err(|err| {
                        contextualize_wasmtime_error(
                            &plugin_name,
                            WasmLifecycleStage::Instantiate,
                            None,
                            &limits,
                            err,
                        )
                    })?;

                let init_output = bindings
                    .cordis_plugin_lifecycle()
                    .call_init(&mut store, &config_bytes)
                    .await
                    .map_err(|err| {
                        contextualize_wasmtime_error(
                            &plugin_name,
                            WasmLifecycleStage::Init,
                            None,
                            &limits,
                            err,
                        )
                    })?
                    .map_err(|msg| {
                        WasmHostError::GuestError(msg).with_context(WasmErrorContext::new(
                            &plugin_name,
                            WasmLifecycleStage::Init,
                        ))
                    })?;

                let live_slot = Arc::new(AsyncMutex::new(Some(LivePluginInstance {
                    store,
                    bindings,
                    limits: limits.clone(),
                    aborted,
                    tick_epoch,
                    deadline_tick,
                    disposed: false,
                })));

                let handle = WasmPluginHandle {
                    plugin_name: plugin_name.clone(),
                    init_output,
                    instance: Arc::clone(&live_slot),
                };

                if let Some(obs) = &observer {
                    obs.record_handle(handle.clone());
                }

                // Spawn a fiber-scoped delivery task draining subscribed WasmEvent frames
                // into guest `lifecycle.on-event` asynchronously to avoid re-entrant Store locks.
                let delivery_handle = handle.clone();
                let delivery_task = tokio::spawn(async move {
                    while let Some(envelope) = event_rx.recv().await {
                        if delivery_handle
                            .call_event_with_hops(
                                &envelope.event_name,
                                envelope.payload,
                                envelope.hops,
                            )
                            .await
                            .is_err()
                            && !delivery_handle.is_alive().await
                        {
                            break;
                        }
                    }
                });

                // Register the live handle in an async disposer so Fiber teardown or
                // `ComponentRegistry::replace` stops event delivery, calls
                // `lifecycle.dispose()`, drops the `wasmtime::Store` unconditionally,
                // and propagates any disposal failure as a contextualized `CoreError`.
                let dispose_plugin_name = plugin_name.clone();
                Ok(EffectOutput::async_disposer(move || {
                    let dispose_plugin_name = dispose_plugin_name.clone();
                    Box::pin(async move {
                        delivery_task.abort();
                        let _ = delivery_task.await;

                        let mut dispose_err: Option<WasmHostError> = None;
                        let mut guard = live_slot.lock().await;
                        if let Some(mut live) = guard.take() {
                            if !live.disposed {
                                live.disposed = true;
                                // Clear the abort flag so `lifecycle.dispose()` can run
                                // with its dedicated fuel and epoch budget.
                                live.aborted.store(false, Ordering::Release);
                                if let Err(err) = live
                                    .store
                                    .set_fuel(live.limits.dispose_fuel.unwrap_or(u64::MAX))
                                {
                                    dispose_err = Some(contextualize_wasmtime_error(
                                        &dispose_plugin_name,
                                        WasmLifecycleStage::Dispose,
                                        None,
                                        &live.limits,
                                        err,
                                    ));
                                } else {
                                    live.arm_epoch_deadline();
                                    match live
                                        .bindings
                                        .cordis_plugin_lifecycle()
                                        .call_dispose(&mut live.store)
                                        .await
                                    {
                                        Ok(Ok(())) => {}
                                        Ok(Err(msg)) => {
                                            dispose_err =
                                                Some(WasmHostError::GuestError(msg).with_context(
                                                    WasmErrorContext::new(
                                                        &dispose_plugin_name,
                                                        WasmLifecycleStage::Dispose,
                                                    ),
                                                ));
                                        }
                                        Err(err) => {
                                            dispose_err = Some(contextualize_wasmtime_error(
                                                &dispose_plugin_name,
                                                WasmLifecycleStage::Dispose,
                                                None,
                                                &live.limits,
                                                err,
                                            ));
                                        }
                                    }
                                }
                            }
                            // `live` (and its `wasmtime::Store<WasmStoreState>`) drops unconditionally
                            // BEFORE returning any disposal error so `StoreDropTracker::all_dropped()`
                            // stays deterministic.
                            drop(live);
                        }
                        drop(guard);

                        if let Some(err) = dispose_err {
                            return Err(CoreError::from(err));
                        }
                        Ok(())
                    })
                }))
            })
        }))
        .with_name(compiled.name)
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
        let new_component = self.into_component_with_observer(new_compiled, new_inject, observer);
        let fibers = registry.replace(old_component, new_component.clone());
        (new_component, fibers)
    }
}

fn classify_wasmtime_error(
    err: &wasmtime::Error,
    limits: &WasmResourceLimits,
    stage: WasmLifecycleStage,
) -> WasmTrapKind {
    let trap = err.downcast_ref::<Trap>().copied().or_else(|| {
        err.chain()
            .find_map(|cause| cause.downcast_ref::<Trap>().copied())
    });

    if let Some(trap) = trap {
        return match trap {
            Trap::OutOfFuel => WasmTrapKind::OutOfFuel {
                budget: match stage {
                    WasmLifecycleStage::Dispose => limits.dispose_fuel,
                    _ => limits.initial_fuel,
                },
            },
            Trap::Interrupt => WasmTrapKind::EpochInterrupted {
                deadline_ticks: limits.epoch_deadline,
            },
            Trap::UnreachableCodeReached => WasmTrapKind::Unreachable,
            other => WasmTrapKind::Other {
                detail: other.to_string(),
            },
        };
    }

    for cause in err.chain() {
        let msg = cause.to_string();
        if msg.contains("growing memory")
            || msg.contains("memory growth")
            || msg.contains("memory minimum size")
            || msg.contains("memory limit")
        {
            return WasmTrapKind::MemoryLimitExceeded {
                max_memory_bytes: limits.max_memory_bytes,
            };
        }
    }

    WasmTrapKind::Other {
        detail: err.root_cause().to_string(),
    }
}

fn contextualize_wasmtime_error(
    plugin_name: &str,
    stage: WasmLifecycleStage,
    event_name: Option<&str>,
    limits: &WasmResourceLimits,
    err: wasmtime::Error,
) -> WasmHostError {
    let trap = classify_wasmtime_error(&err, limits, stage);
    let mut context = WasmErrorContext::new(plugin_name, stage).with_trap(trap);
    if let Some(event_name) = event_name {
        context = context.with_event(event_name);
    }
    WasmHostError::Wasmtime(err).with_context(context)
}

fn spawn_epoch_ticker(engine: &Engine, tick_epoch: Arc<AtomicU64>, interval: Duration) {
    let interval = interval.max(Duration::from_nanos(1));
    let engine_weak = engine.weak();
    let _ = std::thread::Builder::new()
        .name("cordis-wasm-epoch-ticker".to_owned())
        .spawn(move || loop {
            std::thread::sleep(interval);
            let Some(engine) = engine_weak.upgrade() else {
                break;
            };
            tick_epoch.fetch_add(1, Ordering::Release);
            engine.increment_epoch();
        });
}

fn extract_postcard_config(raw: &Arc<dyn Any + Send + Sync>) -> Result<Vec<u8>, CoreError> {
    if let Some(cfg) = raw.downcast_ref::<WasmPluginConfig>() {
        return Ok(cfg.as_bytes().to_vec());
    }
    if let Some(bytes) = raw.downcast_ref::<Vec<u8>>() {
        return Ok(bytes.clone());
    }
    if raw.downcast_ref::<()>().is_some() {
        return Ok(Vec::new());
    }
    Err(CoreError::custom(
        "WASM plugin config must be WasmPluginConfig, Vec<u8>, or () (postcard binary only)",
    ))
}

/// Computes a FIPS 180-4 SHA-256 content hash for keying compiled `.wasm` components
/// without introducing external crate dependencies.
fn content_hash(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |state: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(hh);
    };

    let (chunks, rem) = data.as_chunks::<64>();
    for block in chunks {
        compress(&mut h, block);
    }

    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_bits = (data.len() as u64).wrapping_mul(8);
    let pad_len = if rem.len() + 1 + 8 <= 64 { 64 } else { 128 };
    pad[pad_len - 8..pad_len].copy_from_slice(&total_bits.to_be_bytes());

    let first: &[u8; 64] = pad[..64].try_into().expect("64-byte block");
    compress(&mut h, first);
    if pad_len == 128 {
        let second: &[u8; 64] = pad[64..128].try_into().expect("64-byte block");
        compress(&mut h, second);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
