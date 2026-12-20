use crate::abi::{decode_postcard, encode_postcard, WasmPluginConfig};
use crate::error::WasmHostError;
use crate::host::{Plugin, WasmFsScope, WasmStoreState};
use crate::limits::{StoreDropTracker, WasmResourceLimits, DEFAULT_EVENT_QUEUE_CAPACITY};
use cordis_core::{Component, ComponentRegistry, CoreError, EffectOutput, Fiber, Inject};
use serde::{de::DeserializeOwned, Serialize};
use std::any::Any;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use wasmtime::component::{Component as WasmComponent, Linker};
use wasmtime::{Config, Engine, Store, UpdateDeadline};

/// File extensions forbidden across all Cordis plugin loaders (native addons).
pub const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] = &["node", "so", "dylib", "dll"];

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
        decode_postcard(&self.init_output)
    }

    /// Invokes guest `lifecycle.on-event` with raw `postcard` payload bytes.
    pub async fn call_event(
        &self,
        event_name: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, WasmHostError> {
        let mut guard = self.instance.lock().await;
        let live = guard.as_mut().ok_or_else(|| {
            WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name))
        })?;
        if live.aborted.load(Ordering::Acquire) {
            return Err(WasmHostError::GuestError(format!(
                "plugin \"{}\" has been aborted",
                self.plugin_name
            )));
        }
        live.store
            .set_fuel(live.limits.initial_fuel.unwrap_or(u64::MAX))?;
        live.arm_epoch_deadline();
        let result = live
            .bindings
            .cordis_plugin_lifecycle()
            .call_on_event(&mut live.store, event_name, &payload)
            .await?;
        result.map_err(WasmHostError::GuestError)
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
        decode_postcard(&response_bytes)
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
    tick_epoch: Arc<AtomicU64>,
}

impl WasmPluginLoader {
    /// Creates a new [`WasmPluginLoader`] with the given [`WasmResourceLimits`].
    pub fn new(limits: WasmResourceLimits) -> Result<Self, WasmHostError> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.epoch_interruption(true);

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

    /// Compiles a `.wasm` binary (or `.wat` component text in tests) into a [`CompiledWasmPlugin`].
    pub fn compile_bytes(
        &self,
        name: impl Into<String>,
        bytes: &[u8],
    ) -> Result<CompiledWasmPlugin, WasmHostError> {
        let component = WasmComponent::new(&self.engine, bytes)?;
        Ok(CompiledWasmPlugin {
            name: name.into(),
            component,
        })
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
        self.compile_bytes(name, &bytes)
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
        let tick_epoch = Arc::clone(&self.tick_epoch);
        let plugin_name = compiled.name.clone();
        let wasm_component = compiled.component;
        let inject_for_exec = inject.clone();

        Component::from_executor(Arc::new(move |ctx, raw_config| {
            let engine = engine.clone();
            let linker = Arc::clone(&linker);
            let limits = limits.clone();
            let fs_scope = fs_scope.clone();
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
                    event_tx,
                    observer.as_ref().map(WasmPluginObserver::drop_tracker),
                );
                let mut store = Store::new(&engine, state);
                store.limiter(|s| &mut s.limits);

                store
                    .set_fuel(limits.initial_fuel.unwrap_or(u64::MAX))
                    .map_err(WasmHostError::from)?;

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
                    .map_err(WasmHostError::from)?;

                let init_output = bindings
                    .cordis_plugin_lifecycle()
                    .call_init(&mut store, &config_bytes)
                    .await
                    .map_err(WasmHostError::from)?
                    .map_err(WasmHostError::GuestError)?;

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
                            .call_event(&envelope.event_name, envelope.payload)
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
                // `lifecycle.dispose()`, and drops the `wasmtime::Store` cleanly.
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        delivery_task.abort();
                        let _ = delivery_task.await;

                        let mut guard = live_slot.lock().await;
                        if let Some(mut live) = guard.take() {
                            if !live.disposed {
                                live.disposed = true;
                                // Clear the abort flag so `lifecycle.dispose()` can run
                                // with its dedicated fuel and epoch budget.
                                live.aborted.store(false, Ordering::Release);
                                let _ = live
                                    .store
                                    .set_fuel(live.limits.dispose_fuel.unwrap_or(u64::MAX));
                                live.arm_epoch_deadline();
                                let _ = live
                                    .bindings
                                    .cordis_plugin_lifecycle()
                                    .call_dispose(&mut live.store)
                                    .await;
                            }
                            // `live` (and its `wasmtime::Store<WasmStoreState>`) drops here.
                            drop(live);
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
