use super::helpers::{WasmEventDropHook, WasmPluginErrorHook, contextualize_wasmtime_error};
use super::instance::{InstancePool, LivePluginInstance};
use crate::abi::{
    FsWatchEvent, HttpRequestEnvelope, HttpResponseEnvelope, SsrHeadElement, WasmConfigEntry,
    WasmPluginAbiVersion, decode_postcard, encode_postcard,
};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{
    VersionedPlugin, from_wit_head_element, from_wit_http_response, to_wit_config_entries,
    to_wit_http_request, to_wit_page_info, to_wit_watch_event, wit_head_element_byte_len,
};
use crate::limits::StoreDropTracker;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// Handle to a running WASM plugin instance pool inside a `cordis-core` [`Fiber`].
///
/// Cloning a handle is an O(1) reference-count increment regardless of `init_output` size.
/// Allows host code (such as the `ntex` HTTP bridge or tests) to inspect the
/// `postcard`-encoded initialization output and invoke `lifecycle.on-event`
/// with binary `postcard` payloads.
#[derive(Clone)]
pub struct WasmPluginHandle {
    pub(super) plugin_name: Arc<str>,
    pub(super) init_output: Arc<[u8]>,
    pub(super) pool: Arc<InstancePool>,
}

impl WasmPluginHandle {
    /// Returns the plugin name.
    pub fn name(&self) -> &str {
        &self.plugin_name
    }

    /// Returns the detected WIT ABI version (`0.1.0` or `0.2.0`) of this plugin.
    #[inline]
    pub fn abi_version(&self) -> WasmPluginAbiVersion {
        self.pool.factory.plugin_pre.abi_version()
    }

    /// Returns the raw `postcard`-encoded bytes returned by `lifecycle.init`.
    pub fn init_output_bytes(&self) -> &[u8] {
        &self.init_output
    }

    /// Decodes the `postcard`-encoded output returned by `lifecycle.init`.
    pub fn decode_init_output<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
        decode_postcard(&self.init_output).map_err(|err| {
            err.with_context(WasmErrorContext::new(
                self.plugin_name.as_ref(),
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
        self.call_event_bytes(event_name, &payload).await
    }

    /// Invokes guest `lifecycle.on-event` with borrowed `postcard` payload bytes,
    /// avoiding per-call `Vec<u8>` clones when dispatching the same payload to multiple hooks.
    pub async fn call_event_bytes(
        &self,
        event_name: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, WasmHostError> {
        self.call_event_with_hops(event_name, payload, 0).await
    }

    async fn checkout_instance(
        &self,
        event_name: &str,
        hops: u8,
    ) -> Result<(tokio::sync::SemaphorePermit<'_>, LivePluginInstance), WasmHostError> {
        let disposed_err = || {
            WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name))
                .with_context(
                    WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Event)
                        .with_event(event_name),
                )
        };
        if self.pool.disposed.load(Ordering::Acquire) {
            return Err(disposed_err());
        }

        let permit = self
            .pool
            .permits
            .acquire()
            .await
            .map_err(|_| disposed_err())?;

        if self.pool.disposed.load(Ordering::Acquire) {
            return Err(disposed_err());
        }
        if self.pool.factory.aborted.load(Ordering::Acquire) {
            return Err(WasmHostError::GuestError(format!(
                "plugin \"{}\" has been aborted",
                self.plugin_name
            ))
            .with_context(
                WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Event)
                    .with_event(event_name),
            ));
        }

        let maybe_idle = { self.pool.lock_idle().pop() };
        let mut live = match maybe_idle {
            Some(live) => live,
            None => {
                let (live, _) = self.pool.factory.instantiate_and_init().await?;
                live
            }
        };

        if let Err(err) = live
            .store
            .set_fuel(live.limits.initial_fuel.unwrap_or(u64::MAX))
        {
            drop(live);
            return Err(contextualize_wasmtime_error(
                &self.plugin_name,
                WasmLifecycleStage::Event,
                Some(event_name),
                &self.pool.factory.limits,
                err,
                None,
            ));
        }
        live.arm_epoch_deadline();
        live.store.data_mut().set_active_event_hops(hops);
        Ok((permit, live))
    }

    fn return_instance(&self, mut live: LivePluginInstance) {
        live.store.data_mut().flush_stdio();
        live.store.data_mut().set_active_event_hops(0);
        if !self.pool.disposed.load(Ordering::Acquire)
            && !self.pool.factory.aborted.load(Ordering::Acquire)
        {
            self.pool.lock_idle().push(live);
        } else {
            drop(live);
        }
    }

    fn record_call_metrics(
        &self,
        live: &LivePluginInstance,
        initial_fuel: u64,
        started: std::time::Instant,
    ) {
        if let Some(observer) = &self.pool.factory.observer {
            let remaining = live.store.get_fuel().unwrap_or(initial_fuel);
            let fuel_consumed = initial_fuel.saturating_sub(remaining);
            let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            observer.record_invocation(fuel_consumed, latency_us);
        }
    }

    pub(super) async fn call_event_with_hops(
        &self,
        event_name: &str,
        payload: &[u8],
        hops: u8,
    ) -> Result<Vec<u8>, WasmHostError> {
        let (_permit, mut live) = self.checkout_instance(event_name, hops).await?;
        let initial_fuel = live.limits.initial_fuel.unwrap_or(u64::MAX);
        let started = std::time::Instant::now();

        // Execute guest `on-event` without holding any mutex so pooled instances run in parallel.
        let result = match &live.bindings {
            VersionedPlugin::V0_1_0(plugin) => {
                plugin
                    .cordis_plugin_lifecycle()
                    .call_on_event(&mut live.store, event_name, payload)
                    .await
            }
            VersionedPlugin::V0_2_0(plugin) => {
                plugin
                    .cordis_plugin_lifecycle()
                    .call_on_event(&mut live.store, event_name, payload)
                    .await
            }
        };

        self.record_call_metrics(&live, initial_fuel, started);

        match result {
            Ok(guest_result) => {
                self.return_instance(live);
                guest_result.map_err(|msg| {
                    WasmHostError::GuestError(msg).with_context(
                        WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Event)
                            .with_event(event_name),
                    )
                })
            }
            Err(err) => {
                // Discard trapped or aborted slots instead of returning them to the idle pool.
                let stderr_excerpt = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
                let limits = live.limits.clone();
                drop(live);
                Err(contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Event,
                    Some(event_name),
                    &limits,
                    err,
                    stderr_excerpt,
                ))
            }
        }
    }

    /// Invokes an HTTP request handler on the plugin, dispatching to typed
    /// `lifecycle.on-http-request` for `cordis:plugin@0.2.0` plugins and falling back to
    /// `postcard`-framed `lifecycle.on-event` for `cordis:plugin@0.1.0` plugins.
    pub async fn call_http_request(
        &self,
        event_name: &str,
        request: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        if self.abi_version() == WasmPluginAbiVersion::V0_1_0 {
            return self.call_event_typed(event_name, request).await;
        }

        let (_permit, mut live) = self.checkout_instance(event_name, 0).await?;
        let initial_fuel = live.limits.initial_fuel.unwrap_or(u64::MAX);
        let started = std::time::Instant::now();
        let wit_request = to_wit_http_request(request);

        let result = match &live.bindings {
            VersionedPlugin::V0_2_0(plugin) => {
                plugin
                    .cordis_plugin_lifecycle()
                    .call_on_http_request(&mut live.store, event_name, &wit_request)
                    .await
            }
            VersionedPlugin::V0_1_0(_) => unreachable!("handled above"),
        };

        self.record_call_metrics(&live, initial_fuel, started);

        match result {
            Ok(guest_result) => {
                self.return_instance(live);
                guest_result.map(from_wit_http_response).map_err(|msg| {
                    WasmHostError::GuestError(msg).with_context(
                        WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Event)
                            .with_event(event_name),
                    )
                })
            }
            Err(err) => {
                let stderr_excerpt = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
                let limits = live.limits.clone();
                drop(live);
                Err(contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Event,
                    Some(event_name),
                    &limits,
                    err,
                    stderr_excerpt,
                ))
            }
        }
    }

    /// Invokes guest `lifecycle.on-fs-watch` with a typed [`FsWatchEvent`] for `0.2.0`
    /// plugins, or falls back to `postcard`-framed `lifecycle.on-event` for `0.1.0` plugins.
    pub async fn call_fs_watch(
        &self,
        event_name: &str,
        event: &FsWatchEvent,
    ) -> Result<(), WasmHostError> {
        if self.abi_version() == WasmPluginAbiVersion::V0_1_0 {
            let payload = encode_postcard(event)?;
            let _ = self.call_event_with_hops(event_name, &payload, 1).await?;
            return Ok(());
        }

        let (_permit, mut live) = self.checkout_instance(event_name, 1).await?;
        let initial_fuel = live.limits.initial_fuel.unwrap_or(u64::MAX);
        let started = std::time::Instant::now();
        let wit_event = to_wit_watch_event(event);

        let result = match &live.bindings {
            VersionedPlugin::V0_2_0(plugin) => {
                plugin
                    .cordis_plugin_lifecycle()
                    .call_on_fs_watch(&mut live.store, event_name, &wit_event)
                    .await
            }
            VersionedPlugin::V0_1_0(_) => unreachable!("handled above"),
        };

        self.record_call_metrics(&live, initial_fuel, started);

        match result {
            Ok(guest_result) => {
                self.return_instance(live);
                guest_result.map_err(|msg| {
                    WasmHostError::GuestError(msg).with_context(
                        WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Event)
                            .with_event(event_name),
                    )
                })
            }
            Err(err) => {
                let stderr_excerpt = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
                let limits = live.limits.clone();
                drop(live);
                Err(contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Event,
                    Some(event_name),
                    &limits,
                    err,
                    stderr_excerpt,
                ))
            }
        }
    }

    /// Invokes guest `lifecycle.on-ssr-head` with typed page info for `0.2.0` plugins, or falls
    /// back to `postcard`-framed `lifecycle.on-event` for `0.1.0` plugins.
    pub async fn call_ssr_head(
        &self,
        event_name: &str,
        path: &str,
        title: &str,
    ) -> Result<Vec<SsrHeadElement>, WasmHostError> {
        self.call_ssr_head_bounded(
            event_name,
            path,
            title,
            self.pool.factory.limits.max_payload_bytes,
        )
        .await
    }

    pub(crate) async fn call_ssr_head_bounded(
        &self,
        event_name: &str,
        path: &str,
        title: &str,
        max_bytes: usize,
    ) -> Result<Vec<SsrHeadElement>, WasmHostError> {
        if self.abi_version() == WasmPluginAbiVersion::V0_1_0 {
            let payload = encode_postcard(&(path, title))?;
            let resp_bytes = self.call_event_bytes(event_name, &payload).await?;
            if resp_bytes.len() > max_bytes {
                return Err(WasmHostError::GuestError(format!(
                    "ssr head hook response ({} bytes) exceeds max_head_bytes_per_hook ({max_bytes})",
                    resp_bytes.len()
                ))
                .with_context(
                    WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Decode)
                        .with_event(event_name),
                ));
            }
            return decode_postcard(&resp_bytes).map_err(|err| {
                err.with_context(
                    WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Decode)
                        .with_event(event_name),
                )
            });
        }

        let (_permit, mut live) = self.checkout_instance(event_name, 0).await?;
        let initial_fuel = live.limits.initial_fuel.unwrap_or(u64::MAX);
        let started = std::time::Instant::now();
        let wit_page = to_wit_page_info(path, title);

        let result = match &live.bindings {
            VersionedPlugin::V0_2_0(plugin) => {
                plugin
                    .cordis_plugin_lifecycle()
                    .call_on_ssr_head(&mut live.store, event_name, &wit_page)
                    .await
            }
            VersionedPlugin::V0_1_0(_) => unreachable!("handled above"),
        };

        self.record_call_metrics(&live, initial_fuel, started);

        match result {
            Ok(guest_result) => {
                self.return_instance(live);
                let elements = guest_result.map_err(|msg| {
                    WasmHostError::GuestError(msg).with_context(
                        WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Event)
                            .with_event(event_name),
                    )
                })?;
                if elements.is_empty() {
                    return Ok(Vec::new());
                }
                let mut total_bytes = 0usize;
                let mut converted = Vec::with_capacity(elements.len().min(64));
                for el in elements {
                    total_bytes = total_bytes.saturating_add(wit_head_element_byte_len(&el));
                    if total_bytes > max_bytes {
                        return Err(WasmHostError::PayloadTooLarge {
                            actual_bytes: total_bytes,
                            max_bytes,
                        }
                        .with_context(
                            WasmErrorContext::new(
                                self.plugin_name.as_ref(),
                                WasmLifecycleStage::Decode,
                            )
                            .with_event(event_name),
                        ));
                    }
                    converted.push(from_wit_head_element(el));
                }
                Ok(converted)
            }
            Err(err) => {
                let stderr_excerpt = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
                let limits = live.limits.clone();
                drop(live);
                Err(contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Event,
                    Some(event_name),
                    &limits,
                    err,
                    stderr_excerpt,
                ))
            }
        }
    }

    /// Invokes guest `lifecycle.on-ssr-slot` with typed `list<config-entry>` props for `0.2.0`
    /// plugins, or falls back to `postcard`-framed `lifecycle.on-event` for `0.1.0` plugins.
    pub async fn call_ssr_slot(
        &self,
        event_name: &str,
        slot_name: &str,
        props: &[WasmConfigEntry],
    ) -> Result<String, WasmHostError> {
        if self.abi_version() == WasmPluginAbiVersion::V0_1_0 {
            let legacy_payload = if props.is_empty() {
                Vec::new()
            } else {
                encode_postcard(props)?
            };
            return self
                .call_ssr_slot_with_legacy_payload(event_name, slot_name, props, &legacy_payload)
                .await;
        }
        self.call_ssr_slot_with_legacy_payload(event_name, slot_name, props, &[])
            .await
    }

    pub(crate) async fn call_ssr_slot_with_legacy_payload(
        &self,
        event_name: &str,
        slot_name: &str,
        props: &[WasmConfigEntry],
        legacy_payload: &[u8],
    ) -> Result<String, WasmHostError> {
        if self.abi_version() == WasmPluginAbiVersion::V0_1_0 {
            let resp_bytes = self.call_event_bytes(event_name, legacy_payload).await?;
            return decode_postcard(&resp_bytes).map_err(|err| {
                err.with_context(
                    WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Decode)
                        .with_event(event_name),
                )
            });
        }

        let (_permit, mut live) = self.checkout_instance(event_name, 0).await?;
        let initial_fuel = live.limits.initial_fuel.unwrap_or(u64::MAX);
        let started = std::time::Instant::now();
        let wit_props = to_wit_config_entries(props);

        let result = match &live.bindings {
            VersionedPlugin::V0_2_0(plugin) => {
                plugin
                    .cordis_plugin_lifecycle()
                    .call_on_ssr_slot(&mut live.store, event_name, slot_name, &wit_props)
                    .await
            }
            VersionedPlugin::V0_1_0(_) => unreachable!("handled above"),
        };

        self.record_call_metrics(&live, initial_fuel, started);

        match result {
            Ok(guest_result) => {
                self.return_instance(live);
                let html = guest_result.map_err(|msg| {
                    WasmHostError::GuestError(msg).with_context(
                        WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Event)
                            .with_event(event_name),
                    )
                })?;
                let max_bytes = self.pool.factory.limits.max_payload_bytes;
                if html.len() > max_bytes {
                    return Err(WasmHostError::PayloadTooLarge {
                        actual_bytes: html.len(),
                        max_bytes,
                    }
                    .with_context(
                        WasmErrorContext::new(
                            self.plugin_name.as_ref(),
                            WasmLifecycleStage::Decode,
                        )
                        .with_event(event_name),
                    ));
                }
                Ok(html)
            }
            Err(err) => {
                let stderr_excerpt = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
                let limits = live.limits.clone();
                drop(live);
                Err(contextualize_wasmtime_error(
                    &self.plugin_name,
                    WasmLifecycleStage::Event,
                    Some(event_name),
                    &limits,
                    err,
                    stderr_excerpt,
                ))
            }
        }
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
                WasmErrorContext::new(self.plugin_name.as_ref(), WasmLifecycleStage::Decode)
                    .with_event(event_name),
            )
        })
    }

    /// Returns `true` if the underlying plugin instance pool is still live.
    pub async fn is_alive(&self) -> bool {
        !self.pool.disposed.load(Ordering::Acquire)
    }
}

/// Thread-safe fiber-scoped slot holding a plugin's [`WasmPluginHandle`] once initialized.
///
/// Populated immediately after `lifecycle.init` completes and cleared deterministically on
/// fiber disposal so host RPC bridges (such as live `cordis-server` route registration or
/// SSR head hooks) can bind to the plugin during `lifecycle.init` without forming reference cycles.
#[derive(Clone, Default)]
pub struct WasmPluginHandleSlot {
    inner: Arc<RwLock<Option<WasmPluginHandle>>>,
}

impl WasmPluginHandleSlot {
    /// Creates an empty [`WasmPluginHandleSlot`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a pre-populated [`WasmPluginHandleSlot`].
    pub fn with_handle(handle: WasmPluginHandle) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Some(handle))),
        }
    }

    /// Stores the live [`WasmPluginHandle`] in this slot.
    pub fn set(&self, handle: WasmPluginHandle) {
        *self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(handle);
    }

    /// Returns a cloned [`WasmPluginHandle`] if the plugin is initialized and not yet disposed.
    pub fn get(&self) -> Option<WasmPluginHandle> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Clears the stored handle (called on fiber disposal to break reference cycles).
    pub fn clear(&self) {
        *self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

/// Observer attached to a [`WasmPluginLoader`] component to capture live handles,
/// observe Wasmtime `Store` drops across hot reloads and disposal, and receive
/// event queue drop and async delivery error telemetry.
#[derive(Clone, Default)]
pub struct WasmPluginObserver {
    drop_tracker: Arc<StoreDropTracker>,
    latest_handle: Arc<Mutex<Option<WasmPluginHandle>>>,
    dropped_events: Arc<AtomicU64>,
    error_count: Arc<AtomicU64>,
    invocation_count: Arc<AtomicU64>,
    total_fuel_consumed: Arc<AtomicU64>,
    last_fuel_consumed: Arc<AtomicU64>,
    total_latency_us: Arc<AtomicU64>,
    max_latency_us: Arc<AtomicU64>,
    on_event_dropped: Arc<Mutex<Option<WasmEventDropHook>>>,
    on_error: Arc<Mutex<Option<WasmPluginErrorHook>>>,
}

impl WasmPluginObserver {
    /// Creates a new [`WasmPluginObserver`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the [`StoreDropTracker`] observing all stores created for this observer.
    pub fn drop_tracker(&self) -> &Arc<StoreDropTracker> {
        &self.drop_tracker
    }

    /// Returns the most recently initialized [`WasmPluginHandle`], if any.
    pub fn latest_handle(&self) -> Option<WasmPluginHandle> {
        self.latest_handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns the total number of subscribed event frames dropped due to queue overflow or closure.
    pub fn dropped_event_count(&self) -> u64 {
        self.dropped_events.load(Ordering::Acquire)
    }

    /// Returns the total number of async event delivery errors observed for this plugin.
    pub fn error_count(&self) -> u64 {
        self.error_count.load(Ordering::Acquire)
    }

    /// Returns the total number of guest invocations observed for this plugin.
    pub fn invocation_count(&self) -> u64 {
        self.invocation_count.load(Ordering::Acquire)
    }

    /// Returns the cumulative Wasmtime fuel consumed across all observed guest invocations.
    pub fn total_fuel_consumed(&self) -> u64 {
        self.total_fuel_consumed.load(Ordering::Acquire)
    }

    /// Returns the Wasmtime fuel consumed by the most recent guest invocation.
    pub fn last_fuel_consumed(&self) -> u64 {
        self.last_fuel_consumed.load(Ordering::Acquire)
    }

    /// Returns the cumulative wall-clock latency in microseconds across all observed guest invocations.
    pub fn total_latency_us(&self) -> u64 {
        self.total_latency_us.load(Ordering::Acquire)
    }

    /// Returns the maximum wall-clock latency in microseconds observed for any guest invocation.
    pub fn max_latency_us(&self) -> u64 {
        self.max_latency_us.load(Ordering::Acquire)
    }

    /// Attaches a callback invoked whenever an event frame is dropped for this plugin.
    pub fn with_on_event_dropped<F>(self, hook: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        self.set_on_event_dropped(hook);
        self
    }

    /// Sets or replaces the callback invoked whenever an event frame is dropped for this plugin.
    pub fn set_on_event_dropped<F>(&self, hook: F)
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        *self
            .on_event_dropped
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(hook));
    }

    /// Attaches a callback invoked whenever async event delivery fails with a [`WasmHostError`].
    pub fn with_on_error<F>(self, hook: F) -> Self
    where
        F: Fn(&WasmHostError) + Send + Sync + 'static,
    {
        self.set_on_error(hook);
        self
    }

    /// Sets or replaces the callback invoked whenever async event delivery fails.
    pub fn set_on_error<F>(&self, hook: F)
    where
        F: Fn(&WasmHostError) + Send + Sync + 'static,
    {
        *self
            .on_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(hook));
    }

    pub(super) fn record_handle(&self, handle: WasmPluginHandle) {
        *self
            .latest_handle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(handle);
    }

    pub(crate) fn record_dropped_event(&self, topic: &str) {
        self.dropped_events.fetch_add(1, Ordering::Release);
        let hook = self
            .on_event_dropped
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(topic);
        }
    }

    pub(super) fn record_invocation(&self, fuel_consumed: u64, latency_us: u64) {
        self.invocation_count.fetch_add(1, Ordering::Release);
        self.total_fuel_consumed
            .fetch_add(fuel_consumed, Ordering::Release);
        self.last_fuel_consumed
            .store(fuel_consumed, Ordering::Release);
        self.total_latency_us
            .fetch_add(latency_us, Ordering::Release);
        self.max_latency_us.fetch_max(latency_us, Ordering::AcqRel);
    }

    pub(crate) fn record_error(&self, err: &WasmHostError) {
        self.error_count.fetch_add(1, Ordering::Release);
        let hook = self
            .on_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(err);
        }
    }
}
