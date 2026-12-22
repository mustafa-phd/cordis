use super::cordis;
use super::support::{
    CapabilitySource, HopsGuard, OutboundHostMatcher, PluginResourceRegistry, SharedWasmEvent,
    TypedBridge, UNCACHED_SERVICE_EPOCH, WasmCapabilitySet, WasmFsScope, WasmRpcCallerContext,
    WasmRpcService, format_capability_denial_with_source,
};
use super::v2::cordis::plugin as wit_v2;
use super::{
    estimate_wit_config_entries_bytes, from_wit_conflict_policy, from_wit_named_timer_kind,
    to_wit_named_timer_info, wit_config_entries_to_template_props_bytes,
};
use crate::abi::{
    AgentInfoResponse, CancelTimerRequest, CancelTimerResponse, EnvGetRequest, EnvGetResponse,
    EnvListResponse, FsWatchEvent, FsWatchEventKind, GetNamedTimerResponse, GetPackageRequest,
    GetPackageResponse, HttpRequestEnvelope, HttpResponseEnvelope, HttpRpcRequest, HttpRpcResponse,
    KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteRequest, KvDeleteResponse,
    KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvGetWithVersionRequest,
    KvGetWithVersionResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest,
    KvListKeysRequest, KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest,
    ListNamedTimersResponse, ListPackagesResponse, LogRpcLevel, LogRpcRequest, NamedTimerInfo,
    NamedTimerKind, NamedTimerRequest, PackageInfo, PauseNamedTimerResponse,
    RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterRouteRequest, RegisterRouteResponse,
    RegisterSlotProviderRequest, RegisterSlotProviderResponse, RenderFragmentRequest,
    RenderFragmentResponse, RenderTemplateRequest, RenderTemplateResponse, ResolvePackageRequest,
    ResolvePackageResponse, ResumeNamedTimerResponse, SERVICE_ENV, SERVICE_HTTP, SERVICE_KV,
    SERVICE_LOGGER, SERVICE_PACKAGE_MANAGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER,
    SERVICE_VARIABLES, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest,
    ScheduleTimerResponse, SlotProviderSource, SsrFragmentBody, SsrHeadElement,
    UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterRouteRequest,
    UnregisterRouteResponse, UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
    VariableGetRequest, VariableGetResponse, VariableListKeysResponse, WasmConfigEntry,
    WasmConfigField, WasmConfigValue, decode_postcard, encode_postcard,
};
use crate::limits::{StoreDropGuard, StoreDropTracker, WasmResourceLimits};
use crate::loader::{WasmPluginHandleSlot, WasmPluginObserver};
use crate::manifest::WasmWasiPolicy;
use cordis_core::{Context, Inject};
use cordis_fs::{DirEntry, MkdirOptions, RemoveOptions, StatOptions, WriteOptions, WriteSource};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use futures_util::StreamExt;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{self, AsyncWrite};
use tokio::sync::mpsc;
use wasmtime::StoreLimits;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::clocks::{HostMonotonicClock, HostWallClock};
use wasmtime_wasi::p2::OutputStream;
use wasmtime_wasi::p2::pipe::{AsyncWriteStream, SinkOutputStream};

const STDIO_WRITE_BUDGET: usize = 64 * 1024;

struct DeniedWallClock;
impl HostWallClock for DeniedWallClock {
    fn resolution(&self) -> Duration {
        Duration::from_secs(1)
    }
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

struct DeniedMonotonicClock;
impl HostMonotonicClock for DeniedMonotonicClock {
    fn resolution(&self) -> u64 {
        1_000_000_000
    }
    fn now(&self) -> u64 {
        0
    }
}

#[derive(Default)]
struct BoundedStdioBuffer {
    bytes: Vec<u8>,
    current_line_len: usize,
}

#[derive(Clone)]
struct BoundedStdioStream {
    buffer: Arc<Mutex<BoundedStdioBuffer>>,
    max_line_bytes: usize,
    max_buffer_bytes: usize,
    non_empty: Arc<AtomicBool>,
}

impl BoundedStdioStream {
    fn new(max_line_bytes: usize, max_buffer_bytes: usize) -> Self {
        Self {
            buffer: Arc::new(Mutex::new(BoundedStdioBuffer::default())),
            max_line_bytes: max_line_bytes.min(max_buffer_bytes),
            max_buffer_bytes,
            non_empty: Arc::new(AtomicBool::new(false)),
        }
    }

    fn disabled() -> Self {
        Self::new(0, 0)
    }
    #[inline]
    fn is_non_empty(&self) -> bool {
        self.non_empty.load(Ordering::Acquire)
    }

    fn write_bytes(&self, bytes: &[u8]) {
        if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 || bytes.is_empty() {
            return;
        }
        let mut guard = self.buffer.lock().unwrap_or_else(PoisonError::into_inner);
        let mut cursor = bytes;
        while !cursor.is_empty() && guard.bytes.len() < self.max_buffer_bytes {
            let (segment, has_newline, rest) = match cursor.iter().position(|&b| b == b'\n') {
                Some(pos) => (&cursor[..pos], true, &cursor[pos + 1..]),
                None => (cursor, false, &[][..]),
            };
            if !segment.is_empty() {
                let take = segment
                    .len()
                    .min(self.max_line_bytes.saturating_sub(guard.current_line_len))
                    .min(self.max_buffer_bytes.saturating_sub(guard.bytes.len()));
                if take > 0 {
                    guard.bytes.extend_from_slice(&segment[..take]);
                    guard.current_line_len = guard.current_line_len.saturating_add(take);
                    self.non_empty.store(true, Ordering::Release);
                }
            }
            if has_newline {
                if guard.bytes.len() < self.max_buffer_bytes {
                    guard.bytes.push(b'\n');
                    self.non_empty.store(true, Ordering::Release);
                }
                guard.current_line_len = 0;
            }
            cursor = rest;
        }
    }

    fn drain_bytes(&self) -> Vec<u8> {
        if !self.is_non_empty() {
            return Vec::new();
        }
        let mut guard = self.buffer.lock().unwrap_or_else(PoisonError::into_inner);
        self.non_empty.store(false, Ordering::Release);
        guard.current_line_len = 0;
        std::mem::take(&mut guard.bytes)
    }
}

impl IsTerminal for BoundedStdioStream {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl AsyncWrite for BoundedStdioStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_bytes(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl StdoutStream for BoundedStdioStream {
    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
        Box::new(self.clone())
    }
    fn p2_stream(&self) -> Box<dyn OutputStream> {
        if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 {
            Box::new(SinkOutputStream)
        } else {
            Box::new(AsyncWriteStream::new(
                STDIO_WRITE_BUDGET,
                Pin::from(self.async_stream()),
            ))
        }
    }
}

pub struct WasmStoreState {
    pub(crate) limits: StoreLimits,
    wasi_ctx: wasmtime_wasi::WasiCtx,
    wasi_table: wasmtime_wasi::ResourceTable,
    stdout_stream: BoundedStdioStream,
    stderr_stream: BoundedStdioStream,
    max_stdio_line_bytes: usize,
    max_stdio_buffer_bytes: usize,
    logger: Option<Arc<LoggerService>>,
    plugin_name: Arc<str>,
    ctx: Context,
    inject: Inject,
    fs_scope: Option<WasmFsScope>,
    capability_source: CapabilitySource,
    allowed_events: Arc<HashSet<String>>,
    max_payload_bytes: usize,
    max_event_hops: u8,
    #[doc(hidden)]
    pub caller_context: Arc<WasmRpcCallerContext>,
    event_tx: mpsc::Sender<SharedWasmEvent>,
    observer: Option<WasmPluginObserver>,
    slot_id: u64,
    resources: Arc<PluginResourceRegistry>,
    service_cache: HashMap<String, Arc<WasmRpcService>>,
    service_cache_epoch: u64,
    _drop_guard: Option<StoreDropGuard>,
}

impl wasmtime_wasi::WasiView for WasmStoreState {
    fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> {
        wasmtime_wasi::WasiCtxView {
            ctx: &mut self.wasi_ctx,
            table: &mut self.wasi_table,
        }
    }
}

impl Drop for WasmStoreState {
    fn drop(&mut self) {
        self.flush_stdio();
    }
}

impl WasmStoreState {
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn new(
        plugin_name: Arc<str>,
        ctx: Context,
        inject: Inject,
        limits: &WasmResourceLimits,
        wasi_policy: &WasmWasiPolicy,
        fs_scope: Option<WasmFsScope>,
        allowed_events: Arc<HashSet<String>>,
        allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
        allowed_env: Option<Arc<HashSet<String>>>,
        allowed_kv_stores: Option<Arc<HashSet<String>>>,
        allowed_variables: Option<Arc<HashSet<String>>>,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
        handle_slot: Option<WasmPluginHandleSlot>,
        resources: Arc<PluginResourceRegistry>,
        drop_tracker: Option<&Arc<StoreDropTracker>>,
        logger: Option<Arc<LoggerService>>,
    ) -> Self {
        Self::new_with_source(
            plugin_name,
            ctx,
            inject,
            limits,
            wasi_policy,
            fs_scope,
            CapabilitySource::Loader,
            allowed_events,
            allowed_outbound_hosts,
            allowed_env,
            allowed_kv_stores,
            allowed_variables,
            event_tx,
            observer,
            handle_slot,
            resources,
            drop_tracker,
            logger,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_capabilities(
        plugin_name: Arc<str>,
        ctx: Context,
        inject: Inject,
        limits: &WasmResourceLimits,
        wasi_policy: &WasmWasiPolicy,
        fs_scope: Option<WasmFsScope>,
        capabilities: &WasmCapabilitySet,
        capability_source: CapabilitySource,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
        handle_slot: Option<WasmPluginHandleSlot>,
        resources: Arc<PluginResourceRegistry>,
        drop_tracker: Option<&Arc<StoreDropTracker>>,
        logger: Option<Arc<LoggerService>>,
    ) -> Self {
        Self::new_with_source(
            plugin_name,
            ctx,
            inject,
            limits,
            wasi_policy,
            fs_scope,
            capability_source,
            Arc::clone(&capabilities.allowed_events),
            Some(Arc::clone(&capabilities.allowed_outbound_hosts)),
            Some(Arc::clone(&capabilities.allowed_env)),
            Some(Arc::clone(&capabilities.allowed_kv_stores)),
            Some(Arc::clone(&capabilities.allowed_variables)),
            event_tx,
            observer,
            handle_slot,
            resources,
            drop_tracker,
            logger,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_source(
        plugin_name: Arc<str>,
        ctx: Context,
        inject: Inject,
        limits: &WasmResourceLimits,
        wasi_policy: &WasmWasiPolicy,
        fs_scope: Option<WasmFsScope>,
        capability_source: CapabilitySource,
        allowed_events: Arc<HashSet<String>>,
        allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
        allowed_env: Option<Arc<HashSet<String>>>,
        allowed_kv_stores: Option<Arc<HashSet<String>>>,
        allowed_variables: Option<Arc<HashSet<String>>>,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
        handle_slot: Option<WasmPluginHandleSlot>,
        resources: Arc<PluginResourceRegistry>,
        drop_tracker: Option<&Arc<StoreDropTracker>>,
        logger: Option<Arc<LoggerService>>,
    ) -> Self {
        let slot_id = resources.alloc_slot_id();
        let max_stdio_buffer_bytes = wasi_policy
            .max_stdio_buffer_bytes
            .unwrap_or(limits.effective_max_stdio_buffer_bytes())
            .min(limits.effective_max_stdio_buffer_bytes());
        let max_stdio_line_bytes = wasi_policy
            .max_stdio_line_bytes
            .unwrap_or(limits.effective_max_stdio_line_bytes())
            .min(limits.effective_max_stdio_line_bytes())
            .min(max_stdio_buffer_bytes);
        let stdout_stream = if wasi_policy.effective_allow_stdout() {
            BoundedStdioStream::new(max_stdio_line_bytes, max_stdio_buffer_bytes)
        } else {
            BoundedStdioStream::disabled()
        };
        let stderr_stream = if wasi_policy.effective_allow_stderr() {
            BoundedStdioStream::new(max_stdio_line_bytes, max_stdio_buffer_bytes)
        } else {
            BoundedStdioStream::disabled()
        };

        let mut wasi_builder = wasmtime_wasi::WasiCtxBuilder::new();
        wasi_builder
            .stdout(stdout_stream.clone())
            .stderr(stderr_stream.clone());
        if !wasi_policy.args.is_empty() {
            wasi_builder.args(&wasi_policy.args);
        }
        if !wasi_policy.env.is_empty() {
            let mut sorted_env: Vec<(&str, &str)> = wasi_policy
                .env
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            sorted_env.sort_unstable_by_key(|(k, _)| *k);
            wasi_builder.envs(&sorted_env);
        }
        if !wasi_policy.allow_wall_clock {
            wasi_builder.wall_clock(DeniedWallClock);
        }
        if !wasi_policy.allow_monotonic_clock {
            wasi_builder.monotonic_clock(DeniedMonotonicClock);
        }
        let wasi_ctx = wasi_builder.build();

        let caller_context = Arc::new(WasmRpcCallerContext {
            owner_id: Some(ctx.fiber().id()),
            plugin_name: Some(Arc::clone(&plugin_name)),
            ctx: Some(ctx.clone()),
            plugin_handle: handle_slot,
            capability_source,
            allowed_events: Some(Arc::clone(&allowed_events)),
            allowed_outbound_hosts,
            allowed_env,
            allowed_kv_stores,
            allowed_variables,
            max_payload_bytes: limits.max_payload_bytes,
            active_event_hops: Arc::new(AtomicU8::new(0)),
            max_event_hops: limits.max_event_hops,
            max_routes_per_plugin: limits.max_routes_per_plugin,
            max_head_hooks_per_plugin: limits.max_head_hooks_per_plugin,
            max_active_timers: limits.max_active_timers,
            min_timer_interval_ms: limits.min_timer_interval_ms,
        });
        Self {
            limits: limits.build_store_limits(),
            wasi_ctx,
            wasi_table: wasmtime_wasi::ResourceTable::new(),
            stdout_stream,
            stderr_stream,
            max_stdio_line_bytes,
            max_stdio_buffer_bytes,
            logger,
            plugin_name,
            ctx,
            inject,
            fs_scope,
            capability_source,
            allowed_events,
            max_payload_bytes: limits.max_payload_bytes,
            max_event_hops: limits.max_event_hops,
            caller_context,
            event_tx,
            observer,
            slot_id,
            service_cache_epoch: resources.service_epoch(),
            service_cache: HashMap::new(),
            resources,
            _drop_guard: drop_tracker.map(StoreDropTracker::guard),
        }
    }

    #[doc(hidden)]
    pub fn set_active_event_hops(&mut self, hops: u8) {
        self.caller_context.set_active_event_hops(hops);
    }

    fn resolve_logger(&self) -> Option<Arc<LoggerService>> {
        self.logger.clone().or_else(|| {
            self.ctx
                .get_named::<LoggerService>(SERVICE_LOGGER)
                .map(|s| s.into_inner())
        })
    }

    fn emit_stdio_lines(
        logger: &LoggerService,
        plugin_name: &str,
        stream_name: &str,
        kind: LoggerType,
        level: u8,
        bytes: &[u8],
        max_line_bytes: usize,
    ) {
        if bytes.is_empty() || max_line_bytes == 0 {
            return;
        }
        let mut bindings = BTreeMap::new();
        bindings.insert(
            "plugin".to_owned(),
            LogValue::String(plugin_name.to_owned()),
        );
        bindings.insert(
            "stream".to_owned(),
            LogValue::String(stream_name.to_owned()),
        );
        let mut start = 0usize;
        while start < bytes.len() {
            let (line_end, next_start) = match bytes[start..].iter().position(|&b| b == b'\n') {
                Some(rel) => (start + rel, start + rel + 1),
                None => (bytes.len(), bytes.len()),
            };
            let slice = bytes[start..line_end]
                .strip_suffix(b"\r")
                .unwrap_or(&bytes[start..line_end]);
            let lossy = String::from_utf8_lossy(slice);
            let bounded = &lossy[..lossy.floor_char_boundary(max_line_bytes)];
            logger.log_with_bindings(
                kind,
                level,
                vec![LogValue::String(bounded.to_owned())],
                plugin_name,
                None,
                None,
                &bindings,
            );
            start = next_start;
        }
    }

    fn flush_stdio_inner(&mut self, take_excerpt: bool) -> Option<String> {
        if !self.stdout_stream.is_non_empty() && !self.stderr_stream.is_non_empty() {
            return None;
        }
        let stdout_bytes = self.stdout_stream.drain_bytes();
        let stderr_bytes = self.stderr_stream.drain_bytes();
        let excerpt = if take_excerpt && !stderr_bytes.is_empty() && self.max_stdio_buffer_bytes > 0
        {
            let lossy = String::from_utf8_lossy(&stderr_bytes);
            let trimmed = lossy.trim();
            if trimmed.is_empty() {
                None
            } else {
                let bounded =
                    trimmed[..trimmed.floor_char_boundary(self.max_stdio_buffer_bytes)].trim_end();
                (!bounded.is_empty()).then(|| bounded.to_owned())
            }
        } else {
            None
        };
        if (!stdout_bytes.is_empty() || !stderr_bytes.is_empty())
            && let Some(logger) = self.resolve_logger()
        {
            Self::emit_stdio_lines(
                &logger,
                &self.plugin_name,
                "stdout",
                LoggerType::Info,
                LoggerLevel::Info.as_u8(),
                &stdout_bytes,
                self.max_stdio_line_bytes,
            );
            Self::emit_stdio_lines(
                &logger,
                &self.plugin_name,
                "stderr",
                LoggerType::Error,
                LoggerLevel::Error.as_u8(),
                &stderr_bytes,
                self.max_stdio_line_bytes,
            );
        }
        excerpt
    }

    pub(crate) fn flush_stdio(&mut self) {
        let _ = self.flush_stdio_inner(false);
    }
    pub(crate) fn flush_stdio_and_take_stderr_excerpt(&mut self) -> Option<String> {
        self.flush_stdio_inner(true)
    }

    fn check_payload_size(&self, len: usize) -> Result<(), String> {
        if len > self.max_payload_bytes {
            return Err(format!(
                "payload size {len} exceeds maximum allowed {} bytes",
                self.max_payload_bytes
            ));
        }
        Ok(())
    }

    fn check_event_capability(&self, event_name: &str) -> Result<(), String> {
        if !self.allowed_events.contains(event_name) {
            return Err(format_capability_denial_with_source(
                Some(&self.plugin_name),
                "event",
                event_name,
                "allowed_events",
                self.capability_source,
            ));
        }
        Ok(())
    }

    fn require_fs_scope(&self, target_path: &str) -> Result<&WasmFsScope, String> {
        self.fs_scope.as_ref().ok_or_else(|| {
            format_capability_denial_with_source(
                Some(&self.plugin_name),
                "filesystem path",
                target_path,
                "fs_root",
                self.capability_source,
            )
        })
    }

    fn sync_service_cache_epoch(&mut self) -> bool {
        let current = self.resources.service_epoch();
        if current == UNCACHED_SERVICE_EPOCH {
            self.service_cache.clear();
            self.service_cache_epoch = UNCACHED_SERVICE_EPOCH;
            return false;
        }
        if self.service_cache_epoch != current {
            self.service_cache.clear();
            self.service_cache_epoch = current;
        }
        true
    }

    fn resolve_service(&mut self, service_name: &str) -> Result<Arc<WasmRpcService>, String> {
        if !self.inject.contains(service_name) {
            return Err(format_capability_denial_with_source(
                Some(&self.plugin_name),
                "service",
                service_name,
                "inject",
                self.capability_source,
            ));
        }
        let cache_active = self.sync_service_cache_epoch();
        if cache_active && let Some(cached) = self.service_cache.get(service_name) {
            return Ok(Arc::clone(cached));
        }
        let epoch = self.service_cache_epoch;
        let svc = self
            .ctx
            .service_named::<WasmRpcService>(service_name)
            .map_err(|e| format!("service \"{service_name}\" unavailable: {e}"))?
            .into_inner();
        if cache_active && self.resources.service_epoch() == epoch {
            self.service_cache
                .insert(service_name.to_owned(), Arc::clone(&svc));
        }
        Ok(svc)
    }

    async fn call_service_impl(
        &mut self,
        service_name: String,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        if !self.inject.contains(&service_name) {
            return Err(format_capability_denial_with_source(
                Some(&self.plugin_name),
                "service",
                &service_name,
                "inject",
                self.capability_source,
            ));
        }
        self.check_payload_size(payload.len())?;
        let service = self.resolve_service(&service_name)?;
        let response = service
            .call_with_arc_context(&self.caller_context, method, payload)
            .await?;
        self.check_payload_size(response.len())?;
        Ok(response)
    }

    fn has_service_impl(&mut self, service_name: String) -> bool {
        if !self.inject.contains(&service_name) {
            return false;
        }
        let cache_active = self.sync_service_cache_epoch();
        if cache_active && self.service_cache.contains_key(&service_name) {
            return true;
        }
        let epoch = self.service_cache_epoch;
        if let Ok(scoped) = self.ctx.service_named::<WasmRpcService>(&service_name) {
            if cache_active && self.resources.service_epoch() == epoch {
                self.service_cache.insert(service_name, scoped.into_inner());
            }
            return true;
        }
        self.ctx
            .get_named::<WasmRpcService>(&service_name)
            .is_some()
    }

    fn emit_event_impl(&mut self, event_name: String, payload: Vec<u8>) -> Result<(), String> {
        self.check_event_capability(&event_name)?;
        self.check_payload_size(payload.len())?;
        let next_hops = self
            .caller_context
            .active_event_hops()
            .checked_add(1)
            .filter(|&h| h <= self.max_event_hops)
            .ok_or_else(|| {
                format!(
                    "event hop limit exceeded: max {} hops allowed for \"{event_name}\"",
                    self.max_event_hops
                )
            })?;
        let _hops_guard = HopsGuard::enter(next_hops);
        self.ctx
            .events()
            .emit_raw(&event_name, Arc::from(payload))
            .map_err(|e| e.to_string())
    }

    fn subscribe_event_impl(&mut self, event_name: String) -> Result<u64, String> {
        self.check_event_capability(&event_name)?;
        let root = self.ctx.root();
        self.resources.subscribe(
            self.slot_id,
            &root,
            event_name,
            self.event_tx.clone(),
            self.observer.clone(),
        )
    }

    fn unsubscribe_event_impl(&mut self, subscription_id: u64) -> Result<(), String> {
        self.resources.unsubscribe(subscription_id)
    }

    async fn fs_read_file_impl(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let stats = scope
            .fs()
            .stat(url.clone(), StatOptions::default())
            .await
            .map_err(|e| e.to_string())?;
        let size_hint = usize::try_from(stats.size).map_err(|_| {
            format!(
                "payload size {} exceeds maximum allowed {} bytes",
                stats.size, self.max_payload_bytes
            )
        })?;
        self.check_payload_size(size_hint)?;
        let file = scope.fs().file(url).map_err(|e| e.to_string())?;
        let mut stream = file.stream(None).map_err(|e| e.to_string())?;
        let mut buf = Vec::with_capacity(size_hint.min(self.max_payload_bytes));
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            let next_len = buf.len().checked_add(chunk.len()).ok_or_else(|| {
                format!(
                    "payload size exceeds maximum allowed {} bytes",
                    self.max_payload_bytes
                )
            })?;
            self.check_payload_size(next_len)?;
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    async fn fs_write_file_impl(
        &mut self,
        virtual_path: String,
        data: Vec<u8>,
    ) -> Result<(), String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        self.check_payload_size(data.len())?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let file = scope.fs().file(url).map_err(|e| e.to_string())?;
        file.write(WriteSource::Bytes(data), WriteOptions::default())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn fs_stat_raw_impl(&mut self, virtual_path: String) -> Result<cordis_fs::Stats, String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        scope
            .fs()
            .stat(url, StatOptions::default())
            .await
            .map_err(|e| e.to_string())
    }

    async fn fs_read_dir_raw_impl(
        &mut self,
        virtual_path: String,
    ) -> Result<Vec<DirEntry>, String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let entries = scope.fs().readdir(url).await.map_err(|e| e.to_string())?;
        self.check_payload_size(entries.len().saturating_mul(2))?;
        let mut raw_entries = Vec::with_capacity(entries.len());
        let mut cumulative = 0usize;
        for entry in entries {
            let name = entry.name();
            cumulative = cumulative
                .checked_add(name.len().saturating_add(2))
                .ok_or_else(|| {
                    format!(
                        "payload size exceeds maximum allowed {} bytes",
                        self.max_payload_bytes
                    )
                })?;
            self.check_payload_size(cumulative)?;
            raw_entries.push(DirEntry {
                name,
                entry_type: entry.entry_type(),
            });
        }
        Ok(raw_entries)
    }

    async fn fs_mkdir_impl(&mut self, virtual_path: String, recursive: bool) -> Result<(), String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        scope
            .fs()
            .mkdir(url, MkdirOptions { recursive })
            .await
            .map_err(|e| e.to_string())
    }

    async fn fs_remove_impl(
        &mut self,
        virtual_path: String,
        recursive: bool,
        force: bool,
    ) -> Result<(), String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        if scope.is_canonical_root(&url).await? {
            return Err("access denied: cannot remove sandbox root".to_owned());
        }
        scope
            .fs()
            .remove(url, RemoveOptions { recursive, force })
            .await
            .map_err(|e| e.to_string())
    }

    async fn fs_rename_impl(&mut self, from_path: String, to_path: String) -> Result<(), String> {
        let scope = self.require_fs_scope(&from_path)?;
        let from_url = scope.resolve_canonical(&from_path).await?;
        if scope.is_canonical_root(&from_url).await? {
            return Err("access denied: cannot rename sandbox root".to_owned());
        }
        let to_url = scope.resolve_canonical(&to_path).await?;
        if scope.is_canonical_root(&to_url).await? {
            return Err("access denied: cannot overwrite sandbox root".to_owned());
        }
        scope
            .fs()
            .rename(from_url, to_url)
            .await
            .map_err(|e| e.to_string())
    }

    async fn fs_watch_v2_impl(
        &mut self,
        virtual_path: String,
        event_name: String,
    ) -> Result<u64, String> {
        let scope = self.require_fs_scope(&virtual_path)?.clone();
        self.check_event_capability(&event_name)?;
        self.resources
            .watch_v2(
                self.slot_id,
                &scope,
                &virtual_path,
                event_name,
                self.max_payload_bytes,
                self.event_tx.clone(),
                self.observer.clone(),
            )
            .await
    }

    fn fs_unwatch_impl(&mut self, watch_id: u64) -> Result<(), String> {
        self.resources.unwatch(watch_id)
    }

    async fn call_resolved_typed_bridge<Req: Serialize, Resp: DeserializeOwned>(
        &mut self,
        service: &WasmRpcService,
        method: &'static str,
        req: &Req,
    ) -> Result<Resp, String> {
        let payload = encode_postcard(req).map_err(|e| e.to_string())?;
        self.check_payload_size(payload.len())?;
        let response_bytes = service
            .call_with_arc_context(&self.caller_context, method, payload)
            .await?;
        self.check_payload_size(response_bytes.len())?;
        decode_postcard(&response_bytes).map_err(|e| e.to_string())
    }

    pub fn ctx(&self) -> &Context {
        &self.ctx
    }
    pub fn inject(&self) -> &Inject {
        &self.inject
    }
}

// ---------------------------------------------------------------------------
// WIT v0.1.0 Host Impls
// ---------------------------------------------------------------------------

impl cordis::plugin::service::Host for WasmStoreState {
    async fn call(
        &mut self,
        service_name: String,
        method: String,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        self.call_service_impl(service_name, &method, payload).await
    }
    async fn has_service(&mut self, service_name: String) -> bool {
        self.has_service_impl(service_name)
    }
}

impl cordis::plugin::events::Host for WasmStoreState {
    async fn emit(&mut self, event_name: String, payload: Vec<u8>) -> Result<(), String> {
        self.emit_event_impl(event_name, payload)
    }
    async fn subscribe(&mut self, event_name: String) -> Result<u64, String> {
        self.subscribe_event_impl(event_name)
    }
    async fn unsubscribe(&mut self, subscription_id: u64) -> Result<(), String> {
        self.unsubscribe_event_impl(subscription_id)
    }
}

impl cordis::plugin::fs::Host for WasmStoreState {
    async fn read_file(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        self.fs_read_file_impl(virtual_path).await
    }
    async fn write_file(&mut self, virtual_path: String, data: Vec<u8>) -> Result<(), String> {
        self.fs_write_file_impl(virtual_path, data).await
    }
    async fn stat(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let stats = self.fs_stat_raw_impl(virtual_path).await?;
        encode_postcard(&stats).map_err(|e| e.to_string())
    }
    async fn read_dir(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let raw = self.fs_read_dir_raw_impl(virtual_path).await?;
        let encoded = encode_postcard(&raw).map_err(|e| e.to_string())?;
        self.check_payload_size(encoded.len())?;
        Ok(encoded)
    }
    async fn mkdir(&mut self, virtual_path: String, recursive: bool) -> Result<(), String> {
        self.fs_mkdir_impl(virtual_path, recursive).await
    }
    async fn remove(
        &mut self,
        virtual_path: String,
        recursive: bool,
        force: bool,
    ) -> Result<(), String> {
        self.fs_remove_impl(virtual_path, recursive, force).await
    }
    async fn rename(&mut self, from_path: String, to_path: String) -> Result<(), String> {
        self.fs_rename_impl(from_path, to_path).await
    }
    async fn watch(&mut self, virtual_path: String, event_name: String) -> Result<u64, String> {
        let scope = self.require_fs_scope(&virtual_path)?.clone();
        self.check_event_capability(&event_name)?;
        self.resources
            .watch(
                self.slot_id,
                &self.ctx,
                &scope,
                &virtual_path,
                event_name,
                self.max_payload_bytes,
            )
            .await
    }
    async fn unwatch(&mut self, watch_id: u64) -> Result<(), String> {
        self.fs_unwatch_impl(watch_id)
    }
}

// ---------------------------------------------------------------------------
// WIT v0.2.0 Conversion Helpers & Host Impls
// ---------------------------------------------------------------------------

fn convert_entry_type(et: cordis_fs::EntryType) -> wit_v2::fs::EntryType {
    match et {
        cordis_fs::EntryType::File => wit_v2::fs::EntryType::File,
        cordis_fs::EntryType::Directory => wit_v2::fs::EntryType::Directory,
        cordis_fs::EntryType::Symlink => wit_v2::fs::EntryType::Symlink,
        cordis_fs::EntryType::Other => wit_v2::fs::EntryType::Other,
    }
}

fn to_wit_config_value(value: &WasmConfigValue) -> wit_v2::types::ConfigValue {
    match value {
        WasmConfigValue::Null => wit_v2::types::ConfigValue::NullVal,
        WasmConfigValue::Bool(b) => wit_v2::types::ConfigValue::BoolVal(*b),
        WasmConfigValue::Int(i) => wit_v2::types::ConfigValue::IntVal(*i),
        WasmConfigValue::Float(f) => wit_v2::types::ConfigValue::FloatVal(*f),
        WasmConfigValue::String(s) => wit_v2::types::ConfigValue::StringVal(s.clone()),
        WasmConfigValue::Array(indices) => wit_v2::types::ConfigValue::ArrayVal(indices.clone()),
        WasmConfigValue::Object(fields) => wit_v2::types::ConfigValue::ObjectVal(
            fields
                .iter()
                .map(|WasmConfigField { key, node }| wit_v2::types::ConfigField {
                    key: key.clone(),
                    node: *node,
                })
                .collect(),
        ),
    }
}

pub(crate) fn to_wit_config_entries(
    entries: &[WasmConfigEntry],
) -> Vec<wit_v2::types::ConfigEntry> {
    entries
        .iter()
        .map(|e| wit_v2::types::ConfigEntry {
            key: e.key.clone(),
            value: to_wit_config_value(&e.value),
            nodes: e.nodes.iter().map(to_wit_config_value).collect(),
        })
        .collect()
}

pub(crate) fn to_wit_http_request(req: &HttpRequestEnvelope) -> wit_v2::types::HttpRequestEnvelope {
    wit_v2::types::HttpRequestEnvelope {
        method: req.method.clone(),
        url: req.url.clone(),
        path: req.path.clone(),
        query: req
            .query
            .iter()
            .map(|(k, v)| wit_v2::types::KeyValue {
                key: k.clone(),
                value: v.clone(),
            })
            .collect(),
        headers: req
            .headers
            .iter()
            .map(|(n, v)| wit_v2::types::Header {
                name: n.clone(),
                value: v.clone(),
            })
            .collect(),
        params: req
            .params
            .iter()
            .map(|(k, v)| wit_v2::types::KeyValue {
                key: k.clone(),
                value: v.clone(),
            })
            .collect(),
        body: req.body.clone(),
    }
}

pub(crate) fn from_wit_http_response(
    resp: wit_v2::types::HttpResponseEnvelope,
) -> HttpResponseEnvelope {
    HttpResponseEnvelope {
        status: resp.status,
        status_text: resp.status_text,
        headers: resp
            .headers
            .into_iter()
            .map(|h| (h.name, h.value))
            .collect(),
        body: resp.body,
    }
}

pub(crate) fn to_wit_watch_event(event: &FsWatchEvent) -> wit_v2::fs::WatchEvent {
    let kind = match event.kind {
        FsWatchEventKind::Create => wit_v2::fs::WatchEventKind::Create,
        FsWatchEventKind::Modify => wit_v2::fs::WatchEventKind::Modify,
        FsWatchEventKind::Remove => wit_v2::fs::WatchEventKind::Remove,
        FsWatchEventKind::Any => wit_v2::fs::WatchEventKind::Any,
        FsWatchEventKind::CreateDir => wit_v2::fs::WatchEventKind::CreateDir,
        FsWatchEventKind::RemoveDir => wit_v2::fs::WatchEventKind::RemoveDir,
    };
    wit_v2::fs::WatchEvent {
        path: event.path.clone(),
        kind,
    }
}

fn to_wit_package_info(p: PackageInfo) -> wit_v2::package_manager::PackageInfo {
    wit_v2::package_manager::PackageInfo {
        name: p.name,
        version: p.version,
        resolution: p.resolution,
        local: p.local,
        realpath: p.realpath,
    }
}

fn estimate_string_list_bytes(items: &[String]) -> usize {
    items
        .iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.len()))
}

fn estimate_named_timer_info_bytes(info: &NamedTimerInfo) -> usize {
    let kind_bytes = match &info.kind {
        NamedTimerKind::Timeout { .. } | NamedTimerKind::Interval { .. } => 8,
        NamedTimerKind::Cron { expression, .. } => expression.len().saturating_add(4),
    };
    info.name
        .len()
        .saturating_add(kind_bytes)
        .saturating_add(32)
}

#[cfg(feature = "package-manager-bridge")]
fn estimate_package_info_bytes(pkg: &PackageInfo) -> usize {
    pkg.name
        .len()
        .saturating_add(pkg.version.as_deref().map_or(0, str::len))
        .saturating_add(pkg.resolution.len())
        .saturating_add(pkg.realpath.len())
        .saturating_add(1)
}

#[cfg(feature = "ssr-bridge")]
fn estimate_render_fragment_response_bytes(resp: &RenderFragmentResponse) -> usize {
    let head_bytes = resp.head.iter().fold(0usize, |acc, el| {
        acc.saturating_add(match el {
            SsrHeadElement::Meta { name, content } => name.len().saturating_add(content.len()),
            SsrHeadElement::Link { rel, href } => rel.len().saturating_add(href.len()),
            SsrHeadElement::Style(css) => css.len(),
        })
    });
    let body_bytes = match &resp.body {
        SsrFragmentBody::Text(t) | SsrFragmentBody::Markup(t) | SsrFragmentBody::Error(t) => {
            t.len()
        }
    };
    head_bytes.saturating_add(body_bytes)
}

impl wit_v2::types::Host for WasmStoreState {}

impl wit_v2::service::Host for WasmStoreState {
    async fn call(
        &mut self,
        service_name: String,
        method: String,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        self.call_service_impl(service_name, &method, payload).await
    }
    async fn has_service(&mut self, service_name: String) -> bool {
        self.has_service_impl(service_name)
    }
}

impl wit_v2::events::Host for WasmStoreState {
    async fn emit(&mut self, event_name: String, payload: Vec<u8>) -> Result<(), String> {
        self.emit_event_impl(event_name, payload)
    }
    async fn subscribe(&mut self, event_name: String) -> Result<u64, String> {
        self.subscribe_event_impl(event_name)
    }
    async fn unsubscribe(&mut self, subscription_id: u64) -> Result<(), String> {
        self.unsubscribe_event_impl(subscription_id)
    }
}

impl wit_v2::fs::Host for WasmStoreState {
    async fn read_file(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        self.fs_read_file_impl(virtual_path).await
    }
    async fn write_file(&mut self, virtual_path: String, data: Vec<u8>) -> Result<(), String> {
        self.fs_write_file_impl(virtual_path, data).await
    }
    async fn stat(&mut self, virtual_path: String) -> Result<wit_v2::fs::Stats, String> {
        let s = self.fs_stat_raw_impl(virtual_path).await?;
        Ok(wit_v2::fs::Stats {
            entry_type: convert_entry_type(s.entry_type),
            size: s.size,
            mtime_ms: s.mtime_ms,
            mode: s.mode,
            ino: s.ino,
            dev: s.dev,
            version: s.version,
        })
    }
    async fn read_dir(
        &mut self,
        virtual_path: String,
    ) -> Result<Vec<wit_v2::fs::DirEntry>, String> {
        Ok(self
            .fs_read_dir_raw_impl(virtual_path)
            .await?
            .into_iter()
            .map(|e| wit_v2::fs::DirEntry {
                name: e.name,
                entry_type: convert_entry_type(e.entry_type),
            })
            .collect())
    }
    async fn mkdir(&mut self, virtual_path: String, recursive: bool) -> Result<(), String> {
        self.fs_mkdir_impl(virtual_path, recursive).await
    }
    async fn remove(
        &mut self,
        virtual_path: String,
        recursive: bool,
        force: bool,
    ) -> Result<(), String> {
        self.fs_remove_impl(virtual_path, recursive, force).await
    }
    async fn rename(&mut self, from_path: String, to_path: String) -> Result<(), String> {
        self.fs_rename_impl(from_path, to_path).await
    }
    async fn watch(&mut self, virtual_path: String, event_name: String) -> Result<u64, String> {
        self.fs_watch_v2_impl(virtual_path, event_name).await
    }
    async fn unwatch(&mut self, watch_id: u64) -> Result<(), String> {
        self.fs_unwatch_impl(watch_id)
    }
}

impl wit_v2::http::Host for WasmStoreState {
    async fn request(
        &mut self,
        req: wit_v2::http::HttpRequest,
    ) -> Result<wit_v2::http::HttpResponse, String> {
        let est = req
            .method
            .len()
            .saturating_add(req.url.len())
            .saturating_add(req.body.len())
            .saturating_add(req.headers.iter().fold(0usize, |a, h| {
                a.saturating_add(h.name.len()).saturating_add(h.value.len())
            }));
        self.check_payload_size(est)?;
        let service = self.resolve_service(SERVICE_HTTP)?;
        let rpc_req = HttpRpcRequest {
            method: req.method,
            url: req.url,
            headers: req.headers.into_iter().map(|h| (h.name, h.value)).collect(),
            body: req.body,
            timeout_ms: req.timeout_ms,
        };
        let resp: HttpRpcResponse =
            if let Some(TypedBridge::Http(handler)) = service.typed_bridge() {
                let resp = handler(Arc::clone(&self.caller_context), rpc_req).await?;
                let resp_bytes = resp.body.len().saturating_add(
                    resp.headers.iter().fold(0usize, |a, (k, v)| {
                        a.saturating_add(k.len()).saturating_add(v.len())
                    }),
                );
                self.check_payload_size(resp_bytes)?;
                resp
            } else {
                self.call_resolved_typed_bridge(&service, "request", &rpc_req)
                    .await?
            };
        Ok(wit_v2::http::HttpResponse {
            status: resp.status,
            headers: resp
                .headers
                .into_iter()
                .map(|(name, value)| wit_v2::types::Header { name, value })
                .collect(),
            body: resp.body,
        })
    }
}

impl wit_v2::timer::Host for WasmStoreState {
    async fn schedule(&mut self, req: wit_v2::timer::ScheduleTimerRequest) -> Result<u64, String> {
        self.check_payload_size(
            req.event_name
                .len()
                .saturating_add(req.payload.len())
                .saturating_add(9),
        )?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        let rpc_req = ScheduleTimerRequest {
            delay_ms: req.delay_ms,
            event_name: req.event_name,
            payload: req.payload,
            repeat: req.repeat,
        };
        if let Some(TypedBridge::Timer(b)) = service.typed_bridge() {
            return (b.schedule)(&self.caller_context, rpc_req);
        }
        let resp: ScheduleTimerResponse = self
            .call_resolved_typed_bridge(&service, "schedule", &rpc_req)
            .await?;
        Ok(resp.timer_id)
    }

    async fn cancel(&mut self, timer_id: u64) -> Result<bool, String> {
        self.check_payload_size(8)?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(b)) = service.typed_bridge() {
            return (b.cancel)(&self.caller_context, timer_id);
        }
        let resp: CancelTimerResponse = self
            .call_resolved_typed_bridge(&service, "cancel", &CancelTimerRequest { timer_id })
            .await?;
        Ok(resp.cancelled)
    }

    async fn schedule_cron(
        &mut self,
        req: wit_v2::timer::ScheduleCronRequest,
    ) -> Result<u64, String> {
        self.check_payload_size(
            req.expression
                .len()
                .saturating_add(req.event_name.len())
                .saturating_add(req.payload.len())
                .saturating_add(4),
        )?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        let rpc_req = ScheduleCronRequest {
            expression: req.expression,
            utc_offset_secs: req.utc_offset_secs,
            event_name: req.event_name,
            payload: req.payload,
        };
        if let Some(TypedBridge::Timer(b)) = service.typed_bridge() {
            return (b.schedule_cron)(&self.caller_context, rpc_req);
        }
        let resp: ScheduleTimerResponse = self
            .call_resolved_typed_bridge(&service, "schedule_cron", &rpc_req)
            .await?;
        Ok(resp.timer_id)
    }

    async fn schedule_named(
        &mut self,
        req: wit_v2::timer::ScheduleNamedTimerRequest,
    ) -> Result<u64, String> {
        let kind_bytes = match &req.kind {
            wit_v2::timer::NamedTimerKind::Timeout(_)
            | wit_v2::timer::NamedTimerKind::Interval(_) => 8,
            wit_v2::timer::NamedTimerKind::Cron(c) => c.expression.len().saturating_add(4),
        };
        self.check_payload_size(
            req.name
                .len()
                .saturating_add(kind_bytes)
                .saturating_add(req.event_name.len())
                .saturating_add(req.payload.len())
                .saturating_add(1),
        )?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        let rpc_req = ScheduleNamedTimerRequest {
            name: req.name,
            kind: from_wit_named_timer_kind(req.kind),
            policy: from_wit_conflict_policy(req.policy),
            event_name: req.event_name,
            payload: req.payload,
        };
        if let Some(TypedBridge::Timer(b)) = service.typed_bridge() {
            return (b.schedule_named)(&self.caller_context, rpc_req);
        }
        let resp: ScheduleTimerResponse = self
            .call_resolved_typed_bridge(&service, "schedule_named", &rpc_req)
            .await?;
        Ok(resp.timer_id)
    }

    async fn pause_named(&mut self, name: String) -> Result<bool, String> {
        self.check_payload_size(name.len())?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(b)) = service.typed_bridge() {
            return (b.pause_named)(&self.caller_context, &name);
        }
        let resp: PauseNamedTimerResponse = self
            .call_resolved_typed_bridge(&service, "pause_named", &NamedTimerRequest { name })
            .await?;
        Ok(resp.paused)
    }

    async fn resume_named(&mut self, name: String) -> Result<bool, String> {
        self.check_payload_size(name.len())?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(b)) = service.typed_bridge() {
            return (b.resume_named)(&self.caller_context, &name);
        }
        let resp: ResumeNamedTimerResponse = self
            .call_resolved_typed_bridge(&service, "resume_named", &NamedTimerRequest { name })
            .await?;
        Ok(resp.resumed)
    }

    async fn cancel_named(&mut self, name: String) -> Result<bool, String> {
        self.check_payload_size(name.len())?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(b)) = service.typed_bridge() {
            return (b.cancel_named)(&self.caller_context, &name);
        }
        let resp: CancelTimerResponse = self
            .call_resolved_typed_bridge(&service, "cancel_named", &NamedTimerRequest { name })
            .await?;
        Ok(resp.cancelled)
    }

    async fn get_named(
        &mut self,
        name: String,
    ) -> Result<Option<wit_v2::timer::NamedTimerInfo>, String> {
        self.check_payload_size(name.len())?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(b)) = service.typed_bridge() {
            let info = (b.get_named)(&self.caller_context, name)?;
            if let Some(ref i) = info {
                self.check_payload_size(estimate_named_timer_info_bytes(i))?;
            }
            return Ok(info.map(to_wit_named_timer_info));
        }
        let resp: GetNamedTimerResponse = self
            .call_resolved_typed_bridge(&service, "get_named", &NamedTimerRequest { name })
            .await?;
        Ok(resp.info.map(to_wit_named_timer_info))
    }

    async fn list_named(&mut self) -> Result<Vec<wit_v2::timer::NamedTimerInfo>, String> {
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(b)) = service.typed_bridge() {
            let timers = (b.list_named)(&self.caller_context)?;
            self.check_payload_size(timers.iter().fold(0usize, |a, i| {
                a.saturating_add(estimate_named_timer_info_bytes(i))
            }))?;
            return Ok(timers.into_iter().map(to_wit_named_timer_info).collect());
        }
        let resp: ListNamedTimersResponse = self
            .call_resolved_typed_bridge(&service, "list_named", &())
            .await?;
        Ok(resp
            .timers
            .into_iter()
            .map(to_wit_named_timer_info)
            .collect())
    }
}

impl wit_v2::logger::Host for WasmStoreState {
    async fn log(&mut self, entry: wit_v2::logger::LogEntry) -> Result<(), String> {
        let est = entry
            .target
            .len()
            .saturating_add(entry.message.len())
            .saturating_add(entry.fields.iter().fold(0usize, |a, kv| {
                a.saturating_add(kv.key.len())
                    .saturating_add(kv.value.len())
            }));
        self.check_payload_size(est)?;
        let service = self.resolve_service(SERVICE_LOGGER)?;
        let level = match entry.level {
            wit_v2::logger::LogLevel::Error => LogRpcLevel::Error,
            wit_v2::logger::LogLevel::Warn => LogRpcLevel::Warn,
            wit_v2::logger::LogLevel::Info => LogRpcLevel::Info,
            wit_v2::logger::LogLevel::Debug => LogRpcLevel::Debug,
        };
        let rpc_req = LogRpcRequest {
            level,
            target: entry.target,
            message: entry.message,
            fields: entry
                .fields
                .into_iter()
                .map(|kv| (kv.key, kv.value))
                .collect(),
        };
        if let Some(TypedBridge::Logger(handler)) = service.typed_bridge() {
            handler(&self.caller_context, rpc_req);
            return Ok(());
        }
        let (): () = self
            .call_resolved_typed_bridge(&service, "log", &rpc_req)
            .await?;
        Ok(())
    }
}

impl wit_v2::env::Host for WasmStoreState {
    async fn get(&mut self, key: String) -> Result<Option<String>, String> {
        self.check_payload_size(key.len())?;
        let service = self.resolve_service(SERVICE_ENV)?;
        if let Some(TypedBridge::Env(b)) = service.typed_bridge() {
            let value = (b.get)(&self.caller_context, &key)?;
            if let Some(ref v) = value {
                self.check_payload_size(v.len())?;
            }
            return Ok(value);
        }
        let resp: EnvGetResponse = self
            .call_resolved_typed_bridge(&service, "get", &EnvGetRequest { key })
            .await?;
        Ok(resp.value)
    }

    async fn list_keys(&mut self) -> Result<Vec<String>, String> {
        let service = self.resolve_service(SERVICE_ENV)?;
        if let Some(TypedBridge::Env(b)) = service.typed_bridge() {
            let keys = (b.list)(&self.caller_context)?;
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            return Ok(keys);
        }
        let resp: EnvListResponse = self
            .call_resolved_typed_bridge(&service, "list", &())
            .await?;
        Ok(resp.keys)
    }
}

impl wit_v2::server::Host for WasmStoreState {
    async fn register_route(
        &mut self,
        method: String,
        path: String,
        event_name: String,
    ) -> Result<u64, String> {
        self.check_payload_size(
            method
                .len()
                .saturating_add(path.len())
                .saturating_add(event_name.len()),
        )?;
        let service = self.resolve_service(SERVICE_SERVER)?;
        if let Some(TypedBridge::Server(reg)) = service.typed_bridge() {
            return reg.register_validated_for_caller(
                &self.caller_context,
                method,
                path,
                event_name,
            );
        }
        let resp: RegisterRouteResponse = self
            .call_resolved_typed_bridge(
                &service,
                "register_route",
                &RegisterRouteRequest {
                    method,
                    path,
                    event_name,
                },
            )
            .await?;
        Ok(resp.route_id)
    }

    async fn unregister_route(&mut self, route_id: u64) -> Result<bool, String> {
        self.check_payload_size(8)?;
        let service = self.resolve_service(SERVICE_SERVER)?;
        if let Some(TypedBridge::Server(reg)) = service.typed_bridge() {
            return reg.unregister_for_caller(&self.caller_context, route_id);
        }
        let resp: UnregisterRouteResponse = self
            .call_resolved_typed_bridge(
                &service,
                "unregister_route",
                &UnregisterRouteRequest { route_id },
            )
            .await?;
        Ok(resp.removed)
    }
}

impl wit_v2::ssr::Host for WasmStoreState {
    async fn render_fragment(
        &mut self,
        req: wit_v2::ssr::RenderFragmentRequest,
    ) -> Result<wit_v2::ssr::RenderFragmentResponse, String> {
        self.check_payload_size(
            req.fragment
                .len()
                .saturating_add(req.path.len())
                .saturating_add(estimate_wit_config_entries_bytes(&req.props)),
        )?;
        let props_bytes = wit_config_entries_to_template_props_bytes(
            &req.props,
            self.caller_context.max_payload_bytes(),
        )?;
        self.check_payload_size(props_bytes.len())?;
        self.check_payload_size(
            req.fragment
                .len()
                .saturating_add(req.path.len())
                .saturating_add(props_bytes.len()),
        )?;
        let service = self.resolve_service(SERVICE_SSR)?;
        let rpc_req = RenderFragmentRequest {
            fragment: req.fragment,
            path: req.path,
            props: props_bytes,
        };
        #[cfg(feature = "ssr-bridge")]
        let resp: RenderFragmentResponse =
            if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
                let resp = bridge.render_fragment_typed(rpc_req).await?;
                self.check_payload_size(estimate_render_fragment_response_bytes(&resp))?;
                resp
            } else {
                self.call_resolved_typed_bridge(&service, "render_fragment", &rpc_req)
                    .await?
            };
        #[cfg(not(feature = "ssr-bridge"))]
        let resp: RenderFragmentResponse = self
            .call_resolved_typed_bridge(&service, "render_fragment", &rpc_req)
            .await?;
        let head = resp
            .head
            .into_iter()
            .map(|el| match el {
                SsrHeadElement::Meta { name, content } => {
                    wit_v2::ssr::HeadElement::Meta(wit_v2::ssr::MetaElement { name, content })
                }
                SsrHeadElement::Link { rel, href } => {
                    wit_v2::ssr::HeadElement::Link(wit_v2::ssr::LinkElement { rel, href })
                }
                SsrHeadElement::Style(css) => wit_v2::ssr::HeadElement::Style(css),
            })
            .collect();
        let body = match resp.body {
            SsrFragmentBody::Text(t) => wit_v2::ssr::FragmentBody::Text(t),
            SsrFragmentBody::Markup(m) => wit_v2::ssr::FragmentBody::Markup(m),
            SsrFragmentBody::Error(e) => wit_v2::ssr::FragmentBody::Error(e),
        };
        Ok(wit_v2::ssr::RenderFragmentResponse { head, body })
    }

    async fn register_head_hook(
        &mut self,
        event_name: String,
        priority: i32,
    ) -> Result<u64, String> {
        self.check_payload_size(event_name.len().saturating_add(4))?;
        let service = self.resolve_service(SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
            return bridge.register_head_hook_for_caller(
                &self.caller_context,
                event_name,
                priority,
            );
        }
        let resp: RegisterHeadHookResponse = self
            .call_resolved_typed_bridge(
                &service,
                "register_head_hook",
                &RegisterHeadHookRequest {
                    event_name,
                    priority,
                },
            )
            .await?;
        Ok(resp.hook_id)
    }

    async fn unregister_head_hook(&mut self, hook_id: u64) -> Result<bool, String> {
        self.check_payload_size(8)?;
        let service = self.resolve_service(SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
            return bridge.unregister_head_hook_for_caller(&self.caller_context, hook_id);
        }
        let resp: UnregisterHeadHookResponse = self
            .call_resolved_typed_bridge(
                &service,
                "unregister_head_hook",
                &UnregisterHeadHookRequest { hook_id },
            )
            .await?;
        Ok(resp.removed)
    }

    async fn render_template(
        &mut self,
        req: wit_v2::ssr::RenderTemplateRequest,
    ) -> Result<wit_v2::ssr::RenderTemplateResponse, String> {
        self.check_payload_size(
            req.template_id
                .len()
                .saturating_add(estimate_wit_config_entries_bytes(&req.props)),
        )?;
        let props_bytes = wit_config_entries_to_template_props_bytes(
            &req.props,
            self.caller_context.max_payload_bytes(),
        )?;
        self.check_payload_size(props_bytes.len())?;
        self.check_payload_size(req.template_id.len().saturating_add(props_bytes.len()))?;
        let service = self.resolve_service(SERVICE_SSR)?;
        let rpc_req = RenderTemplateRequest {
            template_id: req.template_id,
            props: props_bytes,
        };
        #[cfg(feature = "ssr-bridge")]
        let resp: RenderTemplateResponse =
            if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
                let resp = bridge.render_template_typed(rpc_req).await?;
                self.check_payload_size(resp.html.len())?;
                resp
            } else {
                self.call_resolved_typed_bridge(&service, "render_template", &rpc_req)
                    .await?
            };
        #[cfg(not(feature = "ssr-bridge"))]
        let resp: RenderTemplateResponse = self
            .call_resolved_typed_bridge(&service, "render_template", &rpc_req)
            .await?;
        Ok(wit_v2::ssr::RenderTemplateResponse { html: resp.html })
    }

    async fn register_slot_provider(
        &mut self,
        slot_name: String,
        source: wit_v2::ssr::SlotProviderSource,
        priority: i32,
    ) -> Result<u64, String> {
        let (src_len, rpc_source) = match source {
            wit_v2::ssr::SlotProviderSource::Text(t) => (t.len(), SlotProviderSource::Text(t)),
            wit_v2::ssr::SlotProviderSource::Event(e) => (e.len(), SlotProviderSource::Event(e)),
        };
        self.check_payload_size(slot_name.len().saturating_add(src_len).saturating_add(4))?;
        let service = self.resolve_service(SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
            return bridge.register_slot_provider_for_caller(
                &self.caller_context,
                slot_name,
                rpc_source,
                priority,
            );
        }
        let resp: RegisterSlotProviderResponse = self
            .call_resolved_typed_bridge(
                &service,
                "register_slot_provider",
                &RegisterSlotProviderRequest {
                    slot_name,
                    source: rpc_source,
                    priority,
                },
            )
            .await?;
        Ok(resp.slot_id)
    }

    async fn unregister_slot_provider(&mut self, slot_id: u64) -> Result<bool, String> {
        self.check_payload_size(8)?;
        let service = self.resolve_service(SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
            return bridge.unregister_slot_provider_for_caller(&self.caller_context, slot_id);
        }
        let resp: UnregisterSlotProviderResponse = self
            .call_resolved_typed_bridge(
                &service,
                "unregister_slot_provider",
                &UnregisterSlotProviderRequest { slot_id },
            )
            .await?;
        Ok(resp.removed)
    }
}

impl wit_v2::package_manager::Host for WasmStoreState {
    async fn get(
        &mut self,
        name: String,
    ) -> Result<Option<wit_v2::package_manager::PackageInfo>, String> {
        self.check_payload_size(name.len())?;
        let service = self.resolve_service(SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(b)) = service.typed_bridge() {
            let pkg = (b.get)(name).await?;
            if let Some(ref p) = pkg {
                self.check_payload_size(estimate_package_info_bytes(p))?;
            }
            return Ok(pkg.map(to_wit_package_info));
        }
        let resp: GetPackageResponse = self
            .call_resolved_typed_bridge(&service, "get", &GetPackageRequest { name })
            .await?;
        Ok(resp.package.map(to_wit_package_info))
    }

    async fn list_packages(&mut self) -> Result<Vec<wit_v2::package_manager::PackageInfo>, String> {
        let service = self.resolve_service(SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(b)) = service.typed_bridge() {
            let packages = (b.list)().await?;
            self.check_payload_size(packages.iter().fold(0usize, |a, p| {
                a.saturating_add(estimate_package_info_bytes(p))
            }))?;
            return Ok(packages.into_iter().map(to_wit_package_info).collect());
        }
        let resp: ListPackagesResponse = self
            .call_resolved_typed_bridge(&service, "list", &())
            .await?;
        Ok(resp.packages.into_iter().map(to_wit_package_info).collect())
    }

    async fn resolve(
        &mut self,
        specifier: String,
        from_dir: Option<String>,
    ) -> Result<Option<String>, String> {
        self.check_payload_size(
            specifier
                .len()
                .saturating_add(from_dir.as_ref().map_or(0, String::len)),
        )?;
        let service = self.resolve_service(SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(b)) = service.typed_bridge() {
            let resolved = (b.resolve)(specifier, from_dir).await?;
            if let Some(ref p) = resolved {
                self.check_payload_size(p.len())?;
            }
            return Ok(resolved);
        }
        let resp: ResolvePackageResponse = self
            .call_resolved_typed_bridge(
                &service,
                "resolve",
                &ResolvePackageRequest {
                    specifier,
                    from_dir,
                },
            )
            .await?;
        Ok(resp.resolved_path)
    }

    async fn agent(&mut self) -> Result<wit_v2::package_manager::AgentInfo, String> {
        let service = self.resolve_service(SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(b)) = service.typed_bridge() {
            let resp = (b.agent)().await?;
            self.check_payload_size(
                resp.name
                    .len()
                    .saturating_add(resp.version.as_ref().map_or(0, String::len)),
            )?;
            return Ok(wit_v2::package_manager::AgentInfo {
                name: resp.name,
                version: resp.version,
            });
        }
        let resp: AgentInfoResponse = self
            .call_resolved_typed_bridge(&service, "agent", &())
            .await?;
        Ok(wit_v2::package_manager::AgentInfo {
            name: resp.name,
            version: resp.version,
        })
    }
}

impl wit_v2::kv::Host for WasmStoreState {
    async fn get(&mut self, store: String, key: String) -> Result<Option<Vec<u8>>, String> {
        self.check_payload_size(store.len().saturating_add(key.len()))?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            let value = kv.get(&store, &key);
            if let Some(ref v) = value {
                self.check_payload_size(v.len())?;
            }
            return Ok(value);
        }
        let resp: KvGetResponse = self
            .call_resolved_typed_bridge(&service, "get", &KvGetRequest { store, key })
            .await?;
        Ok(resp.value)
    }

    async fn set(&mut self, store: String, key: String, value: Vec<u8>) -> Result<(), String> {
        self.check_payload_size(
            store
                .len()
                .saturating_add(key.len())
                .saturating_add(value.len()),
        )?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            return kv.set(&store, key, value);
        }
        let (): () = self
            .call_resolved_typed_bridge(&service, "set", &KvSetRequest { store, key, value })
            .await?;
        Ok(())
    }

    async fn set_with_ttl(
        &mut self,
        store: String,
        key: String,
        value: Vec<u8>,
        ttl_ms: u64,
    ) -> Result<(), String> {
        self.check_payload_size(
            store
                .len()
                .saturating_add(key.len())
                .saturating_add(value.len())
                .saturating_add(8),
        )?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            return kv.set_with_ttl(&store, key, value, ttl_ms);
        }
        let (): () = self
            .call_resolved_typed_bridge(
                &service,
                "set_with_ttl",
                &KvSetWithTtlRequest {
                    store,
                    key,
                    value,
                    ttl_ms,
                },
            )
            .await?;
        Ok(())
    }

    async fn delete(&mut self, store: String, key: String) -> Result<bool, String> {
        self.check_payload_size(store.len().saturating_add(key.len()))?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            return Ok(kv.delete(&store, &key));
        }
        let resp: KvDeleteResponse = self
            .call_resolved_typed_bridge(&service, "delete", &KvDeleteRequest { store, key })
            .await?;
        Ok(resp.deleted)
    }

    async fn exists(&mut self, store: String, key: String) -> Result<bool, String> {
        self.check_payload_size(store.len().saturating_add(key.len()))?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            return Ok(kv.exists(&store, &key));
        }
        let resp: KvExistsResponse = self
            .call_resolved_typed_bridge(&service, "exists", &KvExistsRequest { store, key })
            .await?;
        Ok(resp.exists)
    }

    async fn list_keys(&mut self, store: String) -> Result<Vec<String>, String> {
        self.check_payload_size(store.len())?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            let keys = kv.list_keys(&store, None);
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            return Ok(keys);
        }
        let resp: KvListKeysResponse = self
            .call_resolved_typed_bridge(&service, "list_keys", &KvListKeysRequest { store })
            .await?;
        Ok(resp.keys)
    }

    async fn list_keys_prefix(
        &mut self,
        store: String,
        prefix: String,
    ) -> Result<Vec<String>, String> {
        self.check_payload_size(store.len().saturating_add(prefix.len()))?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            let keys = kv.list_keys(&store, Some(prefix.as_str()));
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            return Ok(keys);
        }
        let resp: KvListKeysResponse = self
            .call_resolved_typed_bridge(
                &service,
                "list_keys_prefix",
                &KvListKeysPrefixRequest { store, prefix },
            )
            .await?;
        Ok(resp.keys)
    }

    async fn increment(
        &mut self,
        store: String,
        key: String,
        delta: i64,
        ttl_ms: Option<u64>,
    ) -> Result<i64, String> {
        self.check_payload_size(store.len().saturating_add(key.len()).saturating_add(16))?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            return kv.increment(&store, key, delta, ttl_ms);
        }
        let resp: KvIncrementResponse = self
            .call_resolved_typed_bridge(
                &service,
                "increment",
                &KvIncrementRequest {
                    store,
                    key,
                    delta,
                    ttl_ms,
                },
            )
            .await?;
        Ok(resp.value)
    }

    async fn get_with_version(
        &mut self,
        store: String,
        key: String,
    ) -> Result<Option<wit_v2::kv::VersionedValue>, String> {
        self.check_payload_size(store.len().saturating_add(key.len()))?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            let entry = kv.get_with_version(&store, &key);
            if let Some(ref e) = entry {
                self.check_payload_size(e.value.len().saturating_add(8))?;
            }
            return Ok(entry.map(|e| wit_v2::kv::VersionedValue {
                value: e.value,
                version: e.version,
            }));
        }
        let resp: KvGetWithVersionResponse = self
            .call_resolved_typed_bridge(
                &service,
                "get_with_version",
                &KvGetWithVersionRequest { store, key },
            )
            .await?;
        Ok(resp.entry.map(|e| wit_v2::kv::VersionedValue {
            value: e.value,
            version: e.version,
        }))
    }

    async fn compare_and_swap(
        &mut self,
        store: String,
        key: String,
        expected_version: Option<u64>,
        value: Vec<u8>,
        ttl_ms: Option<u64>,
    ) -> Result<wit_v2::kv::CasResult, String> {
        self.check_payload_size(
            store
                .len()
                .saturating_add(key.len())
                .saturating_add(value.len())
                .saturating_add(16),
        )?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            let r = kv.compare_and_swap(&store, key, expected_version, value, ttl_ms)?;
            return Ok(wit_v2::kv::CasResult {
                swapped: r.swapped,
                version: r.version,
            });
        }
        let resp: KvCompareAndSwapResponse = self
            .call_resolved_typed_bridge(
                &service,
                "compare_and_swap",
                &KvCompareAndSwapRequest {
                    store,
                    key,
                    expected_version,
                    value,
                    ttl_ms,
                },
            )
            .await?;
        Ok(wit_v2::kv::CasResult {
            swapped: resp.swapped,
            version: resp.version,
        })
    }
}

impl wit_v2::variables::Host for WasmStoreState {
    async fn get(&mut self, key: String) -> Result<Option<String>, String> {
        self.check_payload_size(key.len())?;
        let service = self.resolve_service(SERVICE_VARIABLES)?;
        if let Some(TypedBridge::Variables(store)) = service.typed_bridge() {
            self.caller_context.check_variable(&key)?;
            let value = store.get(self.caller_context.plugin_name(), &key);
            if let Some(ref v) = value {
                self.check_payload_size(v.len())?;
            }
            return Ok(value);
        }
        let resp: VariableGetResponse = self
            .call_resolved_typed_bridge(&service, "get", &VariableGetRequest { key })
            .await?;
        Ok(resp.value)
    }

    async fn list_keys(&mut self) -> Result<Vec<String>, String> {
        let service = self.resolve_service(SERVICE_VARIABLES)?;
        if let Some(TypedBridge::Variables(store)) = service.typed_bridge() {
            let keys = match self.caller_context.allowed_variables() {
                Some(allowed) => {
                    store.keys_for_plugin_allowed(self.caller_context.plugin_name(), allowed)
                }
                None => store.keys_for_plugin(self.caller_context.plugin_name()),
            };
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            return Ok(keys);
        }
        let resp: VariableListKeysResponse = self
            .call_resolved_typed_bridge(&service, "list_keys", &())
            .await?;
        Ok(resp.keys)
    }
}
