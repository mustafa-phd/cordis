use super::cordis;
use super::events::{HopsGuard, SharedWasmEvent};
use super::fs_scope::WasmFsScope;
use super::matcher::{
    CapabilitySource, OutboundHostMatcher, WasmCapabilitySet, format_capability_denial_with_source,
};
use super::resources::{PluginResourceRegistry, UNCACHED_SERVICE_EPOCH};
use super::rpc::{WasmRpcCallerContext, WasmRpcService};
use crate::abi::{SERVICE_LOGGER, encode_postcard};
use crate::limits::{StoreDropGuard, StoreDropTracker, WasmResourceLimits};
use crate::loader::{WasmPluginHandleSlot, WasmPluginObserver};
use crate::manifest::WasmWasiPolicy;
use cordis_core::{Context, Inject};
use cordis_fs::{DirEntry, MkdirOptions, RemoveOptions, StatOptions, WriteOptions, WriteSource};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use futures_util::StreamExt;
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

/// Per-write budget reported by WASI output streams backed by [`BoundedStdioStream`].
const STDIO_WRITE_BUDGET: usize = 64 * 1024;

/// Denied wall clock attached to `WasiCtx` when `WasmWasiPolicy::allow_wall_clock` is `false`.
struct DeniedWallClock;

impl HostWallClock for DeniedWallClock {
    fn resolution(&self) -> Duration {
        Duration::from_secs(1)
    }

    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

/// Denied monotonic clock attached to `WasiCtx` when `WasmWasiPolicy::allow_monotonic_clock` is `false`.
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

/// Draining, line- and capacity-bounded WASI stdio capture stream.
///
/// Unlike `wasmtime_wasi::p2::pipe::MemoryOutputPipe`, which retains all historical bytes and
/// permanently transitions to `StreamError::Closed` once cumulative output reaches `capacity`,
/// [`BoundedStdioStream`] enforces both `max_line_bytes` (truncating overlong lines without
/// regex) and `max_buffer_bytes` (silently dropping excess bytes for the current flush window),
/// resetting cleanly on [`Self::drain_bytes`] via `std::mem::take`.
#[derive(Clone)]
struct BoundedStdioStream {
    buffer: Arc<Mutex<BoundedStdioBuffer>>,
    max_line_bytes: usize,
    max_buffer_bytes: usize,
    non_empty: Arc<AtomicBool>,
}

impl BoundedStdioStream {
    fn new(max_line_bytes: usize, max_buffer_bytes: usize) -> Self {
        let effective_line = max_line_bytes.min(max_buffer_bytes);
        Self {
            buffer: Arc::new(Mutex::new(BoundedStdioBuffer::default())),
            max_line_bytes: effective_line,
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
        if guard.bytes.len() >= self.max_buffer_bytes {
            return;
        }
        let mut cursor = bytes;
        while !cursor.is_empty() && guard.bytes.len() < self.max_buffer_bytes {
            let newline_pos = cursor.iter().position(|&b| b == b'\n');
            let (segment, has_newline, rest) = match newline_pos {
                Some(pos) => (&cursor[..pos], true, &cursor[pos + 1..]),
                None => (cursor, false, &[][..]),
            };
            if !segment.is_empty() {
                let line_remaining = self.max_line_bytes.saturating_sub(guard.current_line_len);
                let buf_remaining = self.max_buffer_bytes.saturating_sub(guard.bytes.len());
                let take = segment.len().min(line_remaining).min(buf_remaining);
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
        // Always accept all bytes and silently drop excess beyond `max_buffer_bytes` so guests
        // never observe a broken pipe or closed stream across pooled reuse.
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
            return Box::new(SinkOutputStream);
        }
        Box::new(AsyncWriteStream::new(
            STDIO_WRITE_BUDGET,
            Pin::from(self.async_stream()),
        ))
    }
}

/// Per-store state held inside each `wasmtime::Store<WasmStoreState>`.
///
/// Enforces:
/// - `StoreLimits` memory/table/instance caps
/// - Capability-scoped service access (`Inject` + `cordis-core::Context::service_named`)
/// - Virtual filesystem mediation (`WasmFsScope`)
/// - Fiber-scoped event subscriptions
/// - Deterministic drop tracking via [`StoreDropGuard`]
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
        // Flush any remaining buffered or partial trailing stdio lines on store teardown.
        self.flush_stdio();
    }
}

impl WasmStoreState {
    /// Creates a new [`WasmStoreState`] bound to a plugin's `Context`, `Inject`, and resolved
    /// [`WasmWasiPolicy`].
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

        // Build WasiCtx strictly from the resolved policy: never inherit host env, host args,
        // host stdin, or host filesystem preopens.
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
                .map(|scoped| scoped.into_inner())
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

        // Split strictly on newline bytes without regex, preserving any trailing partial line.
        let mut start = 0usize;
        while start < bytes.len() {
            let (line_end, next_start) = match bytes[start..].iter().position(|&b| b == b'\n') {
                Some(rel) => (start + rel, start + rel + 1),
                None => (bytes.len(), bytes.len()),
            };
            let mut slice = &bytes[start..line_end];
            if slice.last() == Some(&b'\r') {
                slice = &slice[..slice.len() - 1];
            }
            let lossy = String::from_utf8_lossy(slice);
            let end = lossy.floor_char_boundary(max_line_bytes);
            let bounded = &lossy[..end];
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

    /// Drains any unread WASI stdout and stderr lines into [`LoggerService`] in O(1) when empty,
    /// resetting each bounded stream buffer so pooled instances never retain or re-emit prior
    /// invocations' output.
    pub(crate) fn flush_stdio(&mut self) {
        if !self.stdout_stream.is_non_empty() && !self.stderr_stream.is_non_empty() {
            return;
        }
        let stdout_bytes = self.stdout_stream.drain_bytes();
        let stderr_bytes = self.stderr_stream.drain_bytes();
        if stdout_bytes.is_empty() && stderr_bytes.is_empty() {
            return;
        }

        if let Some(logger) = self.resolve_logger() {
            Self::emit_stdio_lines(
                &logger,
                self.plugin_name.as_ref(),
                "stdout",
                LoggerType::Info,
                LoggerLevel::Info.as_u8(),
                &stdout_bytes,
                self.max_stdio_line_bytes,
            );
            Self::emit_stdio_lines(
                &logger,
                self.plugin_name.as_ref(),
                "stderr",
                LoggerType::Error,
                LoggerLevel::Error.as_u8(),
                &stderr_bytes,
                self.max_stdio_line_bytes,
            );
        }
    }

    /// Drains unread WASI stdio to [`LoggerService`] and returns a bounded, UTF-8-safe excerpt
    /// of any unread stderr bytes written during the failing invocation.
    pub(crate) fn flush_stdio_and_take_stderr_excerpt(&mut self) -> Option<String> {
        if !self.stdout_stream.is_non_empty() && !self.stderr_stream.is_non_empty() {
            return None;
        }
        let stdout_bytes = self.stdout_stream.drain_bytes();
        let stderr_bytes = self.stderr_stream.drain_bytes();

        let excerpt = if stderr_bytes.is_empty() || self.max_stdio_buffer_bytes == 0 {
            None
        } else {
            let lossy = String::from_utf8_lossy(&stderr_bytes);
            let trimmed = lossy.trim();
            if trimmed.is_empty() {
                None
            } else {
                let end = trimmed.floor_char_boundary(self.max_stdio_buffer_bytes);
                let bounded = trimmed[..end].trim_end();
                (!bounded.is_empty()).then(|| bounded.to_owned())
            }
        };

        if (!stdout_bytes.is_empty() || !stderr_bytes.is_empty())
            && let Some(logger) = self.resolve_logger()
        {
            Self::emit_stdio_lines(
                &logger,
                self.plugin_name.as_ref(),
                "stdout",
                LoggerType::Info,
                LoggerLevel::Info.as_u8(),
                &stdout_bytes,
                self.max_stdio_line_bytes,
            );
            Self::emit_stdio_lines(
                &logger,
                self.plugin_name.as_ref(),
                "stderr",
                LoggerType::Error,
                LoggerLevel::Error.as_u8(),
                &stderr_bytes,
                self.max_stdio_line_bytes,
            );
        }

        excerpt
    }

    pub(super) fn check_payload_size(&self, len: usize) -> Result<(), String> {
        if len > self.max_payload_bytes {
            return Err(format!(
                "payload size {len} exceeds maximum allowed {} bytes",
                self.max_payload_bytes
            ));
        }
        Ok(())
    }

    pub(super) fn check_event_capability(&self, event_name: &str) -> Result<(), String> {
        if !self.allowed_events.contains(event_name) {
            return Err(format_capability_denial_with_source(
                Some(self.plugin_name.as_ref()),
                "event",
                event_name,
                "allowed_events",
                self.capability_source,
            ));
        }
        Ok(())
    }

    pub(super) fn require_fs_scope(&self, target_path: &str) -> Result<&WasmFsScope, String> {
        self.fs_scope.as_ref().ok_or_else(|| {
            format_capability_denial_with_source(
                Some(self.plugin_name.as_ref()),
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

    /// Resolves a capability-scoped host [`WasmRpcService`] in O(1) time via the epoch-validated
    /// `service_cache`, enforcing the deny-by-default `inject` allowlist.
    pub(super) fn resolve_service(
        &mut self,
        service_name: &str,
    ) -> Result<Arc<WasmRpcService>, String> {
        if !self.inject.contains(service_name) {
            return Err(format_capability_denial_with_source(
                Some(self.plugin_name.as_ref()),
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
        let scoped = self
            .ctx
            .service_named::<WasmRpcService>(service_name)
            .map_err(|err| format!("service \"{service_name}\" unavailable: {err}"))?;
        let svc = scoped.into_inner();
        if cache_active && self.resources.service_epoch() == epoch {
            self.service_cache
                .insert(service_name.to_owned(), Arc::clone(&svc));
        }
        Ok(svc)
    }

    /// Shared capability-scoped service call implementation used by both `0.1.0` and `0.2.0`
    /// host imports.
    pub(super) async fn call_service_impl(
        &mut self,
        service_name: String,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        if !self.inject.contains(&service_name) {
            return Err(format_capability_denial_with_source(
                Some(self.plugin_name.as_ref()),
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

    pub(super) fn has_service_impl(&mut self, service_name: String) -> bool {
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

    pub(super) fn emit_event_impl(
        &mut self,
        event_name: String,
        payload: Vec<u8>,
    ) -> Result<(), String> {
        self.check_event_capability(&event_name)?;
        self.check_payload_size(payload.len())?;
        let next_hops = self
            .caller_context
            .active_event_hops()
            .checked_add(1)
            .filter(|&hops| hops <= self.max_event_hops)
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
            .map_err(|err| err.to_string())
    }

    pub(super) fn subscribe_event_impl(&mut self, event_name: String) -> Result<u64, String> {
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

    pub(super) fn unsubscribe_event_impl(&mut self, subscription_id: u64) -> Result<(), String> {
        self.resources.unsubscribe(subscription_id)
    }

    pub(super) async fn fs_read_file_impl(
        &mut self,
        virtual_path: String,
    ) -> Result<Vec<u8>, String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let stats = scope
            .fs()
            .stat(url.clone(), StatOptions::default())
            .await
            .map_err(|err| err.to_string())?;
        let size_hint = usize::try_from(stats.size).map_err(|_| {
            format!(
                "payload size {} exceeds maximum allowed {} bytes",
                stats.size, self.max_payload_bytes
            )
        })?;
        self.check_payload_size(size_hint)?;

        let file = scope.fs().file(url).map_err(|err| err.to_string())?;
        let mut stream = file.stream(None).map_err(|err| err.to_string())?;
        let mut buf = Vec::with_capacity(size_hint.min(self.max_payload_bytes));
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|err| err.to_string())?;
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

    pub(super) async fn fs_write_file_impl(
        &mut self,
        virtual_path: String,
        data: Vec<u8>,
    ) -> Result<(), String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        self.check_payload_size(data.len())?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let file = scope.fs().file(url).map_err(|err| err.to_string())?;
        file.write(WriteSource::Bytes(data), WriteOptions::default())
            .await
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    pub(super) async fn fs_stat_raw_impl(
        &mut self,
        virtual_path: String,
    ) -> Result<cordis_fs::Stats, String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        scope
            .fs()
            .stat(url, StatOptions::default())
            .await
            .map_err(|err| err.to_string())
    }

    pub(super) async fn fs_read_dir_raw_impl(
        &mut self,
        virtual_path: String,
    ) -> Result<Vec<DirEntry>, String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let entries = scope
            .fs()
            .readdir(url)
            .await
            .map_err(|err| err.to_string())?;
        // Each entry requires at least 2 bytes (name length + entry_type discriminant).
        self.check_payload_size(entries.len().saturating_mul(2))?;
        let mut raw_entries = Vec::with_capacity(entries.len());
        let mut cumulative_bytes = 0usize;
        for entry in entries {
            let name = entry.name();
            let entry_min_bytes = name.len().saturating_add(2);
            cumulative_bytes = cumulative_bytes
                .checked_add(entry_min_bytes)
                .ok_or_else(|| {
                    format!(
                        "payload size exceeds maximum allowed {} bytes",
                        self.max_payload_bytes
                    )
                })?;
            self.check_payload_size(cumulative_bytes)?;
            raw_entries.push(DirEntry {
                name,
                entry_type: entry.entry_type(),
            });
        }
        Ok(raw_entries)
    }

    pub(super) async fn fs_mkdir_impl(
        &mut self,
        virtual_path: String,
        recursive: bool,
    ) -> Result<(), String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        scope
            .fs()
            .mkdir(url, MkdirOptions { recursive })
            .await
            .map_err(|err| err.to_string())
    }

    pub(super) async fn fs_remove_impl(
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
            .map_err(|err| err.to_string())
    }

    pub(super) async fn fs_rename_impl(
        &mut self,
        from_path: String,
        to_path: String,
    ) -> Result<(), String> {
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
            .map_err(|err| err.to_string())
    }

    pub(super) async fn fs_watch_v2_impl(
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

    pub(super) fn fs_unwatch_impl(&mut self, watch_id: u64) -> Result<(), String> {
        self.resources.unwatch(watch_id)
    }

    /// Returns the plugin's `cordis-core` [`Context`].
    pub fn ctx(&self) -> &Context {
        &self.ctx
    }

    /// Returns the plugin's declared [`Inject`] capability set.
    pub fn inject(&self) -> &Inject {
        &self.inject
    }
}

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
        encode_postcard(&stats).map_err(|err| err.to_string())
    }

    async fn read_dir(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let raw_entries = self.fs_read_dir_raw_impl(virtual_path).await?;
        let encoded = encode_postcard(&raw_entries).map_err(|err| err.to_string())?;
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
