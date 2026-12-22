mod dispatch;
mod sampler;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use crate::console::ConsoleExporter;
use crate::exporter::{ExportOutcome, Exporter, ExporterConfig};
use crate::format::{Logger, expand_error};
use crate::level::{
    DYNAMIC_MAX_LEVEL, LogLevelFilter, LoggerLevel, MAX_NUMERIC_LOG_LEVEL, max_enabled_level,
    resolve_env_log_filter, resolve_env_log_filter_from,
};
use crate::lock::{lock, read, write};
use crate::redact::{ActiveNodes, CompiledRedact, RedactConfig, redact_error_cow};
use crate::value::{LogError, LogValue, LoggerType, Message, TraceContext};

use dispatch::{push_ring_buffer, reject_entry};
use sampler::BurstSampler;

/// Default bounded buffer capacity in [`LoggerService`].
pub const DEFAULT_BUFFER_SIZE: usize = 1_000;

/// Clock source for timestamping log messages (injectable for deterministic testing).
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

#[inline]
const fn pack_active_levels(max_active: u8, max_exporter_override: u8) -> u16 {
    ((max_exporter_override as u16) << 8) | (max_active as u16)
}

#[inline]
const fn unpack_active_levels(packed: u16) -> (u8, u8) {
    (packed as u8, (packed >> 8) as u8)
}

#[inline]
const fn clamp_static_level(level: u8) -> u8 {
    if level == LoggerLevel::Off.as_u8() {
        level
    } else if level > MAX_NUMERIC_LOG_LEVEL {
        MAX_NUMERIC_LOG_LEVEL
    } else {
        level
    }
}

fn exporter_max_level(cfg: &ExporterConfig, env_filter: Option<&LogLevelFilter>) -> u8 {
    let fallback = env_filter.map_or(LoggerLevel::Info.as_u8(), |f| {
        f.max_level_with_fallback(LoggerLevel::Info.as_u8())
    });
    match &cfg.meta.levels {
        None => fallback,
        Some(levels) => {
            let max_configured = levels
                .values()
                .copied()
                .fold(LoggerLevel::Off.as_u8(), max_enabled_level);
            if levels.contains_key("default") {
                max_configured
            } else {
                max_enabled_level(max_configured, fallback)
            }
        }
    }
}

fn exporter_override_max_level(cfg: &ExporterConfig) -> u8 {
    match &cfg.meta.levels {
        None => LoggerLevel::Off.as_u8(),
        Some(levels) => levels
            .values()
            .copied()
            .fold(LoggerLevel::Off.as_u8(), max_enabled_level),
    }
}

fn detect_static_config(exporter: &dyn Exporter) -> Option<Arc<ExporterConfig>> {
    let first = exporter.shared_config().ok()?;
    let second = exporter.shared_config().ok()?;
    Arc::ptr_eq(&first, &second).then_some(first)
}

fn recompute_active_levels(
    exporters: &[Arc<RegisteredExporter>],
    env_filter: Option<&LogLevelFilter>,
) -> (u8, u8) {
    let mut max_active = LoggerLevel::Off.as_u8();
    let mut max_exporter_override = LoggerLevel::Off.as_u8();
    for entry in exporters {
        match &entry.static_config {
            Some(cfg) => {
                max_active = max_enabled_level(
                    max_active,
                    clamp_static_level(exporter_max_level(cfg, env_filter)),
                );
                max_exporter_override = max_enabled_level(
                    max_exporter_override,
                    clamp_static_level(exporter_override_max_level(cfg)),
                );
            }
            None => return (DYNAMIC_MAX_LEVEL, DYNAMIC_MAX_LEVEL),
        }
    }
    (max_active, max_exporter_override)
}

struct RegisteredExporter {
    id: u64,
    exporter: Arc<dyn Exporter>,
    static_config: Option<Arc<ExporterConfig>>,
    static_redact: Option<Arc<CompiledRedact>>,
    sampler: Option<Box<BurstSampler>>,
    dropped: AtomicU64,
    is_buffer: bool,
    success: AtomicU64,
    reported: Mutex<Option<u64>>,
}

struct RingBuffer {
    limit: usize,
    messages: VecDeque<Arc<Message>>,
}

struct RegistryState {
    sn_exporter: u64,
    buffer_exporter_id: Option<u64>,
    console_exporter_id: Option<u64>,
    exporters: Arc<Vec<Arc<RegisteredExporter>>>,
    exporter_index: HashMap<u64, Arc<RegisteredExporter>>,
    redact: Option<Arc<CompiledRedact>>,
    env_filter: Option<Arc<LogLevelFilter>>,
}

struct ServiceState {
    sn_message: AtomicU64,
    active_levels: AtomicU16,
    clock: ClockFn,
    empty_bindings: Arc<BTreeMap<String, LogValue>>,
    report_logger_name: Arc<str>,
    buffer: Mutex<RingBuffer>,
    registry: RwLock<RegistryState>,
}

/// Central logging service managing registered exporters, bounded message buffering,
/// lazy sequence allocation, and per-exporter failure suppression.
#[derive(Clone)]
pub struct LoggerService {
    state: Arc<ServiceState>,
}

impl Default for LoggerService {
    fn default() -> Self {
        Self::new()
    }
}

impl LoggerService {
    /// Creates a new `LoggerService` with a default 1,000-entry bounded buffer exporter
    /// and a default [`ConsoleExporter`] sink.
    pub fn new() -> Self {
        Self::with_clock(default_clock())
    }

    /// Creates a new `LoggerService` with a custom clock function (useful for tests & WASM).
    pub fn with_clock(clock: ClockFn) -> Self {
        let initial_env = resolve_env_log_filter().map(Arc::new);
        let service = Self {
            state: Arc::new(ServiceState {
                sn_message: AtomicU64::new(0),
                active_levels: AtomicU16::new(pack_active_levels(
                    LoggerLevel::Off.as_u8(),
                    LoggerLevel::Off.as_u8(),
                )),
                clock,
                empty_bindings: Arc::new(BTreeMap::new()),
                report_logger_name: Arc::from("logger"),
                buffer: Mutex::new(RingBuffer {
                    limit: DEFAULT_BUFFER_SIZE,
                    messages: VecDeque::new(),
                }),
                registry: RwLock::new(RegistryState {
                    sn_exporter: 0,
                    buffer_exporter_id: None,
                    console_exporter_id: None,
                    exporters: Arc::new(Vec::new()),
                    exporter_index: HashMap::new(),
                    redact: None,
                    env_filter: initial_env,
                }),
            }),
        };

        // Built-in ring-buffer exporter matching packages/logger/src/index.ts:L428-L440.
        let weak_state = Arc::downgrade(&service.state);
        struct BufferExporter {
            config: Arc<ExporterConfig>,
            state: Weak<ServiceState>,
        }
        impl Exporter for BufferExporter {
            fn config(&self) -> Result<ExporterConfig, LogError> {
                Ok((*self.config).clone())
            }
            fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
                Ok(Arc::clone(&self.config))
            }
            fn export(&self, message: &Message) -> ExportOutcome {
                if let Some(state) = self.state.upgrade() {
                    push_ring_buffer(&state.buffer, Arc::new(message.clone()));
                }
                ExportOutcome::Delivered
            }
        }
        let buffer_id = service.register_exporter_inner(
            Arc::new(BufferExporter {
                config: Arc::new(ExporterConfig::new().with_colors(Some(3))),
                state: weak_state,
            }),
            true,
        );
        let console_id = service.register_exporter_inner(Arc::new(ConsoleExporter::new()), false);
        {
            let mut guard = write(&service.state.registry);
            guard.buffer_exporter_id = Some(buffer_id);
            guard.console_exporter_id = Some(console_id);
        }
        service
    }

    /// Flushes all registered exporters (including the built-in [`ConsoleExporter`]).
    pub fn flush(&self) {
        let exporters = Arc::clone(&read(&self.state.registry).exporters);
        for entry in exporters.iter() {
            entry.exporter.flush();
        }
    }

    /// Re-reads `CORDIS_LOG_LEVEL` / `LOG_LEVEL` from the process environment, updates the
    /// cached level filter and atomic dispatch fast path, and returns the resolved default level.
    pub fn refresh_env_log_level(&self) -> Option<u8> {
        self.refresh_env_log_filter()
            .and_then(|filter| filter.default_level())
    }

    /// Re-reads the log level filter using a custom environment lookup, updates the cached
    /// level filter and atomic dispatch fast path, and returns the resolved default level.
    pub fn refresh_env_log_level_from<F>(&self, get_var: F) -> Option<u8>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.refresh_env_log_filter_from(get_var)
            .and_then(|filter| filter.default_level())
    }

    /// Re-reads `CORDIS_LOG_LEVEL` / `LOG_LEVEL` from the process environment, updates the
    /// cached [`LogLevelFilter`] and atomic dispatch fast path, and returns the resolved filter.
    pub fn refresh_env_log_filter(&self) -> Option<LogLevelFilter> {
        self.apply_env_log_filter(resolve_env_log_filter())
    }

    /// Re-reads the [`LogLevelFilter`] using a custom environment lookup, updates the cached
    /// filter and atomic dispatch fast path, and returns the resolved filter.
    pub fn refresh_env_log_filter_from<F>(&self, get_var: F) -> Option<LogLevelFilter>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.apply_env_log_filter(resolve_env_log_filter_from(get_var))
    }

    /// Replaces the active runtime [`LogLevelFilter`] (or clears it when `None`),
    /// updating the cached filter and atomic dispatch fast path under the registry write lock.
    pub fn set_level_filter(&self, filter: Option<LogLevelFilter>) {
        let mut guard = write(&self.state.registry);
        guard.env_filter = filter.map(Arc::new);
        let (max_active, max_exporter_override) =
            recompute_active_levels(&guard.exporters, guard.env_filter.as_deref());
        self.state.active_levels.store(
            pack_active_levels(max_active, max_exporter_override),
            Ordering::Release,
        );
    }

    /// Returns a clone of the currently active runtime [`LogLevelFilter`], if any.
    pub fn level_filter(&self) -> Option<LogLevelFilter> {
        read(&self.state.registry).env_filter.as_deref().cloned()
    }

    fn apply_env_log_filter(&self, next: Option<LogLevelFilter>) -> Option<LogLevelFilter> {
        self.set_level_filter(next.clone());
        next
    }

    /// Returns `true` if at least one external log exporter (excluding the built-in
    /// in-memory buffer exporter) is currently registered.
    pub fn has_external_exporter(&self) -> bool {
        let guard = read(&self.state.registry);
        guard
            .exporters
            .iter()
            .any(|entry| Some(entry.id) != guard.buffer_exporter_id)
    }

    /// Returns the numeric exporter ID of the default [`ConsoleExporter`] if it is still
    /// registered, or `None` if it has been removed or cleared.
    pub fn console_exporter_id(&self) -> Option<u64> {
        read(&self.state.registry).console_exporter_id
    }

    /// Configures service-wide declarative path redaction applied before dispatch to all
    /// exporters (including the built-in in-memory ring buffer).
    pub fn set_redact(&self, config: Option<RedactConfig>) {
        let compiled = config
            .as_ref()
            .and_then(CompiledRedact::from_config)
            .map(Arc::new);
        write(&self.state.registry).redact = compiled;
    }

    /// Creates a named [`Logger`] backed by this service.
    pub fn logger(&self, name: impl Into<String>) -> Logger {
        let name = name.into();
        let shared_name: Arc<str> = Arc::from(name.as_str());
        Logger {
            name,
            level: None,
            fiber: None,
            bindings: Arc::clone(&self.state.empty_bindings),
            trace_context: None,
            shared_name,
            service: self.clone(),
        }
    }

    /// Creates a [`Logger`] with explicit name, default level, and fiber label.
    pub fn logger_with_options(
        &self,
        name: impl Into<String>,
        level: Option<u8>,
        fiber: Option<String>,
    ) -> Logger {
        let name = name.into();
        let shared_name: Arc<str> = Arc::from(name.as_str());
        Logger {
            name,
            level,
            fiber,
            bindings: Arc::clone(&self.state.empty_bindings),
            trace_context: None,
            shared_name,
            service: self.clone(),
        }
    }

    /// Sets the maximum number of messages retained in the built-in ring buffer.
    pub fn set_buffer_size(&self, size: usize) {
        let mut guard = lock(&self.state.buffer);
        guard.limit = size;
        while guard.messages.len() > size {
            guard.messages.pop_front();
        }
    }

    /// Returns a snapshot of the bounded ring buffer in chronological order.
    pub fn buffer_snapshot(&self) -> Vec<Message> {
        lock(&self.state.buffer)
            .messages
            .iter()
            .map(|msg| (**msg).clone())
            .collect()
    }

    /// Returns the current sequence number (`_snMessage`).
    pub fn sequence_number(&self) -> u64 {
        self.state.sn_message.load(Ordering::Acquire)
    }

    /// Returns the number of log events shed by burst sampling for the given exporter ID,
    /// or `None` if no exporter with that ID is currently registered.
    pub fn exporter_dropped_count(&self, exporter_id: u64) -> Option<u64> {
        let guard = read(&self.state.registry);
        guard
            .exporter_index
            .get(&exporter_id)
            .map(|entry| entry.dropped.load(Ordering::Acquire))
    }

    /// Registers an exporter and returns its numeric ID (pass to [`Self::remove_exporter`]).
    pub fn register_exporter(&self, exporter: Arc<dyn Exporter>) -> u64 {
        self.register_exporter_inner(exporter, false)
    }

    fn register_exporter_inner(&self, exporter: Arc<dyn Exporter>, is_buffer: bool) -> u64 {
        let static_config = detect_static_config(exporter.as_ref());
        let static_redact = static_config.as_ref().and_then(|cfg| {
            cfg.meta
                .redact
                .as_ref()
                .and_then(|r| match &cfg.compiled_redact {
                    Some(compiled) if compiled.source == *r => Some(Arc::clone(compiled)),
                    _ => CompiledRedact::from_config(r).map(Arc::new),
                })
        });

        let needs_sampler = match &static_config {
            Some(cfg) => cfg.meta.sampling.is_some(),
            None => true,
        };
        let sampler = needs_sampler.then(|| Box::new(BurstSampler::new()));

        let (id, registered) = {
            let mut guard = write(&self.state.registry);
            guard.sn_exporter += 1;
            let id = guard.sn_exporter;
            let entry = Arc::new(RegisteredExporter {
                id,
                exporter: Arc::clone(&exporter),
                static_config,
                static_redact,
                sampler,
                dropped: AtomicU64::new(0),
                is_buffer,
                success: AtomicU64::new(0),
                reported: Mutex::new(None),
            });
            let mut next = (*guard.exporters).clone();
            next.push(Arc::clone(&entry));
            guard.exporter_index.insert(id, Arc::clone(&entry));
            let (max_active, max_exporter_override) =
                recompute_active_levels(&next, guard.env_filter.as_deref());
            guard.exporters = Arc::new(next);
            self.state.active_levels.store(
                pack_active_levels(max_active, max_exporter_override),
                Ordering::Release,
            );
            (id, entry)
        };
        if !is_buffer {
            let weak_entry = Arc::downgrade(&registered);
            let weak_reject = Arc::downgrade(&self.state);
            registered.exporter.attach_settlement(
                Arc::new(move |sn| {
                    if let Some(entry) = weak_entry.upgrade() {
                        entry.success.fetch_max(sn, Ordering::AcqRel);
                    }
                }),
                Arc::new(move |sn, err| {
                    if let Some(state) = weak_reject.upgrade() {
                        let service = LoggerService { state };
                        service.reject_export(id, sn, false, err);
                    }
                }),
            );
        }
        id
    }

    /// Removes a previously registered exporter by ID. Returns `true` if removed.
    pub fn remove_exporter(&self, id: u64) -> bool {
        let removed_entry = {
            let mut guard = write(&self.state.registry);
            let entry = guard.exporter_index.remove(&id);
            if entry.is_some() {
                let mut next = (*guard.exporters).clone();
                next.retain(|item| item.id != id);
                if guard.buffer_exporter_id == Some(id) {
                    guard.buffer_exporter_id = None;
                }
                if guard.console_exporter_id == Some(id) {
                    guard.console_exporter_id = None;
                }
                let (max_active, max_exporter_override) =
                    recompute_active_levels(&next, guard.env_filter.as_deref());
                guard.exporters = Arc::new(next);
                self.state.active_levels.store(
                    pack_active_levels(max_active, max_exporter_override),
                    Ordering::Release,
                );
            }
            entry
        };
        if let Some(entry) = removed_entry {
            entry.exporter.detach_settlement();
            true
        } else {
            false
        }
    }

    /// Removes all registered exporters (including the default buffer and console exporters).
    pub fn clear_exporters(&self) {
        let old_exporters = {
            let mut guard = write(&self.state.registry);
            let old = Arc::clone(&guard.exporters);
            guard.exporters = Arc::new(Vec::new());
            guard.exporter_index.clear();
            guard.buffer_exporter_id = None;
            guard.console_exporter_id = None;
            self.state.active_levels.store(
                pack_active_levels(LoggerLevel::Off.as_u8(), LoggerLevel::Off.as_u8()),
                Ordering::Release,
            );
            old
        };
        for entry in old_exporters.iter() {
            entry.exporter.detach_settlement();
        }
    }

    /// Marks an asynchronous export `(exporter_id, sn)` as delivered.
    pub fn resolve_export(&self, exporter_id: u64, sn: u64, is_report: bool) {
        if is_report {
            return;
        }
        let guard = read(&self.state.registry);
        if let Some(entry) = guard.exporter_index.get(&exporter_id) {
            entry.success.fetch_max(sn, Ordering::AcqRel);
        }
    }

    /// Marks an asynchronous export `(exporter_id, sn)` as failed and reports the error
    /// if failure suppression allows it.
    pub fn reject_export(&self, exporter_id: u64, sn: u64, is_report: bool, error: LogError) {
        if is_report {
            return;
        }
        let entry = {
            let guard = read(&self.state.registry);
            guard.exporter_index.get(&exporter_id).cloned()
        };
        let should_report = entry.is_some_and(|entry| reject_entry(&entry, sn));
        if should_report {
            self.report_error(&error);
        }
    }

    pub fn log(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        name: &str,
        logger_level: Option<u8>,
        fiber: Option<&str>,
    ) {
        let shared_name: Arc<str> = Arc::from(name);
        self.log_shared_with_trace(
            kind,
            level,
            args,
            &shared_name,
            logger_level,
            fiber,
            &self.state.empty_bindings,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_with_bindings(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        name: &str,
        logger_level: Option<u8>,
        fiber: Option<&str>,
        bindings: &BTreeMap<String, LogValue>,
    ) {
        let shared_name: Arc<str> = Arc::from(name);
        let shared_bindings = if bindings.is_empty() {
            Arc::clone(&self.state.empty_bindings)
        } else {
            Arc::new(bindings.clone())
        };
        self.log_shared_with_trace(
            kind,
            level,
            args,
            &shared_name,
            logger_level,
            fiber,
            &shared_bindings,
            None,
        );
    }

    #[inline]
    pub(crate) fn now_ms(&self) -> u64 {
        (self.state.clock)()
    }

    #[inline]
    pub(crate) fn is_level_enabled(&self, level: u8, logger_level: Option<u8>) -> bool {
        let off = LoggerLevel::Off.as_u8();
        if level == off {
            return false;
        }
        let (max_active, max_exporter_override) =
            unpack_active_levels(self.state.active_levels.load(Ordering::Acquire));
        if max_active == DYNAMIC_MAX_LEVEL {
            return true;
        }
        if logger_level == Some(off) {
            return max_exporter_override != off && level <= max_exporter_override;
        }
        let effective_max = logger_level.map_or(max_active, |ll| max_enabled_level(max_active, ll));
        effective_max != off && level <= effective_max
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn log_shared_with_trace(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        name: &Arc<str>,
        logger_level: Option<u8>,
        fiber: Option<&str>,
        bindings: &Arc<BTreeMap<String, LogValue>>,
        explicit_trace: Option<TraceContext>,
    ) {
        self.log_shared_with_trace_and_ts(
            kind,
            level,
            args,
            name,
            logger_level,
            fiber,
            bindings,
            explicit_trace,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn log_shared_with_trace_and_ts(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        name: &Arc<str>,
        logger_level: Option<u8>,
        fiber: Option<&str>,
        bindings: &Arc<BTreeMap<String, LogValue>>,
        explicit_trace: Option<TraceContext>,
        ts_override: Option<u64>,
    ) {
        if !self.is_level_enabled(level, logger_level) {
            return;
        }
        if args.len() == 1
            && let LogValue::Error(err) = &args[0]
        {
            let service_redact = read(&self.state.registry).redact.clone();
            let effective_err = match &service_redact {
                Some(compiled) => {
                    let root = ActiveNodes::single(compiled.root());
                    let mut ancestors = Vec::new();
                    redact_error_cow(
                        err,
                        &root,
                        &compiled.source.censor,
                        compiled.source.remove,
                        0,
                        &mut ancestors,
                    )
                }
                None => Cow::Borrowed(err),
            };
            for expanded in expand_error(effective_err.as_ref()) {
                self.dispatch(
                    kind,
                    level,
                    vec![LogValue::Error(expanded)],
                    false,
                    name,
                    logger_level,
                    fiber,
                    bindings,
                    explicit_trace,
                    ts_override,
                );
            }
            return;
        }
        self.dispatch(
            kind,
            level,
            args,
            false,
            name,
            logger_level,
            fiber,
            bindings,
            explicit_trace,
            ts_override,
        );
    }

    fn report_error(&self, error: &LogError) {
        for expanded in expand_error(error) {
            self.dispatch(
                LoggerType::Error,
                LoggerLevel::Error.as_u8(),
                vec![LogValue::Error(expanded)],
                true,
                &self.state.report_logger_name,
                None,
                None,
                &self.state.empty_bindings,
                None,
                None,
            );
        }
    }
}

fn default_clock() -> ClockFn {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Arc::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(|| 0)
    }
}
