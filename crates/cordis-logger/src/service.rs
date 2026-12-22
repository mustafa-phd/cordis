use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use crate::console::ConsoleExporter;
use crate::exporter::{ExportOutcome, Exporter, ExporterConfig, SamplingPolicy};
use crate::format::{Logger, expand_error};
use crate::level::{
    DYNAMIC_MAX_LEVEL, LogLevelFilter, LoggerLevel, MAX_NUMERIC_LOG_LEVEL, max_enabled_level,
    resolve_env_log_filter, resolve_env_log_filter_from, resolve_levels_map,
};
use crate::lock::{lock, read, write};
use crate::redact::{
    ActiveNodes, CompiledRedact, RedactConfig, redact_error_cow, redact_map_cow,
    redact_message_compiled, redact_value_cow,
};
use crate::value::{LogError, LogValue, LoggerType, Message, TraceContext, current_trace_context};

/// Default bounded buffer capacity in [`LoggerService`].
pub const DEFAULT_BUFFER_SIZE: usize = 1_000;

/// Clock source for timestamping log messages (injectable for deterministic testing).
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

// ---------------------------------------------------------------------------
// Lock-Free Burst Sampler
// ---------------------------------------------------------------------------

const SAMPLER_BUCKETS: usize = 512;
const UNINITIALIZED_WINDOW: u64 = u64::MAX;

struct SamplerBucket {
    window_start_ms: AtomicU64,
    count: AtomicU64,
}

struct BurstSampler {
    buckets: [SamplerBucket; SAMPLER_BUCKETS],
}

impl BurstSampler {
    fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| SamplerBucket {
                window_start_ms: AtomicU64::new(UNINITIALIZED_WINDOW),
                count: AtomicU64::new(0),
            }),
        }
    }

    #[inline]
    fn allow(&self, name: &str, level: u8, now_ms: u64, policy: SamplingPolicy) -> bool {
        if policy.tick_ms == 0 {
            return true;
        }
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in name.as_bytes() {
            hash = (hash ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash = (hash ^ u64::from(level)).wrapping_mul(0x0000_0100_0000_01b3);
        let bucket = &self.buckets[(hash as usize) & (SAMPLER_BUCKETS - 1)];

        let start = bucket.window_start_ms.load(Ordering::Acquire);
        let count = if (start == UNINITIALIZED_WINDOW
            || now_ms.saturating_sub(start) >= policy.tick_ms)
            && bucket
                .window_start_ms
                .compare_exchange(start, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            bucket.count.store(1, Ordering::Release);
            1
        } else {
            bucket.count.fetch_add(1, Ordering::AcqRel) + 1
        };
        count <= policy.initial
            || (policy.thereafter > 0 && (count - policy.initial).is_multiple_of(policy.thereafter))
    }
}

// ---------------------------------------------------------------------------
// Active Level Packing & Registry State
// ---------------------------------------------------------------------------

#[inline]
const fn pack_levels(max_active: u8, max_override: u8) -> u16 {
    ((max_override as u16) << 8) | (max_active as u16)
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

fn recompute_active_levels(
    exporters: &[Arc<RegisteredExporter>],
    env_filter: Option<&LogLevelFilter>,
) -> u16 {
    let fallback = env_filter.map_or(LoggerLevel::Info.as_u8(), |f| {
        f.max_level_with_fallback(LoggerLevel::Info.as_u8())
    });
    let (mut max_active, mut max_override) = (LoggerLevel::Off.as_u8(), LoggerLevel::Off.as_u8());
    for entry in exporters {
        let Some(cfg) = &entry.static_config else {
            return pack_levels(DYNAMIC_MAX_LEVEL, DYNAMIC_MAX_LEVEL);
        };
        let (exp_active, exp_override) = match &cfg.meta.levels {
            None => (fallback, LoggerLevel::Off.as_u8()),
            Some(levels) => {
                let configured = levels
                    .values()
                    .copied()
                    .fold(LoggerLevel::Off.as_u8(), max_enabled_level);
                let active = if levels.contains_key("default") {
                    configured
                } else {
                    max_enabled_level(configured, fallback)
                };
                (active, configured)
            }
        };
        max_active = max_enabled_level(max_active, clamp_static_level(exp_active));
        max_override = max_enabled_level(max_override, clamp_static_level(exp_override));
    }
    pack_levels(max_active, max_override)
}

fn detect_static_config(exporter: &dyn Exporter) -> Option<Arc<ExporterConfig>> {
    let first = exporter.shared_config().ok()?;
    let second = exporter.shared_config().ok()?;
    Arc::ptr_eq(&first, &second).then_some(first)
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
    pub fn new() -> Self {
        Self::with_clock(default_clock())
    }

    pub fn with_clock(clock: ClockFn) -> Self {
        let initial_env = resolve_env_log_filter().map(Arc::new);
        let service = Self {
            state: Arc::new(ServiceState {
                sn_message: AtomicU64::new(0),
                active_levels: AtomicU16::new(pack_levels(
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
                state: Arc::downgrade(&service.state),
            }),
            true,
        );
        let console_id = service.register_exporter_inner(Arc::new(ConsoleExporter::new()), false);
        let mut guard = write(&service.state.registry);
        guard.buffer_exporter_id = Some(buffer_id);
        guard.console_exporter_id = Some(console_id);
        drop(guard);
        service
    }

    pub fn flush(&self) {
        let exporters = Arc::clone(&read(&self.state.registry).exporters);
        for entry in exporters.iter() {
            entry.exporter.flush();
        }
    }

    pub fn refresh_env_log_level(&self) -> Option<u8> {
        self.refresh_env_log_filter()
            .and_then(|f| f.default_level())
    }

    pub fn refresh_env_log_level_from<F: Fn(&str) -> Option<String>>(
        &self,
        get_var: F,
    ) -> Option<u8> {
        self.refresh_env_log_filter_from(get_var)
            .and_then(|f| f.default_level())
    }

    pub fn refresh_env_log_filter(&self) -> Option<LogLevelFilter> {
        let next = resolve_env_log_filter();
        self.set_level_filter(next.clone());
        next
    }

    pub fn refresh_env_log_filter_from<F: Fn(&str) -> Option<String>>(
        &self,
        get_var: F,
    ) -> Option<LogLevelFilter> {
        let next = resolve_env_log_filter_from(get_var);
        self.set_level_filter(next.clone());
        next
    }

    pub fn set_level_filter(&self, filter: Option<LogLevelFilter>) {
        let mut guard = write(&self.state.registry);
        guard.env_filter = filter.map(Arc::new);
        let packed = recompute_active_levels(&guard.exporters, guard.env_filter.as_deref());
        self.state.active_levels.store(packed, Ordering::Release);
    }

    pub fn level_filter(&self) -> Option<LogLevelFilter> {
        read(&self.state.registry).env_filter.as_deref().cloned()
    }

    pub fn has_external_exporter(&self) -> bool {
        let guard = read(&self.state.registry);
        guard
            .exporters
            .iter()
            .any(|e| Some(e.id) != guard.buffer_exporter_id)
    }

    pub fn console_exporter_id(&self) -> Option<u64> {
        read(&self.state.registry).console_exporter_id
    }

    pub fn set_redact(&self, config: Option<RedactConfig>) {
        write(&self.state.registry).redact = config
            .as_ref()
            .and_then(CompiledRedact::from_config)
            .map(Arc::new);
    }

    pub fn logger(&self, name: impl Into<String>) -> Logger {
        self.logger_with_options(name, None, None)
    }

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

    pub fn set_buffer_size(&self, size: usize) {
        let mut guard = lock(&self.state.buffer);
        guard.limit = size;
        while guard.messages.len() > size {
            guard.messages.pop_front();
        }
    }

    pub fn buffer_snapshot(&self) -> Vec<Message> {
        lock(&self.state.buffer)
            .messages
            .iter()
            .map(|m| (**m).clone())
            .collect()
    }

    pub fn sequence_number(&self) -> u64 {
        self.state.sn_message.load(Ordering::Acquire)
    }

    pub fn exporter_dropped_count(&self, exporter_id: u64) -> Option<u64> {
        read(&self.state.registry)
            .exporter_index
            .get(&exporter_id)
            .map(|e| e.dropped.load(Ordering::Acquire))
    }

    pub fn register_exporter(&self, exporter: Arc<dyn Exporter>) -> u64 {
        self.register_exporter_inner(exporter, false)
    }

    fn register_exporter_inner(&self, exporter: Arc<dyn Exporter>, is_buffer: bool) -> u64 {
        let static_config = detect_static_config(exporter.as_ref());
        let static_redact = static_config.as_ref().and_then(|cfg| {
            cfg.meta.redact.as_ref().and_then(|r| {
                cfg.compiled_redact
                    .as_ref()
                    .filter(|c| c.source == *r)
                    .cloned()
                    .or_else(|| CompiledRedact::from_config(r).map(Arc::new))
            })
        });
        let sampler = static_config
            .as_ref()
            .is_none_or(|c| c.meta.sampling.is_some())
            .then(|| Box::new(BurstSampler::new()));

        let (id, registered) = {
            let mut guard = write(&self.state.registry);
            guard.sn_exporter += 1;
            let id = guard.sn_exporter;
            let entry = Arc::new(RegisteredExporter {
                id,
                exporter,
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
            let packed = recompute_active_levels(&next, guard.env_filter.as_deref());
            guard.exporters = Arc::new(next);
            self.state.active_levels.store(packed, Ordering::Release);
            (id, entry)
        };
        if !is_buffer {
            let weak_entry = Arc::downgrade(&registered);
            let weak_state = Arc::downgrade(&self.state);
            registered.exporter.attach_settlement(
                Arc::new(move |sn| {
                    if let Some(entry) = weak_entry.upgrade() {
                        entry.success.fetch_max(sn, Ordering::AcqRel);
                    }
                }),
                Arc::new(move |sn, err| {
                    if let Some(state) = weak_state.upgrade() {
                        (LoggerService { state }).reject_export(id, sn, false, err);
                    }
                }),
            );
        }
        id
    }

    pub fn remove_exporter(&self, id: u64) -> bool {
        let removed = {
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
                let packed = recompute_active_levels(&next, guard.env_filter.as_deref());
                guard.exporters = Arc::new(next);
                self.state.active_levels.store(packed, Ordering::Release);
            }
            entry
        };
        if let Some(entry) = removed {
            entry.exporter.detach_settlement();
            true
        } else {
            false
        }
    }

    pub fn clear_exporters(&self) {
        let old = {
            let mut guard = write(&self.state.registry);
            let old = Arc::clone(&guard.exporters);
            guard.exporters = Arc::new(Vec::new());
            guard.exporter_index.clear();
            guard.buffer_exporter_id = None;
            guard.console_exporter_id = None;
            self.state.active_levels.store(
                pack_levels(LoggerLevel::Off.as_u8(), LoggerLevel::Off.as_u8()),
                Ordering::Release,
            );
            old
        };
        for entry in old.iter() {
            entry.exporter.detach_settlement();
        }
    }

    pub fn resolve_export(&self, exporter_id: u64, sn: u64, is_report: bool) {
        if !is_report
            && let Some(entry) = read(&self.state.registry).exporter_index.get(&exporter_id)
        {
            entry.success.fetch_max(sn, Ordering::AcqRel);
        }
    }

    pub fn reject_export(&self, exporter_id: u64, sn: u64, is_report: bool, error: LogError) {
        if is_report {
            return;
        }
        let entry = read(&self.state.registry)
            .exporter_index
            .get(&exporter_id)
            .cloned();
        if entry.is_some_and(|e| reject_entry(&e, sn)) {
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
        self.log_shared_with_trace_and_ts(
            kind,
            level,
            args,
            &shared_name,
            logger_level,
            fiber,
            &self.state.empty_bindings,
            None,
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
        self.log_shared_with_trace_and_ts(
            kind,
            level,
            args,
            &shared_name,
            logger_level,
            fiber,
            &shared_bindings,
            None,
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
        let packed = self.state.active_levels.load(Ordering::Acquire);
        let (max_active, max_override) = (packed as u8, (packed >> 8) as u8);
        if max_active == DYNAMIC_MAX_LEVEL {
            return true;
        }
        if logger_level == Some(off) {
            return max_override != off && level <= max_override;
        }
        let eff = logger_level.map_or(max_active, |ll| max_enabled_level(max_active, ll));
        eff != off && level <= eff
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
                Some(c) => {
                    let root = ActiveNodes::single(c.root());
                    redact_error_cow(
                        err,
                        &root,
                        &c.source.censor,
                        c.source.remove,
                        0,
                        &mut Vec::new(),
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

    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &self,
        kind: LoggerType,
        level: u8,
        args: Vec<LogValue>,
        is_report: bool,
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
        let (exporters, service_redact, env_filter) = {
            let guard = read(&self.state.registry);
            (
                Arc::clone(&guard.exporters),
                guard.redact.clone(),
                guard.env_filter.clone(),
            )
        };
        if exporters.is_empty() {
            return;
        }

        let (mut sn, mut ts, mut sample_now) = (None, None, None);
        let mut errors: Vec<LogError> = Vec::new();
        let mut raw_args = Some(args);
        let mut base_msg: Option<Arc<Message>> = None;

        let alloc_sn_ts = |sn: &mut Option<u64>, ts: &mut Option<u64>, cached_now: Option<u64>| {
            if sn.is_none() {
                *sn = Some(self.state.sn_message.fetch_add(1, Ordering::AcqRel) + 1);
                *ts = Some(
                    ts_override
                        .or(cached_now)
                        .unwrap_or_else(|| (self.state.clock)()),
                );
            }
        };

        for entry in exporters.iter() {
            let dynamic_cfg;
            let cfg: &ExporterConfig = match &entry.static_config {
                Some(sc) => sc.as_ref(),
                None => match entry.exporter.shared_config() {
                    Ok(c) => {
                        dynamic_cfg = c;
                        dynamic_cfg.as_ref()
                    }
                    Err(err) => {
                        alloc_sn_ts(&mut sn, &mut ts, sample_now);
                        if !is_report && reject_entry(entry, sn.unwrap()) {
                            errors.push(err);
                        }
                        continue;
                    }
                },
            };

            let target_level = cfg
                .meta
                .levels
                .as_ref()
                .and_then(|map| resolve_levels_map(map, name))
                .or(logger_level)
                .or_else(|| env_filter.as_deref().and_then(|f| f.resolve(name)))
                .unwrap_or(LoggerLevel::Info.as_u8());

            let off = LoggerLevel::Off.as_u8();
            if level == off || target_level == off || target_level < level {
                continue;
            }

            if !is_report
                && let Some(policy) = cfg.meta.sampling
                && policy.tick_ms > 0
                && policy.min_level.is_none_or(|min| level >= min)
            {
                let now_ms = *sample_now.get_or_insert_with(|| {
                    ts_override.or(ts).unwrap_or_else(|| (self.state.clock)())
                });
                if entry
                    .sampler
                    .as_ref()
                    .is_some_and(|s| !s.allow(name, level, now_ms, policy))
                {
                    entry.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }

            alloc_sn_ts(&mut sn, &mut ts, sample_now);
            let cur_sn = sn.unwrap();

            let msg = base_msg.get_or_insert_with(|| {
                let owned_args = raw_args.take().unwrap_or_default();
                let (final_args, final_bindings) = match &service_redact {
                    Some(c) => {
                        let root = ActiveNodes::single(c.root());
                        let (censor, remove) = (&c.source.censor, c.source.remove);
                        let mut ancestors = Vec::new();
                        let ra = owned_args
                            .into_iter()
                            .map(|arg| {
                                ancestors.clear();
                                match redact_value_cow(
                                    &arg,
                                    &root,
                                    censor,
                                    remove,
                                    0,
                                    &mut ancestors,
                                ) {
                                    Cow::Borrowed(_) => arg,
                                    Cow::Owned(r) => r,
                                }
                            })
                            .collect();
                        ancestors.clear();
                        let rb = match redact_map_cow(
                            bindings,
                            &root,
                            censor,
                            remove,
                            0,
                            &mut ancestors,
                        ) {
                            Cow::Borrowed(_) => Arc::clone(bindings),
                            Cow::Owned(r) => Arc::new(r),
                        };
                        (ra, rb)
                    }
                    None => (owned_args, Arc::clone(bindings)),
                };
                let (trace_id, span_id, trace_flags) =
                    match explicit_trace.or_else(current_trace_context) {
                        Some(ctx) => (
                            Some(ctx.trace_id_hex()),
                            Some(ctx.span_id_hex()),
                            Some(ctx.trace_flags),
                        ),
                        None => (None, None, None),
                    };
                Arc::new(Message {
                    sn: cur_sn,
                    ts: ts.unwrap(),
                    name: Arc::clone(name),
                    kind,
                    level,
                    args: final_args,
                    fiber: fiber.map(ToString::to_string),
                    bindings: final_bindings,
                    trace_id,
                    span_id,
                    trace_flags,
                })
            });

            if entry.is_buffer {
                push_ring_buffer(&self.state.buffer, Arc::clone(msg));
                if !is_report {
                    entry.success.fetch_max(cur_sn, Ordering::AcqRel);
                }
                continue;
            }

            let exp_redact = entry
                .static_redact
                .as_deref()
                .map(Cow::Borrowed)
                .or_else(|| {
                    entry
                        .static_config
                        .is_none()
                        .then(|| cfg.resolve_compiled_redact())
                        .flatten()
                });
            let effective = exp_redact
                .as_deref()
                .map_or(Cow::Borrowed(msg.as_ref()), |c| {
                    redact_message_compiled(msg, c)
                });
            match entry
                .exporter
                .export_pre_redacted_with_context(effective.as_ref(), is_report)
            {
                ExportOutcome::Delivered if !is_report => {
                    entry.success.fetch_max(cur_sn, Ordering::AcqRel);
                }
                ExportOutcome::Failed(err) if !is_report && reject_entry(entry, cur_sn) => {
                    errors.push(err);
                }
                _ => {}
            }
        }

        for err in errors {
            self.report_error(&err);
        }
    }
}

fn push_ring_buffer(buffer: &Mutex<RingBuffer>, message: Arc<Message>) {
    let mut guard = lock(buffer);
    let limit = guard.limit;
    guard.messages.push_back(message);
    while guard.messages.len() > limit {
        guard.messages.pop_front();
    }
}

fn reject_entry(entry: &RegisteredExporter, sn: u64) -> bool {
    let mut reported_guard = lock(&entry.reported);
    let success = entry.success.load(Ordering::Acquire);
    if let Some(reported) = *reported_guard
        && !(reported < success && success < sn)
    {
        return false;
    }
    *reported_guard = Some(sn);
    true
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
