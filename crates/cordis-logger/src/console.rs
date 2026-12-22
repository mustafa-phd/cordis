use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::mpsc::{SyncSender, TryRecvError, TrySendError};

use serde::{Deserialize, Serialize};

use crate::exporter::{EncodedRecord, ExportOutcome, Exporter, ExporterConfig, OutputFormat};
use crate::format::{Logger, write_color, write_color_prefix, write_color_suffix, write_spaces};
use crate::lock::lock;
use crate::redact::redact_message_compiled;
use crate::value::{LogError, LoggerType, Message, write_bindings_json_or_empty, write_hex_lower};

/// Default timestamp template prefixed by [`ConsoleExporter`] when `show_time` is enabled.
pub const DEFAULT_SHOW_TIME: &str = "yyyy-MM-dd hh:mm:ss ";

/// Default bounded channel capacity for the native [`ConsoleExporter`] background writer.
pub const DEFAULT_CONSOLE_CHANNEL_CAPACITY: usize = 4_096;

/// Horizontal alignment of logger name labels within [`LabelStyle::width`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LabelAlign {
    #[default]
    Left,
    Right,
}

/// Layout options for logger name labels in [`ConsoleExporter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelStyle {
    pub width: usize,
    pub margin: usize,
    pub align: LabelAlign,
}

impl Default for LabelStyle {
    fn default() -> Self {
        Self {
            width: 0,
            margin: 1,
            align: LabelAlign::Left,
        }
    }
}

impl LabelStyle {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_width(mut self, width: usize) -> Self {
        self.width = width;
        self
    }
    pub fn with_margin(mut self, margin: usize) -> Self {
        self.margin = margin;
        self
    }
    pub fn with_align(mut self, align: LabelAlign) -> Self {
        self.align = align;
        self
    }
}

/// Detects ANSI terminal color depth (`0`, `1`, `2`, or `3`) from TTY state and env vars.
pub fn detect_color_depth_from<F: Fn(&str) -> Option<String>>(is_tty: bool, get_var: F) -> u8 {
    if let Some(force) = get_var("FORCE_COLOR") {
        return match force.trim().to_ascii_lowercase().as_str() {
            "0" | "false" => 0,
            "" | "1" | "true" => 1,
            "2" => 2,
            "3" => 3,
            other => other.parse::<u8>().map(|n| n.min(3)).unwrap_or(1),
        };
    }
    if get_var("NO_COLOR").is_some_and(|v| !v.is_empty()) || !is_tty {
        return 0;
    }
    let term = get_var("TERM").unwrap_or_default().to_ascii_lowercase();
    if term == "dumb" {
        return 0;
    }
    let colorterm = get_var("COLORTERM")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if colorterm.contains("truecolor") || colorterm.contains("24bit") {
        3
    } else if term.contains("256color") {
        2
    } else {
        1
    }
}

pub fn detect_color_depth() -> u8 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::IsTerminal;
        detect_color_depth_from(std::io::stdout().is_terminal(), |k| std::env::var(k).ok())
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}

pub fn detect_stream_color_depths_from<F: Fn(&str) -> Option<String>>(
    stdout_is_tty: bool,
    stderr_is_tty: bool,
    get_var: F,
) -> (u8, u8) {
    (
        detect_color_depth_from(stdout_is_tty, &get_var),
        detect_color_depth_from(stderr_is_tty, &get_var),
    )
}

pub fn detect_stream_color_depths() -> (u8, u8) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::IsTerminal;
        detect_stream_color_depths_from(
            std::io::stdout().is_terminal(),
            std::io::stderr().is_terminal(),
            |k| std::env::var(k).ok(),
        )
    }
    #[cfg(target_arch = "wasm32")]
    {
        (0, 0)
    }
}

/// Converts a Unix timestamp in milliseconds to UTC `(year, month, day, hour, minute, second, ms)`.
pub(crate) fn utc_parts_from_millis(ts_ms: u64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let total_secs = ts_ms / 1_000;
    let millis = (ts_ms % 1_000) as u32;
    let secs_of_day = (total_secs % 86_400) as u32;
    let (hour, minute, second) = (
        secs_of_day / 3_600,
        (secs_of_day % 3_600) / 60,
        secs_of_day % 60,
    );
    let z = (total_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe as i64 + era * 400 + i64::from(m <= 2);
    (year, m as u32, d as u32, hour, minute, second, millis)
}

pub fn format_timestamp_template(template: &str, ts_ms: u64) -> String {
    let mut out = String::with_capacity(template.len() + 4);
    write_timestamp_template(&mut out, template, ts_ms);
    out
}

pub(crate) fn write_timestamp_template(out: &mut String, template: &str, ts_ms: u64) -> usize {
    let (year, month, day, hour, minute, second, millis) = utc_parts_from_millis(ts_ms);
    let before = out.len();
    let mut rest = template;
    while !rest.is_empty() {
        if let Some(a) = rest.strip_prefix("yyyy") {
            let _ = write!(out, "{year:04}");
            rest = a;
        } else if let Some(a) = rest.strip_prefix("yy") {
            let _ = write!(out, "{:02}", year.rem_euclid(100));
            rest = a;
        } else if let Some(a) = rest.strip_prefix("MM") {
            let _ = write!(out, "{month:02}");
            rest = a;
        } else if let Some(a) = rest.strip_prefix("dd") {
            let _ = write!(out, "{day:02}");
            rest = a;
        } else if let Some(a) = rest.strip_prefix("hh").or_else(|| rest.strip_prefix("HH")) {
            let _ = write!(out, "{hour:02}");
            rest = a;
        } else if let Some(a) = rest.strip_prefix("mm") {
            let _ = write!(out, "{minute:02}");
            rest = a;
        } else if let Some(a) = rest.strip_prefix("ss") {
            let _ = write!(out, "{second:02}");
            rest = a;
        } else if let Some(a) = rest.strip_prefix("SSS") {
            let _ = write!(out, "{millis:03}");
            rest = a;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out[before..].chars().count()
}

pub fn format_duration_ms(ms: u64) -> String {
    let mut out = String::with_capacity(16);
    write_duration_ms(&mut out, ms);
    out
}

pub(crate) fn write_duration_ms(out: &mut String, ms: u64) {
    const S: u64 = 1_000;
    const M: u64 = 60 * S;
    const H: u64 = 60 * M;
    const D: u64 = 24 * H;
    if ms >= D {
        let _ = write!(out, "{}d", (ms + D / 2) / D);
    } else if ms >= H {
        let _ = write!(out, "{}h", (ms + H / 2) / H);
    } else if ms >= M {
        let _ = write!(out, "{}m", (ms + M / 2) / M);
    } else if ms >= S {
        let _ = write!(out, "{}s", (ms + S / 2) / S);
    } else {
        let _ = write!(out, "{ms}ms");
    }
}

/// Shared pretty/JSON renderer used by both [`ConsoleExporter`] and [`crate::FileExporter`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_record_into(
    config: &ExporterConfig,
    message: &Message,
    colors: Option<u8>,
    label: &LabelStyle,
    show_time: Option<&str>,
    show_diff: bool,
    last_timestamp: &Mutex<Option<u64>>,
    output: &mut String,
) {
    if config.meta.format == OutputFormat::Json {
        if show_diff {
            *lock(last_timestamp) = Some(message.ts);
        }
        Logger::format_json_redacted_into(config, message, output);
        return;
    }

    let prefix = match message.kind {
        LoggerType::Error => "[E]",
        LoggerType::Warn => "[W]",
        LoggerType::Info => "[I]",
        LoggerType::Debug => "[D]",
    };
    let mut indent = 3 + label.margin;

    if let Some(tpl) = show_time {
        write_color_prefix(output, colors, 8, "");
        indent += write_timestamp_template(output, tpl, message.ts);
        write_color_suffix(output, colors);
    }

    let code = Logger::code(&message.name, colors).unwrap_or(0);
    let pad_len = label.width.saturating_sub(message.name.chars().count());

    match label.align {
        LabelAlign::Right => {
            write_spaces(output, pad_len);
            write_color(output, colors, code, &message.name, ";1");
            write_spaces(output, label.margin);
            output.push_str(prefix);
            write_spaces(output, label.margin);
            indent += label.width + label.margin;
        }
        LabelAlign::Left => {
            output.push_str(prefix);
            write_spaces(output, label.margin);
            write_color(output, colors, code, &message.name, ";1");
            write_spaces(output, pad_len + label.margin);
        }
    }

    Logger::format_redacted_with_colors_into(config, message, colors, indent, output);

    if !message.bindings.is_empty() {
        output.push(' ');
        write_bindings_json_or_empty(output, &message.bindings);
    }
    if let Some(trace_id) = &message.trace_id {
        let _ = write!(output, " trace_id={trace_id}");
    }
    if let Some(span_id) = &message.span_id {
        let _ = write!(output, " span_id={span_id}");
    }
    if let Some(trace_flags) = message.trace_flags {
        output.push_str(" trace_flags=");
        write_hex_lower(output, &[trace_flags]);
    }
    if show_diff && let Some(prev) = lock(last_timestamp).replace(message.ts) {
        write_color_prefix(output, colors, code, "");
        output.push_str(" +");
        write_duration_ms(output, message.ts.saturating_sub(prev));
        write_color_suffix(output, colors);
    }
}

// ---------------------------------------------------------------------------
// Native Bounded Background Writer (Shared by ConsoleExporter & FileExporter)
// ---------------------------------------------------------------------------

#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum WriteOp<M> {
    Write {
        meta: M,
        bytes: Vec<u8>,
        sn: u64,
        is_report: bool,
    },
    Flush(SyncSender<()>),
    Shutdown,
}

#[cfg(not(target_arch = "wasm32"))]
pub enum SettlementEvent {
    Resolve(u64),
    Reject(u64, LogError),
}

#[cfg(not(target_arch = "wasm32"))]
type SettlementCallbacks = (
    Arc<dyn Fn(u64) + Send + Sync>,
    Arc<dyn Fn(u64, LogError) + Send + Sync>,
);

#[cfg(not(target_arch = "wasm32"))]
pub trait LogWriteSink: Send + 'static {
    type Meta: Send + 'static;
    type BatchState: Default;
    const THREAD_NAME: &'static str;
    const QUEUE_FULL_ERR: &'static str;
    const DISCONNECTED_ERR: &'static str;

    fn apply_write(
        &mut self,
        batch: &mut Self::BatchState,
        meta: Self::Meta,
        bytes: &[u8],
        sn: u64,
        is_report: bool,
        events: &mut Vec<SettlementEvent>,
    );
    fn flush_batch(
        &mut self,
        batch: &mut Self::BatchState,
        force_flush: bool,
        events: &mut Vec<SettlementEvent>,
    );
    fn final_flush(&mut self);
}

#[cfg(not(target_arch = "wasm32"))]
pub struct BackgroundWriter<S: LogWriteSink> {
    sender: Mutex<Option<SyncSender<WriteOp<S::Meta>>>>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    dropped: AtomicU64,
    has_settlement: Arc<AtomicBool>,
    settlement: Arc<Mutex<Option<SettlementCallbacks>>>,
    shutdown_requested: Arc<AtomicBool>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<S: LogWriteSink> BackgroundWriter<S> {
    pub fn spawn(mut sink: S, capacity: usize) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<WriteOp<S::Meta>>(capacity.max(1));
        let has_settlement = Arc::new(AtomicBool::new(false));
        let settlement: Arc<Mutex<Option<SettlementCallbacks>>> = Arc::new(Mutex::new(None));
        let shutdown_requested = Arc::new(AtomicBool::new(false));

        let w_has_settle = Arc::clone(&has_settlement);
        let w_settle = Arc::clone(&settlement);
        let w_shutdown = Arc::clone(&shutdown_requested);

        let handle = std::thread::Builder::new()
            .name(S::THREAD_NAME.to_string())
            .spawn(move || {
                let mut batch = S::BatchState::default();
                let mut events = Vec::new();
                let flush_settle = |sink: &mut S,
                                    batch: &mut S::BatchState,
                                    events: &mut Vec<SettlementEvent>,
                                    force: bool| {
                    sink.flush_batch(batch, force, events);
                    if events.is_empty() {
                        return;
                    }
                    if !w_has_settle.load(Ordering::Acquire) {
                        events.clear();
                        return;
                    }
                    let cbs = lock(&w_settle).clone();
                    if let Some((on_resolve, on_reject)) = cbs {
                        events.sort_by_key(|e| match e {
                            SettlementEvent::Reject(sn, _) => (*sn, 0u8),
                            SettlementEvent::Resolve(sn) => (*sn, 1u8),
                        });
                        for ev in events.drain(..) {
                            match ev {
                                SettlementEvent::Resolve(sn) => on_resolve(sn),
                                SettlementEvent::Reject(sn, err) => on_reject(sn, err),
                            }
                        }
                    } else {
                        events.clear();
                    }
                };

                'outer: loop {
                    let first = match rx.try_recv() {
                        Ok(op) => op,
                        Err(TryRecvError::Empty) => {
                            if w_shutdown.load(Ordering::SeqCst) {
                                flush_settle(&mut sink, &mut batch, &mut events, true);
                                break;
                            }
                            match rx.recv() {
                                Ok(op) => op,
                                Err(_) => {
                                    flush_settle(&mut sink, &mut batch, &mut events, true);
                                    break;
                                }
                            }
                        }
                        Err(TryRecvError::Disconnected) => {
                            flush_settle(&mut sink, &mut batch, &mut events, true);
                            break;
                        }
                    };

                    let mut next_op = Some(first);
                    loop {
                        let op = match next_op.take() {
                            Some(op) => Ok(op),
                            None => rx.try_recv(),
                        };
                        match op {
                            Ok(WriteOp::Write {
                                meta,
                                bytes,
                                sn,
                                is_report,
                            }) => sink.apply_write(
                                &mut batch,
                                meta,
                                &bytes,
                                sn,
                                is_report,
                                &mut events,
                            ),
                            Ok(WriteOp::Flush(ack)) => {
                                flush_settle(&mut sink, &mut batch, &mut events, false);
                                let _ = ack.send(());
                                break;
                            }
                            Ok(WriteOp::Shutdown) => {
                                flush_settle(&mut sink, &mut batch, &mut events, true);
                                break 'outer;
                            }
                            Err(TryRecvError::Empty) => {
                                let force = w_shutdown.load(Ordering::SeqCst);
                                flush_settle(&mut sink, &mut batch, &mut events, force);
                                if force {
                                    break 'outer;
                                }
                                break;
                            }
                            Err(TryRecvError::Disconnected) => {
                                flush_settle(&mut sink, &mut batch, &mut events, true);
                                break 'outer;
                            }
                        }
                    }
                }
                sink.final_flush();
            })
            .expect("failed to spawn cordis-logger background writer thread");

        Self {
            sender: Mutex::new(Some(tx)),
            worker: Mutex::new(Some(handle)),
            dropped: AtomicU64::new(0),
            has_settlement,
            settlement,
            shutdown_requested,
        }
    }

    pub fn enqueue(
        &self,
        meta: S::Meta,
        bytes: Vec<u8>,
        sn: u64,
        is_report: bool,
    ) -> ExportOutcome {
        if self.shutdown_requested.load(Ordering::Acquire) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return ExportOutcome::Failed(LogError::new(S::DISCONNECTED_ERR));
        }
        let has_settlement = self.has_settlement.load(Ordering::Acquire);
        let res = match lock(&self.sender).as_ref() {
            Some(tx) => tx.try_send(WriteOp::Write {
                meta,
                bytes,
                sn,
                is_report,
            }),
            None => Err(TrySendError::Disconnected(WriteOp::Shutdown)),
        };
        match res {
            Ok(()) if has_settlement && !is_report && sn > 0 => ExportOutcome::Pending,
            Ok(()) => ExportOutcome::Delivered,
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ExportOutcome::Failed(LogError::new(S::QUEUE_FULL_ERR))
            }
            Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ExportOutcome::Failed(LogError::new(S::DISCONNECTED_ERR))
            }
        }
    }

    pub fn flush(&self) {
        let tx = lock(&self.sender).clone();
        if let Some(tx) = tx {
            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
            if tx.send(WriteOp::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn attach_settlement(
        &self,
        on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
        on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
    ) {
        *lock(&self.settlement) = Some((on_resolve, on_reject));
        self.has_settlement.store(true, Ordering::Release);
    }

    pub fn detach_settlement(&self) {
        self.has_settlement.store(false, Ordering::Release);
        *lock(&self.settlement) = None;
    }

    pub fn shutdown_and_join(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        let tx = lock(&self.sender).take();
        if let Some(tx) = tx {
            let _ = tx.try_send(WriteOp::Shutdown);
        }
        let handle = lock(&self.worker).take();
        if let Some(handle) = handle
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = handle.join();
        }
    }

    pub fn has_settlement_flag(&self) -> bool {
        self.has_settlement.load(Ordering::Acquire)
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
pub enum ConsoleStream {
    Stdout,
    Stderr,
}

#[cfg(not(target_arch = "wasm32"))]
pub enum WorkerSink {
    Stdio {
        stdout: std::io::BufWriter<std::io::Stdout>,
        stderr: std::io::BufWriter<std::io::Stderr>,
    },
    Single(std::io::BufWriter<Box<dyn Write + Send>>),
    Split {
        stdout: std::io::BufWriter<Box<dyn Write + Send>>,
        stderr: std::io::BufWriter<Box<dyn Write + Send>>,
    },
}

#[cfg(not(target_arch = "wasm32"))]
impl WorkerSink {
    fn write_bytes(&mut self, stream: ConsoleStream, bytes: &[u8]) -> std::io::Result<()> {
        match (self, stream) {
            (Self::Stdio { stdout, .. }, ConsoleStream::Stdout) => stdout.write_all(bytes),
            (Self::Stdio { stderr, .. }, ConsoleStream::Stderr) => stderr.write_all(bytes),
            (Self::Single(w), _) => w.write_all(bytes),
            (Self::Split { stdout, .. }, ConsoleStream::Stdout) => stdout.write_all(bytes),
            (Self::Split { stderr, .. }, ConsoleStream::Stderr) => stderr.write_all(bytes),
        }
    }

    fn flush_stream(&mut self, stream: ConsoleStream) -> std::io::Result<()> {
        match (self, stream) {
            (Self::Stdio { stdout, .. }, ConsoleStream::Stdout) => stdout.flush(),
            (Self::Stdio { stderr, .. }, ConsoleStream::Stderr) => stderr.flush(),
            (Self::Single(w), _) => w.flush(),
            (Self::Split { stdout, .. }, ConsoleStream::Stdout) => stdout.flush(),
            (Self::Split { stderr, .. }, ConsoleStream::Stderr) => stderr.flush(),
        }
    }

    fn flush_all(&mut self) -> std::io::Result<()> {
        match self {
            Self::Stdio { stdout, stderr } => stdout.flush().and(stderr.flush()),
            Self::Single(w) => w.flush(),
            Self::Split { stdout, stderr } => stdout.flush().and(stderr.flush()),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub struct ConsoleBatchState {
    dirty: [bool; 3],
    pending: [Vec<u64>; 3],
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn settle_io_flush(
    res: std::io::Result<()>,
    ignore_broken_pipe: bool,
    pending_sns: &mut Vec<u64>,
    events: &mut Vec<SettlementEvent>,
) {
    match res {
        Ok(()) => events.extend(pending_sns.iter().map(|&sn| SettlementEvent::Resolve(sn))),
        Err(e) if ignore_broken_pipe && e.kind() == std::io::ErrorKind::BrokenPipe => {
            events.extend(pending_sns.iter().map(|&sn| SettlementEvent::Resolve(sn)));
        }
        Err(e) => {
            if let Some(&first_sn) = pending_sns.iter().min() {
                events.push(SettlementEvent::Reject(
                    first_sn,
                    LogError::new(e.to_string()),
                ));
            }
        }
    }
    pending_sns.clear();
}

#[cfg(not(target_arch = "wasm32"))]
impl LogWriteSink for WorkerSink {
    type Meta = ConsoleStream;
    type BatchState = ConsoleBatchState;
    const THREAD_NAME: &'static str = "cordis-logger-console";
    const QUEUE_FULL_ERR: &'static str =
        "console exporter queue full (backpressure): record dropped";
    const DISCONNECTED_ERR: &'static str =
        "console exporter background writer disconnected: record dropped";

    fn apply_write(
        &mut self,
        batch: &mut Self::BatchState,
        stream: ConsoleStream,
        bytes: &[u8],
        sn: u64,
        is_report: bool,
        events: &mut Vec<SettlementEvent>,
    ) {
        let slot = if matches!(self, Self::Single(_)) {
            0
        } else if matches!(stream, ConsoleStream::Stdout) {
            1
        } else {
            2
        };
        match self.write_bytes(stream, bytes) {
            Ok(()) => {
                batch.dirty[slot] = true;
                if !is_report && sn > 0 {
                    batch.pending[slot].push(sn);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                if !is_report && sn > 0 {
                    events.push(SettlementEvent::Resolve(sn));
                }
            }
            Err(e) => {
                if !is_report && sn > 0 {
                    events.push(SettlementEvent::Reject(sn, LogError::new(e.to_string())));
                }
            }
        }
    }

    fn flush_batch(
        &mut self,
        batch: &mut Self::BatchState,
        force_flush: bool,
        events: &mut Vec<SettlementEvent>,
    ) {
        if matches!(self, Self::Single(_)) {
            if batch.dirty[0] || force_flush {
                let res = self.flush_all();
                batch.dirty[0] = false;
                settle_io_flush(res, true, &mut batch.pending[0], events);
            }
        } else {
            for (slot, stream) in [(1, ConsoleStream::Stdout), (2, ConsoleStream::Stderr)] {
                if batch.dirty[slot] || force_flush {
                    let res = self.flush_stream(stream);
                    batch.dirty[slot] = false;
                    settle_io_flush(res, true, &mut batch.pending[slot], events);
                }
            }
        }
    }

    fn final_flush(&mut self) {
        let _ = self.flush_all();
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub type BackgroundConsoleWriter = BackgroundWriter<WorkerSink>;

// ---------------------------------------------------------------------------
// ConsoleExporter
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
enum ConsoleTarget {
    Stdio,
    SingleWriter(Mutex<Box<dyn Write + Send>>),
    SplitWriters {
        stdout: Mutex<Box<dyn Write + Send>>,
        stderr: Mutex<Box<dyn Write + Send>>,
    },
}

#[cfg(target_arch = "wasm32")]
fn handle_write_result(result: std::io::Result<()>) -> ExportOutcome {
    match result {
        Ok(()) => ExportOutcome::Delivered,
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => ExportOutcome::Delivered,
        Err(err) => ExportOutcome::Failed(LogError::new(err.to_string())),
    }
}

/// Built-in console exporter supporting `Pretty`, `Json`, and `Postcard` output formats.
pub struct ConsoleExporter {
    config: Arc<ExporterConfig>,
    stdout_colors: Option<u8>,
    stderr_colors: Option<u8>,
    #[cfg(not(target_arch = "wasm32"))]
    writer: BackgroundConsoleWriter,
    #[cfg(target_arch = "wasm32")]
    target: ConsoleTarget,
    #[cfg(target_arch = "wasm32")]
    dropped: AtomicU64,
    label: LabelStyle,
    show_time: Option<String>,
    show_diff: bool,
    last_timestamp: Mutex<Option<u64>>,
}

impl Drop for ConsoleExporter {
    fn drop(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        self.writer.shutdown_and_join();
    }
}

impl Default for ConsoleExporter {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsoleExporter {
    pub fn new() -> Self {
        let (stdout_depth, stderr_depth) = detect_stream_color_depths();
        let stdout_colors = (stdout_depth > 0).then_some(stdout_depth);
        let stderr_colors = (stderr_depth > 0).then_some(stderr_depth);
        let config = stdout_colors.map_or_else(ExporterConfig::new, |d| {
            ExporterConfig::new().with_colors(Some(d))
        });
        Self::with_config(config).with_stream_colors(stdout_colors, stderr_colors)
    }

    pub fn with_config(mut config: ExporterConfig) -> Self {
        config.sync_compiled_redact();
        let colors = config.meta.colors;
        Self {
            config: Arc::new(config),
            stdout_colors: colors,
            stderr_colors: colors,
            #[cfg(not(target_arch = "wasm32"))]
            writer: BackgroundConsoleWriter::spawn(
                WorkerSink::Stdio {
                    stdout: std::io::BufWriter::new(std::io::stdout()),
                    stderr: std::io::BufWriter::new(std::io::stderr()),
                },
                DEFAULT_CONSOLE_CHANNEL_CAPACITY,
            ),
            #[cfg(target_arch = "wasm32")]
            target: ConsoleTarget::Stdio,
            #[cfg(target_arch = "wasm32")]
            dropped: AtomicU64::new(0),
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
        }
    }

    pub fn with_writer<W: Write + Send + 'static>(config: ExporterConfig, writer: W) -> Self {
        Self::with_writer_capacity(config, writer, DEFAULT_CONSOLE_CHANNEL_CAPACITY)
    }

    pub fn with_writer_capacity<W: Write + Send + 'static>(
        mut config: ExporterConfig,
        writer: W,
        capacity: usize,
    ) -> Self {
        config.sync_compiled_redact();
        let colors = config.meta.colors;
        #[cfg(target_arch = "wasm32")]
        let _ = capacity;
        Self {
            config: Arc::new(config),
            stdout_colors: colors,
            stderr_colors: colors,
            #[cfg(not(target_arch = "wasm32"))]
            writer: BackgroundConsoleWriter::spawn(
                WorkerSink::Single(std::io::BufWriter::new(Box::new(writer))),
                capacity,
            ),
            #[cfg(target_arch = "wasm32")]
            target: ConsoleTarget::SingleWriter(Mutex::new(Box::new(writer))),
            #[cfg(target_arch = "wasm32")]
            dropped: AtomicU64::new(0),
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
        }
    }

    pub fn with_writers<O: Write + Send + 'static, E: Write + Send + 'static>(
        mut config: ExporterConfig,
        stdout: O,
        stderr: E,
    ) -> Self {
        config.sync_compiled_redact();
        let colors = config.meta.colors;
        Self {
            config: Arc::new(config),
            stdout_colors: colors,
            stderr_colors: colors,
            #[cfg(not(target_arch = "wasm32"))]
            writer: BackgroundConsoleWriter::spawn(
                WorkerSink::Split {
                    stdout: std::io::BufWriter::new(Box::new(stdout)),
                    stderr: std::io::BufWriter::new(Box::new(stderr)),
                },
                DEFAULT_CONSOLE_CHANNEL_CAPACITY,
            ),
            #[cfg(target_arch = "wasm32")]
            target: ConsoleTarget::SplitWriters {
                stdout: Mutex::new(Box::new(stdout)),
                stderr: Mutex::new(Box::new(stderr)),
            },
            #[cfg(target_arch = "wasm32")]
            dropped: AtomicU64::new(0),
            label: LabelStyle::default(),
            show_time: None,
            show_diff: false,
            last_timestamp: Mutex::new(None),
        }
    }

    pub fn with_stream_colors(
        mut self,
        stdout_colors: Option<u8>,
        stderr_colors: Option<u8>,
    ) -> Self {
        self.stdout_colors = stdout_colors;
        self.stderr_colors = stderr_colors;
        self
    }

    pub fn with_label(mut self, label: LabelStyle) -> Self {
        self.label = label;
        self
    }

    pub fn with_show_time(mut self, template: impl Into<String>) -> Self {
        let tpl = template.into();
        self.show_time = (!tpl.is_empty()).then_some(tpl);
        self
    }

    pub fn with_show_diff(mut self, show_diff: bool) -> Self {
        self.show_diff = show_diff;
        self
    }

    pub fn with_initial_timestamp(self, ts_ms: u64) -> Self {
        *lock(&self.last_timestamp) = Some(ts_ms);
        self
    }

    pub fn flush(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        self.writer.flush();
        #[cfg(target_arch = "wasm32")]
        match &self.target {
            ConsoleTarget::Stdio => {}
            ConsoleTarget::SingleWriter(w) => {
                let _ = lock(w).flush();
            }
            ConsoleTarget::SplitWriters { stdout, stderr } => {
                let _ = lock(stdout).flush();
                let _ = lock(stderr).flush();
            }
        }
    }

    pub fn dropped_count(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.writer.dropped_count()
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.dropped.load(Ordering::Relaxed)
        }
    }

    pub fn render(&self, message: &Message) -> String {
        let effective = self
            .config
            .compiled_redact
            .as_ref()
            .map_or(Cow::Borrowed(message), |c| {
                redact_message_compiled(message, c)
            });
        let mut out = String::with_capacity(128);
        self.render_pre_redacted_into(&effective, &mut out);
        out
    }

    fn render_pre_redacted_into(&self, message: &Message, output: &mut String) {
        let colors = if matches!(message.kind, LoggerType::Error | LoggerType::Warn) {
            self.stderr_colors
        } else {
            self.stdout_colors
        };
        render_record_into(
            &self.config,
            message,
            colors,
            &self.label,
            self.show_time.as_deref(),
            self.show_diff,
            &self.last_timestamp,
            output,
        );
    }

    fn write_record(
        &self,
        to_stderr: bool,
        bytes: Vec<u8>,
        sn: u64,
        is_report: bool,
    ) -> ExportOutcome {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let stream = if to_stderr {
                ConsoleStream::Stderr
            } else {
                ConsoleStream::Stdout
            };
            self.writer.enqueue(stream, bytes, sn, is_report)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (sn, is_report);
            match &self.target {
                ConsoleTarget::Stdio => ExportOutcome::Delivered,
                ConsoleTarget::SingleWriter(w) => handle_write_result(lock(w).write_all(&bytes)),
                ConsoleTarget::SplitWriters { stdout, stderr } => {
                    let target = if to_stderr { stderr } else { stdout };
                    handle_write_result(lock(target).write_all(&bytes))
                }
            }
        }
    }
}

impl Exporter for ConsoleExporter {
    fn config(&self) -> Result<ExporterConfig, LogError> {
        Ok((*self.config).clone())
    }

    fn shared_config(&self) -> Result<Arc<ExporterConfig>, LogError> {
        Ok(Arc::clone(&self.config))
    }

    fn export(&self, message: &Message) -> ExportOutcome {
        let effective = self
            .config
            .compiled_redact
            .as_ref()
            .map_or(Cow::Borrowed(message), |c| {
                redact_message_compiled(message, c)
            });
        self.export_pre_redacted(&effective)
    }

    fn export_pre_redacted(&self, message: &Message) -> ExportOutcome {
        self.export_pre_redacted_with_context(message, false)
    }

    fn flush(&self) {
        ConsoleExporter::flush(self);
    }

    fn export_pre_redacted_with_context(
        &self,
        message: &Message,
        is_report: bool,
    ) -> ExportOutcome {
        if self.config.meta.format == OutputFormat::Postcard {
            return match Logger::encode_redacted(&self.config, message) {
                Ok(EncodedRecord::Binary(bytes)) => {
                    self.write_record(false, bytes, message.sn, is_report)
                }
                Ok(EncodedRecord::Text(mut text)) => {
                    text.push('\n');
                    self.write_record(
                        matches!(message.kind, LoggerType::Error | LoggerType::Warn),
                        text.into_bytes(),
                        message.sn,
                        is_report,
                    )
                }
                Err(err) => ExportOutcome::Failed(LogError::new(err.to_string())),
            };
        }
        let mut buf = String::with_capacity(128);
        self.render_pre_redacted_into(message, &mut buf);
        buf.push('\n');
        self.write_record(
            matches!(message.kind, LoggerType::Error | LoggerType::Warn),
            buf.into_bytes(),
            message.sn,
            is_report,
        )
    }

    fn attach_settlement(
        &self,
        on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
        on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
    ) {
        #[cfg(not(target_arch = "wasm32"))]
        self.writer.attach_settlement(on_resolve, on_reject);
        #[cfg(target_arch = "wasm32")]
        let _ = (on_resolve, on_reject);
    }

    fn detach_settlement(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        self.writer.detach_settlement();
    }
}
