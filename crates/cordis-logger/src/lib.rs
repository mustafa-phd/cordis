#![forbid(unsafe_code)]

//! Structured logging service for Cordis.
//!
//! Port of `@cordisjs/logger`:
//! - [`LoggerLevel`] and [`LoggerType`] severity thresholds
//! - Deterministic `c16` / `c256` ANSI color hashing with exact JavaScript `i32` wrapping math
//! - Printf-style [`Logger::format`] with custom formatters and per-line truncation
//! - Bounded `VecDeque<Message>` ring buffer
//! - Lazy `sn`/`ts` allocation when all exporters suppress a message
//! - Error expansion (`cause`, `AggregateError`, `SuppressedError`) with cycle deduplication
//! - Per-exporter failure suppression ordered by `sn`

mod lock {
    use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

    #[inline]
    pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    pub(crate) fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
        lock.read().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    pub(crate) fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
        lock.write().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod background;
mod console;
mod exporter;
#[cfg(not(target_arch = "wasm32"))]
mod file;
mod format;
mod level;
mod pool;
mod redact;
mod sanitize;
mod service;
mod value;

pub use console::{
    ConsoleExporter, DEFAULT_CONSOLE_CHANNEL_CAPACITY, DEFAULT_SHOW_TIME, LabelAlign, LabelStyle,
    detect_color_depth, detect_color_depth_from, detect_stream_color_depths,
    detect_stream_color_depths_from, format_duration_ms, format_timestamp_template,
};
pub use exporter::{
    EncodedRecord, ExportOutcome, Exporter, ExporterConfig, ExporterMeta, FormatterFn,
    OutputFormat, SamplingPolicy,
};
#[cfg(not(target_arch = "wasm32"))]
pub use file::{DEFAULT_FILE_CHANNEL_CAPACITY, FileExporter, FileExporterConfig, RotationPolicy};
pub use format::{C16, C256, DEFAULT_MAX_LENGTH, Logger, SpanGuard, expand_error, hyphenate};
pub use level::{
    LogLevelFilter, LoggerLevel, parse_log_level, parse_log_level_filter, resolve_env_log_filter,
    resolve_env_log_filter_from, resolve_env_log_level, resolve_env_log_level_from,
};
pub use redact::{
    DEFAULT_REDACT_CENSOR, DEFAULT_REDACT_MAX_DEPTH, RedactConfig, merge_bindings, redact_map,
    redact_message, redact_message_postcard, redact_value, redact_value_postcard,
};
pub use sanitize::{
    DEFAULT_INSPECT_DEPTH, SanitizeOptions, encode_message_postcard, sanitize_for_json,
};
pub use service::{ClockFn, DEFAULT_BUFFER_SIZE, LoggerService};
pub use value::{
    LogError, LogValue, LoggerType, Message, TraceContext, current_trace_context,
    with_sync_trace_context,
};
#[cfg(not(target_arch = "wasm32"))]
pub use value::{scope_trace_context, spawn_with_trace_context};

#[doc(hidden)]
pub mod __internal {
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::console::writer::{BackgroundConsoleWriter, ConsoleStream, WorkerSink};
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::file::writer::{BackgroundFileWriter, RotatingFileSink};
    #[cfg(not(target_arch = "wasm32"))]
    pub use crate::pool::{
        NEXT_WRITER_ID, PendingRecyclerList, SCRATCH_MAX_CAPACITY, THREAD_SENDER_CACHE_LIMIT,
        ThreadRecycler, WorkerRecyclers, acquire_byte_buffer, acquire_format_buffer,
        current_thread_recycler, register_pending_recycler, worker_recycle_buffer,
    };
    pub use crate::redact::engine::{
        redact_map_compiled, redact_message_compiled, redact_value_compiled,
    };
    pub use crate::redact::trie::{
        ActiveNodes, CompiledRedact, ExactChildren, RedactTrieNode, SMALL_EXACT_THRESHOLD,
        StepResult, format_usize_stack, is_numeric_index, step_active,
    };
}
