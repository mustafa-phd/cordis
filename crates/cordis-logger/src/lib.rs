//! Lean binary-first structured logging service for Cordis.
#![forbid(unsafe_code)]

mod format;
mod level;
mod message;
mod sampler;
mod service;
mod sink;
mod trace;

pub use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};
pub use format::{DEFAULT_MAX_ENCODED_BYTES, EncodeScratch, FormatOptions, JsonFormatOptions, JsonLevelFormat, OutputFormat, TimestampFormat, encode_record, encode_record_into};
pub use level::{LogLevelFilter, LoggerLevel, LoggerType, SpanDirective, SpanFieldDirective};
pub use message::{
  Bindings, BindingsIter, LogValue, MAX_LOG_ARGS, MAX_LOG_ARRAY_LEN, MAX_LOG_BINDINGS, MAX_LOG_FILE_BYTES, MAX_LOG_KEY_BYTES, MAX_LOG_OBJECT_ENTRIES, MAX_LOG_STACKTRACE_BYTES, MAX_LOG_STRING_BYTES,
  MAX_LOG_TOTAL_BYTES, MAX_LOG_VALUE_DEPTH, MAX_TLS_POOL_BINDING_BYTES, MAX_TLS_POOL_BINDING_ENTRIES, Message,
};
pub use sampler::{SamplingDecision, SamplingHook, SamplingPolicy};
pub use service::{
  DEFAULT_BUFFER_CAPACITY, DEFAULT_BUFFER_MAX_BYTES, LogBridge, LogHook, LogProcessor, Logger, LoggerIntercept, LoggerService, logger_component, logger_component_with_buffer_capacity,
};
pub use sink::{BackpressureMode, ConsoleExporter, ConsoleStream, DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES, Exporter, ExporterConfig, RotationPolicy, WriterExporter};
#[cfg(not(target_arch = "wasm32"))]
pub use sink::{FileExporter, FileExporterConfig};
pub use trace::{
  Instrument, Instrumented, MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_FIELDS, MAX_SPAN_KEY_BYTES, MAX_SPAN_NAME_BYTES, MAX_SPAN_VALUE_DEPTH, MAX_TRACESTATE_BYTES, MAX_TRACESTATE_ENTRIES, Span, SpanContext,
  SpanEvents, SpanFields, SpanFieldsIter, SpanGuard, TRACE_FLAG_SAMPLED, TraceState, TraceStateIter,
};

#[inline]
pub(crate) fn clamp_str(s: &str, max: usize) -> &str {
  if s.len() <= max { s } else { &s[..s.floor_char_boundary(max)] }
}

pub(crate) fn with_reentrancy_guard(flag: &'static std::thread::LocalKey<std::cell::Cell<bool>>, f: impl FnOnce()) {
  struct Reset(&'static std::thread::LocalKey<std::cell::Cell<bool>>);
  impl Drop for Reset {
    fn drop(&mut self) {
      let _ = self.0.try_with(|c| c.set(false));
    }
  }
  if !flag.try_with(|c| !c.replace(true)).unwrap_or(false) {
    return;
  }
  let _reset = Reset(flag);
  f();
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn tls_shard_idx(slot: &'static std::thread::LocalKey<std::cell::Cell<usize>>, next: &std::sync::atomic::AtomicUsize, shards: usize) -> usize {
  slot
    .try_with(|c| match c.get() {
      usize::MAX => {
        let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) & (shards - 1);
        c.set(idx);
        idx
      }
      idx => idx,
    })
    .unwrap_or(0)
}
