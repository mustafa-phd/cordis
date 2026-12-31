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
pub use format::{DEFAULT_MAX_ENCODED_BYTES, EncodeScratch, FormatOptions, OutputFormat, TimestampFormat, encode_record, encode_record_into};
pub use level::{LogLevelFilter, LoggerLevel, LoggerType};
pub use message::{
  Bindings, BindingsIter, LogValue, MAX_LOG_ARGS, MAX_LOG_ARRAY_LEN, MAX_LOG_BINDINGS, MAX_LOG_FILE_BYTES, MAX_LOG_KEY_BYTES, MAX_LOG_OBJECT_ENTRIES, MAX_LOG_STRING_BYTES, MAX_LOG_TOTAL_BYTES,
  MAX_LOG_VALUE_DEPTH, MAX_TLS_POOL_BINDING_BYTES, MAX_TLS_POOL_BINDING_ENTRIES, Message,
};
pub use sampler::SamplingPolicy;
pub use service::{DEFAULT_BUFFER_CAPACITY, DEFAULT_BUFFER_MAX_BYTES, Logger, LoggerIntercept, LoggerService, logger_component, logger_component_with_buffer_capacity};
pub use sink::{BackpressureMode, ConsoleExporter, ConsoleStream, DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES, Exporter, ExporterConfig, RotationPolicy, WriterExporter};
#[cfg(not(target_arch = "wasm32"))]
pub use sink::{FileExporter, FileExporterConfig};
pub use trace::{
  Instrument, Instrumented, MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_FIELDS, MAX_SPAN_KEY_BYTES, MAX_SPAN_NAME_BYTES, MAX_SPAN_VALUE_DEPTH, MAX_TRACESTATE_BYTES, MAX_TRACESTATE_ENTRIES, Span, SpanContext,
  SpanEvents, SpanFields, SpanFieldsIter, SpanGuard, TRACE_FLAG_SAMPLED, TraceState, TraceStateIter,
};
