//! Lean binary-first structured logging service for Cordis.
#![forbid(unsafe_code)]

mod format;
mod level;
mod message;
mod rotation;
mod service;
mod sink;
mod trace;

pub use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};
pub use format::{EncodeScratch, FormatOptions, OutputFormat, TimestampFormat, encode_record, encode_record_into};
pub use level::{LogLevelFilter, LoggerLevel, LoggerType};
pub use message::{Bindings, BindingsIter, LogValue, MAX_TLS_POOL_BINDING_BYTES, MAX_TLS_POOL_BINDING_ENTRIES, Message};
pub use rotation::RotationPolicy;
#[cfg(not(target_arch = "wasm32"))]
pub use rotation::{FileExporter, FileExporterConfig};
pub use service::{DEFAULT_BUFFER_CAPACITY, Logger, LoggerIntercept, LoggerService, logger_component, logger_component_with_buffer_capacity};
pub use sink::{BackpressureMode, ConsoleExporter, ConsoleStream, DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES, Exporter, ExporterConfig};
pub use trace::{
  Instrument, Instrumented, MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_FIELDS, MAX_SPAN_KEY_BYTES, MAX_SPAN_NAME_BYTES, MAX_SPAN_VALUE_DEPTH, Span, SpanContext, SpanFields, SpanFieldsIter, SpanGuard,
  TRACE_FLAG_SAMPLED,
};
