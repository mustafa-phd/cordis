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
pub use message::{Bindings, BindingsIter, LogValue, Message};
pub use rotation::RotationPolicy;
#[cfg(not(target_arch = "wasm32"))]
pub use rotation::{FileExporter, FileExporterConfig};
pub use service::{Logger, LoggerService};
pub use sink::{BackpressureMode, ConsoleExporter, ConsoleStream, DEFAULT_QUEUE_CAPACITY, DEFAULT_QUEUE_MAX_BYTES, Exporter, ExporterConfig};
pub use trace::{Instrument, Instrumented, Span, SpanContext, SpanGuard, TRACE_FLAG_SAMPLED};
