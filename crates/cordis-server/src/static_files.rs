//! Cordis static file server middleware over `std:fs` and `std:server`.
//!
//! Features:
//! - Canonical root caching with symlink containment and retarget refresh
//! - Zero-regex glob exclusions (`picomatch` `dot: true` semantics)
//! - Bounded parallel candidate probing (`MAX_PROBE_CONCURRENCY = 8`) with strict precedence
//! - Single-open MIME sniffing up to `MAX_PROBE_BYTES` (1 MiB) with replay streaming
//! - Strong/weak `ETag`, `Last-Modified`, `Cache-Control`, `304 Not Modified`, `If-Range`,
//!   `206 Partial Content`, `416 Range Not Satisfiable`, `HEAD` parity, `301` directory redirects,
//!   SPA fallback, `fallthrough`, and custom `error_pages`
//! - Binary `postcard` serialization for [`StaticConfig`] and [`Disposition`]
//! - Full `wasm32-unknown-unknown` compatibility (pure config, glob, MIME, and HTTP helpers)

pub mod config;
pub mod glob;
pub mod http;
pub mod mime;

#[cfg(not(target_arch = "wasm32"))]
pub mod service;

pub use config::{Disposition, DotfilesPolicy, StaticConfig};
pub use glob::GlobMatcher;
pub use http::{
    ParsedRange, PrecompressedEncoding, build_cache_control, build_redirect_location,
    collapse_slashes, compute_etag, compute_etag_with_encoding, compute_etag_with_options,
    decode_uri_component, encode_path, encode_uri_component, format_http_date, fs_error_status,
    has_dotfile_segment, if_range_matches, is_fresh, is_spa_route, normalize_route_prefix,
    parse_accept_encoding, parse_range,
};
pub use mime::{
    MAX_PROBE_BYTES, SniffDecision, StreamProbeResult, content_type, create_replay_stream,
    probe_stream_mime, sniff_magic_bytes,
};

#[cfg(not(target_arch = "wasm32"))]
pub use service::{MAX_PROBE_CONCURRENCY, StaticError, StaticHandle, register};
