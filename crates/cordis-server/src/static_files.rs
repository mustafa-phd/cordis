//! Static file server middleware over `std:fs` and `std:server`.

use std::collections::{BTreeMap, VecDeque};

use cordis_fs::{ByteStream, FsError, FsErrorCode, Stats};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{Headers, Request};

pub use crate::http_util::{
    compute_etag_bytes, decode_percent_lenient as decode_uri_component, encode_uri_component,
    is_fresh,
};
pub use cordis_fs::glob::GlobMatcher;

pub const MAX_PROBE_BYTES: usize = 1024 * 1024;

pub mod config {
    pub use super::{Disposition, DotfilesPolicy, StaticConfig};
}
pub mod glob {
    pub use super::GlobMatcher;
}
pub mod http {
    pub use super::{
        ParsedRange, PrecompressedEncoding, build_cache_control, build_redirect_location,
        collapse_slashes, compute_etag, compute_etag_bytes, compute_etag_with_encoding,
        compute_etag_with_options, decode_uri_component, encode_path, encode_uri_component,
        format_http_date, fs_error_status, has_dotfile_segment, if_range_matches, is_fresh,
        is_spa_route, normalize_route_prefix, parse_accept_encoding, parse_range,
    };
}
pub mod mime {
    pub use super::{
        MAX_PROBE_BYTES, SniffDecision, StreamProbeResult, content_type, create_replay_stream,
        probe_stream_mime, sniff_magic_bytes,
    };
}
#[cfg(not(target_arch = "wasm32"))]
pub mod service {
    #[doc(hidden)]
    pub use super::apply_headers;
    pub use super::{MAX_PROBE_CONCURRENCY, StaticError, StaticHandle, register};
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Disposition {
    Attachment,
    Inline,
}

impl Disposition {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DotfilesPolicy {
    #[default]
    Ignore,
    Deny,
    Allow,
}

impl DotfilesPolicy {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticConfig {
    pub root: String,
    #[serde(default)]
    pub disposition: Option<Disposition>,
    #[serde(default)]
    pub fallthrough: bool,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default = "default_index")]
    pub index: Vec<String>,
    #[serde(default = "default_true")]
    pub redirect: bool,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub error_pages: BTreeMap<u16, String>,
    #[serde(default = "default_true")]
    pub etag: bool,
    #[serde(default = "default_true")]
    pub strong_etag: bool,
    #[serde(default = "default_true")]
    pub last_modified: bool,
    #[serde(default = "default_true")]
    pub cache_control: bool,
    #[serde(default)]
    pub max_age: u64,
    #[serde(default)]
    pub immutable: bool,
    #[serde(default = "default_true")]
    pub accept_ranges: bool,
    #[serde(default)]
    pub spa_fallback: Option<String>,
    #[serde(default)]
    pub dotfiles: DotfilesPolicy,
    #[serde(default)]
    pub precompressed: bool,
}

fn default_index() -> Vec<String> {
    vec!["index.html".to_owned(), "index.htm".to_owned()]
}
const fn default_true() -> bool {
    true
}

impl StaticConfig {
    pub fn new(root: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            disposition: None,
            fallthrough: false,
            exclude: Vec::new(),
            index: default_index(),
            redirect: true,
            extensions: Vec::new(),
            error_pages: BTreeMap::new(),
            etag: true,
            strong_etag: true,
            last_modified: true,
            cache_control: true,
            max_age: 0,
            immutable: false,
            accept_ranges: true,
            spa_fallback: None,
            dotfiles: DotfilesPolicy::Ignore,
            precompressed: false,
        }
    }
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

pub fn encode_path(path: &str) -> String {
    path.split('/')
        .map(encode_uri_component)
        .collect::<Vec<_>>()
        .join("/")
}

pub fn collapse_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev {
                out.push('/');
            }
            prev = true;
        } else {
            out.push(ch);
            prev = false;
        }
    }
    out
}

pub fn normalize_route_prefix(prefix: &str) -> String {
    let collapsed = collapse_slashes(prefix);
    let trimmed = collapsed.trim_end_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

pub fn build_redirect_location(prefix: &str, relative_pathname: &str) -> String {
    let np = normalize_route_prefix(prefix);
    let cr = collapse_slashes(relative_pathname);
    let nr = cr.trim_matches('/');
    let raw = if nr.is_empty() {
        format!("{np}/")
    } else {
        format!("{np}/{nr}/")
    };
    let collapsed = collapse_slashes(&raw.replace('\\', "%5C"));
    let loc = format!("/{}", collapsed.trim_start_matches('/'));
    if !loc.starts_with('/') || loc.starts_with("//") || loc.starts_with("/\\") {
        "/".to_owned()
    } else {
        loc
    }
}

pub fn fs_error_status(error: Option<&FsError>) -> (u16, &'static str) {
    match error.map(|e| e.code) {
        None
        | Some(
            FsErrorCode::NotFound
            | FsErrorCode::NotADirectory
            | FsErrorCode::IsADirectory
            | FsErrorCode::InvalidPath,
        ) => (404, "Not Found"),
        Some(FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied) => (403, "Forbidden"),
        Some(_) => (500, "Internal Server Error"),
    }
}

pub fn compute_etag(stats: &Stats) -> String {
    compute_etag_with_options(stats, None, true)
}

pub fn compute_etag_with_encoding(stats: &Stats, encoding: Option<&str>) -> String {
    compute_etag_with_options(stats, encoding, true)
}

pub fn compute_etag_with_options(stats: &Stats, encoding: Option<&str>, strong: bool) -> String {
    let base = match &stats.version {
        Some(v) => encode_uri_component(v),
        None => format!("{:x}-{:x}", stats.size, stats.mtime_ms.max(0) as u64),
    };
    let prefix = if strong { "" } else { "W/" };
    match encoding {
        Some(enc) if !enc.is_empty() => format!("{prefix}\"{base}-{enc}\""),
        _ => format!("{prefix}\"{base}\""),
    }
}

pub fn build_cache_control(max_age: u64, immutable: bool) -> String {
    if immutable {
        format!("public, max-age={max_age}, immutable")
    } else {
        format!("public, max-age={max_age}")
    }
}

pub fn format_http_date(mtime_ms: i64) -> Option<String> {
    (mtime_ms >= 0).then(|| crate::http_util::format_http_date((mtime_ms as u64) / 1000))?
}

pub fn if_range_matches(req_headers: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
    let Some(if_range) = req_headers.get_cow("if-range") else {
        return true;
    };
    let t = if_range.trim();
    if t.is_empty() || t.starts_with("W/") || t.starts_with("w/") {
        return false;
    }
    if t.starts_with('"') {
        let Some(etag) = etag.map(str::trim) else {
            return false;
        };
        return t.len() >= 2
            && t.ends_with('"')
            && etag.len() >= 2
            && etag.starts_with('"')
            && etag.ends_with('"')
            && t == etag;
    }
    let Some(ms) = mtime_ms.filter(|&m| m >= 0) else {
        return false;
    };
    crate::http_util::parse_http_date(t)
        .and_then(|s| u64::try_from(s).ok())
        .is_some_and(|s| s == (ms as u64) / 1000)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedRange {
    Range { start: u64, end: u64 },
    Unsatisfiable,
    Ignore,
}

pub fn parse_range(header: &str, size: u64) -> ParsedRange {
    let t = header.trim();
    if !t.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("bytes=")) {
        return ParsedRange::Ignore;
    }
    let spec = t[6..].trim();
    if spec.contains(',') {
        return ParsedRange::Ignore;
    }
    let Some((s, e)) = spec.split_once('-') else {
        return ParsedRange::Ignore;
    };
    if (s.is_empty() && e.is_empty())
        || !s.bytes().all(|b| b.is_ascii_digit())
        || !e.bytes().all(|b| b.is_ascii_digit())
    {
        return ParsedRange::Ignore;
    }
    if size == 0 {
        return ParsedRange::Unsatisfiable;
    }
    if s.is_empty() {
        return match e.parse::<u64>() {
            Ok(suf) if suf > 0 => ParsedRange::Range {
                start: size.saturating_sub(suf),
                end: size - 1,
            },
            _ => ParsedRange::Unsatisfiable,
        };
    }
    let Ok(start) = s.parse::<u64>() else {
        return ParsedRange::Unsatisfiable;
    };
    if start >= size {
        return ParsedRange::Unsatisfiable;
    }
    if e.is_empty() {
        return ParsedRange::Range {
            start,
            end: size - 1,
        };
    }
    match e.parse::<u64>() {
        Ok(end) if end >= start => ParsedRange::Range {
            start,
            end: end.min(size - 1),
        },
        _ => ParsedRange::Unsatisfiable,
    }
}

pub fn is_spa_route(req: &Request, url: &Url) -> bool {
    if req.accepts(&["text/html"]).is_none() {
        return false;
    }
    let path = url.path();
    if path.ends_with('/') {
        return true;
    }
    let last = decode_uri_component(path.rsplit('/').next().unwrap_or(""));
    content_type(&last).is_none_or(|m| m.starts_with("text/html"))
}

pub fn has_dotfile_segment(path: &str) -> bool {
    path.split('/').any(|s| s.starts_with('.'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrecompressedEncoding {
    Brotli,
    Gzip,
}

impl PrecompressedEncoding {
    pub const fn content_encoding(self) -> &'static str {
        match self {
            Self::Brotli => "br",
            Self::Gzip => "gzip",
        }
    }
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Brotli => ".br",
            Self::Gzip => ".gz",
        }
    }
}

pub fn parse_accept_encoding(header: &str) -> Vec<PrecompressedEncoding> {
    let (explicit, wildcard_q) = crate::accept::parse_accept_encoding(header);
    let br = explicit
        .get("br")
        .map(|&(q, _)| q)
        .or(wildcard_q)
        .unwrap_or(0.0);
    let gz = explicit
        .get("gzip")
        .map(|&(q, _)| q)
        .or(wildcard_q)
        .unwrap_or(0.0);
    match (br > 0.0, gz > 0.0) {
        (true, true) if gz > br => vec![PrecompressedEncoding::Gzip, PrecompressedEncoding::Brotli],
        (true, true) => vec![PrecompressedEncoding::Brotli, PrecompressedEncoding::Gzip],
        (true, false) => vec![PrecompressedEncoding::Brotli],
        (false, true) => vec![PrecompressedEncoding::Gzip],
        (false, false) => Vec::new(),
    }
}

pub fn content_type(filename: &str) -> Option<&'static str> {
    let base = filename.rsplit('/').next().unwrap_or(filename);
    let dot = base.rfind('.')?;
    if dot == 0 || dot + 1 >= base.len() {
        return None;
    }
    match base[dot + 1..].to_ascii_lowercase().as_str() {
        "html" | "htm" | "shtml" => Some("text/html; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "js" | "mjs" | "cjs" => Some("text/javascript; charset=utf-8"),
        "json" | "map" => Some("application/json; charset=utf-8"),
        "txt" | "text" | "conf" | "def" | "list" | "log" | "in" | "ini" => {
            Some("text/plain; charset=utf-8")
        }
        "xml" | "xsl" => Some("application/xml; charset=utf-8"),
        "svg" | "svgz" => Some("image/svg+xml"),
        "md" | "markdown" => Some("text/markdown; charset=utf-8"),
        "csv" => Some("text/csv; charset=utf-8"),
        "yaml" | "yml" => Some("text/yaml; charset=utf-8"),
        "toml" => Some("application/toml; charset=utf-8"),
        "ts" | "mts" | "cts" => Some("video/mp2t"),
        "jsx" => Some("text/jsx; charset=utf-8"),
        "tsx" => Some("text/tsx; charset=utf-8"),
        "webmanifest" => Some("application/manifest+json; charset=utf-8"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" | "jpe" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "avif" => Some("image/avif"),
        "ico" => Some("image/vnd.microsoft.icon"),
        "bmp" => Some("image/bmp"),
        "tif" | "tiff" => Some("image/tiff"),
        "woff" => Some("font/woff"),
        "woff2" => Some("font/woff2"),
        "ttf" => Some("font/ttf"),
        "otf" => Some("font/otf"),
        "eot" => Some("application/vnd.ms-fontobject"),
        "zip" => Some("application/zip"),
        "gz" => Some("application/gzip"),
        "tar" => Some("application/x-tar"),
        "bz2" => Some("application/x-bzip2"),
        "xz" => Some("application/x-xz"),
        "7z" => Some("application/x-7z-compressed"),
        "pdf" => Some("application/pdf"),
        "wasm" => Some("application/wasm"),
        "bin" | "dms" | "lrf" | "mar" | "so" | "dist" | "distz" | "pkg" | "bpk" | "dump"
        | "elc" | "deploy" | "exe" | "dll" | "deb" | "dmg" | "iso" | "img" | "msi" | "msp"
        | "msm" | "buffer" => Some("application/octet-stream"),
        "mp4" | "mp4v" | "mpg4" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "ogg" | "oga" | "spx" | "opus" => Some("audio/ogg"),
        "ogv" => Some("video/ogg"),
        "mp3" | "mpga" | "mp2" | "mp2a" | "m2a" | "m3a" => Some("audio/mpeg"),
        "wav" => Some("audio/wav"),
        "flac" => Some("audio/flac"),
        "m4a" => Some("audio/mp4"),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffDecision {
    Found(&'static str),
    NeedMore,
    Unknown,
}

pub fn sniff_magic_bytes(data: &[u8]) -> SniffDecision {
    if data.is_empty() {
        return SniffDecision::NeedMore;
    }
    const PREFIXES: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"%PDF-", "application/pdf"),
        (b"\x1f\x8b\x08", "application/gzip"),
        (b"\x00asm\x01\x00\x00\x00", "application/wasm"),
        (b"PK\x05\x06", "application/zip"),
    ];
    for &(sig, mime) in PREFIXES {
        if data.starts_with(sig) {
            return SniffDecision::Found(mime);
        }
        if data.len() < sig.len() && sig.starts_with(data) {
            return SniffDecision::NeedMore;
        }
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return SniffDecision::Found("image/webp");
    }
    if data.len() < 12 && (b"RIFF".starts_with(data) || data.starts_with(b"RIFF")) {
        return SniffDecision::NeedMore;
    }
    if data.starts_with(b"PK\x03\x04") {
        return sniff_zip(data);
    }
    if data.len() < 4 && b"PK\x03\x04".starts_with(data) {
        return SniffDecision::NeedMore;
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        return SniffDecision::Found("video/mp4");
    }
    if data.len() < 12 && data[0] == 0x00 {
        return SniffDecision::NeedMore;
    }
    SniffDecision::Unknown
}

fn sniff_zip(data: &[u8]) -> SniffDecision {
    let mut off = 0usize;
    loop {
        if off + 4 > data.len() {
            return SniffDecision::NeedMore;
        }
        match &data[off..off + 4] {
            b"PK\x01\x02" | b"PK\x05\x06" => return SniffDecision::Found("application/zip"),
            b"PK\x03\x04" => {}
            _ => return SniffDecision::Unknown,
        }
        if off + 30 > data.len() {
            return SniffDecision::NeedMore;
        }
        let comp = u32::from_le_bytes(data[off + 18..off + 22].try_into().unwrap()) as usize;
        let flen = u16::from_le_bytes(data[off + 26..off + 28].try_into().unwrap()) as usize;
        let elen = u16::from_le_bytes(data[off + 28..off + 30].try_into().unwrap()) as usize;
        let Some(next) = off
            .checked_add(30)
            .and_then(|v| v.checked_add(flen))
            .and_then(|v| v.checked_add(elen))
            .and_then(|v| v.checked_add(comp))
        else {
            return SniffDecision::Unknown;
        };
        if next > data.len() {
            return SniffDecision::NeedMore;
        }
        off = next;
    }
}

pub struct StreamProbeResult {
    pub mime: Option<&'static str>,
    pub buffered: VecDeque<Vec<u8>>,
    pub eof: bool,
    pub error: Option<FsError>,
}

pub async fn probe_stream_mime(
    stream: &mut ByteStream,
    first_chunk: Vec<u8>,
    max_probe_bytes: usize,
) -> StreamProbeResult {
    let mut buffered = VecDeque::new();
    let mut probe_buf = first_chunk.clone();
    let mut buffered_bytes = first_chunk.len();
    buffered.push_back(first_chunk);
    let (mut eof, mut error, mut mime) = (false, None, None);
    loop {
        match sniff_magic_bytes(&probe_buf) {
            SniffDecision::Found(found) => {
                mime = Some(found);
                break;
            }
            SniffDecision::Unknown => break,
            SniffDecision::NeedMore => {
                if buffered_bytes >= max_probe_bytes {
                    break;
                }
                match stream.next().await {
                    None => {
                        eof = true;
                        break;
                    }
                    Some(Ok(chunk)) if chunk.is_empty() => continue,
                    Some(Ok(chunk)) => {
                        buffered_bytes += chunk.len();
                        probe_buf.extend_from_slice(&chunk);
                        buffered.push_back(chunk);
                    }
                    Some(Err(err)) => {
                        error = Some(err);
                        break;
                    }
                }
            }
        }
    }
    StreamProbeResult {
        mime,
        buffered,
        eof,
        error,
    }
}

pub fn create_replay_stream(stream: ByteStream, probe: StreamProbeResult) -> crate::BoxByteStream {
    let state = (
        probe.buffered,
        probe.eof,
        probe.error,
        (!probe.eof).then_some(stream),
    );
    Box::pin(stream::unfold(state, |mut st| async move {
        if let Some(chunk) = st.0.pop_front() {
            return Some((Ok(crate::Bytes::from(chunk)), st));
        }
        if let Some(err) = st.2.take() {
            st.1 = true;
            st.3 = None;
            return Some((Err(crate::ServerError::internal(err.to_string())), st));
        }
        if st.1 {
            return None;
        }
        match st.3.as_mut()?.next().await {
            Some(Ok(chunk)) => Some((Ok(crate::Bytes::from(chunk)), st)),
            Some(Err(err)) => {
                st.1 = true;
                st.3 = None;
                Some((Err(crate::ServerError::internal(err.to_string())), st))
            }
            None => None,
        }
    }))
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{MAX_PROBE_CONCURRENCY, StaticError, StaticHandle, apply_headers, register};

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::borrow::Cow;
    use std::collections::{HashMap, VecDeque};
    use std::fmt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::{Duration, Instant};

    use cordis_core::Context;
    use cordis_core::lock::{lock, read, write};
    use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, StatOptions, Stats};
    use futures_util::future::{BoxFuture, FutureExt, Shared};
    use futures_util::stream::{self, StreamExt};
    use url::Url;

    use crate::{
        BoxByteStream, HttpMiddleware, HttpResponseData, HttpRoute, Request, Response,
        RouteOptions, Server, ServerError, ServerLogger,
    };

    use super::*;

    pub const MAX_PROBE_CONCURRENCY: usize = 8;
    const MAX_SIDECAR_CACHE_ENTRIES: usize = 4096;
    const SIDECAR_CACHE_TTL: Duration = Duration::from_secs(5);

    #[derive(Debug)]
    pub enum StaticError {
        MissingService(String),
        InvalidRoot(FsError),
        Server(ServerError),
    }

    impl fmt::Display for StaticError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::MissingService(m) => f.write_str(m),
                Self::InvalidRoot(e) => write!(f, "invalid static root: {e}"),
                Self::Server(e) => write!(f, "server error: {e}"),
            }
        }
    }

    impl std::error::Error for StaticError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::MissingService(_) => None,
                Self::InvalidRoot(e) => Some(e),
                Self::Server(e) => Some(e),
            }
        }
    }

    impl From<FsError> for StaticError {
        fn from(e: FsError) -> Self {
            Self::InvalidRoot(e)
        }
    }
    impl From<ServerError> for StaticError {
        fn from(e: ServerError) -> Self {
            Self::Server(e)
        }
    }

    pub struct StaticHandle {
        get_route: Arc<HttpRoute>,
        head_route: Arc<HttpRoute>,
    }

    impl StaticHandle {
        pub fn dispose(&self) {
            self.get_route.dispose();
            self.head_route.dispose();
        }
    }

    type SharedRootFuture = Shared<BoxFuture<'static, Result<Arc<Url>, FsError>>>;

    #[derive(Clone)]
    enum CanonicalRootEntry {
        Ready(Arc<Url>),
        Pending(SharedRootFuture),
    }

    struct CanonicalRootCache {
        next_gen: u64,
        entry: Option<(u64, CanonicalRootEntry)>,
    }

    #[derive(Clone)]
    enum SidecarSlot {
        Unknown,
        Missing,
        Present { canonical: Url, stats: Stats },
    }

    #[derive(Clone)]
    struct SidecarCacheEntry {
        base_mtime_ms: i64,
        base_size: u64,
        cached_at: Instant,
        br: SidecarSlot,
        gz: SidecarSlot,
    }

    impl SidecarCacheEntry {
        fn is_valid(&self, base: &Stats, now: Instant) -> bool {
            self.base_mtime_ms == base.mtime_ms
                && self.base_size == base.size
                && now.saturating_duration_since(self.cached_at) < SIDECAR_CACHE_TTL
        }
        fn slot(&self, enc: PrecompressedEncoding) -> &SidecarSlot {
            match enc {
                PrecompressedEncoding::Brotli => &self.br,
                PrecompressedEncoding::Gzip => &self.gz,
            }
        }
        fn set_slot(&mut self, enc: PrecompressedEncoding, slot: SidecarSlot) {
            match enc {
                PrecompressedEncoding::Brotli => self.br = slot,
                PrecompressedEncoding::Gzip => self.gz = slot,
            }
        }
    }

    #[derive(Default)]
    struct SidecarCache {
        entries: HashMap<String, SidecarCacheEntry>,
        order: VecDeque<String>,
    }

    impl SidecarCache {
        fn get_valid(&self, key: &str, base: &Stats, now: Instant) -> Option<SidecarCacheEntry> {
            self.entries
                .get(key)
                .filter(|e| e.is_valid(base, now))
                .cloned()
        }
        fn upsert(
            &mut self,
            key: String,
            base: &Stats,
            now: Instant,
            updates: &[(PrecompressedEncoding, SidecarSlot)],
        ) {
            if let Some(ex) = self.entries.get_mut(&key) {
                if !ex.is_valid(base, now) {
                    ex.base_mtime_ms = base.mtime_ms;
                    ex.base_size = base.size;
                    ex.br = SidecarSlot::Unknown;
                    ex.gz = SidecarSlot::Unknown;
                }
                ex.cached_at = now;
                for (e, s) in updates {
                    ex.set_slot(*e, s.clone());
                }
                return;
            }
            while self.entries.len() >= MAX_SIDECAR_CACHE_ENTRIES {
                let Some(old) = self.order.pop_front() else {
                    self.entries.clear();
                    break;
                };
                self.entries.remove(&old);
            }
            let mut entry = SidecarCacheEntry {
                base_mtime_ms: base.mtime_ms,
                base_size: base.size,
                cached_at: now,
                br: SidecarSlot::Unknown,
                gz: SidecarSlot::Unknown,
            };
            for (e, s) in updates {
                entry.set_slot(*e, s.clone());
            }
            self.order.push_back(key.clone());
            self.entries.insert(key, entry);
        }
        fn invalidate(&mut self, key: &str) {
            self.entries.remove(key);
        }
    }

    struct StaticState {
        ctx: Context,
        fs: Fs,
        root: Url,
        config: StaticConfig,
        exclude: GlobMatcher,
        cache_control_header: Option<String>,
        encoded_extensions: Vec<String>,
        spa_fallback_location: Option<Url>,
        spa_fallback_eligible: bool,
        route_prefix: String,
        canonical_root_cache: RwLock<CanonicalRootCache>,
        sidecar_cache: RwLock<SidecarCache>,
    }

    #[derive(Clone)]
    enum ProbeOutcome {
        File { canonical: Url, stats: Stats },
        Excluded,
        Denied,
        Error(FsError),
    }

    enum ResolveOutcome {
        Target { canonical: Url, stats: Stats },
        Excluded,
        Denied,
    }

    #[derive(Default, Clone, Copy)]
    struct ReadOptions {
        disposition: Option<Disposition>,
        head: bool,
        cache: bool,
        range: bool,
    }

    struct TryFileResult {
        served: bool,
        error: Option<FsError>,
        excluded: bool,
        denied: bool,
        spa_fallback_outcome: Option<ProbeOutcome>,
    }

    async fn run_bounded<T, F, Stop>(
        tasks: Vec<F>,
        limit: usize,
        should_stop: Stop,
    ) -> Vec<Option<T>>
    where
        T: Send + 'static,
        F: FnOnce() -> BoxFuture<'static, T> + Send + 'static,
        Stop: Fn(&[Option<T>]) -> bool + Send + Sync + 'static,
    {
        let len = tasks.len();
        if len == 0 {
            return Vec::new();
        }
        if len == 1 {
            return vec![Some((tasks.into_iter().next().unwrap())().await)];
        }
        let slots: Arc<Mutex<Vec<Option<F>>>> =
            Arc::new(Mutex::new(tasks.into_iter().map(Some).collect()));
        let results: Arc<Mutex<Vec<Option<T>>>> =
            Arc::new(Mutex::new((0..len).map(|_| None).collect()));
        let next_idx = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        let should_stop = Arc::new(should_stop);
        let workers = (0..limit.max(1).min(len)).map(|_| {
            let (slots, results, next_idx, stopped, should_stop) = (
                Arc::clone(&slots),
                Arc::clone(&results),
                Arc::clone(&next_idx),
                Arc::clone(&stopped),
                Arc::clone(&should_stop),
            );
            async move {
                while !stopped.load(Ordering::Acquire) {
                    let idx = next_idx.fetch_add(1, Ordering::AcqRel);
                    if idx >= len {
                        return;
                    }
                    let Some(task) = lock(&slots)[idx].take() else {
                        return;
                    };
                    let val = task().await;
                    let mut rg = lock(&results);
                    rg[idx] = Some(val);
                    if !stopped.load(Ordering::Acquire) && should_stop(&rg) {
                        stopped.store(true, Ordering::Release);
                        return;
                    }
                }
            }
        });
        futures_util::future::join_all(workers).await;
        std::mem::take(&mut *lock(&results))
    }

    impl StaticState {
        fn locate(&self, path: &str, base: Option<&Url>) -> Option<Url> {
            let mut url = base.unwrap_or(&self.root).join(&encode_path(path)).ok()?;
            let c = collapse_slashes(url.path());
            url.set_path(&c);
            url.as_str().starts_with(self.root.as_str()).then_some(url)
        }

        fn relative_path(&self, url: &Url, base: Option<&Url>) -> String {
            let base = base.unwrap_or(&self.root);
            if base.as_str().strip_suffix('/') == Some(url.as_str()) {
                return String::new();
            }
            let slice = url.path().get(base.path().len()..).unwrap_or("");
            collapse_slashes(decode_uri_component(slice).trim_start_matches('/'))
        }

        fn is_within_root(cand: &Url, base: &Url) -> bool {
            cand.as_str().starts_with(base.as_str())
                || base.as_str().strip_suffix('/') == Some(cand.as_str())
        }

        fn invalidate_canonical_root(&self, expected_gen: Option<u64>) {
            let mut cache = write(&self.canonical_root_cache);
            if expected_gen.is_none_or(|g| cache.entry.as_ref().is_some_and(|(eg, _)| *eg == g)) {
                cache.entry = None;
            }
        }

        fn get_canonical_root(self: &Arc<Self>) -> (u64, CanonicalRootEntry) {
            if let Some((g, e)) = read(&self.canonical_root_cache).entry.as_ref() {
                return (*g, e.clone());
            }
            let mut cache = write(&self.canonical_root_cache);
            if let Some((g, e)) = cache.entry.as_ref() {
                return (*g, e.clone());
            }
            cache.next_gen += 1;
            let gen_id = cache.next_gen;
            let state = Arc::clone(self);
            let fut: SharedRootFuture = Box::pin(async move {
                match state.fs.realpath(state.root.clone()).await {
                    Ok(mut canonical) => {
                        let mut p = collapse_slashes(canonical.path());
                        if !p.ends_with('/') {
                            p.push('/');
                        }
                        canonical.set_path(&p);
                        let arc_url = Arc::new(canonical);
                        let mut g = write(&state.canonical_root_cache);
                        if g.entry.as_ref().is_some_and(|(id, _)| *id == gen_id) {
                            g.entry =
                                Some((gen_id, CanonicalRootEntry::Ready(Arc::clone(&arc_url))));
                        }
                        Ok(arc_url)
                    }
                    Err(err) => {
                        state.invalidate_canonical_root(Some(gen_id));
                        Err(err)
                    }
                }
            })
            .boxed()
            .shared();
            cache.entry = Some((gen_id, CanonicalRootEntry::Pending(fut.clone())));
            (gen_id, CanonicalRootEntry::Pending(fut))
        }

        fn handle_fs_error(&self, error: FsError, expected_gen: Option<u64>) -> FsError {
            if fs_error_status(Some(&error)).0 == 500 {
                self.invalidate_canonical_root(expected_gen);
                if let Some(logger) = self.ctx.get_named::<ServerLogger>("std:logger") {
                    logger.error(&error.to_string());
                }
            }
            error
        }

        fn check_dotfiles(&self, rel: &str) -> Option<ProbeOutcome> {
            if rel.is_empty() || !has_dotfile_segment(rel) {
                return None;
            }
            match self.config.dotfiles {
                DotfilesPolicy::Allow => None,
                DotfilesPolicy::Ignore => Some(ProbeOutcome::Excluded),
                DotfilesPolicy::Deny => Some(ProbeOutcome::Denied),
            }
        }

        fn is_blocked_path(&self, rel: &str) -> bool {
            self.check_dotfiles(rel).is_some() || self.exclude.is_match(rel)
        }

        async fn verify_canonical_path(
            self: &Arc<Self>,
            url: &Url,
            canonical: &Url,
            canonical_root: &mut Arc<Url>,
            gen_id: u64,
            check_exclude: bool,
        ) -> Result<Option<ResolveOutcome>, FsError> {
            if !Self::is_within_root(canonical, canonical_root) {
                self.invalidate_canonical_root(Some(gen_id));
                let (next_gen, lookup) = self.get_canonical_root();
                let res = match lookup {
                    CanonicalRootEntry::Ready(r) => Ok(r),
                    CanonicalRootEntry::Pending(f) => f.await,
                };
                *canonical_root = res.map_err(|e| self.handle_fs_error(e, Some(next_gen)))?;
                if !Self::is_within_root(canonical, canonical_root) {
                    return Err(FsError::new(
                        FsErrorCode::PermissionDenied,
                        Some(url.clone()),
                        format!(
                            "canonical path {} escapes root {}",
                            canonical.as_str(),
                            canonical_root.as_str()
                        ),
                    ));
                }
            }
            if check_exclude {
                let rel = self.relative_path(canonical, Some(canonical_root));
                match self.check_dotfiles(&rel) {
                    Some(ProbeOutcome::Denied) => return Ok(Some(ResolveOutcome::Denied)),
                    Some(ProbeOutcome::Excluded) => return Ok(Some(ResolveOutcome::Excluded)),
                    _ => {}
                }
                if self.exclude.is_match(&rel) {
                    return Ok(Some(ResolveOutcome::Excluded));
                }
            }
            Ok(None)
        }

        async fn resolve_and_stat_target(
            self: &Arc<Self>,
            url: &Url,
            check_exclude: bool,
        ) -> Result<ResolveOutcome, FsError> {
            let (gen_id, lookup) = self.get_canonical_root();
            let (root_res, target_res) = match lookup {
                CanonicalRootEntry::Ready(r) => (
                    Ok(r),
                    self.fs
                        .resolve_and_stat(url.clone(), StatOptions::default())
                        .await,
                ),
                CanonicalRootEntry::Pending(rf) => {
                    futures_util::future::join(
                        rf,
                        self.fs
                            .resolve_and_stat(url.clone(), StatOptions::default()),
                    )
                    .await
                }
            };
            let fail = |err: FsError| {
                let fs_err = self.handle_fs_error(err, Some(gen_id));
                if url.as_str() == self.root.as_str() {
                    self.invalidate_canonical_root(Some(gen_id));
                }
                fs_err
            };
            let mut canonical_root = root_res.map_err(fail)?;
            let resolved = match target_res {
                Ok(r) => r,
                Err(err) => {
                    if err.code == FsErrorCode::NotFound
                        && let Some(ref err_url) = err.url
                    {
                        let mut c = err_url.clone();
                        let collapsed = collapse_slashes(c.path());
                        c.set_path(&collapsed);
                        if let Some(blocked) = self
                            .verify_canonical_path(
                                url,
                                &c,
                                &mut canonical_root,
                                gen_id,
                                check_exclude,
                            )
                            .await?
                        {
                            return Ok(blocked);
                        }
                    }
                    return Err(fail(err));
                }
            };
            let mut canonical = resolved.url;
            let collapsed = collapse_slashes(canonical.path());
            canonical.set_path(&collapsed);
            if let Some(blocked) = self
                .verify_canonical_path(url, &canonical, &mut canonical_root, gen_id, check_exclude)
                .await?
            {
                return Ok(blocked);
            }
            Ok(ResolveOutcome::Target {
                canonical,
                stats: resolved.stats,
            })
        }

        async fn probe_candidate(self: &Arc<Self>, url: Url, check_exclude: bool) -> ProbeOutcome {
            if check_exclude {
                let rel = self.relative_path(&url, None);
                if let Some(o) = self.check_dotfiles(&rel) {
                    return o;
                }
                if self.exclude.is_match(&rel) {
                    return ProbeOutcome::Excluded;
                }
            }
            let (target, stats) = match self.resolve_and_stat_target(&url, check_exclude).await {
                Ok(ResolveOutcome::Target { canonical, stats }) => (canonical, stats),
                Ok(ResolveOutcome::Excluded) => return ProbeOutcome::Excluded,
                Ok(ResolveOutcome::Denied) => return ProbeOutcome::Denied,
                Err(e) => return ProbeOutcome::Error(e),
            };
            match stats.entry_type {
                EntryType::File => ProbeOutcome::File {
                    canonical: target,
                    stats,
                },
                EntryType::Directory => ProbeOutcome::Error(FsError::new(
                    FsErrorCode::IsADirectory,
                    Some(target.clone()),
                    format!("is a directory: {}", target.as_str()),
                )),
                _ => ProbeOutcome::Error(FsError::new(
                    FsErrorCode::InvalidPath,
                    Some(target.clone()),
                    format!("not a regular file: {}", target.as_str()),
                )),
            }
        }

        async fn probe_sidecar(
            self: &Arc<Self>,
            url: &Url,
            enc: PrecompressedEncoding,
        ) -> SidecarSlot {
            let Ok(sib) = Url::parse(&format!("{}{}", url.as_str(), enc.extension())) else {
                return SidecarSlot::Missing;
            };
            if self.is_blocked_path(&self.relative_path(&sib, None)) {
                return SidecarSlot::Missing;
            }
            match self.resolve_and_stat_target(&sib, true).await {
                Ok(ResolveOutcome::Target { canonical, stats })
                    if stats.entry_type == EntryType::File =>
                {
                    SidecarSlot::Present { canonical, stats }
                }
                _ => SidecarSlot::Missing,
            }
        }

        async fn probe_precompressed(
            self: &Arc<Self>,
            url: &Url,
            base: &Stats,
            req: &Request,
        ) -> Option<(Url, Stats, PrecompressedEncoding)> {
            let candidates = req.with_headers(|h| {
                h.get_cow("accept-encoding")
                    .map(|hdr| parse_accept_encoding(&hdr))
            })?;
            if candidates.is_empty() {
                return None;
            }
            let cached = read(&self.sidecar_cache).get_valid(url.as_str(), base, Instant::now());
            let to_probe: Vec<PrecompressedEncoding> = if let Some(ref entry) = cached {
                candidates
                    .iter()
                    .copied()
                    .filter(|&e| matches!(entry.slot(e), SidecarSlot::Unknown))
                    .take(2)
                    .collect()
            } else {
                candidates.iter().copied().take(2).collect()
            };
            if to_probe.is_empty() {
                let entry = cached.as_ref()?;
                return candidates
                    .into_iter()
                    .find_map(|enc| match entry.slot(enc) {
                        SidecarSlot::Present { canonical, stats } => {
                            Some((canonical.clone(), stats.clone(), enc))
                        }
                        _ => None,
                    });
            }
            let probed: Vec<(PrecompressedEncoding, SidecarSlot)> = match to_probe.as_slice() {
                [e0, e1] => {
                    let (s0, s1) = futures_util::future::join(
                        self.probe_sidecar(url, *e0),
                        self.probe_sidecar(url, *e1),
                    )
                    .await;
                    vec![(*e0, s0), (*e1, s1)]
                }
                [e0] => vec![(*e0, self.probe_sidecar(url, *e0).await)],
                _ => Vec::new(),
            };
            write(&self.sidecar_cache).upsert(
                url.as_str().to_owned(),
                base,
                Instant::now(),
                &probed,
            );
            candidates.into_iter().find_map(|enc| {
                if let Some((_, SidecarSlot::Present { canonical, stats })) =
                    probed.iter().find(|(e, _)| *e == enc)
                {
                    return Some((canonical.clone(), stats.clone(), enc));
                }
                if let Some(SidecarSlot::Present { canonical, stats }) =
                    cached.as_ref().map(|e| e.slot(enc))
                {
                    return Some((canonical.clone(), stats.clone(), enc));
                }
                None
            })
        }

        fn build_extension_candidates(&self, url: &Url) -> Vec<Url> {
            let mut out = Vec::with_capacity(1 + self.encoded_extensions.len());
            out.push(url.clone());
            for ext in &self.encoded_extensions {
                if let Ok(c) = Url::parse(&format!("{}{ext}", url.as_str())) {
                    out.push(c);
                }
            }
            out
        }

        fn spawn_probe_tasks(
            self: &Arc<Self>,
            urls: &[Url],
        ) -> Vec<impl FnOnce() -> BoxFuture<'static, ProbeOutcome> + Send + 'static> {
            urls.iter()
                .cloned()
                .map(|c| {
                    let state = Arc::clone(self);
                    move || {
                        Box::pin(async move { state.probe_candidate(c, true).await })
                            as BoxFuture<'static, ProbeOutcome>
                    }
                })
                .collect()
        }

        async fn try_file(
            self: &Arc<Self>,
            url: Url,
            req: &Request,
            res: &Response,
            is_head: bool,
            include_spa: bool,
        ) -> TryFileResult {
            let mut cands = self.build_extension_candidates(&url);
            let ext_count = cands.len();
            let has_spa = include_spa
                && self.spa_fallback_eligible
                && self
                    .spa_fallback_location
                    .as_ref()
                    .is_some_and(|spa| !cands.iter().any(|c| c.as_str() == spa.as_str()));
            if has_spa {
                cands.push(self.spa_fallback_location.clone().unwrap());
            }
            let outcomes = run_bounded(
                self.spawn_probe_tasks(&cands),
                MAX_PROBE_CONCURRENCY,
                move |res| {
                    let Some(base) = res.first().and_then(Option::as_ref) else {
                        return false;
                    };
                    if matches!(base, ProbeOutcome::File { .. } | ProbeOutcome::Denied)
                        || matches!(base, ProbeOutcome::Error(e) if e.code == FsErrorCode::IsADirectory)
                    {
                        return true;
                    }
                    for item in res.iter().take(ext_count).skip(1) {
                        let Some(o) = item.as_ref() else {
                            return false;
                        };
                        if matches!(o, ProbeOutcome::File { .. }) {
                            return true;
                        }
                    }
                    false
                },
            )
            .await;

            let ropts = ReadOptions {
                disposition: self.config.disposition,
                head: is_head,
                cache: true,
                range: true,
            };
            let mut err_result = None;
            let mut excluded = false;
            match outcomes[0].clone().unwrap() {
                ProbeOutcome::Denied => {
                    return TryFileResult {
                        served: false,
                        error: None,
                        excluded: true,
                        denied: true,
                        spa_fallback_outcome: None,
                    };
                }
                ProbeOutcome::Excluded => excluded = true,
                ProbeOutcome::File { canonical, stats } => {
                    match self
                        .serve_file(&canonical, &stats, req, res, ropts, None)
                        .await
                    {
                        Ok(()) => {
                            return TryFileResult {
                                served: true,
                                error: None,
                                excluded: false,
                                denied: false,
                                spa_fallback_outcome: None,
                            };
                        }
                        Err(e) => err_result = Some(e),
                    }
                }
                ProbeOutcome::Error(e) => {
                    if e.code == FsErrorCode::IsADirectory {
                        return TryFileResult {
                            served: false,
                            error: Some(e),
                            excluded: false,
                            denied: false,
                            spa_fallback_outcome: has_spa
                                .then(|| outcomes.get(ext_count).cloned().flatten())
                                .flatten(),
                        };
                    }
                    err_result = Some(e);
                }
            }
            for (i, cand) in cands.iter().enumerate().take(ext_count).skip(1) {
                let o = match outcomes.get(i).cloned().flatten() {
                    Some(o) => o,
                    None => self.probe_candidate(cand.clone(), true).await,
                };
                if let ProbeOutcome::File { canonical, stats } = o
                    && self
                        .serve_file(&canonical, &stats, req, res, ropts, None)
                        .await
                        .is_ok()
                {
                    return TryFileResult {
                        served: true,
                        error: None,
                        excluded: false,
                        denied: false,
                        spa_fallback_outcome: None,
                    };
                }
            }
            TryFileResult {
                served: false,
                error: err_result,
                excluded,
                denied: false,
                spa_fallback_outcome: has_spa
                    .then(|| outcomes.get(ext_count).cloned().flatten())
                    .flatten(),
            }
        }

        async fn serve_file(
            self: &Arc<Self>,
            url: &Url,
            stats: &Stats,
            req: &Request,
            res: &Response,
            options: ReadOptions,
            override_status: Option<(u16, &'static str)>,
        ) -> Result<(), FsError> {
            match self
                .serve_file_once(url, stats, req, res, options, override_status)
                .await
            {
                Ok(()) => Ok(()),
                Err(err) if err.code == FsErrorCode::VersionMismatch => {
                    write(&self.sidecar_cache).invalidate(url.as_str());
                    let fresh = self
                        .fs
                        .stat(url.clone(), StatOptions::default())
                        .await
                        .map_err(|e| self.handle_fs_error(e, None))?;
                    if fresh.entry_type != EntryType::File {
                        let code = if fresh.entry_type == EntryType::Directory {
                            FsErrorCode::IsADirectory
                        } else {
                            FsErrorCode::InvalidPath
                        };
                        return Err(FsError::new(
                            code,
                            Some(url.clone()),
                            format!("not a regular file: {}", url.as_str()),
                        ));
                    }
                    self.serve_file_once(url, &fresh, req, res, options, override_status)
                        .await
                        .map_err(|e| self.handle_fs_error(e, None))
                }
                Err(err) => Err(self.handle_fs_error(err, None)),
            }
        }

        async fn serve_file_once(
            self: &Arc<Self>,
            url: &Url,
            stats: &Stats,
            req: &Request,
            res: &Response,
            options: ReadOptions,
            override_status: Option<(u16, &'static str)>,
        ) -> Result<(), FsError> {
            let mut headers: Vec<(&'static str, Cow<'static, str>)> = Vec::with_capacity(10);
            let filename = decode_uri_component(url.path().rsplit('/').next().unwrap_or(""));
            let known_mime = content_type(&filename);
            let lower = filename.to_ascii_lowercase();
            let negotiable = self.config.precompressed
                && !lower.ends_with(".br")
                && !lower.ends_with(".gz")
                && !req.with_headers(|h| h.has("range"));
            let precompressed = if negotiable {
                headers.push(("vary", Cow::Borrowed("Accept-Encoding")));
                self.probe_precompressed(url, stats, req).await
            } else {
                None
            };
            let (serve_url, serve_stats, content_encoding) = match &precompressed {
                Some((u, s, enc)) => {
                    let tok = enc.content_encoding();
                    headers.push(("content-encoding", Cow::Borrowed(tok)));
                    (u, s, Some(tok))
                }
                None => (url, stats, None),
            };

            let (mut etag, mut mtime_opt) = (None, None);
            if options.cache {
                etag = self.config.etag.then(|| {
                    compute_etag_with_options(
                        serve_stats,
                        content_encoding,
                        self.config.strong_etag,
                    )
                });
                if self.config.last_modified {
                    mtime_opt = Some(serve_stats.mtime_ms);
                    if let Some(lm) = format_http_date(serve_stats.mtime_ms) {
                        headers.push(("last-modified", Cow::Owned(lm)));
                    }
                }
                if let Some(cc) = &self.cache_control_header {
                    headers.push(("cache-control", Cow::Owned(cc.clone())));
                }
                if req.with_headers(|h| is_fresh(h, etag.as_deref(), mtime_opt)) {
                    if let Some(e) = etag {
                        headers.push(("etag", Cow::Owned(e)));
                    }
                    return Self::finish_empty(res, headers, 304, "Not Modified");
                }
            }

            let mut byte_range = None;
            if options.range && self.config.accept_ranges {
                headers.push(("accept-ranges", Cow::Borrowed("bytes")));
                let parsed = req.with_headers(|h| {
                    if_range_matches(h, etag.as_deref(), mtime_opt)
                        .then(|| {
                            h.get_cow("range")
                                .map(|r| parse_range(&r, serve_stats.size))
                        })
                        .flatten()
                });
                if let Some(e) = etag.take() {
                    headers.push(("etag", Cow::Owned(e)));
                }
                match parsed {
                    Some(ParsedRange::Unsatisfiable) => {
                        headers.push((
                            "content-range",
                            Cow::Owned(format!("bytes */{}", serve_stats.size)),
                        ));
                        return Self::finish_empty(res, headers, 416, "Range Not Satisfiable");
                    }
                    Some(ParsedRange::Range { start, end }) => byte_range = Some((start, end)),
                    _ => {}
                }
            } else if let Some(e) = etag {
                headers.push(("etag", Cow::Owned(e)));
            }

            let content_length = match byte_range {
                Some((s, e)) => e - s + 1,
                None => serve_stats.size,
            };
            headers.push(("content-length", Cow::Owned(content_length.to_string())));
            if let Some((s, e)) = byte_range {
                headers.push((
                    "content-range",
                    Cow::Owned(format!("bytes {s}-{e}/{}", serve_stats.size)),
                ));
            }
            match options.disposition {
                Some(Disposition::Attachment) => headers.push((
                    "content-disposition",
                    Cow::Owned(format!(
                        "attachment; filename*=UTF-8''{}",
                        encode_uri_component(&filename)
                    )),
                )),
                Some(Disposition::Inline) => {
                    headers.push(("content-disposition", Cow::Borrowed("inline")))
                }
                None => {}
            }

            let (status, status_text) = override_status.unwrap_or(if byte_range.is_some() {
                (206, "Partial Content")
            } else {
                (200, "OK")
            });
            let base_file = self.fs.file(serve_url.clone())?;
            let file_ref = match byte_range {
                Some((s, e)) => base_file.slice(Some(s as i64), Some((e + 1) as i64)),
                None => base_file,
            };
            let if_match = serve_stats.version.clone();
            let resolved_mime =
                known_mime.or_else(|| content_encoding.map(|_| "application/octet-stream"));

            if let Some(mime) = resolved_mime {
                headers.push(("content-type", Cow::Borrowed(mime)));
                if options.head {
                    return Self::finish_empty(res, headers, status, status_text);
                }
                let mut fs_stream = file_ref.stream(if_match)?;
                let first = fs_stream.next().await.transpose()?;
                apply_headers(res, headers);
                res.set_status(status);
                res.set_status_text(status_text);
                match first {
                    Some(c) if !c.is_empty() && c.len() as u64 == content_length => {
                        drop(fs_stream);
                        res.bytes(c);
                    }
                    Some(c) => {
                        let head = stream::once(async move { Ok(crate::Bytes::from(c)) });
                        let tail = fs_stream.map(|i| {
                            i.map(crate::Bytes::from)
                                .map_err(|e| ServerError::internal(e.to_string()))
                        });
                        res.set_body_stream(Box::pin(head.chain(tail)));
                    }
                    None => {
                        res.set_body_stream(Box::pin(stream::empty()));
                    }
                }
                return Ok(());
            }

            if options.head && content_length == 0 {
                headers.push(("content-type", Cow::Borrowed("application/octet-stream")));
                return Self::finish_empty(res, headers, status, status_text);
            }
            let mut fs_stream = file_ref.stream(if_match)?;
            let first = fs_stream.next().await.transpose()?;
            let mut probe = match first {
                Some(c) => Some(probe_stream_mime(&mut fs_stream, c, MAX_PROBE_BYTES).await),
                None => None,
            };
            if !options.head
                && let Some(err) = probe.as_mut().and_then(|p| p.error.take())
            {
                drop(fs_stream);
                return Err(err);
            }
            let mime = probe
                .as_ref()
                .and_then(|p| p.mime)
                .unwrap_or("application/octet-stream");
            headers.push(("content-type", Cow::Borrowed(mime)));
            apply_headers(res, headers);
            res.set_status(status);
            res.set_status_text(status_text);
            if options.head {
                drop(fs_stream);
                res.set_body_stream(Box::pin(stream::empty()));
                return Ok(());
            }
            match probe {
                Some(p) => {
                    res.set_body_stream(create_replay_stream(fs_stream, p));
                }
                None => {
                    let empty: BoxByteStream = Box::pin(stream::empty());
                    res.set_body_stream(empty);
                }
            }
            Ok(())
        }

        fn finish_empty(
            res: &Response,
            headers: Vec<(&'static str, Cow<'static, str>)>,
            status: u16,
            status_text: &'static str,
        ) -> Result<(), FsError> {
            apply_headers(res, headers);
            res.set_status(status);
            res.set_status_text(status_text);
            res.set_body_stream(Box::pin(stream::empty()));
            Ok(())
        }

        async fn handle(
            self: Arc<Self>,
            req: Request,
            res: Response,
            next: crate::RouteNext,
        ) -> Result<Option<HttpResponseData>, ServerError> {
            let is_head = req.method() == "HEAD";
            let url = self.locate(
                req.params()
                    .get("path")
                    .unwrap_or("")
                    .trim_start_matches('/'),
                None,
            );
            let (mut status, mut status_text, mut excluded, mut spa_outcome) =
                (403u16, "Forbidden", false, None);
            let can_spa =
                self.spa_fallback_eligible && url.as_ref().is_some_and(|u| is_spa_route(&req, u));
            let ropts = ReadOptions {
                disposition: self.config.disposition,
                head: is_head,
                cache: true,
                range: true,
            };

            match url {
                None => {}
                Some(url) if url.path().ends_with('/') => {
                    (status, status_text) = fs_error_status(None);
                    let rel = self.relative_path(&url, None);
                    if let Some(d) = self.check_dotfiles(&rel) {
                        excluded = true;
                        if matches!(d, ProbeOutcome::Denied) {
                            (status, status_text) = (403, "Forbidden");
                        }
                    } else if !rel.is_empty() && self.exclude.is_match(&rel) {
                        excluded = true;
                    } else {
                        let (mut groups, mut probe_urls) =
                            (Vec::with_capacity(self.config.index.len()), Vec::new());
                        for index in &self.config.index {
                            match self.locate(index, Some(&url)) {
                                None => groups.push((false, 0, 0)),
                                Some(loc) => {
                                    let start = probe_urls.len();
                                    probe_urls.extend(self.build_extension_candidates(&loc));
                                    groups.push((true, start, probe_urls.len()));
                                }
                            }
                        }
                        let has_spa = can_spa
                            && self.spa_fallback_location.as_ref().is_some_and(|spa| {
                                !probe_urls.iter().any(|c| c.as_str() == spa.as_str())
                            });
                        let spa_idx = probe_urls.len();
                        if has_spa {
                            probe_urls.push(self.spa_fallback_location.clone().unwrap());
                        }
                        let group_ranges = groups.clone();
                        let outcomes = run_bounded(
                            self.spawn_probe_tasks(&probe_urls),
                            MAX_PROBE_CONCURRENCY,
                            move |res| {
                                for &(valid, start, end) in &group_ranges {
                                    if !valid {
                                        continue;
                                    }
                                    let Some(base) = res.get(start).and_then(Option::as_ref) else {
                                        return false;
                                    };
                                    if matches!(base, ProbeOutcome::File { .. }) {
                                        return true;
                                    }
                                    if matches!(base, ProbeOutcome::Error(e) if e.code == FsErrorCode::IsADirectory)
                                    {
                                        continue;
                                    }
                                    for item in res.iter().take(end).skip(start + 1) {
                                        let Some(o) = item.as_ref() else {
                                            return false;
                                        };
                                        if matches!(o, ProbeOutcome::File { .. }) {
                                            return true;
                                        }
                                    }
                                }
                                false
                            },
                        )
                        .await;

                        let (mut all_excl, mut any_denied) = (!self.config.index.is_empty(), false);
                        for (valid, start, end) in groups {
                            if !valid {
                                all_excl = false;
                                continue;
                            }
                            let base = match outcomes.get(start).cloned().flatten() {
                                Some(o) => o,
                                None => self.probe_candidate(probe_urls[start].clone(), true).await,
                            };
                            let mut g_excl = false;
                            match base {
                                ProbeOutcome::File { canonical, stats }
                                    if self
                                        .serve_file(&canonical, &stats, &req, &res, ropts, None)
                                        .await
                                        .is_ok() =>
                                {
                                    return Ok(None);
                                }
                                ProbeOutcome::Error(ref e)
                                    if e.code == FsErrorCode::IsADirectory =>
                                {
                                    all_excl = false;
                                    continue;
                                }
                                ProbeOutcome::Excluded => g_excl = true,
                                ProbeOutcome::Denied => {
                                    g_excl = true;
                                    any_denied = true;
                                }
                                _ => {}
                            }
                            for (i, pu) in probe_urls.iter().enumerate().take(end).skip(start + 1) {
                                let o = match outcomes.get(i).cloned().flatten() {
                                    Some(o) => o,
                                    None => self.probe_candidate(pu.clone(), true).await,
                                };
                                if let ProbeOutcome::File { canonical, stats } = o
                                    && self
                                        .serve_file(&canonical, &stats, &req, &res, ropts, None)
                                        .await
                                        .is_ok()
                                {
                                    return Ok(None);
                                }
                            }
                            if !g_excl {
                                all_excl = false;
                            }
                        }
                        if any_denied {
                            excluded = true;
                            (status, status_text) = (403, "Forbidden");
                        } else if all_excl {
                            excluded = true;
                        }
                        if has_spa {
                            spa_outcome = outcomes.get(spa_idx).cloned().flatten();
                        }
                    }
                }
                Some(url) => {
                    let include_spa =
                        can_spa && !self.is_blocked_path(&self.relative_path(&url, None));
                    let attempt = self
                        .try_file(url.clone(), &req, &res, is_head, include_spa)
                        .await;
                    if attempt.served {
                        return Ok(None);
                    }
                    excluded = attempt.excluded;
                    spa_outcome = attempt.spa_fallback_outcome;
                    if !attempt.denied {
                        (status, status_text) = fs_error_status(attempt.error.as_ref());
                        if attempt
                            .error
                            .as_ref()
                            .is_some_and(|e| e.code == FsErrorCode::IsADirectory)
                            && self.config.redirect
                            && !req.path().ends_with('/')
                        {
                            let rel_enc = url.path().get(self.root.path().len()..).unwrap_or("");
                            return Ok(Some(
                                HttpResponseData::empty(301)
                                    .with_status_text("Moved Permanently")
                                    .with_header(
                                        "location",
                                        build_redirect_location(&self.route_prefix, rel_enc),
                                    ),
                            ));
                        }
                    }
                }
            }

            if status == 404
                && !excluded
                && can_spa
                && let Some(spa_loc) = &self.spa_fallback_location
            {
                let fo = match spa_outcome {
                    Some(o) => o,
                    None => self.probe_candidate(spa_loc.clone(), true).await,
                };
                if let ProbeOutcome::File { canonical, stats } = fo
                    && self
                        .serve_file(
                            &canonical,
                            &stats,
                            &req,
                            &res,
                            ReadOptions {
                                disposition: None,
                                head: is_head,
                                cache: true,
                                range: true,
                            },
                            None,
                        )
                        .await
                        .is_ok()
                {
                    return Ok(None);
                }
            }
            if status == 404 && self.config.fallthrough {
                return next().await;
            }
            if let Some(ep) = self.config.error_pages.get(&status)
                && let Some(loc) = self.locate(ep, None)
                && let ProbeOutcome::File { canonical, stats } =
                    self.probe_candidate(loc, false).await
                && self
                    .serve_file(
                        &canonical,
                        &stats,
                        &req,
                        &res,
                        ReadOptions {
                            disposition: None,
                            head: is_head,
                            cache: false,
                            range: false,
                        },
                        Some((status, status_text)),
                    )
                    .await
                    .is_ok()
            {
                return Ok(None);
            }
            Ok(Some(
                HttpResponseData::empty(status).with_status_text(status_text),
            ))
        }
    }

    #[doc(hidden)]
    pub fn apply_headers(res: &Response, headers: Vec<(&'static str, Cow<'static, str>)>) {
        res.with_headers_mut(|dst| {
            for (k, v) in headers {
                dst.set(k, v.into_owned());
            }
        });
    }

    pub fn register(ctx: &Context, config: StaticConfig) -> Result<StaticHandle, StaticError> {
        let server = ctx.get_service::<Server>().ok_or_else(|| {
            StaticError::MissingService("std:server service is not registered".to_owned())
        })?;
        let fs = ctx.get_named::<Fs>("std:fs").ok_or_else(|| {
            StaticError::MissingService("std:fs service is not registered".to_owned())
        })?;
        let mut root = cordis_fs::resolve_path(config.root.as_str(), fs.base_url())?;
        let mut collapsed = collapse_slashes(root.path());
        if !collapsed.ends_with('/') {
            collapsed.push('/');
        }
        root.set_path(&collapsed);

        let exclude = GlobMatcher::new(&config.exclude);
        let cache_control_header = config
            .cache_control
            .then(|| build_cache_control(config.max_age, config.immutable));
        let encoded_extensions = config
            .extensions
            .iter()
            .map(|e| encode_uri_component(e))
            .collect();
        let route_prefix = server.resolve_intercept().path.unwrap_or_default();

        let mut state = StaticState {
            ctx: ctx.clone(),
            fs: (*fs).clone(),
            root,
            config,
            exclude,
            cache_control_header,
            encoded_extensions,
            spa_fallback_location: None,
            spa_fallback_eligible: false,
            route_prefix,
            canonical_root_cache: RwLock::new(CanonicalRootCache {
                next_gen: 0,
                entry: None,
            }),
            sidecar_cache: RwLock::new(SidecarCache::default()),
        };
        if let Some(spa) = state.config.spa_fallback.clone()
            && let Some(loc) = state.locate(&spa, None)
        {
            state.spa_fallback_eligible = !state.is_blocked_path(&state.relative_path(&loc, None));
            state.spa_fallback_location = Some(loc);
        }
        let shared = Arc::new(state);
        let mk = |st: Arc<StaticState>| -> HttpMiddleware {
            Arc::new(move |req, res, next| {
                let s = Arc::clone(&st);
                Box::pin(async move { s.handle(req, res, next).await })
            })
        };
        Ok(StaticHandle {
            get_route: server.get(
                ctx,
                "{/*path}",
                mk(Arc::clone(&shared)),
                RouteOptions::new(),
            )?,
            head_route: server.head(ctx, "{/*path}", mk(shared), RouteOptions::new())?,
        })
    }
}
