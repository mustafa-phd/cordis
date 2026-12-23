//! Core HTTP types: `HttpError`, `AbortController`, fetch event, `data:`/`file:` handlers.

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use bytes::Bytes;
pub use cordis_core::AbortSubscription;
use cordis_core::{
    AbortController as CoreAbortController, AbortSignal as CoreAbortSignal, AbortedReasonFuture,
    AsyncCascadeMode, EventKey,
};
use cordis_fs::Fs;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::body::{HttpResponse, RequestBody};
use crate::config::{HttpConfig, HttpHeaders, RedirectMode, decode_percent_strict, sanitize_url};
use crate::ssrf::{HttpTlsConfig, SSRF_BLOCKED_PREFIX};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HttpErrorCode {
    Timeout,
    StatusError,
    NetworkError,
    ConfigError,
    DecodeError,
    RedirectError,
    Aborted,
}
impl HttpErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "TIMEOUT",
            Self::StatusError => "STATUS_ERROR",
            Self::NetworkError => "NETWORK_ERROR",
            Self::ConfigError => "CONFIG_ERROR",
            Self::DecodeError => "DECODE_ERROR",
            Self::RedirectError => "REDIRECT_ERROR",
            Self::Aborted => "ABORTED",
        }
    }
    pub fn is_retryable(self) -> bool {
        matches!(self, Self::Timeout | Self::NetworkError)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpErrorMeta {
    pub code: Option<HttpErrorCode>,
    pub method: Option<String>,
    pub url: Option<String>,
    pub status: Option<u16>,
    pub timeout_ms: Option<u64>,
}

#[derive(Clone)]
pub struct HttpError {
    message: String,
    meta: Box<HttpErrorMeta>,
    response: Option<Box<HttpResponse>>,
    cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>,
}
impl fmt::Debug for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpError")
            .field("message", &self.message)
            .field("code", &self.meta.code)
            .field("status", &self.meta.status)
            .finish()
    }
}
impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for HttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

macro_rules! err_fns {
    (simple: [$($sf:ident => $sc:ident),*]; get: [$($gf:ident (&$gs:ident) -> $gt:ty : $gb:expr),*]) => {
        $(pub fn $sf(msg: impl Into<String>) -> Self { Self::simple(HttpErrorCode::$sc, msg) })*
        $(pub fn $gf(&$gs) -> $gt { $gb })*
    };
}
impl HttpError {
    err_fns!(
        simple: [config_error => ConfigError, decode_error => DecodeError, invalid_url => ConfigError, aborted => Aborted];
        get: [
            code(&self) -> Option<HttpErrorCode> : self.meta.code,
            status(&self) -> Option<u16> : self.meta.status,
            timeout_ms(&self) -> Option<u64> : self.meta.timeout_ms,
            method(&self) -> Option<&str> : self.meta.method.as_deref(),
            url(&self) -> Option<&str> : self.meta.url.as_deref(),
            meta(&self) -> &HttpErrorMeta : &self.meta,
            message(&self) -> &str : &self.message,
            response(&self) -> Option<&HttpResponse> : self.response.as_deref(),
            cause(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> : self.cause.as_deref(),
            is_timeout(&self) -> bool : self.meta.code == Some(HttpErrorCode::Timeout),
            is_status(&self) -> bool : self.meta.code == Some(HttpErrorCode::StatusError),
            is_redirect(&self) -> bool : self.meta.code == Some(HttpErrorCode::RedirectError),
            is_decode(&self) -> bool : self.meta.code == Some(HttpErrorCode::DecodeError),
            is_network(&self) -> bool : self.meta.code == Some(HttpErrorCode::NetworkError),
            is_config(&self) -> bool : self.meta.code == Some(HttpErrorCode::ConfigError),
            is_aborted(&self) -> bool : self.meta.code == Some(HttpErrorCode::Aborted),
            is_retryable(&self) -> bool : self.meta.code.is_some_and(HttpErrorCode::is_retryable)
        ]
    );
    pub fn new(
        message: impl Into<String>,
        code: Option<HttpErrorCode>,
        response: Option<HttpResponse>,
        method: Option<String>,
        url: Option<String>,
        status: Option<u16>,
        timeout_ms: Option<u64>,
    ) -> Self {
        let resolved_url = url.map(|u| sanitize_url(&u)).or_else(|| {
            response
                .as_ref()
                .filter(|r| !r.url.is_empty())
                .map(|r| sanitize_url(&r.url))
        });
        let resolved_status = status.or_else(|| response.as_ref().map(|r| r.status));
        Self {
            message: message.into(),
            meta: Box::new(HttpErrorMeta {
                code,
                method,
                url: resolved_url,
                status: resolved_status,
                timeout_ms,
            }),
            response: response.map(Box::new),
            cause: None,
        }
    }
    pub(crate) fn simple(code: HttpErrorCode, msg: impl Into<String>) -> Self {
        Self::new(msg, Some(code), None, None, None, None, None)
    }
    pub fn status_error(
        method: impl Into<String>,
        url: &str,
        status: u16,
        txt: &str,
        resp: Option<HttpResponse>,
    ) -> Self {
        let (m, clean) = (method.into(), sanitize_url(url));
        let msg = if txt.is_empty() {
            format!("HTTP {status} for {m} {clean}")
        } else {
            format!("HTTP {status} {txt} for {m} {clean}")
        };
        Self::new(
            msg,
            Some(HttpErrorCode::StatusError),
            resp,
            Some(m),
            Some(clean),
            Some(status),
            None,
        )
    }
    pub fn timeout(method: impl Into<String>, url: &str, ms: u64) -> Self {
        let (m, clean) = (method.into(), sanitize_url(url));
        Self::new(
            format!("HTTP request timed out after {ms}ms: {m} {clean}"),
            Some(HttpErrorCode::Timeout),
            None,
            Some(m),
            Some(clean),
            None,
            Some(ms),
        )
    }
    pub fn network(
        method: impl Into<String>,
        url: &str,
        reason: impl Into<String>,
        cause: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        let (m, clean, r) = (method.into(), sanitize_url(url), reason.into());
        let mut e = Self::new(
            format!("HTTP network error for {m} {clean}: {r}"),
            Some(HttpErrorCode::NetworkError),
            None,
            Some(m),
            Some(clean),
            None,
            None,
        );
        e.cause = cause;
        e
    }
    pub fn redirect_error(method: impl Into<String>, url: &str, reason: impl Into<String>) -> Self {
        let (m, clean, r) = (method.into(), sanitize_url(url), reason.into());
        Self::new(
            format!("HTTP redirect error for {m} {clean}: {r}"),
            Some(HttpErrorCode::RedirectError),
            None,
            Some(m),
            Some(clean),
            None,
            None,
        )
    }
    pub fn with_cause<E: std::error::Error + Send + Sync + 'static>(mut self, err: E) -> Self {
        self.cause = Some(Arc::new(err));
        self
    }
}

pub type AbortFuture = AbortedReasonFuture;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) const DEADLINE_TIMEOUT_PREFIX: &str = "\0cordis-http-deadline-timeout:";

pub(crate) fn abort_reason_to_error(reason: String, method: &str, url: &str) -> HttpError {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(ms_str) = reason.strip_prefix(DEADLINE_TIMEOUT_PREFIX)
        && let Ok(ms) = ms_str.parse::<u64>()
    {
        return HttpError::timeout(method, url, ms);
    }
    let _ = (method, url);
    HttpError::aborted(reason)
}

#[derive(Clone, Default, Debug)]
pub struct AbortController {
    inner: CoreAbortController,
}
impl AbortController {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn signal(&self) -> AbortSignal {
        AbortSignal {
            inner: self.inner.signal(),
        }
    }
    pub fn abort(&self, reason: impl Into<String>) {
        self.inner.abort_with_reason(reason);
    }
}

#[derive(Clone, Debug)]
pub struct AbortSignal {
    inner: CoreAbortSignal,
}
impl From<CoreAbortSignal> for AbortSignal {
    fn from(inner: CoreAbortSignal) -> Self {
        Self { inner }
    }
}
impl AbortSignal {
    pub fn is_aborted(&self) -> bool {
        self.inner.is_aborted()
    }
    pub fn reason(&self) -> Option<String> {
        self.inner.reason()
    }
    pub fn listener_count(&self) -> usize {
        self.inner.listener_count()
    }
    pub fn cancelled(&self) -> AbortFuture {
        self.inner.aborted_with_reason()
    }
    pub fn on_abort_scoped<F: FnOnce(&str) + Send + 'static>(&self, cb: F) -> AbortSubscription {
        self.inner.on_abort_with_reason_scoped(cb)
    }
    pub fn on_abort<F: FnOnce(&str) + Send + 'static>(&self, cb: F) {
        self.inner.on_abort_with_reason(cb);
    }
}

#[derive(Clone, Default)]
pub struct FetchInit {
    pub method: String,
    pub headers: HttpHeaders,
    pub body: RequestBody,
    pub keep_alive: Option<bool>,
    pub redirect: RedirectMode,
    pub max_redirects: Option<usize>,
    pub connect_timeout: Option<u64>,
    pub headers_timeout: Option<u64>,
    pub body_timeout: Option<u64>,
    pub signal: Option<AbortSignal>,
    pub pinned_addrs: Option<Vec<SocketAddr>>,
    pub block_private_ips: bool,
    pub allow_loopback: bool,
    pub tls: Option<Arc<HttpTlsConfig>>,
}

pub struct HttpFetchPayload {
    pub url: Url,
    pub init: Mutex<FetchInit>,
    pub config: HttpConfig,
}
impl HttpFetchPayload {
    pub fn init(&self) -> FetchInit {
        self.init.lock().map_or_default(|g| g.clone())
    }
}
pub struct HttpFetchEvent;
impl EventKey for HttpFetchEvent {
    const NAME: &'static str = "http/fetch";
    type Payload = HttpFetchPayload;
    type Output = Result<HttpResponse, HttpError>;
    type Mode = AsyncCascadeMode;
}

pub fn handle_data_url(url: &Url, init: &FetchInit) -> Result<Option<HttpResponse>, HttpError> {
    if url.scheme() != "data" {
        return Ok(None);
    }
    if init.block_private_ips {
        return Err(HttpError::config_error(format!(
            "{SSRF_BLOCKED_PREFIX} disallowed scheme 'data'"
        )));
    }
    if !matches!(init.method.as_str(), "GET" | "HEAD") {
        return Ok(Some(
            HttpResponse::empty(405, "Method Not Allowed").with_url(url.as_str()),
        ));
    }
    let (meta, data) = url
        .as_str()
        .strip_prefix("data:")
        .unwrap_or("")
        .split_once(',')
        .ok_or_else(|| HttpError::invalid_url("invalid data: URL (missing comma)"))?;
    let (mut b64, mut media) = (false, Vec::new());
    for p in meta.split(';') {
        if p.eq_ignore_ascii_case("base64") {
            b64 = true;
        } else if !p.is_empty() {
            media.push(p);
        }
    }
    let ct = match media.first() {
        None => "text/plain;charset=US-ASCII".into(),
        Some(f) if f.contains('=') => format!("text/plain;{}", media.join(";")),
        _ => media.join(";"),
    };
    let bytes = if b64 {
        let cleaned: String = data.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        BASE64_STANDARD
            .decode(cleaned.as_bytes())
            .map_err(|e| HttpError::decode_error(format!("invalid base64: {e}")))?
    } else {
        decode_percent_strict(data)
            .map_err(|e| HttpError::decode_error(format!("invalid percent-encoding: {e}")))?
            .into_bytes()
    };
    let body = if init.method.eq_ignore_ascii_case("HEAD") {
        Bytes::new()
    } else {
        Bytes::from(bytes)
    };
    Ok(Some(
        HttpResponse::new(200, "OK", body)
            .with_url(url.as_str())
            .with_header("content-type", ct),
    ))
}

pub async fn handle_file_url(
    url: &Url,
    init: &FetchInit,
    fs: &Fs,
) -> Result<Option<HttpResponse>, HttpError> {
    if url.scheme() != "file" {
        return Ok(None);
    }
    if init.block_private_ips {
        return Err(HttpError::config_error(format!(
            "{SSRF_BLOCKED_PREFIX} disallowed scheme 'file'"
        )));
    }
    let href = url.as_str();
    if !matches!(init.method.as_str(), "GET" | "HEAD") {
        return Ok(Some(
            HttpResponse::empty(405, "Method Not Allowed").with_url(href),
        ));
    }
    let Ok(file) = fs.file(href) else {
        return Ok(Some(HttpResponse::empty(400, "Bad Request").with_url(href)));
    };
    let mut stream = match file.stream(None) {
        Ok(s) => s,
        Err(err) => {
            let msg = err.to_string();
            let status = if msg.contains("NotFound") || msg.contains("not found") {
                404
            } else {
                500
            };
            return Ok(Some(HttpResponse::empty(status, msg).with_url(href)));
        }
    };
    let ct = match url
        .path()
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("txt" | "md" | "csv" | "log") => "text/plain; charset=utf-8",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("js" | "mjs") => "text/javascript",
        Some("css") => "text/css",
        _ => "application/octet-stream",
    };
    use futures_util::StreamExt as _;
    let first = match stream.next().await {
        Some(Ok(b)) => Some(Bytes::from(b)),
        Some(Err(err)) => {
            let msg = err.to_string();
            let status = if msg.contains("NotFound") || msg.contains("not found") {
                404
            } else {
                500
            };
            return Ok(Some(HttpResponse::empty(status, msg).with_url(href)));
        }
        None => None,
    };
    if init.method == "HEAD" {
        return Ok(Some(
            HttpResponse::empty(200, "OK")
                .with_url(href)
                .with_header("content-type", ct),
        ));
    }
    let (m_o, u_o) = (init.method.clone(), href.to_owned());
    let rest = stream.map(move |c| {
        c.map(Bytes::from)
            .map_err(|e| HttpError::network(&m_o, &u_o, e.to_string(), None))
    });
    let byte_stream = futures_util::stream::iter(first.into_iter().map(Ok)).chain(rest);
    Ok(Some(
        HttpResponse::streaming(200, "OK", byte_stream)
            .with_url(href)
            .with_header("content-type", ct),
    ))
}
