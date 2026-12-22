use cordis_core::lock::{lock, read, write};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::stream::StreamExt;
use serde::de::DeserializeOwned;

use cordis_core::ValidationError;

use crate::accept::{
    negotiate_accept, negotiate_accept_all, negotiate_encodings, negotiate_encodings_all,
};
use crate::cookie::{CookieSigner, parse_cookie_header_into};
use crate::error::{HttpError, ServerError};
use crate::multipart::{
    FormData, Multipart, MultipartLimits, extract_multipart_boundary, parse_form_data,
};
use crate::protocol::BodyLimit;
use crate::route::RouteParams;

use super::headers::{Headers, generate_request_id};
#[cfg(all(not(target_arch = "wasm32"), feature = "proxy"))]
use super::stream::NativeIncomingBody;
#[cfg(not(target_arch = "wasm32"))]
use super::stream::{BodyChunk, BoxChunkStream, limit_chunk_stream};
use super::stream::{BoxByteStream, IncomingBody, limit_byte_stream};

enum RequestBodyState {
    Empty,
    Buffered(Bytes),
    Stream(BoxByteStream),
    Lazy(Box<dyn FnOnce() -> BoxByteStream + Send>),
    #[cfg(not(target_arch = "wasm32"))]
    NativeLazy(Box<dyn FnOnce() -> BoxChunkStream + Send>),
    Consumed,
}

enum QueryIndexEntry {
    One(usize),
    Many(Vec<usize>),
}

impl QueryIndexEntry {
    #[inline]
    fn push(&mut self, index: usize) {
        match self {
            Self::One(first) => {
                *self = Self::Many(vec![*first, index]);
            }
            Self::Many(indices) => indices.push(index),
        }
    }

    #[inline]
    fn first(&self) -> usize {
        match self {
            Self::One(i) => *i,
            Self::Many(indices) => indices[0],
        }
    }

    #[inline]
    fn as_slice(&self) -> &[usize] {
        match self {
            Self::One(i) => std::slice::from_ref(i),
            Self::Many(indices) => indices.as_slice(),
        }
    }
}

/// Maximum upfront buffer capacity pre-allocated from a client-supplied `Content-Length` header
/// when accumulating multi-chunk request streams (1 MiB).
const MAX_BODY_PREALLOC_BYTES: usize = 1024 * 1024;

pub(super) fn bytes_to_utf8_lossy_owned(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }
}

async fn collect_byte_stream_shared(
    mut stream: BoxByteStream,
    prealloc_hint: usize,
) -> Result<Bytes, ServerError> {
    let mut first: Option<Bytes> = None;
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        if chunk.is_empty() {
            continue;
        }
        match first {
            None => {
                first = Some(chunk);
            }
            Some(first_chunk) => {
                let cap = prealloc_hint.max(first_chunk.len().saturating_add(chunk.len()));
                let mut out = Vec::with_capacity(cap);
                out.extend_from_slice(&first_chunk);
                out.extend_from_slice(&chunk);
                while let Some(next_res) = stream.next().await {
                    let next_chunk = next_res?;
                    if !next_chunk.is_empty() {
                        out.extend_from_slice(&next_chunk);
                    }
                }
                return Ok(Bytes::from(out));
            }
        }
    }
    Ok(first.unwrap_or_default())
}

#[cfg(not(target_arch = "wasm32"))]
async fn collect_chunk_stream_shared(
    mut stream: BoxChunkStream,
    prealloc_hint: usize,
) -> Result<Bytes, ServerError> {
    let mut first: Option<BodyChunk> = None;
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        if chunk.is_empty() {
            continue;
        }
        match first {
            None => {
                first = Some(chunk);
            }
            Some(first_chunk) => {
                let cap = prealloc_hint.max(first_chunk.len().saturating_add(chunk.len()));
                let mut out = Vec::with_capacity(cap);
                out.extend_from_slice(first_chunk.as_slice());
                out.extend_from_slice(chunk.as_slice());
                while let Some(next_res) = stream.next().await {
                    let next_chunk = next_res?;
                    if !next_chunk.is_empty() {
                        out.extend_from_slice(next_chunk.as_slice());
                    }
                }
                return Ok(Bytes::from(out));
            }
        }
    }
    Ok(first.map_or_else(Bytes::new, BodyChunk::into_bytes))
}

/// Lightweight identity hasher for [`TypeId`] keys in per-request extension maps.
#[derive(Default)]
struct TypeIdHasher {
    state: u64,
}

impl Hasher for TypeIdHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            self.state ^= u64::from_ne_bytes(buf);
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.state ^= i;
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.state ^= (i as u64) ^ ((i >> 64) as u64);
    }
}

type TypeIdBuildHasher = BuildHasherDefault<TypeIdHasher>;
type ExtensionMap = HashMap<TypeId, Arc<dyn Any + Send + Sync>, TypeIdBuildHasher>;

struct RequestInner {
    id: String,
    remote_addr: Option<String>,
    url: String,
    method: String,
    path_len: usize,
    query: OnceLock<Vec<(String, String)>>,
    query_index: OnceLock<HashMap<String, QueryIndexEntry>>,
    headers: RwLock<Headers>,
    cookies: RwLock<Option<Option<HashMap<String, String>>>>,
    extensions: RwLock<Option<ExtensionMap>>,
    body: futures_util::lock::Mutex<RequestBodyState>,
    body_limit: Mutex<BodyLimit>,
    #[cfg(not(target_arch = "wasm32"))]
    http_dispatch_cache: OnceLock<(u64, u64, Arc<crate::server::HttpDispatchCandidates>)>,
}

/// Incoming HTTP request wrapper exposing URL metadata, headers, content negotiation,
/// route parameters, and streaming body readers with `bodyLimit` enforcement.
#[derive(Clone)]
pub struct Request {
    inner: Arc<RequestInner>,
    params: RouteParams,
    override_body_limit: Option<BodyLimit>,
}

impl Request {
    /// Creates a new [`Request`] with an optional in-memory body.
    pub fn new(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        body: Option<Vec<u8>>,
        body_limit: BodyLimit,
    ) -> Self {
        let state = match body {
            Some(bytes) => RequestBodyState::Buffered(Bytes::from(bytes)),
            None => RequestBodyState::Empty,
        };
        Self::from_body_state(method, url, headers, state, body_limit)
    }

    /// Creates a new [`Request`] backed by a streaming [`BoxByteStream`].
    pub fn from_stream(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        stream: BoxByteStream,
        body_limit: BodyLimit,
    ) -> Self {
        Self::from_body_state(
            method,
            url,
            headers,
            RequestBodyState::Stream(stream),
            body_limit,
        )
    }

    /// Creates a new [`Request`] backed by a lazily initialized [`BoxByteStream`].
    ///
    /// The `init` closure is only invoked if a handler actually reads the request body
    /// (and after `Content-Length` `BodyLimit` pre-checks pass).
    pub fn from_lazy_stream<F>(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        init: F,
        body_limit: BodyLimit,
    ) -> Self
    where
        F: FnOnce() -> BoxByteStream + Send + 'static,
    {
        Self::from_body_state(
            method,
            url,
            headers,
            RequestBodyState::Lazy(Box::new(init)),
            body_limit,
        )
    }

    /// Creates a new [`Request`] backed by a lazily initialized native [`BoxChunkStream`].
    #[cfg(not(target_arch = "wasm32"))]
    #[doc(hidden)]
    pub fn from_lazy_chunk_stream<F>(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        init: F,
        body_limit: BodyLimit,
    ) -> Self
    where
        F: FnOnce() -> BoxChunkStream + Send + 'static,
    {
        Self::from_body_state(
            method,
            url,
            headers,
            RequestBodyState::NativeLazy(Box::new(init)),
            body_limit,
        )
    }

    fn from_body_state(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        body_state: RequestBodyState,
        body_limit: BodyLimit,
    ) -> Self {
        let url = url.into();
        let path_len = url.find('?').unwrap_or(url.len());
        Self {
            inner: Arc::new(RequestInner {
                id: generate_request_id(),
                remote_addr: None,
                url,
                method: method.into().to_ascii_uppercase(),
                path_len,
                query: OnceLock::new(),
                query_index: OnceLock::new(),
                headers: RwLock::new(headers),
                cookies: RwLock::new(None),
                extensions: RwLock::new(None),
                body: futures_util::lock::Mutex::new(body_state),
                body_limit: Mutex::new(body_limit),
                #[cfg(not(target_arch = "wasm32"))]
                http_dispatch_cache: OnceLock::new(),
            }),
            params: RouteParams::default(),
            override_body_limit: None,
        }
    }

    /// Replaces the request ID on a freshly constructed [`Request`].
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.id = id.into();
        }
        self
    }

    /// Attaches the peer socket remote address to a freshly constructed [`Request`].
    pub fn with_remote_addr(mut self, addr: impl Into<String>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.remote_addr = Some(addr.into());
        }
        self
    }

    /// Returns the peer socket remote address, if known.
    pub fn remote_addr(&self) -> Option<&str> {
        self.inner.remote_addr.as_deref()
    }

    /// Returns the unique request identifier (propagated from the configured request ID header
    /// or generated automatically).
    pub fn id(&self) -> &str {
        &self.inner.id
    }

    /// Returns a derived request handle with matched [`RouteParams`] and optional per-route [`BodyLimit`].
    pub fn with_match(&self, params: RouteParams, body_limit: Option<BodyLimit>) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            params,
            override_body_limit: body_limit.or(self.override_body_limit),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn http_dispatch_cache(
        &self,
    ) -> &OnceLock<(u64, u64, Arc<crate::server::HttpDispatchCandidates>)> {
        &self.inner.http_dispatch_cache
    }

    /// Sets the default body limit on the underlying request.
    pub fn set_body_limit(&self, limit: BodyLimit) {
        *lock(&self.inner.body_limit) = limit;
    }

    /// Returns the effective [`BodyLimit`] for this request.
    pub fn body_limit(&self) -> BodyLimit {
        self.override_body_limit
            .unwrap_or_else(|| *lock(&self.inner.body_limit))
    }

    /// Raw request target URL (path + optional query string).
    pub fn url(&self) -> &str {
        &self.inner.url
    }

    /// Uppercase HTTP request method (e.g. `"GET"`, `"POST"`).
    pub fn method(&self) -> &str {
        &self.inner.method
    }

    /// Request pathname without query string.
    #[inline]
    pub fn path(&self) -> &str {
        &self.inner.url[..self.inner.path_len]
    }

    /// Returns the raw, unparsed query string without the leading `'?'` (empty if absent).
    #[inline]
    pub fn raw_query(&self) -> &str {
        let prefix_len = self.inner.path_len;
        if self.inner.url.as_bytes().get(prefix_len) == Some(&b'?') {
            &self.inner.url[prefix_len + 1..]
        } else {
            ""
        }
    }

    /// Deserializes the URL query string directly into `T` in a single linear pass
    /// without intermediate JSON DOM allocation, returning `400 INVALID_QUERY` on failure.
    pub fn query_as<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        super::form::from_form_str(self.raw_query()).map_err(|err| {
            ServerError::Http(HttpError::invalid_query_with_details(
                "data",
                err.to_string(),
            ))
        })
    }

    /// Parsed query parameters (lazily parsed on first access).
    pub fn query(&self) -> &[(String, String)] {
        let raw = self.raw_query();
        if raw.is_empty() {
            return &[];
        }
        self.inner
            .query
            .get_or_init(|| super::form::parse_form_pairs(raw))
            .as_slice()
    }

    fn query_index(&self, pairs: &[(String, String)]) -> &HashMap<String, QueryIndexEntry> {
        self.inner.query_index.get_or_init(|| {
            let mut map: HashMap<String, QueryIndexEntry> = HashMap::with_capacity(pairs.len());
            for (i, (k, _)) in pairs.iter().enumerate() {
                match map.get_mut(k.as_str()) {
                    Some(entry) => entry.push(i),
                    None => {
                        map.insert(k.clone(), QueryIndexEntry::One(i));
                    }
                }
            }
            map
        })
    }

    /// Looks up the first query parameter value matching `key` in O(1) average time.
    pub fn query_get(&self, key: &str) -> Option<&str> {
        let pairs = self.query();
        if pairs.is_empty() {
            return None;
        }
        self.query_index(pairs)
            .get(key)
            .map(|entry| pairs[entry.first()].1.as_str())
    }

    /// Returns all decoded query parameter values matching `key` in original order
    /// in O(1) average key lookup time (empty when absent).
    pub fn query_all(&self, key: &str) -> Vec<&str> {
        let pairs = self.query();
        if pairs.is_empty() {
            return Vec::new();
        }
        match self.query_index(pairs).get(key) {
            Some(entry) => entry
                .as_slice()
                .iter()
                .map(|&i| pairs[i].1.as_str())
                .collect(),
            None => Vec::new(),
        }
    }

    /// Returns a snapshot of the request [`Headers`].
    pub fn headers(&self) -> Headers {
        read(&self.inner.headers).clone()
    }

    /// Borrows the request [`Headers`] for read-only inspection without cloning.
    pub fn with_headers<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Headers) -> R,
    {
        let guard = read(&self.inner.headers);
        f(&guard)
    }

    /// Gets a single request header value (case-insensitive).
    pub fn header(&self, name: &str) -> Option<String> {
        read(&self.inner.headers).get(name)
    }

    /// Returns the `Last-Event-ID` request header value in O(1) time, if present.
    ///
    /// Used by Server-Sent Events handlers to resume streams after a client reconnect.
    pub fn last_event_id(&self) -> Option<String> {
        self.header("last-event-id")
    }

    /// Mutates the request headers (for example removing `Accept` in middleware/handlers).
    pub fn with_headers_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut Headers) -> R,
    {
        let mut guard = write(&self.inner.headers);
        let result = f(&mut guard);
        // Invalidate lazy cookie cache if headers were mutated.
        *write(&self.inner.cookies) = None;
        result
    }

    fn ensure_cookies_parsed(&self) {
        if read(&self.inner.cookies).is_some() {
            return;
        }
        let mut cache = write(&self.inner.cookies);
        if cache.is_some() {
            return;
        }
        let headers = read(&self.inner.headers);
        let raw_cookies = headers.get_all_slice("cookie");
        if raw_cookies.is_empty() {
            // Zero heap allocations on cookieless requests.
            *cache = Some(None);
            return;
        }
        let mut parsed = HashMap::new();
        for raw in raw_cookies {
            parse_cookie_header_into(raw, &mut parsed);
        }
        if parsed.is_empty() {
            *cache = Some(None);
        } else {
            *cache = Some(Some(parsed));
        }
    }

    /// Looks up a single parsed RFC 6265 request cookie by `name` in O(1) time after first parse.
    ///
    /// Cookieless requests incur zero heap allocations.
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.ensure_cookies_parsed();
        let cache = read(&self.inner.cookies);
        cache
            .as_ref()
            .and_then(|opt| opt.as_ref())
            .and_then(|map| map.get(name))
            .cloned()
    }

    /// Returns a snapshot of all parsed RFC 6265 request cookies.
    ///
    /// Cookieless requests incur zero heap allocations.
    pub fn cookies(&self) -> HashMap<String, String> {
        self.ensure_cookies_parsed();
        let cache = read(&self.inner.cookies);
        match cache.as_ref().and_then(|opt| opt.as_ref()) {
            Some(map) => map.clone(),
            None => HashMap::new(),
        }
    }

    /// Looks up and verifies a BLAKE3-signed request cookie using `signer`.
    ///
    /// Returns `Some(payload)` if the cookie exists and its signature verifies in constant time
    /// against any configured secret in `signer`.
    pub fn signed_cookie(&self, name: &str, signer: &CookieSigner) -> Option<String> {
        self.ensure_cookies_parsed();
        let cache = read(&self.inner.cookies);
        let raw = cache
            .as_ref()
            .and_then(|opt| opt.as_ref())
            .and_then(|map| map.get(name))?;
        signer.unsign(raw).map(str::to_owned)
    }

    /// Matched route parameters for this request.
    pub fn params(&self) -> &RouteParams {
        &self.params
    }

    /// Looks up a single matched route parameter by `name`.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name)
    }

    /// Parses a single matched route parameter by `name` using [`FromStr`],
    /// returning `400 INVALID_PARAMS` if missing or invalid.
    pub fn param_as<T: FromStr>(&self, name: &str) -> Result<T, ServerError> {
        self.params.parse(name)
    }

    /// Deserializes all matched route parameters directly into `T` without intermediate
    /// JSON DOM allocation, returning `400 INVALID_PARAMS` on missing or invalid captures.
    pub fn params_as<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        self.params.deserialize()
    }

    /// Inserts a typed per-request extension value into the shared extension map,
    /// returning the previously stored `Arc<T>` if a value of type `T` was replaced.
    ///
    /// Extensions are lazily allocated on first insert and shared across cloned handles
    /// and derived handles from [`Self::with_match`].
    pub fn insert_extension<T: Send + Sync + 'static>(&self, value: T) -> Option<Arc<T>> {
        self.insert_extension_arc(Arc::new(value))
    }

    /// Inserts a pre-wrapped `Arc<T>` extension value into the shared extension map,
    /// returning the previously stored `Arc<T>` if a value of type `T` was replaced.
    pub fn insert_extension_arc<T: Send + Sync + 'static>(&self, value: Arc<T>) -> Option<Arc<T>> {
        let mut guard = write(&self.inner.extensions);
        let map = guard.get_or_insert_with(ExtensionMap::default);
        let prev = map.insert(TypeId::of::<T>(), value);
        prev.and_then(|v| v.downcast::<T>().ok())
    }

    /// Retrieves a cloned `Arc<T>` handle to a typed per-request extension in O(1) average time.
    ///
    /// Returns `None` without allocating if no extensions have been inserted or `T` is absent.
    pub fn extension<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        let guard = read(&self.inner.extensions);
        let entry = guard.as_ref()?.get(&TypeId::of::<T>())?;
        Arc::clone(entry).downcast::<T>().ok()
    }

    /// Borrows a typed per-request extension for read-only inspection without cloning the [`Arc`].
    ///
    /// Returns `None` without allocating if no extensions have been inserted or `T` is absent.
    pub fn with_extension<T, F, R>(&self, f: F) -> Option<R>
    where
        T: Send + Sync + 'static,
        F: FnOnce(&T) -> R,
    {
        let guard = read(&self.inner.extensions);
        let entry = guard.as_ref()?.get(&TypeId::of::<T>())?;
        entry.downcast_ref::<T>().map(f)
    }

    /// Removes and returns a typed per-request extension from the shared extension map.
    ///
    /// Returns `None` without allocating if no extensions have been inserted or `T` is absent.
    pub fn remove_extension<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        let mut guard = write(&self.inner.extensions);
        let prev = guard.as_mut()?.remove(&TypeId::of::<T>())?;
        prev.downcast::<T>().ok()
    }

    /// Returns `true` if a typed extension of type `T` is currently present on this request.
    ///
    /// Does not allocate if no extensions have been inserted.
    pub fn has_extension<T: Send + Sync + 'static>(&self) -> bool {
        let guard = read(&self.inner.extensions);
        guard
            .as_ref()
            .is_some_and(|map| map.contains_key(&TypeId::of::<T>()))
    }

    /// Returns all media types accepted by the `Accept` header, ordered by preference.
    pub fn accepts_all(&self) -> Vec<String> {
        self.with_headers(|h| {
            let accept = h.get_cow("accept");
            negotiate_accept_all(accept.as_deref())
        })
    }

    /// Returns the best matching media type from `types` against the `Accept` header, or `None`.
    pub fn accepts<'a>(&self, types: &'a [&'a str]) -> Option<&'a str> {
        self.with_headers(|h| {
            let accept = h.get_cow("accept");
            negotiate_accept(accept.as_deref(), types)
        })
    }

    /// Returns all content codings accepted by the `Accept-Encoding` header, ordered by preference.
    pub fn accepts_encodings_all(&self) -> Vec<String> {
        self.with_headers(|h| {
            let accept_encoding = h.get_cow("accept-encoding");
            negotiate_encodings_all(accept_encoding.as_deref())
        })
    }

    /// Returns the best matching encoding from `encodings` against the `Accept-Encoding` header,
    /// or `None` if none of the candidates are acceptable.
    pub fn accepts_encodings<'a>(&self, encodings: &'a [&'a str]) -> Option<&'a str> {
        self.with_headers(|h| {
            let accept_encoding = h.get_cow("accept-encoding");
            negotiate_encodings(accept_encoding.as_deref(), encodings)
        })
    }

    /// Evaluates conditional freshness headers (`If-None-Match`, `If-Modified-Since`)
    /// per RFC 9110 Sections 13.1.2-13.1.3 without cloning request headers.
    ///
    /// Returns `false` for HTTP methods other than `GET` and `HEAD`.
    pub fn is_fresh(&self, etag: Option<&str>, last_modified_ms: Option<i64>) -> bool {
        if !matches!(self.method(), "GET" | "HEAD") {
            return false;
        }
        self.with_headers(|h| crate::http_util::is_fresh(h, etag, last_modified_ms))
    }

    /// Validates the `Content-Length` header against the effective [`BodyLimit`],
    /// returning `413 Payload Too Large` immediately when exceeded.
    pub fn check_content_length(&self) -> Result<(), ServerError> {
        if let Some(max_bytes) = self.body_limit().effective_bytes() {
            let exceeds = self.with_headers(|h| {
                h.get_cow("content-length")
                    .and_then(|cl_header| cl_header.trim().parse::<usize>().ok())
                    .is_some_and(|cl| cl > max_bytes)
            });
            if exceeds {
                return Err(HttpError::payload_too_large().into());
            }
        }
        Ok(())
    }

    /// Takes ownership of the incoming request body as an [`IncomingBody`] without buffering
    /// streamed payloads into memory.
    ///
    /// Runs [`Self::check_content_length`] up front (cancelling any underlying stream on failure)
    /// and wraps live streams to enforce [`BodyLimit`] incrementally on every chunk.
    pub async fn take_body(&self) -> Result<IncomingBody, ServerError> {
        let limit = self.body_limit().effective_bytes();

        if let Err(err) = self.check_content_length() {
            let mut guard = self.inner.body.lock().await;
            *guard = RequestBodyState::Consumed;
            return Err(err);
        }

        let state = {
            let mut guard = self.inner.body.lock().await;
            std::mem::replace(&mut *guard, RequestBodyState::Consumed)
        };

        match state {
            RequestBodyState::Empty | RequestBodyState::Consumed => Ok(IncomingBody::Empty),
            RequestBodyState::Buffered(bytes) => {
                if let Some(max_bytes) = limit
                    && bytes.len() > max_bytes
                {
                    return Err(HttpError::payload_too_large().into());
                }
                if bytes.is_empty() {
                    Ok(IncomingBody::Empty)
                } else {
                    Ok(IncomingBody::Buffered(Vec::from(bytes)))
                }
            }
            RequestBodyState::Stream(stream) => {
                Ok(IncomingBody::Stream(limit_byte_stream(stream, limit)))
            }
            RequestBodyState::Lazy(init) => {
                let stream = init();
                Ok(IncomingBody::Stream(limit_byte_stream(stream, limit)))
            }
            #[cfg(not(target_arch = "wasm32"))]
            RequestBodyState::NativeLazy(init) => {
                let stream =
                    Box::pin(init().map(|item| item.map(BodyChunk::into_bytes))) as BoxByteStream;
                Ok(IncomingBody::Stream(limit_byte_stream(stream, limit)))
            }
        }
    }

    /// Takes ownership of the incoming request body preserving native `ntex::util::Bytes`
    /// chunks where available, enforcing [`BodyLimit`] identically to [`Self::take_body`].
    #[cfg(all(not(target_arch = "wasm32"), feature = "proxy"))]
    pub(crate) async fn take_native_body(&self) -> Result<NativeIncomingBody, ServerError> {
        let limit = self.body_limit().effective_bytes();

        if let Err(err) = self.check_content_length() {
            let mut guard = self.inner.body.lock().await;
            *guard = RequestBodyState::Consumed;
            return Err(err);
        }

        let state = {
            let mut guard = self.inner.body.lock().await;
            std::mem::replace(&mut *guard, RequestBodyState::Consumed)
        };

        match state {
            RequestBodyState::Empty | RequestBodyState::Consumed => Ok(NativeIncomingBody::Empty),
            RequestBodyState::Buffered(bytes) => {
                if let Some(max_bytes) = limit
                    && bytes.len() > max_bytes
                {
                    return Err(HttpError::payload_too_large().into());
                }
                if bytes.is_empty() {
                    Ok(NativeIncomingBody::Empty)
                } else {
                    Ok(NativeIncomingBody::Buffered(Vec::from(bytes)))
                }
            }
            RequestBodyState::Stream(stream) => {
                let chunks = Box::pin(stream.map(|item| item.map(BodyChunk::Bytes)));
                Ok(NativeIncomingBody::Stream(limit_chunk_stream(
                    chunks, limit,
                )))
            }
            RequestBodyState::Lazy(init) => {
                let chunks = Box::pin(init().map(|item| item.map(BodyChunk::Bytes)));
                Ok(NativeIncomingBody::Stream(limit_chunk_stream(
                    chunks, limit,
                )))
            }
            RequestBodyState::NativeLazy(init) => Ok(NativeIncomingBody::Stream(
                limit_chunk_stream(init(), limit),
            )),
        }
    }

    /// Consumes the incoming request body as a [`BodyLimit`]-enforcing [`BoxByteStream`].
    ///
    /// Runs [`Self::check_content_length`] up front and counts streamed bytes incrementally,
    /// yielding `413 Payload Too Large` and cancelling the underlying stream if exceeded.
    pub async fn body_stream(&self) -> Result<BoxByteStream, ServerError> {
        match self.take_body().await? {
            IncomingBody::Empty => Ok(Box::pin(futures_util::stream::empty())),
            IncomingBody::Buffered(bytes) => Ok(Box::pin(futures_util::stream::once(async move {
                Ok(Bytes::from(bytes))
            }))),
            IncomingBody::Stream(stream) => Ok(stream),
        }
    }

    fn body_prealloc_hint(&self, limit: Option<usize>) -> usize {
        let content_length = self.with_headers(|h| {
            h.get_cow("content-length")
                .and_then(|cl| cl.trim().parse::<usize>().ok())
        });
        let Some(cl) = content_length else {
            return 0;
        };
        let capped = match limit {
            Some(max_bytes) => cl.min(max_bytes),
            None => cl,
        };
        capped.min(MAX_BODY_PREALLOC_BYTES)
    }

    /// Reads the entire request body as raw bytes while enforcing [`BodyLimit`] via both
    /// `Content-Length` pre-check and streaming byte counting.
    pub async fn bytes(&self) -> Result<Vec<u8>, ServerError> {
        self.take_bytes_shared().await.map(Vec::from)
    }

    /// Consumes the incoming request body as shared [`Bytes`], avoiding buffer copies when
    /// the body is already cached in memory or delivered as a single streamed chunk.
    async fn take_bytes_shared(&self) -> Result<Bytes, ServerError> {
        let limit = self.body_limit().effective_bytes();

        if let Err(err) = self.check_content_length() {
            let mut guard = self.inner.body.lock().await;
            *guard = RequestBodyState::Consumed;
            return Err(err);
        }

        let state = {
            let mut guard = self.inner.body.lock().await;
            std::mem::replace(&mut *guard, RequestBodyState::Consumed)
        };

        match state {
            RequestBodyState::Empty | RequestBodyState::Consumed => Ok(Bytes::new()),
            RequestBodyState::Buffered(bytes) => {
                if let Some(max_bytes) = limit
                    && bytes.len() > max_bytes
                {
                    return Err(HttpError::payload_too_large().into());
                }
                Ok(bytes)
            }
            RequestBodyState::Stream(stream) => {
                let prealloc_hint = self.body_prealloc_hint(limit);
                collect_byte_stream_shared(limit_byte_stream(stream, limit), prealloc_hint).await
            }
            RequestBodyState::Lazy(init) => {
                let prealloc_hint = self.body_prealloc_hint(limit);
                collect_byte_stream_shared(limit_byte_stream(init(), limit), prealloc_hint).await
            }
            #[cfg(not(target_arch = "wasm32"))]
            RequestBodyState::NativeLazy(init) => {
                let prealloc_hint = self.body_prealloc_hint(limit);
                collect_chunk_stream_shared(limit_chunk_stream(init(), limit), prealloc_hint).await
            }
        }
    }

    /// Reads the entire request body (enforcing [`BodyLimit`]) and caches the shared [`Bytes`]
    /// buffer back onto this [`Request`] in O(1) without cloning payload bytes, so subsequent
    /// handler calls to [`Self::json`], [`Self::json_value`], [`Self::bytes`], or [`Self::text`]
    /// succeed without re-reading the underlying network stream.
    pub async fn read_and_cache_bytes(&self) -> Result<Bytes, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        let mut guard = self.inner.body.lock().await;
        *guard = if bytes.is_empty() {
            RequestBodyState::Empty
        } else {
            RequestBodyState::Buffered(bytes.clone())
        };
        Ok(bytes)
    }

    /// Reads the request body as UTF-8 text, enforcing [`BodyLimit`].
    pub async fn text(&self) -> Result<String, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        Ok(bytes_to_utf8_lossy_owned(Vec::from(bytes)))
    }

    /// Reads and parses the request body as JSON ([`crate::http_util::JsonValue`]), enforcing
    /// [`BodyLimit`] and returning `400 INVALID_JSON` on malformed, empty, or non-UTF-8 JSON.
    pub async fn json_value(&self) -> Result<crate::http_util::JsonValue, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        crate::http_util::from_json_slice_detailed(&bytes).map_err(|err| {
            HttpError::invalid_json_with_details(err.kind.as_str(), &err.reason).into()
        })
    }

    /// Reads and deserializes the request body as JSON into `T`, returning `400 INVALID_JSON` on failure.
    pub async fn json<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        crate::http_util::from_json_slice_detailed(&bytes).map_err(|err| {
            HttpError::invalid_json_with_details(err.kind.as_str(), &err.reason).into()
        })
    }

    /// Parses the request body as JSON (`400 INVALID_JSON` on syntax error) and validates it
    /// with an async validator, returning `ValidationError` (`422`) on validation failure.
    pub async fn json_validated<T, F>(&self, validator: F) -> Result<T, ServerError>
    where
        F: FnOnce(crate::http_util::JsonValue) -> BoxFuture<'static, Result<T, ValidationError>>,
    {
        let value = self.json_value().await?;
        validator(value).await.map_err(ServerError::Validation)
    }

    /// Validates the request body bytes against a compiled [`crate::schema::CompiledRouteSchema`]
    /// using streaming `DeserializeSeed` validation (zero JSON DOM allocation) and deserializes
    /// directly into `T`, returning `400 INVALID_JSON` on syntax errors or `422` on schema errors.
    pub async fn json_validated_schema<T: DeserializeOwned>(
        &self,
        schema: &crate::schema::CompiledRouteSchema,
    ) -> Result<T, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        schema.validate_body_bytes(&bytes)?;
        crate::http_util::from_json_slice_detailed(&bytes).map_err(|err| {
            HttpError::invalid_json_with_details(err.kind.as_str(), &err.reason).into()
        })
    }

    /// Validates that the `Content-Type` header is `application/x-www-form-urlencoded`
    /// (case-insensitive, with optional parameters) before consuming the body stream.
    fn validate_form_content_type(&self) -> Result<(), ServerError> {
        let valid = self.with_headers(|h| {
            h.get_cow("content-type")
                .is_some_and(|ct| super::form::is_form_urlencoded_content_type(&ct))
        });
        if !valid {
            return Err(HttpError::unsupported_media_type().into());
        }
        Ok(())
    }

    /// Validates `Content-Type` and reads the request body enforcing [`BodyLimit`].
    async fn read_form_bytes(&self) -> Result<Bytes, ServerError> {
        self.validate_form_content_type()?;
        self.take_bytes_shared().await
    }

    /// Reads and deserializes an `application/x-www-form-urlencoded` request body directly into `T`
    /// in a single linear pass without intermediate JSON DOM allocation.
    ///
    /// Validates `Content-Type` before consuming the body stream (returning `415 UNSUPPORTED_MEDIA_TYPE`
    /// if missing or mismatched), enforces [`BodyLimit`] (`413 PAYLOAD_TOO_LARGE`), and returns
    /// `400 INVALID_FORM` on malformed UTF-8 or deserialization errors.
    pub async fn form<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        let bytes = self.read_form_bytes().await?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|err| HttpError::invalid_form_with_details("utf8", err.to_string()))?;
        super::form::from_form_str(text)
            .map_err(|err| HttpError::invalid_form_with_details("data", err.to_string()).into())
    }

    /// Reads and parses an `application/x-www-form-urlencoded` request body into ordered
    /// `(key, value)` pairs, preserving duplicate keys and decoding `+` and `%XX`.
    ///
    /// Validates `Content-Type` before consuming the body stream (`415 UNSUPPORTED_MEDIA_TYPE`),
    /// enforces [`BodyLimit`] (`413 PAYLOAD_TOO_LARGE`), and returns `400 INVALID_FORM` on invalid UTF-8.
    pub async fn form_pairs(&self) -> Result<Vec<(String, String)>, ServerError> {
        let bytes = self.read_form_bytes().await?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|err| HttpError::invalid_form_with_details("utf8", err.to_string()))?;
        Ok(super::form::parse_form_pairs(text))
    }

    /// Reads and parses an `application/x-www-form-urlencoded` request body into a [`HashMap`]
    /// for O(1) field lookup in a single linear pass.
    ///
    /// Validates `Content-Type` before consuming the body stream (`415 UNSUPPORTED_MEDIA_TYPE`),
    /// enforces [`BodyLimit`] (`413 PAYLOAD_TOO_LARGE`), and returns `400 INVALID_FORM` on invalid UTF-8.
    pub async fn form_map(&self) -> Result<HashMap<String, String>, ServerError> {
        let bytes = self.read_form_bytes().await?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|err| HttpError::invalid_form_with_details("utf8", err.to_string()))?;
        Ok(super::form::parse_form_map(text))
    }

    /// Parses the request body as `multipart/form-data`, enforcing [`BodyLimit`].
    pub async fn form_data(&self) -> Result<FormData, ServerError> {
        let bytes = self.bytes().await?;
        let ct = self.header("content-type").unwrap_or_default();
        parse_form_data(&ct, &bytes)
    }

    /// Streams the request body as `multipart/form-data` using default [`MultipartLimits`]
    /// and the request's [`BodyLimit`], without buffering the full payload in memory.
    pub async fn multipart(&self) -> Result<Multipart, ServerError> {
        self.multipart_with_limits(MultipartLimits::default()).await
    }

    /// Streams the request body as `multipart/form-data` using custom [`MultipartLimits`]
    /// and the request's [`BodyLimit`], without buffering the full payload in memory.
    pub async fn multipart_with_limits(
        &self,
        limits: MultipartLimits,
    ) -> Result<Multipart, ServerError> {
        let ct = self.header("content-type").unwrap_or_default();
        let boundary = extract_multipart_boundary(&ct)?;
        let stream = self.body_stream().await?;
        Multipart::from_stream(stream, boundary, limits)
    }

    #[doc(hidden)]
    pub fn is_query_cached(&self) -> bool {
        self.inner.query.get().is_some()
    }

    #[doc(hidden)]
    pub fn is_query_index_cached(&self) -> bool {
        self.inner.query_index.get().is_some()
    }

    #[doc(hidden)]
    pub fn has_extensions_map(&self) -> bool {
        read(&self.inner.extensions).is_some()
    }
}
