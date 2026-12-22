//! HTTP `Headers`, `FormData`, streaming `BodyStream` with `bodyLimit` enforcement,
//! `Request`, `Response`, and `HttpResponseData`.

use std::any::{Any, TypeId};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasherDefault, Hasher};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use bytes::Bytes;
use cordis_core::ValidationError;
use cordis_core::lock::{lock, read, write};
use futures_util::future::BoxFuture;
use futures_util::stream::{Stream, StreamExt};
use serde::Serialize;
use serde::de::{
    self, Deserialize, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess,
    SeqAccess, VariantAccess, Visitor,
};

use crate::accept::{
    negotiate_accept, negotiate_accept_all, negotiate_encodings, negotiate_encodings_all,
};
use crate::cookie::{
    CookieError, CookieOptions, CookieSigner, format_clear_cookie, format_set_cookie,
    parse_cookie_header_into,
};
use crate::error::{HttpError, ServerError};
use crate::http_util::decode_query_component;
pub use crate::multipart::{FormData, FormEntry, encode_form_data, parse_form_data};
use crate::multipart::{Multipart, MultipartLimits, extract_multipart_boundary};
use crate::protocol::{BodyLimit, CompressionOptions, ProblemDetails, RouteDescriptor};
use crate::route::RouteParams;
use crate::sse::{SSE_CONTENT_TYPE, SseEvent};
#[cfg(not(target_arch = "wasm32"))]
use crate::sse::{SseKeepAlive, SseStream};

// --- Headers & Request ID ---

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

pub fn generate_request_id() -> String {
    format!(
        "req-{:016x}",
        NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed)
    )
}

#[inline]
fn with_lower_header_key<R>(name: &str, f: impl FnOnce(&str) -> R) -> R {
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return f(name);
    }
    let bytes = name.as_bytes();
    if bytes.len() <= 64 {
        let mut buf = [0u8; 64];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        f(std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII lowercasing preserves UTF-8"))
    } else {
        f(&name.to_ascii_lowercase())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderValues {
    One(String),
    Many(Vec<String>),
}

impl HeaderValues {
    fn push(&mut self, value: String) {
        match self {
            Self::One(first) => *self = Self::Many(vec![std::mem::take(first), value]),
            Self::Many(vs) => vs.push(value),
        }
    }
    fn as_slice(&self) -> &[String] {
        match self {
            Self::One(v) => std::slice::from_ref(v),
            Self::Many(vs) => vs.as_slice(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    entries: HashMap<String, HeaderValues>,
}

impl Headers {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: HashMap::with_capacity(capacity),
        }
    }
    pub fn from_pairs<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let iter = iter.into_iter();
        let mut h = Self::with_capacity(iter.size_hint().0);
        for (k, v) in iter {
            h.append(k, v);
        }
        h
    }
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let mut lower = name.into();
        lower.make_ascii_lowercase();
        self.entries.insert(lower, HeaderValues::One(value.into()));
    }
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let mut lower = name.into();
        lower.make_ascii_lowercase();
        let val = value.into();
        match self.entries.get_mut(&lower) {
            Some(ex) => ex.push(val),
            None => {
                self.entries.insert(lower, HeaderValues::One(val));
            }
        }
    }
    #[doc(hidden)]
    pub fn append_lowercase(&mut self, lower_name: &str, value: impl Into<String>) {
        debug_assert!(!lower_name.bytes().any(|b| b.is_ascii_uppercase()));
        let val = value.into();
        match self.entries.get_mut(lower_name) {
            Some(ex) => ex.push(val),
            None => {
                self.entries
                    .insert(lower_name.to_owned(), HeaderValues::One(val));
            }
        }
    }
    pub fn delete(&mut self, name: &str) {
        with_lower_header_key(name, |l| {
            self.entries.remove(l);
        });
    }
    pub fn has(&self, name: &str) -> bool {
        with_lower_header_key(name, |l| self.entries.contains_key(l))
    }
    pub fn get_cow(&self, name: &str) -> Option<Cow<'_, str>> {
        with_lower_header_key(name, |l| {
            self.entries.get(l).map(|v| match v {
                HeaderValues::One(s) => Cow::Borrowed(s.as_str()),
                HeaderValues::Many(vs) => Cow::Owned(vs.join(", ")),
            })
        })
    }
    pub fn get(&self, name: &str) -> Option<String> {
        self.get_cow(name).map(Cow::into_owned)
    }
    pub fn get_set_cookie(&self) -> Vec<String> {
        self.entries
            .get("set-cookie")
            .map_or_else(Vec::new, |v| v.as_slice().to_vec())
    }
    pub(crate) fn get_all_slice(&self, name: &str) -> &[String] {
        with_lower_header_key(name, |l| {
            self.entries.get(l).map_or(&[][..], HeaderValues::as_slice)
        })
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().flat_map(|(k, vals)| {
            vals.as_slice()
                .iter()
                .map(move |v| (k.as_str(), v.as_str()))
        })
    }
    pub fn to_vec(&self) -> Vec<(String, String)> {
        self.iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }
}

// --- Streaming & Tee Bodies ---

pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, ServerError>> + Send>>;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyChunk {
    Ntex(ntex::util::Bytes),
    Bytes(Bytes),
}

#[cfg(not(target_arch = "wasm32"))]
impl BodyChunk {
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Ntex(b) => b.as_ref(),
            Self::Bytes(b) => b.as_ref(),
        }
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }
    #[inline]
    pub fn into_ntex(self) -> ntex::util::Bytes {
        match self {
            Self::Ntex(b) => b,
            Self::Bytes(b) => ntex::util::Bytes::copy_from_slice(&b),
        }
    }
    #[inline]
    pub fn to_ntex(&self) -> ntex::util::Bytes {
        match self {
            Self::Ntex(b) => b.clone(),
            Self::Bytes(b) => ntex::util::Bytes::copy_from_slice(b),
        }
    }
    #[inline]
    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Ntex(b) => Bytes::from_owner(b),
            Self::Bytes(b) => b,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl AsRef<[u8]> for BodyChunk {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl From<ntex::util::Bytes> for BodyChunk {
    #[inline]
    fn from(b: ntex::util::Bytes) -> Self {
        Self::Ntex(b)
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl From<Bytes> for BodyChunk {
    #[inline]
    fn from(b: Bytes) -> Self {
        Self::Bytes(b)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub type BoxChunkStream = Pin<Box<dyn Stream<Item = Result<BodyChunk, ServerError>> + Send>>;

#[cfg(all(not(target_arch = "wasm32"), feature = "proxy"))]
pub(crate) enum NativeIncomingBody {
    Empty,
    Buffered(Vec<u8>),
    Stream(BoxChunkStream),
}

pub enum IncomingBody {
    Empty,
    Buffered(Vec<u8>),
    Stream(BoxByteStream),
}

type BoxItemStream<T> = Pin<Box<dyn Stream<Item = Result<T, ServerError>> + Send>>;

struct LimitedStream<T> {
    inner: Option<BoxItemStream<T>>,
    limit: Option<usize>,
    received: usize,
}

impl<T: AsRef<[u8]> + Unpin> Stream for LimitedStream<T> {
    type Item = Result<T, ServerError>;
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        match inner.as_mut().poll_next(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(None) => {
                self.inner = None;
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Ready(Some(Err(e))) => {
                self.inner = None;
                std::task::Poll::Ready(Some(Err(e)))
            }
            std::task::Poll::Ready(Some(Ok(chunk))) => {
                if let Some(max) = self.limit {
                    let next = self.received.saturating_add(chunk.as_ref().len());
                    if next > max {
                        self.inner = None;
                        return std::task::Poll::Ready(Some(Err(
                            HttpError::payload_too_large().into()
                        )));
                    }
                    self.received = next;
                }
                std::task::Poll::Ready(Some(Ok(chunk)))
            }
        }
    }
}

fn limit_stream<T: AsRef<[u8]> + Unpin + Send + 'static>(
    stream: Pin<Box<dyn Stream<Item = Result<T, ServerError>> + Send>>,
    limit: Option<usize>,
) -> Pin<Box<dyn Stream<Item = Result<T, ServerError>> + Send>> {
    Box::pin(LimitedStream {
        inner: Some(stream),
        limit,
        received: 0,
    })
}

#[derive(Clone)]
pub struct TeeBodyStream {
    state: Arc<futures_util::lock::Mutex<TeeStreamState>>,
}

enum TeeStreamSource {
    Bytes(BoxByteStream),
    #[cfg(not(target_arch = "wasm32"))]
    Chunks(BoxChunkStream),
}

struct TeeStreamState {
    source: Option<TeeStreamSource>,
    buffer: Vec<u8>,
    done: bool,
}

impl TeeBodyStream {
    pub fn new(stream: BoxByteStream) -> Self {
        Self::from_source(TeeStreamSource::Bytes(stream))
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new_chunks(stream: BoxChunkStream) -> Self {
        Self::from_source(TeeStreamSource::Chunks(stream))
    }
    fn from_source(src: TeeStreamSource) -> Self {
        Self {
            state: Arc::new(futures_util::lock::Mutex::new(TeeStreamState {
                source: Some(src),
                buffer: Vec::new(),
                done: false,
            })),
        }
    }

    pub async fn read_all(&self) -> Result<Vec<u8>, ServerError> {
        let mut g = self.state.lock().await;
        if !g.done {
            if let Some(src) = g.source.take() {
                match src {
                    TeeStreamSource::Bytes(mut s) => {
                        while let Some(c) = s.next().await {
                            g.buffer.extend_from_slice(&c?);
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    TeeStreamSource::Chunks(mut s) => {
                        while let Some(c) = s.next().await {
                            g.buffer.extend_from_slice(c?.as_slice());
                        }
                    }
                }
            }
            g.done = true;
        }
        Ok(g.buffer.clone())
    }

    pub async fn into_body(self) -> FinalizedBody {
        let mut g = self.state.lock().await;
        if !g.done
            && g.buffer.is_empty()
            && let Some(src) = g.source.take()
        {
            g.done = true;
            #[cfg(not(target_arch = "wasm32"))]
            let stream = match src {
                TeeStreamSource::Bytes(s) => s,
                TeeStreamSource::Chunks(s) => Box::pin(s.map(|i| i.map(BodyChunk::into_bytes))),
            };
            #[cfg(target_arch = "wasm32")]
            let TeeStreamSource::Bytes(stream) = src;
            return FinalizedBody::Stream(stream);
        }
        let buf = std::mem::take(&mut g.buffer);
        if buf.is_empty() {
            FinalizedBody::Empty
        } else {
            FinalizedBody::Bytes(buf)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[doc(hidden)]
    pub async fn into_native_body(self) -> NativeFinalizedBody {
        let mut g = self.state.lock().await;
        if !g.done
            && g.buffer.is_empty()
            && let Some(src) = g.source.take()
        {
            g.done = true;
            let stream = match src {
                TeeStreamSource::Chunks(s) => s,
                TeeStreamSource::Bytes(s) => Box::pin(s.map(|i| i.map(BodyChunk::Bytes))),
            };
            return NativeFinalizedBody::Stream(stream);
        }
        let buf = std::mem::take(&mut g.buffer);
        if buf.is_empty() {
            NativeFinalizedBody::Empty
        } else {
            NativeFinalizedBody::Bytes(buf)
        }
    }
}

// --- URL-Encoded Form Parser & Serde Deserializer ---

fn is_form_urlencoded_ct(ct: &str) -> bool {
    ct.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
}

#[inline]
fn decode_component_cow(s: &str) -> Cow<'_, str> {
    if !s.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(decode_query_component(s))
    }
}

#[inline]
fn split_raw_pair(pair: &str) -> (&str, &str) {
    pair.split_once('=').unwrap_or((pair, ""))
}

fn parse_form_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = split_raw_pair(p);
            (decode_query_component(k), decode_query_component(v))
        })
        .collect()
}

fn parse_form_map(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for p in raw.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = split_raw_pair(p);
        map.insert(decode_query_component(k), decode_query_component(v));
    }
    map
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FormDeError(String);
impl fmt::Display for FormDeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for FormDeError {}
impl de::Error for FormDeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

fn from_form_str<'de, T: Deserialize<'de>>(raw: &'de str) -> Result<T, FormDeError> {
    T::deserialize(FormDe(raw))
}

struct FormDe<'de>(&'de str);

macro_rules! err_top {
    ($($m:ident),* $(,)?) => {
        $(fn $m<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
            Err(FormDeError("top-level URL-encoded form value must be a struct, map, or pair sequence".into()))
        })*
    };
}

impl<'de> Deserializer<'de> for FormDe<'de> {
    type Error = FormDeError;
    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        self.deserialize_map(v)
    }
    fn deserialize_map<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_map(FormMapAcc {
            pairs: self.0.split('&'),
            next_val: None,
        })
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(v)
    }
    fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_seq(FormSeqAcc(self.0.split('&')))
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, Self::Error> {
        v.visit_newtype_struct(self)
    }
    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        if self.0.is_empty() {
            v.visit_none()
        } else {
            v.visit_some(self)
        }
    }
    fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        if self.0.is_empty() {
            v.visit_unit()
        } else {
            Err(FormDeError("expected empty form body for unit type".into()))
        }
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_unit(v)
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_unit()
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Self::Error> {
        Err(FormDeError(
            "top-level URL-encoded form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: usize,
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError(
            "top-level URL-encoded form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError(
            "top-level URL-encoded form value must be a struct, map, or pair sequence".into(),
        ))
    }
    err_top!(
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_identifier,
    );
}

struct FormMapAcc<'de> {
    pairs: std::str::Split<'de, char>,
    next_val: Option<&'de str>,
}
impl<'de> MapAccess<'de> for FormMapAcc<'de> {
    type Error = FormDeError;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        if let Some(p) = self.pairs.by_ref().find(|p| !p.is_empty()) {
            let (k, v) = split_raw_pair(p);
            self.next_val = Some(v);
            return seed.deserialize(FormValDe(k)).map(Some);
        }
        Ok(None)
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let v = self
            .next_val
            .take()
            .ok_or_else(|| FormDeError("missing form value for key".into()))?;
        seed.deserialize(FormValDe(v))
    }
}

struct FormSeqAcc<'de>(std::str::Split<'de, char>);
impl<'de> SeqAccess<'de> for FormSeqAcc<'de> {
    type Error = FormDeError;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        if let Some(p) = self.0.by_ref().find(|p| !p.is_empty()) {
            let (k, v) = split_raw_pair(p);
            return seed.deserialize(FormPairDe(Some(k), Some(v))).map(Some);
        }
        Ok(None)
    }
}

struct FormPairDe<'de>(Option<&'de str>, Option<&'de str>);
impl<'de> Deserializer<'de> for FormPairDe<'de> {
    type Error = FormDeError;
    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_seq(self)
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, Self::Error> {
        if len != 2 {
            return Err(FormDeError(
                "URL-encoded form pair sequence expects 2-element (key, value) tuples".into(),
            ));
        }
        v.visit_seq(self)
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple_struct
        map struct enum identifier ignored_any
    }
}
impl<'de> SeqAccess<'de> for FormPairDe<'de> {
    type Error = FormDeError;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        let next = self.0.take().or_else(|| self.1.take());
        next.map(|s| seed.deserialize(FormValDe(s))).transpose()
    }
}

struct FormValDe<'de>(&'de str);
macro_rules! parse_prim {
    ($($m:ident => $t:ty, $v:ident);* $(;)?) => {
        $(fn $m<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
            v.$v(decode_component_cow(self.0).parse::<$t>().map_err(de::Error::custom)?)
        })*
    };
}
impl<'de> Deserializer<'de> for FormValDe<'de> {
    type Error = FormDeError;
    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(v)
    }
    fn deserialize_str<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        match decode_component_cow(self.0) {
            Cow::Borrowed(s) => v.visit_borrowed_str(s),
            Cow::Owned(s) => v.visit_string(s),
        }
    }
    fn deserialize_string<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(v)
    }
    fn deserialize_identifier<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(v)
    }
    parse_prim!(
        deserialize_bool => bool, visit_bool; deserialize_i8 => i8, visit_i8;
        deserialize_i16 => i16, visit_i16; deserialize_i32 => i32, visit_i32;
        deserialize_i64 => i64, visit_i64; deserialize_i128 => i128, visit_i128;
        deserialize_u8 => u8, visit_u8; deserialize_u16 => u16, visit_u16;
        deserialize_u32 => u32, visit_u32; deserialize_u64 => u64, visit_u64;
        deserialize_u128 => u128, visit_u128; deserialize_f32 => f32, visit_f32;
        deserialize_f64 => f64, visit_f64;
    );
    fn deserialize_char<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        let d = decode_component_cow(self.0);
        let mut cs = d.chars();
        match (cs.next(), cs.next()) {
            (Some(c), None) => v.visit_char(c),
            _ => Err(FormDeError(format!(
                "expected a single character, got {d:?}"
            ))),
        }
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        match decode_component_cow(self.0) {
            Cow::Borrowed(s) => v.visit_borrowed_bytes(s.as_bytes()),
            Cow::Owned(s) => v.visit_byte_buf(s.into_bytes()),
        }
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        self.deserialize_bytes(v)
    }
    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_some(self)
    }
    fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        if decode_component_cow(self.0).is_empty() {
            v.visit_unit()
        } else {
            Err(FormDeError("expected empty value for unit type".into()))
        }
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_unit(v)
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, Self::Error> {
        v.visit_newtype_struct(self)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, Self::Error> {
        v.visit_enum(self)
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
        v.visit_unit()
    }
    fn deserialize_seq<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(FormDeError(
            "nested sequences are not supported in URL-encoded form values".into(),
        ))
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Self::Error> {
        Err(FormDeError(
            "nested tuples are not supported in URL-encoded form values".into(),
        ))
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: usize,
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError(
            "nested tuple structs are not supported in URL-encoded form values".into(),
        ))
    }
    fn deserialize_map<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(FormDeError(
            "nested maps are not supported in URL-encoded form values".into(),
        ))
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError(
            "nested structs are not supported in URL-encoded form values".into(),
        ))
    }
}
impl<'de> EnumAccess<'de> for FormValDe<'de> {
    type Error = FormDeError;
    type Variant = UnitVariantOnly;
    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        Ok((seed.deserialize(self)?, UnitVariantOnly))
    }
}
struct UnitVariantOnly;
impl<'de> VariantAccess<'de> for UnitVariantOnly {
    type Error = FormDeError;
    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, _: T) -> Result<T::Value, Self::Error> {
        Err(FormDeError(
            "only unit enum variants are supported in URL-encoded form values".into(),
        ))
    }
    fn tuple_variant<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Self::Error> {
        Err(FormDeError(
            "only unit enum variants are supported in URL-encoded form values".into(),
        ))
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        _: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(FormDeError(
            "only unit enum variants are supported in URL-encoded form values".into(),
        ))
    }
}

// --- Request ---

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
    fn push(&mut self, i: usize) {
        match self {
            Self::One(f) => *self = Self::Many(vec![*f, i]),
            Self::Many(v) => v.push(i),
        }
    }
    fn first(&self) -> usize {
        match self {
            Self::One(i) => *i,
            Self::Many(v) => v[0],
        }
    }
    fn as_slice(&self) -> &[usize] {
        match self {
            Self::One(i) => std::slice::from_ref(i),
            Self::Many(v) => v,
        }
    }
}

const MAX_BODY_PREALLOC_BYTES: usize = 1024 * 1024;

fn bytes_to_utf8_lossy_owned(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

async fn collect_stream_shared<T: AsRef<[u8]>>(
    mut stream: Pin<Box<dyn Stream<Item = Result<T, ServerError>> + Send>>,
    prealloc_hint: usize,
    into_bytes: impl FnOnce(T) -> Bytes,
) -> Result<Bytes, ServerError> {
    let mut first: Option<T> = None;
    while let Some(res) = stream.next().await {
        let chunk = res?;
        if chunk.as_ref().is_empty() {
            continue;
        }
        match first {
            None => first = Some(chunk),
            Some(fc) => {
                let cap = prealloc_hint.max(fc.as_ref().len().saturating_add(chunk.as_ref().len()));
                let mut out = Vec::with_capacity(cap);
                out.extend_from_slice(fc.as_ref());
                out.extend_from_slice(chunk.as_ref());
                while let Some(next) = stream.next().await {
                    let nc = next?;
                    if !nc.as_ref().is_empty() {
                        out.extend_from_slice(nc.as_ref());
                    }
                }
                return Ok(Bytes::from(out));
            }
        }
    }
    Ok(first.map_or_else(Bytes::new, into_bytes))
}

#[derive(Default)]
struct TypeIdHasher(u64);
impl Hasher for TypeIdHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for c in bytes.chunks(8) {
            let mut b = [0u8; 8];
            b[..c.len()].copy_from_slice(c);
            self.0 ^= u64::from_ne_bytes(b);
        }
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 ^= i;
    }
    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.0 ^= (i as u64) ^ ((i >> 64) as u64);
    }
}
type ExtensionMap = HashMap<TypeId, Arc<dyn Any + Send + Sync>, BuildHasherDefault<TypeIdHasher>>;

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

#[derive(Clone)]
pub struct Request {
    inner: Arc<RequestInner>,
    params: RouteParams,
    override_body_limit: Option<BodyLimit>,
}

impl Request {
    pub fn new(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        body: Option<Vec<u8>>,
        body_limit: BodyLimit,
    ) -> Self {
        let state = body.map_or(RequestBodyState::Empty, |b| {
            RequestBodyState::Buffered(Bytes::from(b))
        });
        Self::from_body_state(method, url, headers, state, body_limit)
    }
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
    pub fn from_lazy_stream<F: FnOnce() -> BoxByteStream + Send + 'static>(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        init: F,
        body_limit: BodyLimit,
    ) -> Self {
        Self::from_body_state(
            method,
            url,
            headers,
            RequestBodyState::Lazy(Box::new(init)),
            body_limit,
        )
    }
    #[cfg(not(target_arch = "wasm32"))]
    #[doc(hidden)]
    pub fn from_lazy_chunk_stream<F: FnOnce() -> BoxChunkStream + Send + 'static>(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        init: F,
        body_limit: BodyLimit,
    ) -> Self {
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
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.id = id.into();
        }
        self
    }
    pub fn with_remote_addr(mut self, addr: impl Into<String>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.remote_addr = Some(addr.into());
        }
        self
    }
    pub fn remote_addr(&self) -> Option<&str> {
        self.inner.remote_addr.as_deref()
    }
    pub fn id(&self) -> &str {
        &self.inner.id
    }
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
    pub fn set_body_limit(&self, limit: BodyLimit) {
        *lock(&self.inner.body_limit) = limit;
    }
    pub fn body_limit(&self) -> BodyLimit {
        self.override_body_limit
            .unwrap_or_else(|| *lock(&self.inner.body_limit))
    }
    pub fn url(&self) -> &str {
        &self.inner.url
    }
    pub fn method(&self) -> &str {
        &self.inner.method
    }
    #[inline]
    pub fn path(&self) -> &str {
        &self.inner.url[..self.inner.path_len]
    }
    #[inline]
    pub fn raw_query(&self) -> &str {
        let p = self.inner.path_len;
        if self.inner.url.as_bytes().get(p) == Some(&b'?') {
            &self.inner.url[p + 1..]
        } else {
            ""
        }
    }
    pub fn query_as<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        from_form_str(self.raw_query()).map_err(|e| {
            ServerError::Http(HttpError::invalid_query_with_details("data", e.to_string()))
        })
    }
    pub fn query(&self) -> &[(String, String)] {
        let raw = self.raw_query();
        if raw.is_empty() {
            return &[];
        }
        self.inner.query.get_or_init(|| parse_form_pairs(raw))
    }
    fn query_index(&self, pairs: &[(String, String)]) -> &HashMap<String, QueryIndexEntry> {
        self.inner.query_index.get_or_init(|| {
            let mut m: HashMap<String, QueryIndexEntry> = HashMap::with_capacity(pairs.len());
            for (i, (k, _)) in pairs.iter().enumerate() {
                match m.get_mut(k.as_str()) {
                    Some(e) => e.push(i),
                    None => {
                        m.insert(k.clone(), QueryIndexEntry::One(i));
                    }
                }
            }
            m
        })
    }
    pub fn query_get(&self, key: &str) -> Option<&str> {
        let pairs = self.query();
        if pairs.is_empty() {
            return None;
        }
        self.query_index(pairs)
            .get(key)
            .map(|e| pairs[e.first()].1.as_str())
    }
    pub fn query_all(&self, key: &str) -> Vec<&str> {
        let pairs = self.query();
        if pairs.is_empty() {
            return Vec::new();
        }
        self.query_index(pairs).get(key).map_or_else(Vec::new, |e| {
            e.as_slice().iter().map(|&i| pairs[i].1.as_str()).collect()
        })
    }
    pub fn headers(&self) -> Headers {
        read(&self.inner.headers).clone()
    }
    pub fn with_headers<F: FnOnce(&Headers) -> R, R>(&self, f: F) -> R {
        f(&read(&self.inner.headers))
    }
    pub fn header(&self, name: &str) -> Option<String> {
        read(&self.inner.headers).get(name)
    }
    pub fn last_event_id(&self) -> Option<String> {
        self.header("last-event-id")
    }
    pub fn with_headers_mut<F: FnOnce(&mut Headers) -> R, R>(&self, f: F) -> R {
        let res = f(&mut write(&self.inner.headers));
        *write(&self.inner.cookies) = None;
        res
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
        let raw = headers.get_all_slice("cookie");
        if raw.is_empty() {
            *cache = Some(None);
            return;
        }
        let mut parsed = HashMap::new();
        for r in raw {
            parse_cookie_header_into(r, &mut parsed);
        }
        *cache = Some((!parsed.is_empty()).then_some(parsed));
    }
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.ensure_cookies_parsed();
        read(&self.inner.cookies)
            .as_ref()
            .and_then(|o| o.as_ref())
            .and_then(|m| m.get(name))
            .cloned()
    }
    pub fn cookies(&self) -> HashMap<String, String> {
        self.ensure_cookies_parsed();
        read(&self.inner.cookies)
            .as_ref()
            .and_then(|o| o.as_ref())
            .cloned()
            .unwrap_or_default()
    }
    pub fn signed_cookie(&self, name: &str, signer: &CookieSigner) -> Option<String> {
        self.ensure_cookies_parsed();
        read(&self.inner.cookies)
            .as_ref()
            .and_then(|o| o.as_ref())
            .and_then(|m| m.get(name))
            .and_then(|r| signer.unsign(r))
            .map(str::to_owned)
    }
    pub fn params(&self) -> &RouteParams {
        &self.params
    }
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name)
    }
    pub fn param_as<T: FromStr>(&self, name: &str) -> Result<T, ServerError> {
        self.params.parse(name)
    }
    pub fn params_as<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        self.params.deserialize()
    }
    pub fn insert_extension<T: Send + Sync + 'static>(&self, value: T) -> Option<Arc<T>> {
        self.insert_extension_arc(Arc::new(value))
    }
    pub fn insert_extension_arc<T: Send + Sync + 'static>(&self, value: Arc<T>) -> Option<Arc<T>> {
        write(&self.inner.extensions)
            .get_or_insert_with(ExtensionMap::default)
            .insert(TypeId::of::<T>(), value)
            .and_then(|v| v.downcast::<T>().ok())
    }
    pub fn extension<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        Arc::clone(
            read(&self.inner.extensions)
                .as_ref()?
                .get(&TypeId::of::<T>())?,
        )
        .downcast::<T>()
        .ok()
    }
    pub fn with_extension<T: Send + Sync + 'static, F: FnOnce(&T) -> R, R>(
        &self,
        f: F,
    ) -> Option<R> {
        read(&self.inner.extensions)
            .as_ref()?
            .get(&TypeId::of::<T>())?
            .downcast_ref::<T>()
            .map(f)
    }
    pub fn remove_extension<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        write(&self.inner.extensions)
            .as_mut()?
            .remove(&TypeId::of::<T>())?
            .downcast::<T>()
            .ok()
    }
    pub fn has_extension<T: Send + Sync + 'static>(&self) -> bool {
        read(&self.inner.extensions)
            .as_ref()
            .is_some_and(|m| m.contains_key(&TypeId::of::<T>()))
    }
    pub fn accepts_all(&self) -> Vec<String> {
        self.with_headers(|h| negotiate_accept_all(h.get_cow("accept").as_deref()))
    }
    pub fn accepts<'a>(&self, types: &'a [&'a str]) -> Option<&'a str> {
        self.with_headers(|h| negotiate_accept(h.get_cow("accept").as_deref(), types))
    }
    pub fn accepts_encodings_all(&self) -> Vec<String> {
        self.with_headers(|h| negotiate_encodings_all(h.get_cow("accept-encoding").as_deref()))
    }
    pub fn accepts_encodings<'a>(&self, encodings: &'a [&'a str]) -> Option<&'a str> {
        self.with_headers(|h| {
            negotiate_encodings(h.get_cow("accept-encoding").as_deref(), encodings)
        })
    }
    pub fn is_fresh(&self, etag: Option<&str>, last_modified_ms: Option<i64>) -> bool {
        matches!(self.method(), "GET" | "HEAD")
            && self.with_headers(|h| crate::http_util::is_fresh(h, etag, last_modified_ms))
    }
    pub fn check_content_length(&self) -> Result<(), ServerError> {
        if let Some(max) = self.body_limit().effective_bytes()
            && self.with_headers(|h| {
                h.get_cow("content-length")
                    .and_then(|c| c.trim().parse::<usize>().ok())
                    .is_some_and(|cl| cl > max)
            })
        {
            return Err(HttpError::payload_too_large().into());
        }
        Ok(())
    }
    async fn take_body_state(&self) -> Result<(Option<usize>, RequestBodyState), ServerError> {
        let limit = self.body_limit().effective_bytes();
        if let Err(err) = self.check_content_length() {
            *self.inner.body.lock().await = RequestBodyState::Consumed;
            return Err(err);
        }
        let state = std::mem::replace(
            &mut *self.inner.body.lock().await,
            RequestBodyState::Consumed,
        );
        Ok((limit, state))
    }
    pub async fn take_body(&self) -> Result<IncomingBody, ServerError> {
        let (limit, state) = self.take_body_state().await?;
        match state {
            RequestBodyState::Empty | RequestBodyState::Consumed => Ok(IncomingBody::Empty),
            RequestBodyState::Buffered(b) => {
                if limit.is_some_and(|m| b.len() > m) {
                    return Err(HttpError::payload_too_large().into());
                }
                Ok(if b.is_empty() {
                    IncomingBody::Empty
                } else {
                    IncomingBody::Buffered(Vec::from(b))
                })
            }
            RequestBodyState::Stream(s) => Ok(IncomingBody::Stream(limit_stream(s, limit))),
            RequestBodyState::Lazy(init) => Ok(IncomingBody::Stream(limit_stream(init(), limit))),
            #[cfg(not(target_arch = "wasm32"))]
            RequestBodyState::NativeLazy(init) => {
                let s = Box::pin(init().map(|i| i.map(BodyChunk::into_bytes))) as BoxByteStream;
                Ok(IncomingBody::Stream(limit_stream(s, limit)))
            }
        }
    }
    #[cfg(all(not(target_arch = "wasm32"), feature = "proxy"))]
    pub(crate) async fn take_native_body(&self) -> Result<NativeIncomingBody, ServerError> {
        let (limit, state) = self.take_body_state().await?;
        match state {
            RequestBodyState::Empty | RequestBodyState::Consumed => Ok(NativeIncomingBody::Empty),
            RequestBodyState::Buffered(b) => {
                if limit.is_some_and(|m| b.len() > m) {
                    return Err(HttpError::payload_too_large().into());
                }
                Ok(if b.is_empty() {
                    NativeIncomingBody::Empty
                } else {
                    NativeIncomingBody::Buffered(Vec::from(b))
                })
            }
            RequestBodyState::Stream(s) => Ok(NativeIncomingBody::Stream(limit_stream(
                Box::pin(s.map(|i| i.map(BodyChunk::Bytes))),
                limit,
            ))),
            RequestBodyState::Lazy(init) => Ok(NativeIncomingBody::Stream(limit_stream(
                Box::pin(init().map(|i| i.map(BodyChunk::Bytes))),
                limit,
            ))),
            RequestBodyState::NativeLazy(init) => {
                Ok(NativeIncomingBody::Stream(limit_stream(init(), limit)))
            }
        }
    }
    pub async fn body_stream(&self) -> Result<BoxByteStream, ServerError> {
        match self.take_body().await? {
            IncomingBody::Empty => Ok(Box::pin(futures_util::stream::empty())),
            IncomingBody::Buffered(b) => Ok(Box::pin(futures_util::stream::once(async move {
                Ok(Bytes::from(b))
            }))),
            IncomingBody::Stream(s) => Ok(s),
        }
    }
    fn body_prealloc_hint(&self, limit: Option<usize>) -> usize {
        self.with_headers(|h| {
            h.get_cow("content-length")
                .and_then(|c| c.trim().parse::<usize>().ok())
        })
        .map_or(0, |cl| {
            limit.map_or(cl, |m| cl.min(m)).min(MAX_BODY_PREALLOC_BYTES)
        })
    }
    pub async fn bytes(&self) -> Result<Vec<u8>, ServerError> {
        self.take_bytes_shared().await.map(Vec::from)
    }
    async fn take_bytes_shared(&self) -> Result<Bytes, ServerError> {
        let (limit, state) = self.take_body_state().await?;
        match state {
            RequestBodyState::Empty | RequestBodyState::Consumed => Ok(Bytes::new()),
            RequestBodyState::Buffered(b) => {
                if limit.is_some_and(|m| b.len() > m) {
                    return Err(HttpError::payload_too_large().into());
                }
                Ok(b)
            }
            RequestBodyState::Stream(s) => {
                collect_stream_shared(
                    limit_stream(s, limit),
                    self.body_prealloc_hint(limit),
                    |b| b,
                )
                .await
            }
            RequestBodyState::Lazy(init) => {
                collect_stream_shared(
                    limit_stream(init(), limit),
                    self.body_prealloc_hint(limit),
                    |b| b,
                )
                .await
            }
            #[cfg(not(target_arch = "wasm32"))]
            RequestBodyState::NativeLazy(init) => {
                collect_stream_shared(
                    limit_stream(init(), limit),
                    self.body_prealloc_hint(limit),
                    BodyChunk::into_bytes,
                )
                .await
            }
        }
    }
    pub async fn read_and_cache_bytes(&self) -> Result<Bytes, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        *self.inner.body.lock().await = if bytes.is_empty() {
            RequestBodyState::Empty
        } else {
            RequestBodyState::Buffered(bytes.clone())
        };
        Ok(bytes)
    }
    pub async fn text(&self) -> Result<String, ServerError> {
        Ok(bytes_to_utf8_lossy_owned(Vec::from(
            self.take_bytes_shared().await?,
        )))
    }
    pub async fn json_value(&self) -> Result<crate::http_util::JsonValue, ServerError> {
        self.json().await
    }
    pub async fn json<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        crate::http_util::from_json_slice_detailed(&bytes)
            .map_err(|e| HttpError::invalid_json_with_details(e.kind.as_str(), &e.reason).into())
    }
    pub async fn json_validated<T, F>(&self, validator: F) -> Result<T, ServerError>
    where
        F: FnOnce(crate::http_util::JsonValue) -> BoxFuture<'static, Result<T, ValidationError>>,
    {
        validator(self.json_value().await?)
            .await
            .map_err(ServerError::Validation)
    }
    pub async fn json_validated_schema<T: DeserializeOwned>(
        &self,
        schema: &crate::schema::CompiledRouteSchema,
    ) -> Result<T, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        schema.validate_body_bytes(&bytes)?;
        crate::http_util::from_json_slice_detailed(&bytes)
            .map_err(|e| HttpError::invalid_json_with_details(e.kind.as_str(), &e.reason).into())
    }
    async fn read_form_text(&self) -> Result<String, ServerError> {
        if !self.with_headers(|h| {
            h.get_cow("content-type")
                .is_some_and(|ct| is_form_urlencoded_ct(&ct))
        }) {
            return Err(HttpError::unsupported_media_type().into());
        }
        let bytes = self.take_bytes_shared().await?;
        String::from_utf8(Vec::from(bytes))
            .map_err(|e| HttpError::invalid_form_with_details("utf8", e.to_string()).into())
    }
    pub async fn form<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        let text = self.read_form_text().await?;
        from_form_str(&text)
            .map_err(|e| HttpError::invalid_form_with_details("data", e.to_string()).into())
    }
    pub async fn form_pairs(&self) -> Result<Vec<(String, String)>, ServerError> {
        Ok(parse_form_pairs(&self.read_form_text().await?))
    }
    pub async fn form_map(&self) -> Result<HashMap<String, String>, ServerError> {
        Ok(parse_form_map(&self.read_form_text().await?))
    }
    pub async fn form_data(&self) -> Result<FormData, ServerError> {
        let bytes = self.bytes().await?;
        parse_form_data(&self.header("content-type").unwrap_or_default(), &bytes)
    }
    pub async fn multipart(&self) -> Result<Multipart, ServerError> {
        self.multipart_with_limits(MultipartLimits::default()).await
    }
    pub async fn multipart_with_limits(
        &self,
        limits: MultipartLimits,
    ) -> Result<Multipart, ServerError> {
        let ct = self.header("content-type").unwrap_or_default();
        let boundary = extract_multipart_boundary(&ct)?;
        Multipart::from_stream(self.body_stream().await?, boundary, limits)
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

// --- Response & HttpResponseData ---

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub enum NativeFinalizedBody {
    Empty,
    Bytes(Vec<u8>),
    Stream(BoxChunkStream),
}

pub enum FinalizedBody {
    Empty,
    Bytes(Vec<u8>),
    Stream(BoxByteStream),
}

pub(crate) enum ResponseBody {
    Empty,
    Bytes(Vec<u8>),
    Stream(TeeBodyStream),
}

struct ResponseInner {
    status: u16,
    status_text: String,
    headers: Headers,
    body: ResponseBody,
    claimed: bool,
    form_type: Option<String>,
    compression: Option<CompressionOptions>,
    matched_route: Option<Arc<RouteDescriptor>>,
    #[cfg(not(target_arch = "wasm32"))]
    matched_hooks: Option<Arc<crate::server::CompiledHooks>>,
    #[cfg(not(target_arch = "wasm32"))]
    matched_request: Option<Request>,
}

fn validate_redirect_target(status: u16, location: &str) -> Result<(), ServerError> {
    if !(300..400).contains(&status) {
        return Err(ServerError::internal(format!(
            "invalid redirect status {status}: must be in 300..400"
        )));
    }
    if location.is_empty() || !crate::http_util::is_valid_header_value(location) {
        return Err(ServerError::internal("invalid redirect location header"));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct HttpResponseData {
    pub status: u16,
    pub status_text: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl HttpResponseData {
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            status_text: String::new(),
            headers: Headers::new(),
            body: body.into(),
        }
    }
    pub fn empty(status: u16) -> Self {
        Self::new(status, Vec::new())
    }
    pub fn text(status: u16, body: impl Into<String>) -> Self {
        Self::new(status, body.into().into_bytes())
            .with_header("content-type", "text/plain;charset=UTF-8")
    }
    pub fn json<T: Serialize>(status: u16, value: &T) -> Result<Self, ServerError> {
        let body = crate::http_util::to_json_vec(value)
            .map_err(|e| ServerError::internal(format!("json encode failed: {e}")))?;
        Ok(Self::new(status, body).with_header("content-type", "application/json"))
    }
    pub fn problem_json(problem: &ProblemDetails) -> Result<Self, ServerError> {
        let body = problem
            .to_json_bytes()
            .map_err(|e| ServerError::internal(format!("problem json encode failed: {e}")))?;
        Ok(Self::new(problem.status, body).with_header("content-type", "application/problem+json"))
    }
    pub fn redirect(status: u16, location: impl Into<String>) -> Result<Self, ServerError> {
        let loc = location.into();
        validate_redirect_target(status, &loc)?;
        Ok(Self::empty(status).with_header("location", loc))
    }
    pub fn redirect_found(location: impl Into<String>) -> Result<Self, ServerError> {
        Self::redirect(302, location)
    }
    pub fn redirect_see_other(location: impl Into<String>) -> Result<Self, ServerError> {
        Self::redirect(303, location)
    }
    pub fn redirect_temporary(location: impl Into<String>) -> Result<Self, ServerError> {
        Self::redirect(307, location)
    }
    pub fn redirect_permanent(location: impl Into<String>) -> Result<Self, ServerError> {
        Self::redirect(308, location)
    }
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.append(name, value);
        self
    }
    pub fn with_status_text(mut self, status_text: impl Into<String>) -> Self {
        self.status_text = status_text.into();
        self
    }
}

#[derive(Clone)]
pub struct Response {
    inner: Arc<Mutex<ResponseInner>>,
}
impl Default for Response {
    fn default() -> Self {
        Self::new()
    }
}

impl Response {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ResponseInner {
                status: 200,
                status_text: String::new(),
                headers: Headers::new(),
                body: ResponseBody::Empty,
                claimed: false,
                form_type: None,
                compression: None,
                matched_route: None,
                #[cfg(not(target_arch = "wasm32"))]
                matched_hooks: None,
                #[cfg(not(target_arch = "wasm32"))]
                matched_request: None,
            })),
        }
    }
    pub fn set_matched_route(&self, route: Arc<RouteDescriptor>) {
        lock(&self.inner).matched_route = Some(route);
    }
    pub fn matched_route(&self) -> Option<Arc<RouteDescriptor>> {
        lock(&self.inner).matched_route.clone()
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_matched_hooks(&self, hooks: Option<Arc<crate::server::CompiledHooks>>) {
        lock(&self.inner).matched_hooks = hooks;
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn matched_hooks(&self) -> Option<Arc<crate::server::CompiledHooks>> {
        lock(&self.inner).matched_hooks.clone()
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_matched_request(&self, req: Request) {
        lock(&self.inner).matched_request = Some(req);
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn take_matched_request(&self) -> Option<Request> {
        lock(&self.inner).matched_request.take()
    }
    pub fn apply_compression_override(&self, overrides: &CompressionOptions) {
        let mut g = lock(&self.inner);
        match &mut g.compression {
            Some(ex) => ex.merge_overrides(overrides),
            None => g.compression = Some(overrides.clone()),
        }
    }
    pub fn status(&self) -> u16 {
        lock(&self.inner).status
    }
    pub fn set_status(&self, status: u16) -> &Self {
        let mut g = lock(&self.inner);
        g.status = status;
        g.claimed = true;
        self
    }
    pub fn status_text(&self) -> String {
        lock(&self.inner).status_text.clone()
    }
    pub fn set_status_text(&self, text: impl Into<String>) -> &Self {
        lock(&self.inner).status_text = text.into();
        self
    }
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status())
    }
    pub fn redirected(&self) -> bool {
        (300..400).contains(&self.status())
    }
    pub fn redirect(&self, status: u16, location: impl Into<String>) -> Result<&Self, ServerError> {
        let loc = location.into();
        validate_redirect_target(status, &loc)?;
        let mut g = lock(&self.inner);
        g.status = status;
        g.headers.set("location", loc);
        g.body = ResponseBody::Empty;
        g.claimed = true;
        Ok(self)
    }
    pub fn redirect_found(&self, l: impl Into<String>) -> Result<&Self, ServerError> {
        self.redirect(302, l)
    }
    pub fn redirect_see_other(&self, l: impl Into<String>) -> Result<&Self, ServerError> {
        self.redirect(303, l)
    }
    pub fn redirect_temporary(&self, l: impl Into<String>) -> Result<&Self, ServerError> {
        self.redirect(307, l)
    }
    pub fn redirect_permanent(&self, l: impl Into<String>) -> Result<&Self, ServerError> {
        self.redirect(308, l)
    }
    pub fn claimed(&self) -> bool {
        lock(&self.inner).claimed
    }
    pub fn reset(&self) {
        let mut g = lock(&self.inner);
        g.status = 200;
        g.status_text.clear();
        g.headers = Headers::new();
        g.body = ResponseBody::Empty;
        g.claimed = false;
        g.form_type = None;
    }
    pub fn headers(&self) -> Headers {
        lock(&self.inner).headers.clone()
    }
    pub fn with_headers<F: FnOnce(&Headers) -> R, R>(&self, f: F) -> R {
        f(&lock(&self.inner).headers)
    }
    pub fn with_headers_mut<F: FnOnce(&mut Headers) -> R, R>(&self, f: F) -> R {
        f(&mut lock(&self.inner).headers)
    }
    pub fn set_header(&self, name: impl Into<String>, value: impl Into<String>) -> &Self {
        lock(&self.inner).headers.set(name, value);
        self
    }
    pub fn append_header(&self, name: impl Into<String>, value: impl Into<String>) -> &Self {
        lock(&self.inner).headers.append(name, value);
        self
    }
    pub fn etag(&self, tag: impl Into<String>) -> &Self {
        self.set_header("etag", tag)
    }
    pub fn etag_from_bytes(&self, bytes: &[u8], strong: bool) -> &Self {
        self.etag(crate::http_util::compute_etag_bytes(bytes, strong))
    }
    pub fn last_modified(&self, mtime_ms: i64) -> &Self {
        if mtime_ms >= 0
            && let Some(fmt) = crate::http_util::format_http_date((mtime_ms as u64) / 1000)
        {
            self.set_header("last-modified", fmt);
        }
        self
    }
    pub fn not_modified(&self) -> &Self {
        let mut g = lock(&self.inner);
        g.status = 304;
        g.status_text = "Not Modified".to_owned();
        g.headers.delete("content-length");
        g.body = ResponseBody::Empty;
        g.claimed = true;
        self
    }
    pub fn check_fresh(
        &self,
        req: &Request,
        etag: Option<&str>,
        last_modified_ms: Option<i64>,
    ) -> bool {
        if let Some(t) = etag {
            self.etag(t);
        }
        if let Some(ms) = last_modified_ms {
            self.last_modified(ms);
        }
        if req.is_fresh(etag, last_modified_ms) {
            self.not_modified();
            true
        } else {
            false
        }
    }
    pub fn set_cookie(
        &self,
        name: &str,
        value: &str,
        options: &CookieOptions,
    ) -> Result<&Self, CookieError> {
        self.append_header("set-cookie", format_set_cookie(name, value, options)?);
        Ok(self)
    }
    pub fn set_signed_cookie(
        &self,
        name: &str,
        value: &str,
        options: &CookieOptions,
        signer: &CookieSigner,
    ) -> Result<&Self, CookieError> {
        self.set_cookie(name, &signer.sign(value), options)
    }
    pub fn clear_cookie(&self, name: &str, options: &CookieOptions) -> Result<&Self, CookieError> {
        self.append_header("set-cookie", format_clear_cookie(name, options)?);
        Ok(self)
    }
    pub fn text(&self, data: impl Into<String>) -> &Self {
        self.set_typed_bytes("text/plain;charset=UTF-8", data.into().into_bytes())
    }
    pub fn bytes(&self, data: impl Into<Vec<u8>>) -> &Self {
        let mut g = lock(&self.inner);
        g.body = ResponseBody::Bytes(data.into());
        g.claimed = true;
        self
    }
    pub fn json<T: Serialize>(&self, data: &T) -> Result<&Self, ServerError> {
        let encoded = crate::http_util::to_json_vec(data)
            .map_err(|e| ServerError::internal(format!("json encode failed: {e}")))?;
        Ok(self.set_typed_bytes("application/json", encoded))
    }
    pub fn problem_json(&self, problem: &ProblemDetails) -> Result<&Self, ServerError> {
        let encoded = problem
            .to_json_bytes()
            .map_err(|e| ServerError::internal(format!("problem json encode failed: {e}")))?;
        let mut g = lock(&self.inner);
        g.status = problem.status;
        if !g.headers.has("content-type") {
            g.headers.set("content-type", "application/problem+json");
        }
        g.body = ResponseBody::Bytes(encoded);
        g.claimed = true;
        Ok(self)
    }
    pub fn form_data(&self, data: &FormData) -> &Self {
        let (ct, encoded) = encode_form_data(data);
        let mut g = lock(&self.inner);
        if let Some(prev) = &g.form_type
            && g.headers.get("content-type").as_deref() == Some(prev.as_str())
        {
            g.headers.delete("content-type");
        }
        if !g.headers.has("content-type") {
            g.headers.set("content-type", ct.clone());
        }
        g.form_type = Some(ct);
        g.body = ResponseBody::Bytes(encoded);
        g.claimed = true;
        self
    }
    pub fn set_body_stream(&self, stream: BoxByteStream) -> &Self {
        let mut g = lock(&self.inner);
        g.body = ResponseBody::Stream(TeeBodyStream::new(stream));
        g.claimed = true;
        self
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_body_chunk_stream(&self, stream: BoxChunkStream) -> &Self {
        let mut g = lock(&self.inner);
        g.body = ResponseBody::Stream(TeeBodyStream::new_chunks(stream));
        g.claimed = true;
        self
    }
    fn set_typed_bytes(&self, ct: &'static str, body: Vec<u8>) -> &Self {
        let mut g = lock(&self.inner);
        if !g.headers.has("content-type") {
            g.headers.set("content-type", ct);
        }
        g.body = ResponseBody::Bytes(body);
        g.claimed = true;
        self
    }
    fn set_sse_default_headers(&self) {
        let mut g = lock(&self.inner);
        for (k, v) in [
            ("content-type", SSE_CONTENT_TYPE),
            ("cache-control", "no-cache"),
            ("x-accel-buffering", "no"),
        ] {
            if !g.headers.has(k) {
                g.headers.set(k, v);
            }
        }
    }
    pub fn sse<S, E>(&self, stream: S) -> &Self
    where
        S: Stream<Item = Result<SseEvent, E>> + Send + 'static,
        E: Into<ServerError> + 'static,
    {
        self.set_sse_default_headers();
        self.set_body_stream(Box::pin(stream.map(|i| match i {
            Ok(ev) => Ok(ev.into_bytes()),
            Err(e) => Err(e.into()),
        })))
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sse_with_keep_alive<S, E>(&self, stream: S, keep_alive: SseKeepAlive) -> &Self
    where
        S: Stream<Item = Result<SseEvent, E>> + Send + 'static,
        E: Into<ServerError> + 'static,
    {
        self.set_sse_default_headers();
        self.set_body_stream(Box::pin(
            SseStream::new(stream, keep_alive).map(|i| i.map_err(Into::into)),
        ))
    }
    pub fn set_html(&self, html: &str) -> &Self {
        self.set_typed_bytes("text/html; charset=utf-8", html.as_bytes().to_vec())
    }
    #[cfg(feature = "ssr")]
    pub fn set_html_stream(&self, html: cordis_ssr::Html) -> &Self {
        self.set_html_stream_with_options(html, cordis_ssr::RenderOptions::default())
    }
    #[cfg(feature = "ssr")]
    pub fn set_html_stream_with_options(
        &self,
        html: cordis_ssr::Html,
        options: cordis_ssr::RenderOptions,
    ) -> &Self {
        {
            let mut g = lock(&self.inner);
            for (k, v) in [
                ("content-type", "text/html; charset=utf-8"),
                ("x-content-type-options", "nosniff"),
                ("cache-control", "no-store"),
            ] {
                if !g.headers.has(k) {
                    g.headers.set(k, v);
                }
            }
        }
        self.set_body_stream(cordis_ssr::into_box_byte_stream(html, options, |e| {
            ServerError::internal(e.to_string())
        }))
    }
    pub fn apply(&self, data: HttpResponseData) {
        let mut g = lock(&self.inner);
        g.status = data.status;
        g.status_text = data.status_text;
        for (k, vals) in data.headers.entries {
            if k == "set-cookie"
                && let Some(ex) = g.headers.entries.get_mut("set-cookie")
            {
                match vals {
                    HeaderValues::One(v) => ex.push(v),
                    HeaderValues::Many(vs) => vs.into_iter().for_each(|v| ex.push(v)),
                }
            } else {
                g.headers.entries.insert(k, vals);
            }
        }
        g.body = if data.body.is_empty() {
            ResponseBody::Empty
        } else {
            ResponseBody::Bytes(data.body)
        };
        g.claimed = true;
    }
    pub async fn read_bytes(&self) -> Result<Vec<u8>, ServerError> {
        let stream = {
            let g = lock(&self.inner);
            match &g.body {
                ResponseBody::Empty => return Ok(Vec::new()),
                ResponseBody::Bytes(b) => return Ok(b.clone()),
                ResponseBody::Stream(s) => s.clone(),
            }
        };
        stream.read_all().await
    }
    pub async fn read_text(&self) -> Result<String, ServerError> {
        Ok(bytes_to_utf8_lossy_owned(self.read_bytes().await?))
    }
    pub async fn into_parts(&self) -> Result<(u16, String, Headers, Vec<u8>), ServerError> {
        let body = self.read_bytes().await?;
        let g = lock(&self.inner);
        Ok((g.status, g.status_text.clone(), g.headers.clone(), body))
    }
    pub async fn into_finalized_parts(
        &self,
    ) -> (
        u16,
        String,
        Headers,
        FinalizedBody,
        Option<CompressionOptions>,
    ) {
        let (status, status_text, headers, raw, comp) = self.take_raw_parts();
        let body = match raw {
            ResponseBody::Empty => FinalizedBody::Empty,
            ResponseBody::Bytes(b) if b.is_empty() => FinalizedBody::Empty,
            ResponseBody::Bytes(b) => FinalizedBody::Bytes(b),
            ResponseBody::Stream(tee) => tee.into_body().await,
        };
        (status, status_text, headers, body, comp)
    }
    pub(crate) fn take_raw_parts(
        &self,
    ) -> (
        u16,
        String,
        Headers,
        ResponseBody,
        Option<CompressionOptions>,
    ) {
        let mut g = lock(&self.inner);
        #[cfg(not(target_arch = "wasm32"))]
        {
            g.matched_request = None;
        }
        (
            g.status,
            std::mem::take(&mut g.status_text),
            std::mem::take(&mut g.headers),
            std::mem::replace(&mut g.body, ResponseBody::Empty),
            g.compression.take(),
        )
    }
}
