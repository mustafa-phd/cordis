//! Escaped-by-default HTML tree primitives, island props codec, and `RenderHead` deduplication.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;

use futures_util::future::BoxFuture;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_ISLAND_PROPS_BYTES, HeadElement, from_postcard_bounded};
use crate::escape::{escape_script_json, escape_style, sanitize_url_attr};

/// Default error-boundary fallback markup emitted under [`crate::ErrorMode::Fallback`].
pub const FALLBACK: &str =
    "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";

/// Event name for the `RenderHead` hook.
pub const RENDER_HEAD_EVENT: &str = "ssr/head";

/// Errors returned during server-side rendering or WASM fragment codec operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrError {
    Deferred(String),
    Timeout(String),
    Codec(String),
}

impl SsrError {
    #[inline]
    pub fn deferred(message: impl Into<String>) -> Self {
        Self::Deferred(message.into())
    }
    #[inline]
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::Timeout(message.into())
    }
}

impl fmt::Display for SsrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deferred(msg) => write!(f, "deferred section failed: {msg}"),
            Self::Timeout(msg) => write!(f, "ssr timeout: {msg}"),
            Self::Codec(msg) => write!(f, "fragment codec error: {msg}"),
        }
    }
}

impl std::error::Error for SsrError {}

impl From<String> for SsrError {
    #[inline]
    fn from(message: String) -> Self {
        Self::Deferred(message)
    }
}
impl From<&str> for SsrError {
    #[inline]
    fn from(message: &str) -> Self {
        Self::Deferred(message.to_owned())
    }
}
impl From<postcard::Error> for SsrError {
    #[inline]
    fn from(err: postcard::Error) -> Self {
        Self::Codec(err.to_string())
    }
}

/// Partial hydration strategy emitted on `<cordis-island>` boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientDirective {
    Load,
    Idle,
    Visible,
    Media(Cow<'static, str>),
    Only(Option<Cow<'static, str>>),
}

impl ClientDirective {
    /// Returns the canonical `data-cordis-client` attribute value for this directive.
    #[inline]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Load => "load",
            Self::Idle => "idle",
            Self::Visible => "visible",
            Self::Media(_) => "media",
            Self::Only(_) => "only",
        }
    }
}

/// An HTML node in the SSR tree.
pub enum Html {
    Element(Element),
    Text(Cow<'static, str>),
    Raw(Cow<'static, str>),
    Fragment(Vec<Html>),
    Head(Vec<Html>),
    Suspense {
        fallback: Box<Html>,
        error_fallback: Option<Box<Html>>,
        content: BoxFuture<'static, Result<Html, SsrError>>,
    },
    Island {
        name: Cow<'static, str>,
        props: Vec<u8>,
        directive: Option<ClientDirective>,
        children: Box<Html>,
    },
    Empty,
}

/// Element node data with compile-time `&'static str` tag and attribute names.
pub struct Element {
    pub(crate) tag: &'static str,
    pub(crate) attrs: Vec<(&'static str, Option<Cow<'static, str>>)>,
    pub(crate) children: Vec<Html>,
}

/// Creates an HTML element with a compile-time `&'static str` tag name.
#[inline]
pub fn h(tag: &'static str) -> Html {
    Html::Element(Element {
        tag,
        attrs: Vec::new(),
        children: Vec::new(),
    })
}

/// Creates an escaped text node.
#[inline]
pub fn text(s: impl Into<Cow<'static, str>>) -> Html {
    Html::Text(s.into())
}

/// Creates a verbatim markup node. Only pass trusted, server-generated HTML.
#[inline]
pub fn raw(s: impl Into<Cow<'static, str>>) -> Html {
    Html::Raw(s.into())
}

/// Creates an inline `<style>` element with `</` escaped to `<\/`.
#[inline]
pub fn style(css: impl Into<Cow<'static, str>>) -> Html {
    let css = css.into();
    let safe = match escape_style(&css) {
        Cow::Borrowed(_) => css,
        Cow::Owned(escaped) => Cow::Owned(escaped),
    };
    h("style").child(Html::Raw(safe))
}

#[inline]
fn serialize_json<T: Serialize>(value: &T) -> Result<String, SsrError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        sonic_rs::to_string(value).map_err(|err| SsrError::Codec(err.to_string()))
    }
    #[cfg(target_arch = "wasm32")]
    {
        serde_json::to_string(value).map_err(|err| SsrError::Codec(err.to_string()))
    }
}

/// Creates a `<script id="..." type="application/json">` element from pre-serialized JSON.
#[inline]
pub fn script_json_raw(id: &'static str, json: impl Into<Cow<'static, str>>) -> Html {
    let json = json.into();
    let safe = match escape_script_json(&json) {
        Cow::Borrowed(_) => json,
        Cow::Owned(escaped) => Cow::Owned(escaped),
    };
    h("script")
        .attr("id", id)
        .attr("type", "application/json")
        .child(Html::Raw(safe))
}

/// Serializes `value` as JSON and embeds it safely inside `<script id="..." type="application/json">`.
#[inline]
pub fn script_json<T: Serialize>(id: &'static str, value: &T) -> Result<Html, SsrError> {
    Ok(script_json_raw(id, serialize_json(value)?))
}

#[inline]
fn sanitize_url_cow(url: Cow<'static, str>) -> Cow<'static, str> {
    match sanitize_url_attr(&url) {
        Cow::Borrowed(s) if s == url.as_ref() => url,
        Cow::Borrowed("about:blank") => Cow::Borrowed("about:blank"),
        sanitized => Cow::Owned(sanitized.into_owned()),
    }
}

/// Creates a `<link rel="stylesheet" href="...">` element with sanitized `href`.
#[inline]
pub fn stylesheet(href: impl Into<Cow<'static, str>>) -> Html {
    h("link")
        .attr("rel", "stylesheet")
        .attr("href", sanitize_url_cow(href.into()))
}

/// Creates a `<link rel="modulepreload" href="...">` element with sanitized `href`.
#[inline]
pub fn modulepreload(href: impl Into<Cow<'static, str>>) -> Html {
    h("link")
        .attr("rel", "modulepreload")
        .attr("href", sanitize_url_cow(href.into()))
}

/// Creates a `<link rel="preload" href="..." as="...">` element with sanitized `href`.
#[inline]
pub fn preload(href: impl Into<Cow<'static, str>>, as_type: impl Into<Cow<'static, str>>) -> Html {
    h("link")
        .attr("rel", "preload")
        .attr("href", sanitize_url_cow(href.into()))
        .attr("as", as_type)
}

/// Creates a `<script type="module" src="..."></script>` element with sanitized `src`.
#[inline]
pub fn script_module(src: impl Into<Cow<'static, str>>) -> Html {
    h("script")
        .attr("type", "module")
        .attr("src", sanitize_url_cow(src.into()))
}

/// Creates an [`Html::Island`] hydration boundary with binary `postcard`-encoded state.
#[inline]
pub fn island<T: Serialize>(
    name: impl Into<Cow<'static, str>>,
    props: &T,
    children: impl Into<Html>,
) -> Result<Html, SsrError> {
    Ok(island_raw(
        name,
        postcard::to_allocvec(props).map_err(SsrError::from)?,
        children,
    ))
}

/// Creates an [`Html::Island`] hydration boundary with an explicit [`ClientDirective`].
#[inline]
pub fn island_with_directive<T: Serialize>(
    name: impl Into<Cow<'static, str>>,
    props: &T,
    directive: ClientDirective,
    children: impl Into<Html>,
) -> Result<Html, SsrError> {
    Ok(island_raw_with_directive(
        name,
        postcard::to_allocvec(props).map_err(SsrError::from)?,
        Some(directive),
        children,
    ))
}

/// Creates an [`Html::Island`] hydration boundary from pre-encoded binary `postcard` bytes.
#[inline]
pub fn island_raw(
    name: impl Into<Cow<'static, str>>,
    props: Vec<u8>,
    children: impl Into<Html>,
) -> Html {
    island_raw_with_directive(name, props, None, children)
}

/// Creates an [`Html::Island`] hydration boundary from pre-encoded bytes and optional directive.
#[inline]
pub fn island_raw_with_directive(
    name: impl Into<Cow<'static, str>>,
    props: Vec<u8>,
    directive: Option<ClientDirective>,
    children: impl Into<Html>,
) -> Html {
    Html::Island {
        name: name.into(),
        props,
        directive,
        children: Box::new(children.into()),
    }
}

/// Serializes island `props` with binary `postcard` and encodes as base64 for `data-cordis-props`.
#[inline]
pub fn encode_island_props<T: Serialize>(props: &T) -> Result<String, SsrError> {
    let bytes = postcard::to_allocvec(props).map_err(SsrError::from)?;
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    write_base64(&bytes, &mut out);
    Ok(out)
}

/// Decodes a base64 `data-cordis-props` attribute back into `T` via binary `postcard`.
#[inline]
pub fn decode_island_props<T: DeserializeOwned>(encoded: &str) -> Result<T, SsrError> {
    let bytes = decode_base64(encoded, DEFAULT_MAX_ISLAND_PROPS_BYTES)?;
    from_postcard_bounded(&bytes, DEFAULT_MAX_ISLAND_PROPS_BYTES)
}

pub(crate) fn write_base64(bytes: &[u8], out: &mut String) {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if bytes.is_empty() {
        return;
    }
    out.reserve(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        for shift in [18, 12, 6, 0] {
            out.push(T[((n >> shift) & 0x3f) as usize] as char);
        }
    }
    match *rem {
        [a] => {
            let n = u32::from(a) << 16;
            out.push(T[((n >> 18) & 0x3f) as usize] as char);
            out.push(T[((n >> 12) & 0x3f) as usize] as char);
            out.push_str("==");
        }
        [a, b] => {
            let n = (u32::from(a) << 16) | (u32::from(b) << 8);
            out.push(T[((n >> 18) & 0x3f) as usize] as char);
            out.push(T[((n >> 12) & 0x3f) as usize] as char);
            out.push(T[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
}

fn decode_base64(input: &str, max_bytes: usize) -> Result<Vec<u8>, SsrError> {
    let err = |msg: &str| SsrError::Codec(msg.to_owned());
    let val = |b: u8| match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(err("invalid base64 character in island props")),
    };
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let max_enc = max_bytes.div_ceil(3).saturating_mul(4);
    if bytes.len() > max_enc {
        return Err(SsrError::Codec(format!(
            "base64 island props length ({} bytes) exceeds limit ({max_enc} encoded bytes / {max_bytes} decoded bytes)",
            bytes.len()
        )));
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(err("invalid base64 island props length"));
    }
    let chunks = bytes.as_chunks::<4>().0;
    let last_idx = chunks.len() - 1;
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for (idx, &[b0, b1, b2, b3]) in chunks.iter().enumerate() {
        let (a, b) = (val(b0)?, val(b1)?);
        let (pad_c, pad_d) = (b2 == b'=', b3 == b'=');
        if (pad_c || pad_d) && idx != last_idx {
            return Err(err("unexpected base64 padding in island props"));
        }
        if pad_c && !pad_d {
            return Err(err("invalid base64 padding in island props"));
        }
        out.push((a << 2) | (b >> 4));
        if !pad_c {
            let c = val(b2)?;
            out.push((b << 4) | (c >> 2));
            if !pad_d {
                out.push((c << 6) | val(b3)?);
            }
        }
    }
    if out.len() > max_bytes {
        return Err(SsrError::Codec(format!(
            "decoded island props length ({} bytes) exceeds limit ({max_bytes} bytes)",
            out.len()
        )));
    }
    Ok(out)
}

/// Groups multiple nodes without adding a wrapper element.
#[inline]
pub fn fragment<I, T>(items: I) -> Html
where
    I: IntoIterator<Item = T>,
    T: Into<Html>,
{
    Html::Fragment(items.into_iter().map(Into::into).collect())
}

/// Creates an infallible async `Suspense` boundary.
#[inline]
pub fn suspense<F: Future<Output = Html> + Send + 'static>(
    fallback: impl Into<Html>,
    content: F,
) -> Html {
    try_suspense(fallback, async move { Ok::<Html, SsrError>(content.await) })
}

/// Creates a fallible async `Suspense` boundary.
#[inline]
pub fn try_suspense<F, E>(fallback: impl Into<Html>, content: F) -> Html
where
    F: Future<Output = Result<Html, E>> + Send + 'static,
    E: Into<SsrError>,
{
    Html::Suspense {
        fallback: Box::new(fallback.into()),
        error_fallback: None,
        content: Box::pin(async move { content.await.map_err(Into::into) }),
    }
}

/// Creates a fallible async `Suspense` boundary with custom error-boundary fallback markup.
#[inline]
pub fn try_suspense_with_error_fallback<F, E>(
    fallback: impl Into<Html>,
    error_fallback: impl Into<Html>,
    content: F,
) -> Html
where
    F: Future<Output = Result<Html, E>> + Send + 'static,
    E: Into<SsrError>,
{
    Html::Suspense {
        fallback: Box::new(fallback.into()),
        error_fallback: Some(Box::new(error_fallback.into())),
        content: Box::pin(async move { content.await.map_err(Into::into) }),
    }
}

/// Builds a complete HTML5 document with `<!doctype html>`.
#[inline]
pub fn document(lang: &'static str, head: Html, body: Html) -> Html {
    fragment([
        raw("<!doctype html>"),
        h("html").attr("lang", lang).child(head).child(body),
    ])
}

impl Html {
    #[inline]
    pub fn attr(mut self, name: &'static str, value: impl Into<Cow<'static, str>>) -> Self {
        if let Html::Element(ref mut e) = self {
            e.attrs.push((name, Some(value.into())));
        }
        self
    }

    #[inline]
    pub fn flag(mut self, name: &'static str) -> Self {
        if let Html::Element(ref mut e) = self {
            e.attrs.push((name, None));
        }
        self
    }

    #[inline]
    pub fn class(self, value: impl Into<Cow<'static, str>>) -> Self {
        self.attr("class", value)
    }

    #[inline]
    pub fn child(mut self, child: impl Into<Html>) -> Self {
        match &mut self {
            Html::Element(e) => e.children.push(child.into()),
            Html::Fragment(v) => v.push(child.into()),
            _ => {}
        }
        self
    }

    #[inline]
    pub fn children<I, T>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<Html>,
    {
        match &mut self {
            Html::Element(e) => e.children.extend(items.into_iter().map(Into::into)),
            Html::Fragment(v) => v.extend(items.into_iter().map(Into::into)),
            _ => {}
        }
        self
    }

    #[inline]
    pub fn text(self, s: impl Into<Cow<'static, str>>) -> Self {
        self.child(text(s))
    }
}

impl From<&'static str> for Html {
    #[inline]
    fn from(s: &'static str) -> Self {
        Html::Text(Cow::Borrowed(s))
    }
}
impl From<String> for Html {
    #[inline]
    fn from(s: String) -> Self {
        Html::Text(Cow::Owned(s))
    }
}
impl From<Cow<'static, str>> for Html {
    #[inline]
    fn from(s: Cow<'static, str>) -> Self {
        Html::Text(s)
    }
}
impl From<Option<Html>> for Html {
    #[inline]
    fn from(o: Option<Html>) -> Self {
        o.unwrap_or(Html::Empty)
    }
}
impl<T: Into<Html>> From<Vec<T>> for Html {
    #[inline]
    fn from(v: Vec<T>) -> Self {
        fragment(v)
    }
}

/// Canonical key for O(1) head tag deduplication (zero `regex`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum HeadKey {
    Title,
    MetaCharset,
    MetaName(String),
    MetaProperty(String),
    LinkCanonical,
    LinkStylesheet(String),
    LinkModulePreload(String),
    LinkPreload {
        href: String,
        as_type: Option<String>,
    },
}

impl HeadKey {
    #[inline]
    pub(crate) fn is_emit_once(&self) -> bool {
        matches!(
            self,
            Self::LinkStylesheet(_) | Self::LinkModulePreload(_) | Self::LinkPreload { .. }
        )
    }
}

fn link_key(rel: &str, href: Option<&str>, as_type: Option<&str>) -> Option<HeadKey> {
    if rel.eq_ignore_ascii_case("canonical") {
        return Some(HeadKey::LinkCanonical);
    }
    let u = href?;
    if rel.eq_ignore_ascii_case("stylesheet") {
        Some(HeadKey::LinkStylesheet(u.to_owned()))
    } else if rel.eq_ignore_ascii_case("modulepreload") {
        Some(HeadKey::LinkModulePreload(u.to_owned()))
    } else if rel.eq_ignore_ascii_case("preload") {
        Some(HeadKey::LinkPreload {
            href: u.to_owned(),
            as_type: as_type.map(str::to_ascii_lowercase),
        })
    } else {
        None
    }
}

pub(crate) fn head_key(node: &Html) -> Option<HeadKey> {
    let Html::Element(e) = node else {
        return None;
    };
    if e.tag.eq_ignore_ascii_case("title") {
        return Some(HeadKey::Title);
    }
    if e.tag.eq_ignore_ascii_case("meta") {
        let (mut name, mut prop) = (None, None);
        for (k, v) in &e.attrs {
            if k.eq_ignore_ascii_case("charset") {
                return Some(HeadKey::MetaCharset);
            }
            if let Some(v) = v {
                if k.eq_ignore_ascii_case("name") {
                    name = Some(v.as_ref());
                } else if k.eq_ignore_ascii_case("property") {
                    prop = Some(v.as_ref());
                }
            }
        }
        return name
            .map(|n| HeadKey::MetaName(n.to_ascii_lowercase()))
            .or_else(|| prop.map(|p| HeadKey::MetaProperty(p.to_ascii_lowercase())));
    }
    if e.tag.eq_ignore_ascii_case("link") {
        let (mut rel, mut href, mut as_type) = (None, None, None);
        for (k, v) in &e.attrs {
            if let Some(v) = v {
                if k.eq_ignore_ascii_case("rel") {
                    rel = Some(v.as_ref());
                } else if k.eq_ignore_ascii_case("href") {
                    href = Some(v.as_ref());
                } else if k.eq_ignore_ascii_case("as") {
                    as_type = Some(v.as_ref());
                }
            }
        }
        return rel.and_then(|r| link_key(r, href, as_type));
    }
    None
}

fn dedupe_push<T>(
    nodes: &mut Vec<T>,
    index: &mut HashMap<HeadKey, usize>,
    item: T,
    key: Option<HeadKey>,
) {
    let Some(key) = key else {
        nodes.push(item);
        return;
    };
    if key.is_emit_once() {
        if let std::collections::hash_map::Entry::Vacant(e) = index.entry(key) {
            e.insert(nodes.len());
            nodes.push(item);
        }
    } else if let Some(&idx) = index.get(&key) {
        nodes[idx] = item;
    } else {
        index.insert(key, nodes.len());
        nodes.push(item);
    }
}

/// O(1) hash-indexed head node collector.
#[derive(Default)]
pub(crate) struct HeadCollector {
    nodes: Vec<Html>,
    index: HashMap<HeadKey, usize>,
}

impl HeadCollector {
    #[inline]
    pub(crate) fn new() -> Self {
        Self::default()
    }
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
    #[inline]
    pub(crate) fn into_vec(self) -> Vec<Html> {
        self.nodes
    }

    pub(crate) fn push(&mut self, node: Html) {
        match node {
            Html::Empty => {}
            Html::Fragment(items) | Html::Head(items) => self.extend(items),
            other => {
                let key = head_key(&other);
                dedupe_push(&mut self.nodes, &mut self.index, other, key);
            }
        }
    }

    pub(crate) fn extend(&mut self, items: impl IntoIterator<Item = Html>) {
        for item in items {
            self.push(item);
        }
    }

    pub(crate) fn record_emit_once(&self, emitted: &mut HashSet<HeadKey>) {
        for key in self.index.keys().filter(|k| k.is_emit_once()) {
            emitted.insert(key.clone());
        }
    }

    pub(crate) fn into_vec_filtering_emit_once(self, emitted: &mut HashSet<HeadKey>) -> Vec<Html> {
        self.nodes
            .into_iter()
            .filter(|node| head_key(node).is_none_or(|k| !k.is_emit_once() || emitted.insert(k)))
            .collect()
    }
}

/// Deduplicates a sequence of head [`Html`] nodes in O(1) per node.
pub fn dedupe_head_nodes(items: impl IntoIterator<Item = Html>) -> Vec<Html> {
    let mut collector = HeadCollector::new();
    collector.extend(items);
    collector.into_vec()
}

/// Deduplicates a sequence of [`HeadElement`] values in O(1) per element.
pub fn dedupe_head_elements(items: impl IntoIterator<Item = HeadElement>) -> Vec<HeadElement> {
    let iter = items.into_iter();
    let mut out = Vec::with_capacity(iter.size_hint().0);
    let mut index = HashMap::new();
    for el in iter {
        let key = match &el {
            HeadElement::Meta { name, .. } => Some(HeadKey::MetaName(name.to_ascii_lowercase())),
            HeadElement::Link { rel, href } => link_key(rel, Some(href), None),
            HeadElement::Style(_) => None,
        };
        dedupe_push(&mut out, &mut index, el, key);
    }
    out
}

/// Page metadata passed to [`RenderHead`] hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageInfo {
    pub path: String,
    pub title: String,
}

impl PageInfo {
    #[inline]
    pub fn new(path: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            title: title.into(),
        }
    }
}

/// Synchronous plugin hook trait for contributing escaped [`Html`] nodes to `<head>`.
pub trait RenderHeadHook: Send + Sync {
    fn render_head(&self, info: &PageInfo) -> Vec<Html>;
}

/// Asynchronous plugin hook trait for contributing escaped [`Html`] nodes to `<head>`.
pub trait AsyncRenderHeadHook: Send + Sync {
    fn render_head_async<'a>(&'a self, info: &'a PageInfo) -> BoxFuture<'a, Vec<Html>>;
}

struct FnHeadHook<F>(F);
impl<F: Fn(&PageInfo) -> Vec<Html> + Send + Sync> RenderHeadHook for FnHeadHook<F> {
    fn render_head(&self, info: &PageInfo) -> Vec<Html> {
        (self.0)(info)
    }
}

struct FnAsyncHeadHook<F>(F);
impl<F, Fut> AsyncRenderHeadHook for FnAsyncHeadHook<F>
where
    F: Fn(&PageInfo) -> Fut + Send + Sync,
    Fut: Future<Output = Vec<Html>> + Send + 'static,
{
    fn render_head_async<'a>(&'a self, info: &'a PageInfo) -> BoxFuture<'a, Vec<Html>> {
        Box::pin((self.0)(info))
    }
}

enum HeadHookEntry {
    Sync(Box<dyn RenderHeadHook>),
    Async(Box<dyn AsyncRenderHeadHook>),
}

/// Ordered registry of synchronous and asynchronous head contributors.
#[derive(Default)]
pub struct RenderHead {
    hooks: Vec<HeadHookEntry>,
}

impl RenderHead {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, hook: impl RenderHeadHook + 'static) -> &mut Self {
        self.hooks.push(HeadHookEntry::Sync(Box::new(hook)));
        self
    }

    pub fn register_fn<F>(&mut self, f: F) -> &mut Self
    where
        F: Fn(&PageInfo) -> Vec<Html> + Send + Sync + 'static,
    {
        self.register(FnHeadHook(f))
    }

    pub fn register_async(&mut self, hook: impl AsyncRenderHeadHook + 'static) -> &mut Self {
        self.hooks.push(HeadHookEntry::Async(Box::new(hook)));
        self
    }

    pub fn register_async_fn<F, Fut>(&mut self, f: F) -> &mut Self
    where
        F: Fn(&PageInfo) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Vec<Html>> + Send + 'static,
    {
        self.register_async(FnAsyncHeadHook(f))
    }

    fn base_collector(info: &PageInfo) -> HeadCollector {
        let mut c = HeadCollector::new();
        c.push(h("meta").attr("charset", "utf-8"));
        c.push(
            h("meta")
                .attr("name", "viewport")
                .attr("content", "width=device-width, initial-scale=1"),
        );
        c.push(h("title").text(info.title.clone()));
        c
    }

    fn collect_sync_into(&self, info: &PageInfo, collector: &mut HeadCollector) {
        for entry in &self.hooks {
            if let HeadHookEntry::Sync(hook) = entry {
                collector.extend(hook.render_head(info));
            }
        }
    }

    async fn collect_async_into(&self, info: &PageInfo, collector: &mut HeadCollector) {
        for entry in &self.hooks {
            match entry {
                HeadHookEntry::Sync(hook) => collector.extend(hook.render_head(info)),
                HeadHookEntry::Async(hook) => collector.extend(hook.render_head_async(info).await),
            }
        }
    }

    pub fn collect(&self, info: &PageInfo) -> Vec<Html> {
        let mut c = HeadCollector::new();
        self.collect_sync_into(info, &mut c);
        c.into_vec()
    }

    pub async fn collect_async(&self, info: &PageInfo) -> Vec<Html> {
        let mut c = HeadCollector::new();
        self.collect_async_into(info, &mut c).await;
        c.into_vec()
    }

    pub fn document(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
        let mut c = Self::base_collector(info);
        self.collect_sync_into(info, &mut c);
        document(lang, h("head").children(c.into_vec()), body)
    }

    pub async fn document_async(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
        let mut c = Self::base_collector(info);
        self.collect_async_into(info, &mut c).await;
        document(lang, h("head").children(c.into_vec()), body)
    }
}
