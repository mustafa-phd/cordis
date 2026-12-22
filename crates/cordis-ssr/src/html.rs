//! Escaped-by-default HTML tree primitives and error types.

use std::borrow::Cow;
use std::fmt;
use std::future::Future;

use futures_util::future::BoxFuture;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_ISLAND_PROPS_BYTES, from_postcard_bounded};
use crate::escape::{escape_script_json, escape_style, sanitize_url_attr};

/// Default error-boundary fallback markup emitted when a deferred `Suspense`
/// future fails under [`crate::ErrorMode::Fallback`].
pub const FALLBACK: &str =
    "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";

/// Errors returned during server-side rendering or WASM fragment codec operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrError {
    /// A deferred `Suspense` boundary failed to resolve.
    Deferred(String),
    /// A deferred `Suspense` boundary or overall render exceeded its timeout budget.
    Timeout(String),
    /// Binary `postcard` serialization or deserialization failed.
    Codec(String),
}

impl SsrError {
    /// Creates a deferred boundary error from any displayable message.
    #[inline]
    pub fn deferred(message: impl Into<String>) -> Self {
        Self::Deferred(message.into())
    }

    /// Creates a timeout error from any displayable message.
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
    /// Hydrate immediately on page load (`client:load`).
    Load,
    /// Hydrate once the browser main thread is idle (`client:idle`).
    Idle,
    /// Hydrate when the island enters the viewport (`client:visible`).
    Visible,
    /// Hydrate when the given CSS media query matches (`client:media="..."`).
    Media(Cow<'static, str>),
    /// Skip server rendering and render only on the client (`client:only` or `client:only="..."`).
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
///
/// Plain text is always escaped on output. Verbatim HTML requires explicit
/// [`raw`] construction. Element tag and attribute names must be `&'static str`
/// to prevent dynamic tag or attribute injection.
pub enum Html {
    /// An HTML element with static tag/attribute names and children.
    Element(Element),
    /// Escaped text content.
    Text(Cow<'static, str>),
    /// Trusted verbatim markup (never pass untrusted user input).
    Raw(Cow<'static, str>),
    /// A flat sequence of child nodes without a wrapper element.
    Fragment(Vec<Html>),
    /// Head elements contributed by a fragment or deferred boundary.
    ///
    /// Injected before `</head>` during shell/buffered rendering, appended to
    /// `document.head` via the swap runtime for deferred streaming chunks, or
    /// emitted inline when rendering a standalone fragment without `<head>`.
    Head(Vec<Html>),
    /// Async boundary: renders `fallback` immediately and streams the resolved
    /// `content` out of order when ready.
    Suspense {
        /// Placeholder shown while `content` is pending.
        fallback: Box<Html>,
        /// Optional custom error-boundary markup rendered on failure in fallback mode.
        /// Defaults to [`FALLBACK`] when `None`.
        error_fallback: Option<Box<Html>>,
        /// Deferred future producing replacement HTML.
        content: BoxFuture<'static, Result<Html, SsrError>>,
    },
    /// Client-side WASM island hydration boundary with binary `postcard`-encoded state.
    Island {
        /// Island component name emitted in `data-cordis-island`.
        name: Cow<'static, str>,
        /// Binary `postcard`-encoded island state (no JSON).
        props: Vec<u8>,
        /// Optional partial hydration strategy (`data-cordis-client`).
        directive: Option<ClientDirective>,
        /// Server-rendered initial children inside the island boundary.
        children: Box<Html>,
    },
    /// Renders nothing.
    Empty,
}

/// Element node data. Tag and attribute names are `&'static str` so they
/// originate from compiled source code rather than untrusted request input.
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

/// Creates an inline `<style>` element with `</` escaped to `<\/` to prevent
/// style tag breakout attacks.
#[inline]
pub fn style(css: impl Into<Cow<'static, str>>) -> Html {
    let css = css.into();
    let safe = match escape_style(&css) {
        Cow::Borrowed(_) => css,
        Cow::Owned(escaped) => Cow::Owned(escaped),
    };
    h("style").child(Html::Raw(safe))
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn serialize_json<T: Serialize>(value: &T) -> Result<String, SsrError> {
    sonic_rs::to_string(value).map_err(|err| SsrError::Codec(err.to_string()))
}

#[cfg(target_arch = "wasm32")]
#[inline]
fn serialize_json<T: Serialize>(value: &T) -> Result<String, SsrError> {
    serde_json::to_string(value).map_err(|err| SsrError::Codec(err.to_string()))
}

/// Creates a `<script id="..." type="application/json">` element from a
/// pre-serialized JSON string, escaping `<`, `>`, `&`, U+2028, and U+2029 via
/// [`escape_script_json`] to prevent HTML parser breakout.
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

/// Serializes `value` as JSON (`sonic-rs` on native, `serde_json` on `wasm32`)
/// and embeds it safely inside `<script id="..." type="application/json">...</script>`.
#[inline]
pub fn script_json<T: Serialize>(id: &'static str, value: &T) -> Result<Html, SsrError> {
    let json = serialize_json(value)?;
    Ok(script_json_raw(id, json))
}

#[inline]
fn sanitize_url_cow(url: Cow<'static, str>) -> Cow<'static, str> {
    match sanitize_url_attr(&url) {
        Cow::Borrowed(s) if s == url.as_ref() => url,
        Cow::Borrowed("about:blank") => Cow::Borrowed("about:blank"),
        sanitized => Cow::Owned(sanitized.into_owned()),
    }
}

/// Creates a `<link rel="stylesheet" href="...">` element with `href` sanitized
/// via [`sanitize_url_attr`].
#[inline]
pub fn stylesheet(href: impl Into<Cow<'static, str>>) -> Html {
    let safe = sanitize_url_cow(href.into());
    h("link").attr("rel", "stylesheet").attr("href", safe)
}

/// Creates a `<link rel="modulepreload" href="...">` element with `href`
/// sanitized via [`sanitize_url_attr`].
#[inline]
pub fn modulepreload(href: impl Into<Cow<'static, str>>) -> Html {
    let safe = sanitize_url_cow(href.into());
    h("link").attr("rel", "modulepreload").attr("href", safe)
}

/// Creates a `<link rel="preload" href="..." as="...">` element with `href`
/// sanitized via [`sanitize_url_attr`].
#[inline]
pub fn preload(href: impl Into<Cow<'static, str>>, as_type: impl Into<Cow<'static, str>>) -> Html {
    let safe = sanitize_url_cow(href.into());
    h("link")
        .attr("rel", "preload")
        .attr("href", safe)
        .attr("as", as_type)
}

/// Creates a `<script type="module" src="..."></script>` element with `src`
/// sanitized via [`sanitize_url_attr`].
#[inline]
pub fn script_module(src: impl Into<Cow<'static, str>>) -> Html {
    let safe = sanitize_url_cow(src.into());
    h("script").attr("type", "module").attr("src", safe)
}

/// Creates an [`Html::Island`] hydration boundary with binary `postcard`-encoded
/// state (no JSON) and server-rendered initial `children`.
#[inline]
pub fn island<T: Serialize>(
    name: impl Into<Cow<'static, str>>,
    props: &T,
    children: impl Into<Html>,
) -> Result<Html, SsrError> {
    let bytes = postcard::to_allocvec(props).map_err(SsrError::from)?;
    Ok(island_raw(name, bytes, children))
}

/// Creates an [`Html::Island`] hydration boundary with an explicit [`ClientDirective`],
/// binary `postcard`-encoded state (no JSON), and server-rendered initial `children`.
#[inline]
pub fn island_with_directive<T: Serialize>(
    name: impl Into<Cow<'static, str>>,
    props: &T,
    directive: ClientDirective,
    children: impl Into<Html>,
) -> Result<Html, SsrError> {
    let bytes = postcard::to_allocvec(props).map_err(SsrError::from)?;
    Ok(island_raw_with_directive(
        name,
        bytes,
        Some(directive),
        children,
    ))
}

/// Creates an [`Html::Island`] hydration boundary from pre-encoded binary
/// `postcard` bytes and server-rendered initial `children`.
#[inline]
pub fn island_raw(
    name: impl Into<Cow<'static, str>>,
    props: Vec<u8>,
    children: impl Into<Html>,
) -> Html {
    island_raw_with_directive(name, props, None, children)
}

/// Creates an [`Html::Island`] hydration boundary from pre-encoded binary
/// `postcard` bytes, an optional [`ClientDirective`], and server-rendered initial `children`.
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

/// Serializes island `props` with binary `postcard` and encodes the bytes as
/// attribute-safe base64 for `data-cordis-props`.
#[inline]
pub fn encode_island_props<T: Serialize>(props: &T) -> Result<String, SsrError> {
    let bytes = postcard::to_allocvec(props).map_err(SsrError::from)?;
    Ok(encode_base64(&bytes))
}

/// Decodes a base64 `data-cordis-props` attribute back into `T` via binary `postcard`.
#[inline]
pub fn decode_island_props<T: DeserializeOwned>(encoded: &str) -> Result<T, SsrError> {
    let bytes = decode_base64(encoded, DEFAULT_MAX_ISLAND_PROPS_BYTES)?;
    from_postcard_bounded(&bytes, DEFAULT_MAX_ISLAND_PROPS_BYTES)
}

pub(crate) fn write_base64(bytes: &[u8], out: &mut String) {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if bytes.is_empty() {
        return;
    }
    out.reserve(bytes.len().div_ceil(3) * 4);
    let (chunks, remainder) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
}

pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    write_base64(bytes, &mut out);
    out
}

fn decode_base64(input: &str, max_bytes: usize) -> Result<Vec<u8>, SsrError> {
    #[inline]
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let max_encoded_len = max_bytes.div_ceil(3).saturating_mul(4);
    if bytes.len() > max_encoded_len {
        return Err(SsrError::Codec(format!(
            "base64 island props length ({} bytes) exceeds limit ({max_encoded_len} encoded bytes / {max_bytes} decoded bytes)",
            bytes.len()
        )));
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(SsrError::Codec(
            "invalid base64 island props length".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let last_chunk_idx = bytes.len() / 4 - 1;
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let a = val(chunk[0]).ok_or_else(|| {
            SsrError::Codec("invalid base64 character in island props".to_owned())
        })?;
        let b = val(chunk[1]).ok_or_else(|| {
            SsrError::Codec("invalid base64 character in island props".to_owned())
        })?;
        let pad_c = chunk[2] == b'=';
        let pad_d = chunk[3] == b'=';
        if (pad_c || pad_d) && idx != last_chunk_idx {
            return Err(SsrError::Codec(
                "unexpected base64 padding in island props".to_owned(),
            ));
        }
        if pad_c && !pad_d {
            return Err(SsrError::Codec(
                "invalid base64 padding in island props".to_owned(),
            ));
        }
        if pad_c {
            out.push((a << 2) | (b >> 4));
        } else if pad_d {
            let c = val(chunk[2]).ok_or_else(|| {
                SsrError::Codec("invalid base64 character in island props".to_owned())
            })?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2]).ok_or_else(|| {
                SsrError::Codec("invalid base64 character in island props".to_owned())
            })?;
            let d = val(chunk[3]).ok_or_else(|| {
                SsrError::Codec("invalid base64 character in island props".to_owned())
            })?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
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

/// Creates an infallible async `Suspense` boundary: renders `fallback` immediately
/// and swaps in the future's HTML once it completes.
#[inline]
pub fn suspense<F>(fallback: impl Into<Html>, content: F) -> Html
where
    F: Future<Output = Html> + Send + 'static,
{
    Html::Suspense {
        fallback: Box::new(fallback.into()),
        error_fallback: None,
        content: Box::pin(async move { Ok(content.await) }),
    }
}

/// Creates a fallible async `Suspense` boundary. On error, renders [`FALLBACK`]
/// in fallback mode or aborts with the error in strict mode.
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
    /// Adds an attribute with a static name and an escaped value.
    #[inline]
    pub fn attr(mut self, name: &'static str, value: impl Into<Cow<'static, str>>) -> Self {
        if let Html::Element(ref mut e) = self {
            e.attrs.push((name, Some(value.into())));
        }
        self
    }

    /// Adds a boolean attribute (e.g. `hidden`, `defer`, `disabled`).
    #[inline]
    pub fn flag(mut self, name: &'static str) -> Self {
        if let Html::Element(ref mut e) = self {
            e.attrs.push((name, None));
        }
        self
    }

    /// Shorthand for `.attr("class", value)`.
    #[inline]
    pub fn class(self, value: impl Into<Cow<'static, str>>) -> Self {
        self.attr("class", value)
    }

    /// Appends a child node to an element or fragment.
    #[inline]
    pub fn child(mut self, child: impl Into<Html>) -> Self {
        match &mut self {
            Html::Element(e) => e.children.push(child.into()),
            Html::Fragment(v) => v.push(child.into()),
            _ => {}
        }
        self
    }

    /// Appends multiple child nodes to an element or fragment.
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

    /// Appends an escaped text child.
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
