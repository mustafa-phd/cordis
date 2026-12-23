//! Escaped-by-default streaming server-side HTML renderer for Cordis.

#![forbid(unsafe_code)]

mod escape;
mod stream;

use base64::{DecodeError, Engine as _, engine::general_purpose::STANDARD};
use cordis_core::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits, encode_postcard};
pub use escape::*;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
  borrow::Cow,
  collections::{HashMap, HashSet},
  fmt,
  future::Future,
};
pub use stream::*;

pub const DEFAULT_MAX_ISLAND_PROPS_BYTES: usize = 1024 * 1024;
pub const FALLBACK: &str = "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrError {
  Deferred(String),
  Timeout(String),
  Codec(String),
}
impl fmt::Display for SsrError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Deferred(m) => write!(f, "deferred: {m}"),
      Self::Timeout(m) => write!(f, "timeout: {m}"),
      Self::Codec(m) => write!(f, "codec: {m}"),
    }
  }
}
impl std::error::Error for SsrError {}
macro_rules! impl_from { ($($t:ty => $to:ty: |$v:ident| $e:expr);* $(;)?) => {$(impl From<$t> for $to { fn from($v: $t) -> Self { $e } })*}; }
impl_from!(
    String => SsrError: |m| SsrError::Deferred(m);
    &str => SsrError: |m| SsrError::Deferred(m.to_owned());
    postcard::Error => SsrError: |e| SsrError::Codec(e.to_string());
    &'static str => Html: |s| Html::Text(Cow::Borrowed(s));
    String => Html: |s| Html::Text(Cow::Owned(s));
    Cow<'static, str> => Html: |s| Html::Text(s);
    Option<Html> => Html: |o| o.unwrap_or(Html::Empty);
);
impl<T: Into<Html>> From<Vec<T>> for Html {
  fn from(v: Vec<T>) -> Self {
    fragment(v)
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientDirective {
  Load,
  Idle,
  Visible,
  Media(Cow<'static, str>),
  Only(Option<Cow<'static, str>>),
}
impl ClientDirective {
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

type Attrs = Vec<(&'static str, Cow<'static, str>)>;
pub enum Html {
  Element(&'static str, Attrs, Vec<Html>),
  Text(Cow<'static, str>),
  Raw(Cow<'static, str>),
  Fragment(Vec<Html>),
  Head(Vec<Html>),
  Suspense(Box<Html>, Option<Box<Html>>, BoxFuture<'static, Result<Html, SsrError>>),
  Island(Cow<'static, str>, Vec<u8>, Option<ClientDirective>, Box<Html>),
  Empty,
}
pub fn h(tag: &'static str) -> Html {
  Html::Element(tag, Vec::new(), Vec::new())
}
pub fn raw(s: impl Into<Cow<'static, str>>) -> Html {
  Html::Raw(s.into())
}
pub fn style(css: impl Into<Cow<'static, str>>) -> Html {
  h("style").child(Html::Raw(escape_style(&css.into()).into_owned().into()))
}
pub fn fragment(items: impl IntoIterator<Item = impl Into<Html>>) -> Html {
  Html::Fragment(items.into_iter().map(Into::into).collect())
}
pub fn suspense(fb: impl Into<Html>, c: impl Future<Output = Html> + Send + 'static) -> Html {
  try_suspense(fb, async move { Ok::<Html, SsrError>(c.await) })
}
pub fn try_suspense<E: Into<SsrError>>(fb: impl Into<Html>, c: impl Future<Output = Result<Html, E>> + Send + 'static) -> Html {
  try_suspense_with_fallback(fb, None, c)
}
pub fn try_suspense_with_fallback<E: Into<SsrError>>(loading: impl Into<Html>, error_fallback: Option<Html>, c: impl Future<Output = Result<Html, E>> + Send + 'static) -> Html {
  Html::Suspense(Box::new(loading.into()), error_fallback.map(Box::new), Box::pin(async move { c.await.map_err(Into::into) }))
}
pub fn document(lang: &'static str, head: Html, body: Html) -> Html {
  fragment([raw("<!doctype html>"), h("html").attr("lang", lang).child(head).child(body)])
}
impl Html {
  pub fn attr(mut self, k: &'static str, v: impl Into<Cow<'static, str>>) -> Self {
    if let Html::Element(_, ref mut a, _) = self {
      a.push((k, v.into()));
    }
    self
  }
  pub fn child(self, c: impl Into<Html>) -> Self {
    self.children([c])
  }
  pub fn children(mut self, items: impl IntoIterator<Item = impl Into<Html>>) -> Self {
    if let Html::Element(_, _, c) | Html::Fragment(c) = &mut self {
      c.extend(items.into_iter().map(Into::into));
    }
    self
  }
  pub fn text(self, s: impl Into<Cow<'static, str>>) -> Self {
    self.child(Html::Text(s.into()))
  }
}

pub(crate) type HeadKey = (bool, String);
type HeadIdx = HashMap<HeadKey, usize>;
pub(crate) fn head_key(node: &Html) -> Option<HeadKey> {
  let Html::Element(tag, attrs, _) = node else {
    return None;
  };
  let a = |t| attrs.iter().find_map(|(k, v)| k.eq_ignore_ascii_case(t).then_some(v.as_ref()));
  Some(match tag.to_ascii_lowercase().as_str() {
    "title" => (false, "t".into()),
    "meta" if a("charset").is_some() => (false, "mc".into()),
    "meta" => a("name").map(|n| (false, format!("mn:{}", n.to_ascii_lowercase()))).or_else(|| a("property").map(|p| (false, format!("mp:{}", p.to_ascii_lowercase()))))?,
    "link" => match a("rel")?.to_ascii_lowercase().as_str() {
      "canonical" => (false, "lc".into()),
      "stylesheet" => (true, format!("s:{}", a("href")?)),
      "modulepreload" => (true, format!("m:{}", a("href")?)),
      "preload" => {
        let t = a("as").map_or_else(|| "0".into(), |v| format!("1{}", v.to_ascii_lowercase()));
        (true, format!("p:{t}\0{}", a("href")?))
      }
      _ => return None,
    },
    _ => return None,
  })
}
fn dedupe_push<T>(out: &mut Vec<T>, idx: &mut HeadIdx, k: Option<HeadKey>, x: T) {
  let Some(k) = k else { return out.push(x) };
  if let Some(&i) = idx.get(&k) {
    if !k.0 {
      out[i] = x;
    }
  } else {
    idx.insert(k, out.len());
    out.push(x);
  }
}
#[derive(Default)]
pub(crate) struct HeadCollector(pub(crate) Vec<Html>, pub(crate) HeadIdx);
impl HeadCollector {
  pub(crate) fn extend(&mut self, items: impl IntoIterator<Item = Html>) {
    for n in items {
      match n {
        Html::Empty => {}
        Html::Fragment(v) | Html::Head(v) => self.extend(v),
        o => dedupe_push(&mut self.0, &mut self.1, head_key(&o), o),
      }
    }
  }
  pub(crate) fn filter_emit_once(self, em: &mut HashSet<HeadKey>) -> Vec<Html> {
    let keep = |n: &Html| head_key(n).is_none_or(|k| !k.0 || em.insert(k));
    self.0.into_iter().filter(keep).collect()
  }
}
pub fn dedupe_head_elements(items: impl IntoIterator<Item = HeadElement>) -> Vec<HeadElement> {
  let (mut out, mut idx) = (Vec::new(), HeadIdx::new());
  for el in items {
    dedupe_push(&mut out, &mut idx, head_key(&el.clone().into_html()), el);
  }
  out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageInfo {
  pub path: String,
  pub title: String,
  #[serde(skip)]
  pub response: ResponseMeta,
}
impl PageInfo {
  pub fn new(p: impl Into<String>, t: impl Into<String>) -> Self {
    Self { path: p.into(), title: t.into(), response: ResponseMeta::new() }
  }
  pub fn with_response_meta(mut self, response: ResponseMeta) -> Self {
    self.response = response;
    self
  }
}
pub trait AsyncRenderHeadHook: Send + Sync {
  fn render_head_async<'a>(&'a self, info: &'a PageInfo) -> BoxFuture<'a, Vec<Html>>;
}
struct FnAsync<F>(F);
impl<F: Fn(&PageInfo) -> Fut + Send + Sync, Fut: Future<Output = Vec<Html>> + Send + 'static> AsyncRenderHeadHook for FnAsync<F> {
  fn render_head_async<'a>(&'a self, info: &'a PageInfo) -> BoxFuture<'a, Vec<Html>> {
    Box::pin((self.0)(info))
  }
}
type SyncHook = Box<dyn Fn(&PageInfo) -> Vec<Html> + Send + Sync>;
enum HeadHook {
  Sync(SyncHook),
  Async(Box<dyn AsyncRenderHeadHook>),
}
#[derive(Default)]
pub struct RenderHead(Vec<HeadHook>);
impl RenderHead {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn register_fn(&mut self, f: impl Fn(&PageInfo) -> Vec<Html> + Send + Sync + 'static) -> &mut Self {
    self.0.push(HeadHook::Sync(Box::new(f)));
    self
  }
  pub fn register_async(&mut self, h: impl AsyncRenderHeadHook + 'static) -> &mut Self {
    self.0.push(HeadHook::Async(Box::new(h)));
    self
  }
  pub fn register_async_fn<Fut: Future<Output = Vec<Html>> + Send + 'static>(&mut self, f: impl Fn(&PageInfo) -> Fut + Send + Sync + 'static) -> &mut Self {
    self.register_async(FnAsync(f))
  }
  fn wrap(lang: &'static str, info: &PageInfo, extra: Vec<Html>, body: Html) -> Html {
    let mut c = HeadCollector::default();
    c.extend([h("meta").attr("charset", "utf-8"), h("meta").attr("name", "viewport").attr("content", "width=device-width, initial-scale=1"), h("title").text(info.title.clone())]);
    c.extend(extra);
    document(lang, h("head").children(c.0), body)
  }
  pub fn collect(&self, info: &PageInfo) -> Vec<Html> {
    let mut c = HeadCollector::default();
    for e in &self.0 {
      if let HeadHook::Sync(f) = e {
        c.extend(f(info));
      }
    }
    c.0
  }
  pub async fn collect_async_with_options(&self, info: &PageInfo, opts: &RenderOptions) -> Result<Vec<Html>, SsrError> {
    let mut futs = Vec::new();
    for (i, e) in self.0.iter().enumerate() {
      if let HeadHook::Async(h) = e {
        futs.push(stream::await_head_hook(h.render_head_async(info), opts, i));
      }
    }
    if futs.is_empty() {
      return Ok(self.collect(info));
    }
    let mut resolved = futures_util::future::join_all(futs).await.into_iter();
    let mut c = HeadCollector::default();
    for e in &self.0 {
      match e {
        HeadHook::Sync(f) => c.extend(f(info)),
        HeadHook::Async(_) => match resolved.next() {
          Some(Ok(nodes)) => c.extend(nodes),
          Some(Err(e)) if opts.error_mode == ErrorMode::Strict => return Err(e),
          Some(Err(_)) | None => {}
        },
      }
    }
    Ok(c.0)
  }
  pub async fn collect_async(&self, info: &PageInfo) -> Vec<Html> {
    self.collect_async_with_options(info, &RenderOptions::default()).await.unwrap_or_default()
  }
  pub fn document(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
    Self::wrap(lang, info, self.collect(info), body)
  }
  pub async fn document_async_with_options(&self, lang: &'static str, info: &PageInfo, body: Html, opts: &RenderOptions) -> Result<Html, SsrError> {
    Ok(Self::wrap(lang, info, self.collect_async_with_options(info, opts).await?, body))
  }
  pub async fn document_async(&self, lang: &'static str, info: &PageInfo, body: Html) -> Html {
    Self::wrap(lang, info, self.collect_async(info).await, body)
  }
}

pub fn decode_postcard<T: DeserializeOwned>(b: &[u8], max: usize) -> Result<T, SsrError> {
  decode_postcard_with_limits(b, max, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| SsrError::Codec(e.to_string()))
}
pub fn encode_island_props<T: Serialize>(props: &T) -> Result<String, SsrError> {
  Ok(STANDARD.encode(encode_postcard(props)?))
}
pub fn decode_island_props<T: DeserializeOwned>(encoded: &str) -> Result<T, SsrError> {
  let raw = decode_base64(encoded, DEFAULT_MAX_ISLAND_PROPS_BYTES)?;
  decode_postcard(&raw, DEFAULT_MAX_ISLAND_PROPS_BYTES)
}
pub(crate) fn write_base64(b: &[u8], out: &mut String) {
  STANDARD.encode_string(b, out);
}
fn decode_base64(input: &str, max: usize) -> Result<Vec<u8>, SsrError> {
  let b = input.as_bytes();
  if b.len() > max.div_ceil(3).saturating_mul(4) || !b.len().is_multiple_of(4) {
    return Err(SsrError::Codec("invalid base64 length".into()));
  }
  let out = STANDARD.decode(b).map_err(|e| match e {
    DecodeError::InvalidPadding | DecodeError::InvalidByte(_, b'=') => SsrError::Codec("invalid base64 padding".into()),
    DecodeError::InvalidLength(_) => SsrError::Codec("invalid base64 length".into()),
    DecodeError::InvalidByte(_, _) | DecodeError::InvalidLastSymbol { .. } => SsrError::Codec("invalid base64".into()),
  })?;
  (out.len() <= max).then_some(out).ok_or_else(|| SsrError::Codec("base64 limit exceeded".into()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentRequest {
  pub slot_id: u64,
  pub plugin: String,
  pub fragment: String,
  pub path: String,
  pub props: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeadElement {
  Meta { name: String, content: String },
  Link { rel: String, href: String },
  Style(String),
}
impl HeadElement {
  pub fn into_html(self) -> Html {
    match self {
      Self::Meta { name, content } => h("meta").attr("name", name).attr("content", content),
      Self::Link { rel, href } => h("link").attr("rel", rel).attr("href", sanitize_url_attr(&href).into_owned()),
      Self::Style(css) => style(css),
    }
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FragmentBody {
  Text(String),
  Markup(String),
  Error(String),
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentResponse {
  pub slot_id: u64,
  pub head: Vec<HeadElement>,
  pub body: FragmentBody,
}
impl FragmentResponse {
  pub fn into_html(self) -> Result<Html, SsrError> {
    let body = match self.body {
      FragmentBody::Text(s) => Html::Text(s.into()),
      FragmentBody::Markup(m) => raw(sanitize_html_fragment(&m)),
      FragmentBody::Error(m) => return Err(SsrError::Deferred(m)),
    };
    Ok(if self.head.is_empty() {
      body
    } else {
      let hd = self.head.into_iter().map(HeadElement::into_html).collect();
      fragment([Html::Head(hd), body])
    })
  }
}
