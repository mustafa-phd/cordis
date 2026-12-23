//! Escaped-by-default streaming server-side HTML renderer for Cordis.

mod escape;

#[cfg(not(target_arch = "wasm32"))]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::{DecodeError, Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use cordis_core::lock::lock;
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits, encode_postcard};
use cordis_package_wasm::wire::services::http::is_valid_http_token;
pub use cordis_package_wasm::wire::services::ssr::{FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode};
pub use escape::*;
use futures_util::{
  FutureExt,
  future::BoxFuture,
  stream::{FuturesUnordered, Stream, StreamExt, iter, unfold},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
  borrow::Cow,
  collections::{BTreeSet, HashMap, HashSet, VecDeque},
  fmt::{self, Write as _},
  future::Future,
  pin::Pin,
  sync::{Arc, Mutex},
  time::Duration,
};

pub const DEFAULT_MAX_ISLAND_PROPS_BYTES: usize = 1024 * 1024;
pub const MAX_HEAD_COLLECT_DEPTH: usize = 64;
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

type Attrs = Vec<(Cow<'static, str>, Cow<'static, str>)>;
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
  pub fn attr(mut self, k: impl Into<Cow<'static, str>>, v: impl Into<Cow<'static, str>>) -> Self {
    if let Html::Element(_, ref mut a, _) = self {
      a.push((k.into(), v.into()));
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

type HeadKey = (bool, String);
type HeadIdx = HashMap<HeadKey, usize>;
fn link_head_key(rel: &str, href: Option<&str>, as_attr: Option<&str>) -> Option<HeadKey> {
  if rel.eq_ignore_ascii_case("canonical") {
    Some((false, "lc".into()))
  } else if rel.eq_ignore_ascii_case("stylesheet") {
    Some((true, format!("s:{}", href?)))
  } else if rel.eq_ignore_ascii_case("modulepreload") {
    Some((true, format!("m:{}", href?)))
  } else if rel.eq_ignore_ascii_case("preload") {
    let t = as_attr.map_or_else(|| "0".into(), |v| format!("1{}", v.to_ascii_lowercase()));
    Some((true, format!("p:{t}\0{}", href?)))
  } else {
    None
  }
}
fn head_key(node: &Html) -> Option<HeadKey> {
  let Html::Element(tag, attrs, _) = node else {
    return None;
  };
  let a = |t| attrs.iter().find_map(|(k, v)| k.eq_ignore_ascii_case(t).then_some(v.as_ref()));
  if tag.eq_ignore_ascii_case("title") {
    Some((false, "t".into()))
  } else if tag.eq_ignore_ascii_case("meta") {
    if a("charset").is_some() {
      Some((false, "mc".into()))
    } else {
      a("name").map(|n| (false, format!("mn:{}", n.to_ascii_lowercase()))).or_else(|| a("property").map(|p| (false, format!("mp:{}", p.to_ascii_lowercase()))))
    }
  } else if tag.eq_ignore_ascii_case("link") {
    link_head_key(a("rel")?, a("href"), a("as"))
  } else {
    None
  }
}
fn head_element_key(el: &HeadElement) -> Option<HeadKey> {
  match el {
    HeadElement::Meta { name, .. } => Some((false, format!("mn:{}", name.to_ascii_lowercase()))),
    HeadElement::Link { rel, href } => {
      if rel.eq_ignore_ascii_case("canonical") {
        Some((false, "lc".into()))
      } else if rel.eq_ignore_ascii_case("stylesheet") || rel.eq_ignore_ascii_case("modulepreload") || rel.eq_ignore_ascii_case("preload") {
        let clean = sanitize_url_attr(href);
        link_head_key(rel, Some(clean.as_ref()), None)
      } else {
        None
      }
    }
    HeadElement::Style(_) => None,
  }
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
fn drop_nested(v: Vec<Html>) {
  let mut stack = v;
  while let Some(node) = stack.pop() {
    match node {
      Html::Fragment(children) | Html::Head(children) | Html::Element(_, _, children) => stack.extend(children),
      Html::Island(_, _, _, child) => stack.push(*child),
      Html::Suspense(fb, err_fb, _) => {
        stack.push(*fb);
        if let Some(efb) = err_fb {
          stack.push(*efb);
        }
      }
      Html::Text(_) | Html::Raw(_) | Html::Empty => {}
    }
  }
}
#[derive(Default)]
struct HeadCollector(Vec<Html>, HeadIdx);
impl HeadCollector {
  fn extend(&mut self, items: impl IntoIterator<Item = Html>) {
    let mut stack = Vec::new();
    for root in items {
      match root {
        Html::Empty => {}
        Html::Fragment(v) | Html::Head(v) => {
          stack.extend(v.into_iter().rev().map(|n| (1usize, n)));
          while let Some((depth, n)) = stack.pop() {
            match n {
              Html::Empty => {}
              Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => {
                stack.extend(v.into_iter().rev().map(|c| (depth + 1, c)));
              }
              Html::Fragment(v) | Html::Head(v) => drop_nested(v),
              o => dedupe_push(&mut self.0, &mut self.1, head_key(&o), o),
            }
          }
        }
        o => dedupe_push(&mut self.0, &mut self.1, head_key(&o), o),
      }
    }
  }
  fn filter_emit_once(mut self, em: &mut HashSet<HeadKey>) -> Vec<Html> {
    let mut drop_idx: Option<Vec<bool>> = None;
    for (k, i) in self.1 {
      if k.0 && !em.insert(k) {
        drop_idx.get_or_insert_with(|| vec![false; self.0.len()])[i] = true;
      }
    }
    if let Some(drop_idx) = drop_idx {
      let mut i = 0;
      self.0.retain(|_| {
        let keep = !drop_idx[i];
        i += 1;
        keep
      });
    }
    self.0
  }
}
pub fn dedupe_head_elements(items: impl IntoIterator<Item = HeadElement>) -> Vec<HeadElement> {
  let (mut out, mut idx) = (Vec::new(), HeadIdx::new());
  for el in items {
    dedupe_push(&mut out, &mut idx, head_element_key(&el), el);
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
        futs.push(await_timeout(async move { Ok(h.render_head_async(info).await) }, opts.boundary_timeout, opts.render_timeout, "head hook", i as u64));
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

pub trait IntoHtml {
  type Output;
  fn into_html(self) -> Self::Output;
}

impl IntoHtml for HeadElement {
  type Output = Html;
  fn into_html(self) -> Html {
    match self {
      Self::Meta { name, content } => h("meta").attr("name", name).attr("content", content),
      Self::Link { rel, href } => h("link").attr("rel", rel).attr("href", sanitize_url_attr(&href).into_owned()),
      Self::Style(css) => style(css),
    }
  }
}

fn html_node_to_html(node: HtmlNode) -> Html {
  match node {
    HtmlNode::Text(s) => Html::Text(s.into()),
    HtmlNode::Element { tag, attrs, children } => {
      let Some(canonical_tag) = allowlisted_fragment_tag(&tag) else {
        return Html::Empty;
      };
      let mut clean_attrs = Vec::with_capacity(attrs.len());
      for (k, v) in attrs {
        if valid_name(&k) && (is_allowed_fragment_attr(&k) || has_ascii_prefix(&k, b"aria-") || has_ascii_prefix(&k, b"data-")) {
          let name = if k.bytes().any(|b| b.is_ascii_uppercase()) { k.to_ascii_lowercase() } else { k };
          clean_attrs.push((Cow::Owned(name), Cow::Owned(v)));
        }
      }
      let clean_children = if is_void_tag(canonical_tag) { Vec::new() } else { children.into_iter().map(html_node_to_html).collect() };
      Html::Element(canonical_tag, clean_attrs, clean_children)
    }
  }
}

impl IntoHtml for HtmlNode {
  type Output = Html;
  fn into_html(self) -> Html {
    html_node_to_html(self)
  }
}

impl IntoHtml for FragmentResponse {
  type Output = Result<Html, SsrError>;
  fn into_html(self) -> Result<Html, SsrError> {
    let body = match self.body {
      FragmentBody::Text(s) => Html::Text(s.into()),
      FragmentBody::Nodes(nodes) => fragment(nodes.into_iter().map(IntoHtml::into_html)),
      FragmentBody::Error(m) => return Err(SsrError::Deferred(m)),
    };
    Ok(if self.head.is_empty() {
      body
    } else {
      let hd = self.head.into_iter().map(IntoHtml::into_html).collect();
      fragment([Html::Head(hd), body])
    })
  }
}

pub fn render_head_elements(elements: &[HeadElement]) -> String {
  render_sync_buffered(fragment(elements.iter().cloned().map(HeadElement::into_html)))
}

pub const DEFAULT_BOUNDARY_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_RENDER_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSING_TAIL: &str = "</body></html>";
const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=(function(){var hk;function k(e){var n=e.tagName;if(n==='TITLE')return 't';if(n==='META'){if(e.hasAttribute('charset'))return 'mc';var a=e.getAttribute('name');if(a!==null)return 'mn:'+a.toLowerCase();a=e.getAttribute('property');if(a!==null)return 'mp:'+a.toLowerCase();}if(n==='LINK'){var r=(e.getAttribute('rel')||'').toLowerCase();if(r==='canonical')return 'lc';var u=e.getAttribute('href');if(u!==null){if(r==='stylesheet')return 'e:s:'+u;if(r==='modulepreload')return 'e:m:'+u;if(r==='preload'){var t=e.getAttribute('as');return 'e:p:'+(t===null?'0':'1'+t.toLowerCase())+'\\x00'+u;}}}return '';}function mh(h){if(!document.head)return;if(!hk){hk=Object.create(null);for(var c=document.head.firstElementChild;c;c=c.nextElementSibling){var y=k(c);if(y)hk[y]=c;}}while(h.content.firstChild){var n=h.content.firstChild;if(n.nodeType===1){var y=k(n);if(y){if(y.slice(0,2)==='e:'&&hk[y]){n.remove();continue;}var ex=hk[y];if(ex&&ex.parentNode){ex.replaceWith(n);hk[y]=n;continue;}hk[y]=n;}}document.head.appendChild(n);}h.remove();}return function(i){var h=document.getElementById('cordis-head-'+i);if(h)mh(h);var t=document.getElementById('cordis-c-'+i),s=document.getElementById('cordis-s-'+i);if(t&&s){var end='/cordis-s-'+i,a=document.activeElement,f=false,n=s.nextSibling;while(n){if(n.nodeType===8&&n.nodeValue===end){n.remove();break;}if(a&&(n===a||(n.contains&&n.contains(a))))f=true;var nx=n.nextSibling;n.remove();n=nx;}var al=!!t.content.querySelector('[role=\"alert\"]'),e=null,fb=false;if(f){e=t.content.querySelector('a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])');if(!e){e=t.content.firstElementChild;fb=true;}}s.replaceWith(t.content);t.remove();if(e){if(fb)e.setAttribute('tabindex','-1');if(e.focus)e.focus({preventScroll:true});}if(!al&&document.body){var lr=document.getElementById('cordis-live');if(!lr){lr=document.createElement('div');lr.id='cordis-live';lr.setAttribute('role','status');lr.setAttribute('aria-live','polite');lr.setAttribute('aria-atomic','true');lr.style.cssText='position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap';document.body.appendChild(lr);}lr.textContent='';setTimeout(function(){lr.textContent='Content updated';},0);}}if(document.currentScript)document.currentScript.remove();};})();if(document.currentScript)document.currentScript.remove();";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorMode {
  #[default]
  Fallback,
  Strict,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StreamingMode {
  #[default]
  OutOfOrder,
  InOrder,
}
pub type ErrorFallback = Arc<dyn Fn(&SsrError) -> String + Send + Sync>;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ResponseMetaState {
  status: Option<u16>,
  headers: Vec<(bool, String, String)>,
  sealed: bool,
}

#[derive(Clone, Default)]
pub struct ResponseMeta(Arc<Mutex<ResponseMetaState>>);

impl fmt::Debug for ResponseMeta {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let g = lock(&self.0);
    f.debug_struct("ResponseMeta").field("status", &g.status).field("headers", &g.headers.len()).field("sealed", &g.sealed).finish()
  }
}

impl PartialEq for ResponseMeta {
  fn eq(&self, other: &Self) -> bool {
    if Arc::ptr_eq(&self.0, &other.0) {
      return true;
    }
    let a = lock(&self.0).clone();
    a == *lock(&other.0)
  }
}
impl Eq for ResponseMeta {}

fn is_valid_header_value(value: &str) -> bool {
  value.bytes().all(|b| !b.is_ascii_control())
}

impl ResponseMeta {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn set_status(&self, status: u16) -> bool {
    if !(100..=599).contains(&status) {
      return false;
    }
    let mut g = lock(&self.0);
    if g.sealed {
      return false;
    }
    g.status = Some(status);
    true
  }
  fn push_header(&self, name: String, value: String, replace: bool) -> bool {
    if !is_valid_http_token(&name) || !is_valid_header_value(&value) {
      return false;
    }
    let mut g = lock(&self.0);
    if g.sealed {
      return false;
    }
    if replace {
      g.headers.retain(|(_, k, _)| !k.eq_ignore_ascii_case(&name));
    }
    g.headers.push((replace, name, value));
    true
  }
  pub fn insert_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), true)
  }
  pub fn append_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), false)
  }
  pub fn redirect(&self, status: u16, location: impl Into<String>) -> bool {
    let location = location.into();
    if !(300..=399).contains(&status) || !is_valid_header_value(&location) {
      return false;
    }
    let mut g = lock(&self.0);
    if g.sealed {
      return false;
    }
    g.status = Some(status);
    g.headers.retain(|(_, k, _)| !k.eq_ignore_ascii_case("location"));
    g.headers.push((true, "location".into(), location));
    true
  }
  pub fn seal(&self) {
    lock(&self.0).sealed = true;
  }
  pub fn is_sealed(&self) -> bool {
    lock(&self.0).sealed
  }
  pub fn status(&self) -> Option<u16> {
    lock(&self.0).status
  }
  pub fn headers(&self) -> Vec<(String, String)> {
    lock(&self.0).headers.iter().map(|(_, k, v)| (k.clone(), v.clone())).collect()
  }
  pub fn apply_headers(&self, mut set: impl FnMut(&str, &str), mut append: impl FnMut(&str, &str)) {
    let ops = lock(&self.0).headers.clone();
    for (replace, k, v) in ops {
      if replace { set(&k, &v) } else { append(&k, &v) }
    }
  }
}

/// Controls how [`RenderOptions::for_request`] populates per-request CSP nonces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NoncePolicy {
  /// Generate a fresh 128-bit cryptographic nonce on every [`RenderOptions::for_request`] call.
  #[default]
  PerRequest,
  /// Do not generate a nonce automatically in [`RenderOptions::for_request`].
  Disabled,
}

/// Generates a fresh 128-bit cryptographic CSP nonce encoded as URL-safe base64 without padding.
#[cfg(not(target_arch = "wasm32"))]
pub fn generate_csp_nonce() -> String {
  let mut bytes = [0u8; 16];
  getrandom::fill(&mut bytes).expect("OS CSPRNG failed");
  URL_SAFE_NO_PAD.encode(bytes)
}

#[derive(Clone)]
pub struct RenderOptions {
  pub nonce: Option<String>,
  pub nonce_policy: NoncePolicy,
  pub error_mode: ErrorMode,
  pub streaming_mode: StreamingMode,
  pub boundary_timeout: Option<Duration>,
  pub render_timeout: Option<Duration>,
  pub error_fallback: Option<ErrorFallback>,
  pub response: ResponseMeta,
}
impl fmt::Debug for RenderOptions {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("RenderOptions")
      .field("nonce", &self.nonce)
      .field("nonce_policy", &self.nonce_policy)
      .field("error_mode", &self.error_mode)
      .field("streaming_mode", &self.streaming_mode)
      .field("boundary_timeout", &self.boundary_timeout)
      .field("render_timeout", &self.render_timeout)
      .field("error_fallback", &self.error_fallback.as_ref().map(|_| "<fn>"))
      .field("response", &self.response)
      .finish()
  }
}
impl Default for RenderOptions {
  fn default() -> Self {
    Self {
      nonce: None,
      nonce_policy: NoncePolicy::PerRequest,
      error_mode: ErrorMode::Fallback,
      streaming_mode: StreamingMode::OutOfOrder,
      boundary_timeout: Some(DEFAULT_BOUNDARY_TIMEOUT),
      render_timeout: Some(DEFAULT_RENDER_TIMEOUT),
      error_fallback: None,
      response: ResponseMeta::new(),
    }
  }
}
impl RenderOptions {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_nonce(mut self, n: impl Into<String>) -> Self {
    self.nonce = Some(n.into());
    self
  }
  pub fn with_nonce_policy(mut self, policy: NoncePolicy) -> Self {
    self.nonce_policy = policy;
    self
  }
  pub fn with_error_mode(mut self, m: ErrorMode) -> Self {
    self.error_mode = m;
    self
  }
  pub fn with_error_fallback(mut self, f: impl Fn(&SsrError) -> String + Send + Sync + 'static) -> Self {
    self.error_fallback = Some(Arc::new(f));
    self
  }
  pub fn with_response_meta(mut self, response: ResponseMeta) -> Self {
    self.response = response;
    self
  }
  pub fn for_request(&self) -> Self {
    let mut copy = self.clone();
    copy.response = ResponseMeta::new();
    match self.nonce_policy {
      NoncePolicy::PerRequest => {
        #[cfg(not(target_arch = "wasm32"))]
        {
          copy.nonce = Some(generate_csp_nonce());
        }
        #[cfg(target_arch = "wasm32")]
        {
          copy.nonce = None;
        }
      }
      NoncePolicy::Disabled => {
        copy.nonce = None;
      }
    }
    copy
  }
}

fn fallback_html(fb: Option<&ErrorFallback>, err: &SsrError) -> Cow<'static, str> {
  fb.map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(err)))
}

#[cfg(not(target_arch = "wasm32"))]
type Deadline = Option<tokio::time::Instant>;
#[cfg(target_arch = "wasm32")]
type Deadline = ();
type To = (Option<Duration>, Deadline);
type SuspFut = BoxFuture<'static, Result<Html, SsrError>>;
type PendItem = (u64, Option<Html>, SuspFut);
type Pend = (Vec<PendItem>, u64);
type InFlight = FuturesUnordered<BoxFuture<'static, (u64, Result<Html, SsrError>)>>;
type HeadSpan = (usize, usize);
#[derive(Default)]
struct HeadState {
  hoisted: HeadCollector,
  span: Option<HeadSpan>,
  emitted: HashMap<HeadKey, HeadSpan>,
  pending_ops: Vec<(Option<HeadSpan>, Vec<Seg>)>,
}

async fn await_timeout<T, F: Future<Output = Result<T, SsrError>>>(fut: F, boundary: Option<Duration>, rem: Option<Duration>, label: &str, id: u64) -> Result<T, SsrError> {
  #[cfg(not(target_arch = "wasm32"))]
  if tokio::runtime::Handle::try_current().is_ok()
    && let Some(dur) = boundary.into_iter().chain(rem).min()
  {
    let err = || SsrError::Timeout(format!("{label} {id} timeout ({}ms)", dur.as_millis()));
    if dur.is_zero() && rem == Some(Duration::ZERO) {
      return Err(err());
    }
    return tokio::time::timeout(dur, fut).await.unwrap_or_else(|_| Err(err()));
  }
  #[cfg(target_arch = "wasm32")]
  let _ = (boundary, rem, label, id);
  fut.await
}

fn remaining(to: To) -> Option<Duration> {
  #[cfg(not(target_arch = "wasm32"))]
  {
    to.1.map(|t| t.saturating_duration_since(tokio::time::Instant::now()))
  }
  #[cfg(target_arch = "wasm32")]
  {
    let _ = to;
    None
  }
}

fn write_attr(o: &mut String, name: &str, val: &str) {
  o.extend([" ", name, "=\""]);
  write_escaped_attr(val, o);
  o.push('"');
}

pub fn write_island_open_with_encoded_props(n: &str, p: &str, d: Option<&ClientDirective>, o: &mut String) {
  o.push_str("<cordis-island");
  write_attr(o, "data-cordis-island", n);
  if let Some(d) = d {
    write_attr(o, "data-cordis-client", d.as_str());
    match d {
      ClientDirective::Media(q) => write_attr(o, "data-cordis-media", q),
      ClientDirective::Only(Some(h)) => write_attr(o, "data-cordis-only", h),
      _ => {}
    }
  }
  write_attr(o, "data-cordis-props", p);
  o.push('>');
}

enum Frame {
  Node(Html),
  Close(&'static str),
  EndSlot(u64),
}
enum Seg {
  Html(String),
  Head(Vec<Html>),
  HeadTag(&'static str, Vec<Html>),
  Slot(u64),
}
struct SyncSuspend {
  err_fb: Option<Html>,
  content: SuspFut,
  head_ctx: Option<(String, Vec<Frame>)>,
}
enum Mode<'a> {
  Ooo(Option<&'a mut Pend>),
  Sync(&'a mut Option<SyncSuspend>),
  InOrder(&'a mut Vec<Seg>, &'a mut Pend),
}
enum WalkOutcome {
  Sync(String),
  Async(Box<InOrderState>),
}
enum DrainStop {
  Done,
  Blocked,
  StrictErr(u64, SsrError),
}
fn initial_capacity(html: &Html) -> usize {
  match html {
    Html::Empty => 0,
    Html::Text(s) | Html::Raw(s) => s.len(),
    Html::Fragment(v) if matches!(v.first(), Some(Html::Raw(r)) if r.len() >= 15 && r.as_bytes()[..15].eq_ignore_ascii_case(b"<!doctype html>")) => 4096,
    Html::Element(tag, _, _) if tag.eq_ignore_ascii_case("html") => 4096,
    _ => 0,
  }
}
fn push_seg(segs: &mut Vec<Seg>, out: &mut String, seg: Seg) {
  if !out.is_empty() {
    segs.push(Seg::Html(std::mem::take(out)));
  }
  segs.push(seg);
}
fn prepend(q: &mut VecDeque<Seg>, segs: Vec<Seg>) {
  for seg in segs.into_iter().rev() {
    q.push_front(seg);
  }
}
fn push_rev(st: &mut Vec<Frame>, v: Vec<Html>) {
  st.extend(v.into_iter().rev().map(Frame::Node));
}
fn walk_v(v: Vec<Html>, o: &mut String, h: Option<&mut HeadState>, t: Option<&mut TemplateScanState>, p: Option<&mut Pend>) {
  let mut st = Vec::with_capacity(v.len());
  push_rev(&mut st, v);
  walk(&mut st, o, h, t, Mode::Ooo(p));
}
fn walk(st: &mut Vec<Frame>, out: &mut String, mut head: Option<&mut HeadState>, mut tmpl: Option<&mut TemplateScanState>, mut mode: Mode<'_>) {
  while let Some(f) = st.pop() {
    match f {
      Frame::Close(t) => {
        if let Some(state) = tmpl.as_deref_mut()
          && !state.on_element_close(t)
        {
          out.extend(["&lt;/", t, ">"]);
          continue;
        }
        out.extend(["</", t, ">"]);
      }
      Frame::EndSlot(id) => {
        let _ = write!(out, "<!--/cordis-s-{id}-->");
      }
      Frame::Node(Html::Empty) => {}
      Frame::Node(Html::Text(t)) => write_escaped_text(&t, out),
      Frame::Node(Html::Raw(r)) => {
        if let Some(state) = tmpl.as_deref_mut() {
          write_escaped_template_with_state(&r, out, state);
        } else {
          out.push_str(&r);
        }
      }
      Frame::Node(Html::Fragment(v)) => push_rev(st, v),
      Frame::Node(Html::Head(v)) => match &mut mode {
        Mode::InOrder(segs, _) => push_seg(segs, out, Seg::Head(v)),
        Mode::Ooo(_) | Mode::Sync(_) => {
          if let Some(hs) = head.as_deref_mut() {
            hs.hoisted.extend(v);
          } else {
            let mut hc = HeadCollector::default();
            hc.extend(v);
            push_rev(st, hc.0);
          }
        }
      },
      Frame::Node(Html::Element(tag, _, ch)) if !valid_name(tag) => push_rev(st, ch),
      Frame::Node(Html::Element(tag, attrs, ch)) => {
        out.push('<');
        out.push_str(tag);
        for (n, v) in &attrs {
          if valid_name(n) && !is_event_handler_attr(n) && !is_srcdoc_attr(n) {
            write_attr(out, n, &clean_attr(n, v));
          }
        }
        out.push('>');
        if !is_void_tag(tag) {
          if tag.eq_ignore_ascii_case("head") && tmpl.is_none() {
            match &mut mode {
              Mode::InOrder(segs, _) => push_seg(segs, out, Seg::HeadTag(tag, ch)),
              Mode::Ooo(pend) => {
                if let Some(hs) = head.as_deref_mut() {
                  if hs.span.is_none() {
                    let mut local = std::mem::take(&mut hs.hoisted);
                    local.extend(ch);
                    let mut keys = vec![None; local.0.len()];
                    for (k, i) in local.1 {
                      keys[i] = Some(k);
                    }
                    let head_start = out.len();
                    let mut sub_st = Vec::with_capacity(4);
                    for (child, key) in local.0.into_iter().zip(keys) {
                      let item_start = out.len();
                      sub_st.push(Frame::Node(child));
                      walk(&mut sub_st, out, None, None, Mode::Ooo(pend.as_deref_mut()));
                      if let Some(k) = key {
                        hs.emitted.insert(k, (item_start, out.len()));
                      }
                    }
                    hs.span = Some((head_start, out.len()));
                  } else {
                    hs.hoisted.extend(ch);
                  }
                  out.extend(["</", tag, ">"]);
                } else {
                  st.push(Frame::Close(tag));
                  push_rev(st, ch);
                }
              }
              Mode::Sync(suspended) => {
                if let Some(hs) = head.as_deref_mut() {
                  if hs.span.is_none() {
                    let mut local = std::mem::take(&mut hs.hoisted);
                    local.extend(ch);
                    let mut keys = vec![None; local.0.len()];
                    for (k, i) in local.1 {
                      keys[i] = Some(k);
                    }
                    let head_start = out.len();
                    let mut iter = local.0.into_iter().zip(keys);
                    let mut sub_st = Vec::with_capacity(4);
                    let mut hit_suspense = false;
                    while let Some((child, key)) = iter.next() {
                      let item_start = out.len();
                      sub_st.push(Frame::Node(child));
                      walk(&mut sub_st, out, None, None, Mode::Sync(suspended));
                      if let Some(susp) = suspended.as_mut() {
                        let partial = out.split_off(item_start);
                        hs.span = Some((head_start, item_start));
                        out.extend(["</", tag, ">"]);
                        hs.hoisted.extend(iter.map(|(n, _)| n));
                        susp.head_ctx = Some((partial, sub_st));
                        hit_suspense = true;
                        break;
                      }
                      if let Some(k) = key {
                        hs.emitted.insert(k, (item_start, out.len()));
                      }
                    }
                    if hit_suspense {
                      break;
                    }
                    hs.span = Some((head_start, out.len()));
                  } else {
                    hs.hoisted.extend(ch);
                  }
                  out.extend(["</", tag, ">"]);
                } else {
                  st.push(Frame::Close(tag));
                  push_rev(st, ch);
                }
              }
            }
          } else {
            if let Some(state) = tmpl.as_deref_mut() {
              state.on_element_open(tag, &attrs);
            }
            st.push(Frame::Close(tag));
            push_rev(st, ch);
          }
        }
      }
      Frame::Node(Html::Island(name, props, dir, ch)) => {
        let mut b64 = String::new();
        STANDARD.encode_string(&props, &mut b64);
        write_island_open_with_encoded_props(&name, &b64, dir.as_ref(), out);
        st.extend([Frame::Close("cordis-island"), Frame::Node(*ch)]);
      }
      Frame::Node(Html::Suspense(fb, err_fb, content)) => match &mut mode {
        Mode::InOrder(segs, (v, nid)) => {
          let id = *nid;
          *nid += 1;
          v.push((id, err_fb.map(|b| *b), content));
          push_seg(segs, out, Seg::Slot(id));
        }
        Mode::Sync(suspended) => {
          **suspended = Some(SyncSuspend { err_fb: err_fb.map(|b| *b), content, head_ctx: None });
          break;
        }
        Mode::Ooo(pend) => {
          if let Some((v, nid)) = pend.as_deref_mut() {
            let id = *nid;
            *nid += 1;
            let _ = write!(out, "<template id=\"cordis-s-{id}\" data-cordis-s=\"{id}\"></template>");
            v.push((id, err_fb.map(|b| *b), content));
            st.push(Frame::EndSlot(id));
          }
          st.push(Frame::Node(*fb));
        }
      },
    }
  }
}
fn patch_head(mut html: String, span: Option<HeadSpan>, mut replacements: Vec<(usize, usize, String)>, mut appends: String, extra_cap: usize) -> String {
  if replacements.is_empty() && appends.is_empty() {
    if extra_cap > 0 {
      html.reserve(extra_cap);
    }
    return html;
  }
  if let Some((head_start, head_end)) = span {
    if replacements.is_empty() {
      html.reserve(appends.len() + extra_cap);
      html.insert_str(head_end, &appends);
      return html;
    }
    replacements.sort_unstable_by_key(|r| r.0);
    let mut new_head = String::with_capacity((head_end - head_start) + appends.len());
    let mut cursor = head_start;
    for (s, e, rep) in replacements {
      new_head.push_str(&html[cursor..s]);
      new_head.push_str(&rep);
      cursor = e;
    }
    new_head.push_str(&html[cursor..head_end]);
    new_head.push_str(&appends);
    let grow = new_head.len().saturating_sub(head_end - head_start);
    if grow + extra_cap > 0 {
      html.reserve(grow + extra_cap);
    }
    html.replace_range(head_start..head_end, &new_head);
    return html;
  }
  if html.is_empty() {
    if extra_cap > 0 {
      appends.reserve(extra_cap);
    }
    return appends;
  }
  let pos = find_raw_tag_close(&html, "head").map_or(0, |(p, _)| p);
  if pos == html.len() {
    html.reserve(appends.len() + extra_cap);
    html.push_str(&appends);
    return html;
  }
  if pos == 0 {
    appends.reserve(html.len() + extra_cap);
    appends.push_str(&html);
    return appends;
  }
  html.reserve(appends.len() + extra_cap);
  html.insert_str(pos, &appends);
  html
}
fn render_hoisted_ooo(hs: &mut HeadState, mut pend: Option<&mut Pend>) -> (Vec<(usize, usize, String)>, String) {
  let nodes = std::mem::take(&mut hs.hoisted).0;
  if nodes.is_empty() {
    return (Vec::new(), String::new());
  }
  let (mut replacements, mut appends) = (Vec::new(), String::new());
  for node in nodes {
    match head_key(&node) {
      Some(k) if k.0 => {
        if let std::collections::hash_map::Entry::Vacant(e) = hs.emitted.entry(k) {
          e.insert((0, 0));
          walk_v(vec![node], &mut appends, None, None, pend.as_deref_mut());
        }
      }
      Some(k) => {
        if let Some(&(s, e)) = hs.emitted.get(&k) {
          let mut buf = String::new();
          walk_v(vec![node], &mut buf, None, None, pend.as_deref_mut());
          replacements.push((s, e, buf));
        } else {
          walk_v(vec![node], &mut appends, None, None, pend.as_deref_mut());
        }
      }
      None => walk_v(vec![node], &mut appends, None, None, pend.as_deref_mut()),
    }
  }
  (replacements, appends)
}
fn render_sync_buffered(html: Html) -> String {
  let (mut out, mut hs) = (String::with_capacity(initial_capacity(&html)), HeadState::default());
  walk_v(vec![html], &mut out, Some(&mut hs), None, None);
  let (replacements, appends) = render_hoisted_ooo(&mut hs, None);
  patch_head(out, hs.span, replacements, appends, 0)
}
fn write_template(id_attr: impl fmt::Display, nodes: Vec<Html>, head: Option<&mut HeadState>, out: &mut String, p: Option<&mut Pend>) {
  let _ = write!(out, "<template {id_attr}>");
  let mut state = TemplateScanState::default();
  walk_v(nodes, out, head, Some(&mut state), p);
  state.close_unclosed_templates(out);
  out.push_str("</template>");
}
fn write_slot(id: u64, body: Html, open: &str, em: &mut HashSet<HeadKey>, out: &mut String, mut p: Option<&mut Pend>) {
  let mut hs = HeadState::default();
  write_template(format_args!("id=\"cordis-c-{id}\" data-cordis-c=\"{id}\""), vec![body], Some(&mut hs), out, p.as_deref_mut());
  let nodes = hs.hoisted.filter_emit_once(em);
  if !nodes.is_empty() {
    write_template(format_args!("id=\"cordis-head-{id}\""), nodes, None, out, p);
  }
  let _ = write!(out, "{open}$cordisRC({id})</script>");
}
fn spawn_all(ps: Vec<PendItem>, mut act: Option<&mut BTreeSet<u64>>, err_fbs: &mut HashMap<u64, Html>, inf: &mut InFlight, to: To) {
  for (id, err_fb, content) in ps {
    if let Some(a) = act.as_deref_mut() {
      a.insert(id);
    }
    if let Some(efb) = err_fb {
      err_fbs.insert(id, efb);
    }
    inf.push(async move { (id, await_timeout(content, to.0, remaining(to), "boundary", id).await) }.boxed());
  }
}
fn make_to(opts: &RenderOptions) -> To {
  #[cfg(not(target_arch = "wasm32"))]
  {
    if tokio::runtime::Handle::try_current().is_err() {
      return (None, None);
    }
    let dl = opts.render_timeout.map(|d| tokio::time::Instant::now() + d);
    (opts.boundary_timeout, dl)
  }
  #[cfg(target_arch = "wasm32")]
  {
    (opts.boundary_timeout, ())
  }
}

fn out_of_order_stream(html: Html, opts: RenderOptions) -> HtmlStream {
  let (mut shell, mut hs, mut pend) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), 0u64));
  walk_v(vec![html], &mut shell, Some(&mut hs), None, Some(&mut pend));
  let (replacements, appends) = render_hoisted_ooo(&mut hs, Some(&mut pend));
  let (pending, nid) = pend;
  if pending.is_empty() {
    let init = patch_head(shell, hs.span, replacements, appends, 0);
    return Box::pin(iter((!init.is_empty()).then_some(Ok(init))));
  }
  let em: HashSet<HeadKey> = hs.emitted.into_keys().filter(|k| k.0).collect();
  let open = opts.nonce.as_deref().map_or_else(|| "<script>".into(), |n| format!("<script nonce=\"{}\">", escape_attr(n)));
  let tail = shell.ends_with(CLOSING_TAIL).then(|| shell.split_off(shell.len() - CLOSING_TAIL.len()));
  let mut init = patch_head(shell, hs.span, replacements, appends, open.len() + SWAP_RUNTIME_BODY.len() + "</script>".len());
  let _ = write!(init, "{open}{SWAP_RUNTIME_BODY}</script>");
  let (to, mode, fb) = (make_to(&opts), opts.error_mode, opts.error_fallback);
  let (mut act, mut err_fbs, mut inf) = (BTreeSet::new(), HashMap::new(), InFlight::new());
  spawn_all(pending, Some(&mut act), &mut err_fbs, &mut inf, to);
  let i = (!init.is_empty()).then_some(init);
  let st = (i, None::<SsrError>, tail, open, nid, act, em, inf, err_fbs);
  Box::pin(unfold(st, move |mut s| {
    let fb = fb.clone();
    async move {
      if let Some(r) = s.0.take().map(Ok).or_else(|| s.1.take().map(Err)) {
        return Some((r, s));
      }
      let Some((id, res)) = s.7.next().await else {
        return s.2.take().map(|t| (Ok(t), s));
      };
      let slot_fb = s.8.remove(&id);
      let node = match res {
        Err(e) if mode == ErrorMode::Strict => {
          s.7 = InFlight::new();
          s.8.clear();
          let mut c = String::new();
          for rid in std::mem::take(&mut s.5) {
            write_slot(rid, raw(FALLBACK), &s.3, &mut s.6, &mut c, None);
          }
          c.push_str(s.2.take().as_deref().unwrap_or(""));
          s.1 = Some(e);
          return Some((Ok(c), s));
        }
        r => {
          s.5.remove(&id);
          r.unwrap_or_else(|e| slot_fb.unwrap_or_else(|| raw(fallback_html(fb.as_ref(), &e))))
        }
      };
      let (mut chunk, mut pend) = (String::new(), (Vec::new(), s.4));
      write_slot(id, node, &s.3, &mut s.6, &mut chunk, Some(&mut pend));
      s.4 = pend.1;
      spawn_all(pend.0, Some(&mut s.5), &mut s.8, &mut s.7, to);
      if s.7.is_empty() {
        chunk.push_str(s.2.take().as_deref().unwrap_or(""));
      }
      Some((Ok(chunk), s))
    }
  }))
}
fn build_suspense_segs(prefix: String, slot_id: u64, mut st: Vec<Frame>, pend: &mut Pend) -> Vec<Seg> {
  let mut segs = Vec::new();
  if !prefix.is_empty() {
    segs.push(Seg::Html(prefix));
  }
  segs.push(Seg::Slot(slot_id));
  let mut tail_out = String::new();
  walk(&mut st, &mut tail_out, None, None, Mode::InOrder(&mut segs, pend));
  if !tail_out.is_empty() {
    segs.push(Seg::Html(tail_out));
  }
  segs
}
fn walk_or_in_order(html: Html, to: To) -> WalkOutcome {
  let (mut out, mut hs, mut st, mut suspended) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), vec![Frame::Node(html)], None);
  walk(&mut st, &mut out, Some(&mut hs), None, Mode::Sync(&mut suspended));
  if let Some(susp) = suspended {
    let mut state = InOrderState::default();
    let mut pend: Pend = (vec![(0, susp.err_fb, susp.content)], 1);
    let mut segs = Vec::new();
    if !out.is_empty() {
      segs.push(Seg::Html(out));
    }
    if let Some((partial, sub_st)) = susp.head_ctx {
      hs.pending_ops.push((None, build_suspense_segs(partial, 0, sub_st, &mut pend)));
    } else {
      segs.push(Seg::Slot(0));
    }
    let mut tail_out = String::new();
    walk(&mut st, &mut tail_out, None, None, Mode::InOrder(&mut segs, &mut pend));
    if !tail_out.is_empty() {
      segs.push(Seg::Html(tail_out));
    }
    state.nid = pend.1;
    spawn_all(pend.0, None, &mut state.err_fbs, &mut state.inf, to);
    state.q = VecDeque::from(segs);
    state.hs = hs;
    return WalkOutcome::Async(Box::new(state));
  }
  if hs.hoisted.0.is_empty() {
    return WalkOutcome::Sync(out);
  }
  let (mut replacements, mut appends) = (Vec::new(), String::new());
  let mut iter = std::mem::take(&mut hs.hoisted).0.into_iter();
  while let Some(node) = iter.next() {
    let key = head_key(&node);
    if key.as_ref().is_some_and(|k| k.0 && hs.emitted.contains_key(k)) {
      continue;
    }
    let target = key.as_ref().and_then(|k| (!k.0).then(|| hs.emitted.get(k).copied()).flatten());
    let mut sub_st = vec![Frame::Node(node)];
    let mut buf = String::new();
    walk(&mut sub_st, &mut buf, None, None, Mode::Sync(&mut suspended));
    if let Some(susp) = suspended {
      for (s, e, rep) in replacements {
        hs.pending_ops.push((Some((s, e)), vec![Seg::Html(rep)]));
      }
      if !appends.is_empty() {
        hs.pending_ops.push((None, vec![Seg::Html(appends)]));
      }
      let mut pend: Pend = (vec![(0, susp.err_fb, susp.content)], 1);
      hs.pending_ops.push((target, build_suspense_segs(buf, 0, sub_st, &mut pend)));
      hs.hoisted.extend(iter);
      let mut state = InOrderState::default();
      if !out.is_empty() {
        state.q.push_back(Seg::Html(out));
      }
      state.nid = pend.1;
      spawn_all(pend.0, None, &mut state.err_fbs, &mut state.inf, to);
      state.hs = hs;
      return WalkOutcome::Async(Box::new(state));
    }
    if let Some((s, e)) = target {
      replacements.push((s, e, buf));
    } else {
      appends.push_str(&buf);
    }
  }
  WalkOutcome::Sync(patch_head(out, hs.span, replacements, appends, 0))
}
#[derive(Default)]
struct InOrderState {
  q: VecDeque<Seg>,
  out: String,
  hs: HeadState,
  flushed: bool,
  nid: u64,
  inf: InFlight,
  ready: HashMap<u64, Result<Vec<Seg>, SsrError>>,
  err_fbs: HashMap<u64, Html>,
}
impl InOrderState {
  fn walk(&mut self, html: Html, to: To) -> Vec<Seg> {
    let (mut st, mut out, mut segs, mut pend) = (vec![Frame::Node(html)], String::new(), Vec::new(), (Vec::new(), self.nid));
    walk(&mut st, &mut out, None, None, Mode::InOrder(&mut segs, &mut pend));
    if !out.is_empty() {
      segs.push(Seg::Html(out));
    }
    self.nid = pend.1;
    spawn_all(pend.0, None, &mut self.err_fbs, &mut self.inf, to);
    segs
  }
  fn expand_head_tag(&mut self, q: &mut VecDeque<Seg>, tag: &'static str, ch: Vec<Html>, to: To) {
    let mut segs = self.walk(Html::Fragment(ch), to);
    segs.push(Seg::Html(format!("</{tag}>")));
    prepend(q, segs);
  }
  fn push_fallback(err_fbs: &mut HashMap<u64, Html>, id: u64, err: &SsrError, out: &mut String, fb: Option<&ErrorFallback>) {
    if let Some(node) = err_fbs.remove(&id) {
      walk_v(vec![node], out, None, None, None);
    } else {
      out.push_str(&fallback_html(fb, err));
    }
  }
  fn drain_queue(&mut self, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool, to: To, mode: ErrorMode, fb: Option<&ErrorFallback>) -> DrainStop {
    while let Some(seg) = q.pop_front() {
      match seg {
        Seg::Html(h) => {
          if out.is_empty() {
            *out = h;
          } else {
            out.push_str(&h);
          }
        }
        Seg::Head(v) if hoist_head => {
          if !self.flushed {
            self.hs.hoisted.extend(v);
          }
        }
        Seg::Head(v) => {
          let mut hc = HeadCollector::default();
          hc.extend(v);
          let segs = self.walk(Html::Fragment(hc.0), to);
          prepend(q, segs);
        }
        Seg::HeadTag(tag, ch) if hoist_head && !self.flushed => {
          self.hs.hoisted.extend(ch);
          self.hs.span.get_or_insert((out.len(), out.len()));
          out.extend(["</", tag, ">"]);
        }
        Seg::HeadTag(tag, ch) => self.expand_head_tag(q, tag, ch, to),
        Seg::Slot(id) => match self.ready.remove(&id) {
          Some(Err(e)) if mode == ErrorMode::Strict => return DrainStop::StrictErr(id, e),
          Some(Err(e)) => Self::push_fallback(&mut self.err_fbs, id, &e, out, fb),
          Some(Ok(segs)) => {
            self.err_fbs.remove(&id);
            prepend(q, segs);
          }
          None => {
            q.push_front(Seg::Slot(id));
            return DrainStop::Blocked;
          }
        },
      }
    }
    DrainStop::Done
  }
  async fn poll_next(&mut self, to: To) -> bool {
    let Some((id, res)) = self.inf.next().await else {
      return false;
    };
    let entry = res.map(|node| self.walk(node, to));
    self.ready.insert(id, entry);
    true
  }
  async fn drain_segs(&mut self, segs: Vec<Seg>, out: &mut String, to: To, mode: ErrorMode, fb: Option<&ErrorFallback>) -> Result<(), SsrError> {
    let mut hq = VecDeque::from(segs);
    loop {
      match self.drain_queue(&mut hq, out, false, to, mode, fb) {
        DrainStop::Done => return Ok(()),
        DrainStop::StrictErr(_, e) => return Err(e),
        DrainStop::Blocked if !self.poll_next(to).await => return Ok(()),
        DrainStop::Blocked => {}
      }
    }
  }
  async fn flush_head(&mut self, to: To, mode: ErrorMode, fb: Option<&ErrorFallback>) -> Result<Option<String>, SsrError> {
    let pending_ops = std::mem::take(&mut self.hs.pending_ops);
    let nodes = std::mem::take(&mut self.hs.hoisted).0;
    let span = self.hs.span.take();
    let emitted = std::mem::take(&mut self.hs.emitted);
    let (mut replacements, mut appends) = (Vec::new(), String::new());
    for (target, segs) in pending_ops {
      if let Some((s, e)) = target {
        let mut buf = String::new();
        self.drain_segs(segs, &mut buf, to, mode, fb).await?;
        replacements.push((s, e, buf));
      } else {
        self.drain_segs(segs, &mut appends, to, mode, fb).await?;
      }
    }
    for node in nodes {
      let key = head_key(&node);
      if key.as_ref().is_some_and(|k| k.0 && emitted.contains_key(k)) {
        continue;
      }
      let target = key.as_ref().and_then(|k| (!k.0).then(|| emitted.get(k).copied()).flatten());
      let segs = self.walk(node, to);
      if let Some((s, e)) = target {
        let mut buf = String::new();
        self.drain_segs(segs, &mut buf, to, mode, fb).await?;
        replacements.push((s, e, buf));
      } else {
        self.drain_segs(segs, &mut appends, to, mode, fb).await?;
      }
    }
    Ok((!self.out.is_empty() || !replacements.is_empty() || !appends.is_empty()).then(|| patch_head(std::mem::take(&mut self.out), span, replacements, appends, 0)))
  }
  async fn render_buffered(mut self, to: To, mode: ErrorMode, fb: Option<&ErrorFallback>) -> Result<String, SsrError> {
    loop {
      let (mut q, mut out) = (std::mem::take(&mut self.q), std::mem::take(&mut self.out));
      let stop = self.drain_queue(&mut q, &mut out, true, to, mode, fb);
      (self.q, self.out) = (q, out);
      match stop {
        DrainStop::Done => return Ok(self.flush_head(to, mode, fb).await?.unwrap_or_default()),
        DrainStop::StrictErr(_, e) => return Err(e),
        DrainStop::Blocked if !self.poll_next(to).await => return Ok(self.flush_head(to, mode, fb).await?.unwrap_or_default()),
        DrainStop::Blocked => {}
      }
    }
  }
}
fn finish_flush(res: Result<Option<String>, SsrError>, s: InOrderState) -> Option<(Result<String, SsrError>, InOrderState)> {
  match res {
    Ok(Some(b)) => Some((Ok(b), s)),
    Ok(None) => None,
    Err(e) => Some((Err(e), InOrderState::default())),
  }
}
fn in_order_stream(html: Html, opts: RenderOptions) -> HtmlStream {
  let (to, mode, fb) = (make_to(&opts), opts.error_mode, opts.error_fallback);
  let st = match walk_or_in_order(html, to) {
    WalkOutcome::Sync(out) => return Box::pin(iter((!out.is_empty()).then_some(Ok(out)))),
    WalkOutcome::Async(st) => *st,
  };
  Box::pin(unfold(st, move |mut s| {
    let fb = fb.clone();
    async move {
      loop {
        let (mut q, mut out) = (std::mem::take(&mut s.q), std::mem::take(&mut s.out));
        let stop = s.drain_queue(&mut q, &mut out, true, to, mode, fb.as_ref());
        (s.q, s.out) = (q, out);
        if !matches!(stop, DrainStop::Done) {
          match s.flush_head(to, mode, fb.as_ref()).await {
            Ok(Some(b)) => {
              s.flushed = true;
              if let DrainStop::StrictErr(id, e) = stop {
                s.ready.insert(id, Err(e));
                s.q.push_front(Seg::Slot(id));
              }
              return Some((Ok(b), s));
            }
            Ok(None) => {}
            Err(he) => return Some((Err(he), InOrderState::default())),
          }
        }
        match stop {
          DrainStop::Done => return finish_flush(s.flush_head(to, mode, fb.as_ref()).await, s),
          DrainStop::StrictErr(_, e) => return Some((Err(e), InOrderState::default())),
          DrainStop::Blocked if !s.poll_next(to).await => return finish_flush(s.flush_head(to, mode, fb.as_ref()).await, s),
          DrainStop::Blocked => {}
        }
      }
    }
  }))
}

pub type HtmlStream = Pin<Box<dyn Stream<Item = Result<String, SsrError>> + Send>>;
pub type BoxByteStream<E = SsrError> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;
pub async fn render_to_string(html: Html) -> String {
  render_to_string_with_options(html, &RenderOptions::default()).await.expect("Fallback")
}
pub async fn render_to_string_with_options(html: Html, opts: &RenderOptions) -> Result<String, SsrError> {
  let to = make_to(opts);
  match walk_or_in_order(html, to) {
    WalkOutcome::Sync(out) => Ok(out),
    WalkOutcome::Async(state) => state.render_buffered(to, opts.error_mode, opts.error_fallback.as_ref()).await,
  }
}
pub fn render_stream(html: Html) -> HtmlStream {
  render_stream_with_options(html, RenderOptions::default())
}
pub fn render_stream_with_options(html: Html, opts: RenderOptions) -> HtmlStream {
  match opts.streaming_mode {
    StreamingMode::OutOfOrder => out_of_order_stream(html, opts),
    StreamingMode::InOrder => in_order_stream(html, opts),
  }
}
pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  let s = render_stream_with_options(html, options);
  Box::pin(s.map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
