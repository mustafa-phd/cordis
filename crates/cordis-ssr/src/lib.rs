//! Escaped-by-default streaming server-side HTML renderer for Cordis.

#[cfg(not(target_arch = "wasm32"))]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::{DecodeError, Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits, encode_postcard};
use cordis_package_wasm::wire::services::http::is_valid_http_token;
pub use cordis_package_wasm::wire::services::ssr::{FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode};
use futures_util::{
  FutureExt,
  future::BoxFuture,
  stream::{FuturesUnordered, Stream, StreamExt, iter, unfold},
};
use memchr::{memchr, memchr2, memchr3};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
  borrow::Cow,
  collections::{BTreeSet, HashMap, HashSet, VecDeque},
  fmt::{self, Write as _},
  future::Future,
  pin::Pin,
  sync::{Arc, Mutex, MutexGuard},
  time::Duration,
};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
  m.lock().unwrap_or_else(|e| e.into_inner())
}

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
const ISLAND_RUNTIME_BODY: &str = "if(!customElements.get('cordis-island'))customElements.define('cordis-island',class extends HTMLElement{connectedCallback(){if(this._h)return;this._x();var t=this,c=t.getAttribute('data-cordis-client')||'load';if(c==='idle'){if(window.requestIdleCallback){var i=requestIdleCallback(function(){t._y();});t._c=function(){cancelIdleCallback(i);};}else{var i=setTimeout(function(){t._y();},1);t._c=function(){clearTimeout(i);};}}else if(c==='visible'){if(window.IntersectionObserver){var o=new IntersectionObserver(function(es){for(var i=0;i<es.length;i++)if(es[i].isIntersecting){t._y();break;}});o.observe(t);t._c=function(){o.disconnect();};}else t._y();}else if(c==='media'){var q=t.getAttribute('data-cordis-media');if(q&&window.matchMedia){var m=matchMedia(q);if(m.matches)t._y();else{var f=function(e){if(e.matches)t._y();};m.addEventListener('change',f);t._c=function(){m.removeEventListener('change',f);};}}else t._y();}else t._y();}disconnectedCallback(){this._x();}_x(){if(this._c){this._c();this._c=null;}}_y(){if(this._h)return;this._h=1;this._x();var n=this.getAttribute('data-cordis-island'),r=window.$cordisIslands,fn=n&&r&&Object.prototype.hasOwnProperty.call(r,n)&&r[n];if(typeof fn==='function'){var p=this.getAttribute('data-cordis-props'),b;if(p){var s=atob(p);b=new Uint8Array(s.length);for(var i=0;i<s.length;i++)b[i]=s.charCodeAt(i);}else b=new Uint8Array(0);fn(this,b,{client:this.getAttribute('data-cordis-client'),media:this.getAttribute('data-cordis-media'),only:this.getAttribute('data-cordis-only')});}}});document.currentScript&&document.currentScript.remove();";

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
    let ops = {
      let g = lock(&self.0);
      if g.headers.is_empty() {
        return;
      }
      g.headers.clone()
    };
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
  Sync(String, bool),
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
fn walk_v(v: Vec<Html>, o: &mut String, h: Option<&mut HeadState>, t: Option<&mut TemplateScanState>, p: Option<&mut Pend>, has_island: &mut bool) {
  let mut st = Vec::with_capacity(v.len());
  push_rev(&mut st, v);
  walk(&mut st, o, h, t, Mode::Ooo(p), has_island);
}
fn walk(st: &mut Vec<Frame>, out: &mut String, mut head: Option<&mut HeadState>, mut tmpl: Option<&mut TemplateScanState>, mut mode: Mode<'_>, has_island: &mut bool) {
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
            if let Mode::InOrder(segs, _) = &mut mode {
              push_seg(segs, out, Seg::HeadTag(tag, ch));
            } else if let Some(hs) = head.as_deref_mut() {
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
                  match &mut mode {
                    Mode::Ooo(pend) => walk(&mut sub_st, out, None, None, Mode::Ooo(pend.as_deref_mut()), has_island),
                    Mode::Sync(suspended) => {
                      walk(&mut sub_st, out, None, None, Mode::Sync(suspended), has_island);
                      if let Some(susp) = suspended.as_mut() {
                        let partial = out.split_off(item_start);
                        hs.span = Some((head_start, item_start));
                        out.extend(["</", tag, ">"]);
                        hs.hoisted.extend(iter.map(|(n, _)| n));
                        susp.head_ctx = Some((partial, sub_st));
                        hit_suspense = true;
                        break;
                      }
                    }
                    Mode::InOrder(..) => unreachable!(),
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
        *has_island = true;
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
enum HoistTarget {
  Skip,
  Replace(HeadSpan),
  Append,
}
fn resolve_hoist_target(emitted: &mut HashMap<HeadKey, HeadSpan>, node: &Html) -> HoistTarget {
  match head_key(node) {
    Some(k) if k.0 => match emitted.entry(k) {
      std::collections::hash_map::Entry::Vacant(e) => {
        e.insert((0, 0));
        HoistTarget::Append
      }
      std::collections::hash_map::Entry::Occupied(_) => HoistTarget::Skip,
    },
    Some(k) => emitted.get(&k).copied().map_or(HoistTarget::Append, HoistTarget::Replace),
    None => HoistTarget::Append,
  }
}
fn script_open(nonce: Option<&str>) -> String {
  nonce.map_or_else(|| "<script>".into(), |n| format!("<script nonce=\"{}\">", escape_attr(n)))
}
fn append_island_runtime(html: &mut String, open: &str) {
  let has_tail = html.ends_with(CLOSING_TAIL);
  if has_tail {
    html.truncate(html.len() - CLOSING_TAIL.len());
  }
  let _ = write!(html, "{open}{ISLAND_RUNTIME_BODY}</script>");
  if has_tail {
    html.push_str(CLOSING_TAIL);
  }
}
fn render_hoisted_ooo(hs: &mut HeadState, mut pend: Option<&mut Pend>, has_island: &mut bool) -> (Vec<(usize, usize, String)>, String) {
  let nodes = std::mem::take(&mut hs.hoisted).0;
  if nodes.is_empty() {
    return (Vec::new(), String::new());
  }
  let (mut replacements, mut appends) = (Vec::new(), String::new());
  for node in nodes {
    match resolve_hoist_target(&mut hs.emitted, &node) {
      HoistTarget::Skip => {}
      HoistTarget::Replace((s, e)) => {
        let mut buf = String::new();
        walk_v(vec![node], &mut buf, None, None, pend.as_deref_mut(), has_island);
        replacements.push((s, e, buf));
      }
      HoistTarget::Append => walk_v(vec![node], &mut appends, None, None, pend.as_deref_mut(), has_island),
    }
  }
  (replacements, appends)
}
fn render_sync_buffered(html: Html) -> String {
  let (mut out, mut hs, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), false);
  walk_v(vec![html], &mut out, Some(&mut hs), None, None, &mut has_island);
  let (replacements, appends) = render_hoisted_ooo(&mut hs, None, &mut has_island);
  patch_head(out, hs.span, replacements, appends, 0)
}
fn write_template(id_attr: impl fmt::Display, nodes: Vec<Html>, head: Option<&mut HeadState>, out: &mut String, p: Option<&mut Pend>, has_island: &mut bool) {
  let _ = write!(out, "<template {id_attr}>");
  let mut state = TemplateScanState::default();
  walk_v(nodes, out, head, Some(&mut state), p, has_island);
  state.close_unclosed_templates(out);
  out.push_str("</template>");
}
fn write_slot(id: u64, body: Html, open: &str, em: &mut HashSet<HeadKey>, out: &mut String, mut p: Option<&mut Pend>, island_emitted: &mut bool) {
  let mut hs = HeadState::default();
  let mut has_island = false;
  write_template(format_args!("id=\"cordis-c-{id}\" data-cordis-c=\"{id}\""), vec![body], Some(&mut hs), out, p.as_deref_mut(), &mut has_island);
  let nodes = hs.hoisted.filter_emit_once(em);
  if !nodes.is_empty() {
    write_template(format_args!("id=\"cordis-head-{id}\""), nodes, None, out, p, &mut has_island);
  }
  if has_island && !*island_emitted {
    *island_emitted = true;
    let _ = write!(out, "{open}{ISLAND_RUNTIME_BODY}</script>");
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
  let (mut shell, mut hs, mut pend, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), 0u64), false);
  walk_v(vec![html], &mut shell, Some(&mut hs), None, Some(&mut pend), &mut has_island);
  let (replacements, appends) = render_hoisted_ooo(&mut hs, Some(&mut pend), &mut has_island);
  let (pending, nid) = pend;
  if pending.is_empty() {
    let mut init = patch_head(shell, hs.span, replacements, appends, 0);
    if has_island {
      let open = script_open(opts.nonce.as_deref());
      append_island_runtime(&mut init, &open);
    }
    return Box::pin(iter((!init.is_empty()).then_some(Ok(init))));
  }
  let em: HashSet<HeadKey> = hs.emitted.into_keys().filter(|k| k.0).collect();
  let open = script_open(opts.nonce.as_deref());
  let tail = shell.ends_with(CLOSING_TAIL).then(|| shell.split_off(shell.len() - CLOSING_TAIL.len()));
  let extra = open.len() + SWAP_RUNTIME_BODY.len() + "</script>".len() + if has_island { open.len() + ISLAND_RUNTIME_BODY.len() + "</script>".len() } else { 0 };
  let mut init = patch_head(shell, hs.span, replacements, appends, extra);
  let _ = write!(init, "{open}{SWAP_RUNTIME_BODY}</script>");
  if has_island {
    let _ = write!(init, "{open}{ISLAND_RUNTIME_BODY}</script>");
  }
  let (to, mode, fb) = (make_to(&opts), opts.error_mode, opts.error_fallback);
  let (mut act, mut err_fbs, mut inf) = (BTreeSet::new(), HashMap::new(), InFlight::new());
  spawn_all(pending, Some(&mut act), &mut err_fbs, &mut inf, to);
  let i = (!init.is_empty()).then_some(init);
  let st = (i, None::<SsrError>, tail, open, nid, act, em, inf, err_fbs, has_island);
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
            write_slot(rid, raw(FALLBACK), &s.3, &mut s.6, &mut c, None, &mut s.9);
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
      write_slot(id, node, &s.3, &mut s.6, &mut chunk, Some(&mut pend), &mut s.9);
      s.4 = pend.1;
      spawn_all(pend.0, Some(&mut s.5), &mut s.8, &mut s.7, to);
      if s.7.is_empty() {
        chunk.push_str(s.2.take().as_deref().unwrap_or(""));
      }
      Some((Ok(chunk), s))
    }
  }))
}
fn build_suspense_segs(prefix: String, slot_id: u64, mut st: Vec<Frame>, pend: &mut Pend, has_island: &mut bool) -> Vec<Seg> {
  let mut segs = Vec::new();
  if !prefix.is_empty() {
    segs.push(Seg::Html(prefix));
  }
  segs.push(Seg::Slot(slot_id));
  let mut tail_out = String::new();
  walk(&mut st, &mut tail_out, None, None, Mode::InOrder(&mut segs, pend), has_island);
  if !tail_out.is_empty() {
    segs.push(Seg::Html(tail_out));
  }
  segs
}
fn walk_or_in_order(html: Html, to: To, nonce: Option<String>) -> WalkOutcome {
  let (mut out, mut hs, mut st, mut suspended, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), vec![Frame::Node(html)], None, false);
  walk(&mut st, &mut out, Some(&mut hs), None, Mode::Sync(&mut suspended), &mut has_island);
  if let Some(susp) = suspended {
    let mut state = InOrderState { nonce, ..InOrderState::default() };
    let mut pend: Pend = (vec![(0, susp.err_fb, susp.content)], 1);
    let mut segs = Vec::new();
    if !out.is_empty() {
      segs.push(Seg::Html(out));
    }
    if let Some((partial, sub_st)) = susp.head_ctx {
      hs.pending_ops.push((None, build_suspense_segs(partial, 0, sub_st, &mut pend, &mut has_island)));
    } else {
      segs.push(Seg::Slot(0));
    }
    let mut tail_out = String::new();
    walk(&mut st, &mut tail_out, None, None, Mode::InOrder(&mut segs, &mut pend), &mut has_island);
    if !tail_out.is_empty() {
      segs.push(Seg::Html(tail_out));
    }
    state.nid = pend.1;
    state.has_island = has_island;
    spawn_all(pend.0, None, &mut state.err_fbs, &mut state.inf, to);
    state.q = VecDeque::from(segs);
    state.hs = hs;
    return WalkOutcome::Async(Box::new(state));
  }
  if hs.hoisted.0.is_empty() {
    return WalkOutcome::Sync(out, has_island);
  }
  let (mut replacements, mut appends) = (Vec::new(), String::new());
  let mut iter = std::mem::take(&mut hs.hoisted).0.into_iter();
  while let Some(node) = iter.next() {
    let target = match resolve_hoist_target(&mut hs.emitted, &node) {
      HoistTarget::Skip => continue,
      HoistTarget::Replace(span) => Some(span),
      HoistTarget::Append => None,
    };
    let mut sub_st = vec![Frame::Node(node)];
    let mut buf = String::new();
    walk(&mut sub_st, &mut buf, None, None, Mode::Sync(&mut suspended), &mut has_island);
    if let Some(susp) = suspended {
      for (s, e, rep) in replacements {
        hs.pending_ops.push((Some((s, e)), vec![Seg::Html(rep)]));
      }
      if !appends.is_empty() {
        hs.pending_ops.push((None, vec![Seg::Html(appends)]));
      }
      let mut pend: Pend = (vec![(0, susp.err_fb, susp.content)], 1);
      hs.pending_ops.push((target, build_suspense_segs(buf, 0, sub_st, &mut pend, &mut has_island)));
      hs.hoisted.extend(iter);
      let mut state = InOrderState { nonce, has_island, ..InOrderState::default() };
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
  WalkOutcome::Sync(patch_head(out, hs.span, replacements, appends, 0), has_island)
}
#[derive(Default)]
struct InOrderState {
  q: VecDeque<Seg>,
  out: String,
  hs: HeadState,
  flushed: bool,
  has_island: bool,
  island_emitted: bool,
  nonce: Option<String>,
  nid: u64,
  inf: InFlight,
  ready: HashMap<u64, Result<Vec<Seg>, SsrError>>,
  err_fbs: HashMap<u64, Html>,
}
impl InOrderState {
  fn walk(&mut self, html: Html, to: To) -> Vec<Seg> {
    let (mut st, mut out, mut segs, mut pend) = (vec![Frame::Node(html)], String::new(), Vec::new(), (Vec::new(), self.nid));
    walk(&mut st, &mut out, None, None, Mode::InOrder(&mut segs, &mut pend), &mut self.has_island);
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
  fn push_fallback(err_fbs: &mut HashMap<u64, Html>, id: u64, err: &SsrError, out: &mut String, fb: Option<&ErrorFallback>, has_island: &mut bool) {
    if let Some(node) = err_fbs.remove(&id) {
      walk_v(vec![node], out, None, None, None, has_island);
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
          Some(Err(e)) => Self::push_fallback(&mut self.err_fbs, id, &e, out, fb, &mut self.has_island),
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
    let mut emitted = std::mem::take(&mut self.hs.emitted);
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
      let target = match resolve_hoist_target(&mut emitted, &node) {
        HoistTarget::Skip => continue,
        HoistTarget::Replace(span) => Some(span),
        HoistTarget::Append => None,
      };
      let segs = self.walk(node, to);
      if let Some((s, e)) = target {
        let mut buf = String::new();
        self.drain_segs(segs, &mut buf, to, mode, fb).await?;
        replacements.push((s, e, buf));
      } else {
        self.drain_segs(segs, &mut appends, to, mode, fb).await?;
      }
    }
    let mut chunk = (!self.out.is_empty() || !replacements.is_empty() || !appends.is_empty()).then(|| patch_head(std::mem::take(&mut self.out), span, replacements, appends, 0));
    if let Some(ref mut html) = chunk
      && self.has_island
      && !self.island_emitted
    {
      self.island_emitted = true;
      let open = script_open(self.nonce.as_deref());
      append_island_runtime(html, &open);
    }
    Ok(chunk)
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
  let (to, mode, fb, nonce) = (make_to(&opts), opts.error_mode, opts.error_fallback, opts.nonce);
  let st = match walk_or_in_order(html, to, nonce.clone()) {
    WalkOutcome::Sync(mut out, has_island) => {
      if has_island {
        let open = script_open(nonce.as_deref());
        append_island_runtime(&mut out, &open);
      }
      return Box::pin(iter((!out.is_empty()).then_some(Ok(out))));
    }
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
  match walk_or_in_order(html, to, opts.nonce.clone()) {
    WalkOutcome::Sync(mut out, has_island) => {
      if has_island {
        let open = script_open(opts.nonce.as_deref());
        append_island_runtime(&mut out, &open);
      }
      Ok(out)
    }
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

fn lower_ascii<'a>(s: &str, buf: &'a mut [u8; 16]) -> Option<&'a [u8]> {
  let b = s.as_bytes();
  (b.len() <= 16).then(|| {
    for (dst, &c) in buf.iter_mut().zip(b) {
      *dst = c.to_ascii_lowercase();
    }
    &buf[..b.len()]
  })
}

macro_rules! is_ascii_lower {
  ($s:expr, $pat:pat) => {
    lower_ascii($s, &mut [0; 16]).is_some_and(|l| matches!(l, $pat))
  };
}

fn has_ascii_prefix(s: &str, prefix: &[u8]) -> bool {
  s.as_bytes().get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}
fn name_len(s: &str) -> usize {
  s.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')).count()
}
fn is_tag_boundary(s: &str, n: usize, allow_gt: bool) -> bool {
  s.as_bytes().get(n).is_none_or(|&c| c.is_ascii_whitespace() || c == b'/' || (allow_gt && c == b'>'))
}

fn raw_text_mode(tag: &str) -> Option<LexMode> {
  lower_ascii(tag, &mut [0; 16]).and_then(|low| match low {
    b"iframe" => Some(LexMode::RawText("iframe")),
    b"noembed" => Some(LexMode::RawText("noembed")),
    b"noframes" => Some(LexMode::RawText("noframes")),
    b"noscript" => Some(LexMode::Noscript),
    b"plaintext" => Some(LexMode::Plaintext),
    b"script" => Some(LexMode::Script(ScriptState::Data)),
    b"style" => Some(LexMode::RawText("style")),
    b"textarea" => Some(LexMode::RawText("textarea")),
    b"title" => Some(LexMode::RawText("title")),
    b"xmp" => Some(LexMode::RawText("xmp")),
    _ => None,
  })
}

fn allowlisted_fragment_tag(tag: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &[
    "a", "abbr", "address", "article", "aside", "b", "bdi", "bdo", "blockquote", "br", "caption", "cite", "code", "col", "colgroup", "data", "dd", "del", "details", "dfn", "div", "dl", "dt", "em",
    "figcaption", "figure", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "i", "img", "ins", "kbd", "li", "main", "mark", "nav", "ol", "p", "picture", "pre", "q", "rp",
    "rt", "ruby", "s", "samp", "search", "section", "small", "span", "strong", "sub", "summary", "sup", "table", "tbody", "td", "tfoot", "th", "thead", "time", "tr", "u", "ul", "var", "wbr",
  ];
  let mut buf = [0; 16];
  let low = lower_ascii(tag, &mut buf)?;
  let idx = ALLOWED.binary_search_by(|cand| cand.as_bytes().cmp(low)).ok()?;
  Some(ALLOWED[idx])
}

macro_rules! preds { ($($v:vis fn $f:ident($a:ident) = $e:expr;)*) => {$( $v fn $f($a: &str) -> bool { $e } )*}; }
preds!(
  fn is_allowed_fragment_attr(n) = is_ascii_lower!(n, b"alt" | b"class" | b"href" | b"id" | b"rel" | b"role" | b"src" | b"srcset" | b"target" | b"title");
  fn is_safe_url_scheme(s) = is_ascii_lower!(s, b"http" | b"https" | b"mailto" | b"tel");
  pub fn is_void_tag(t) = is_ascii_lower!(t, b"area" | b"base" | b"br" | b"col" | b"embed" | b"hr" | b"img" | b"input" | b"link" | b"meta" | b"source" | b"track" | b"wbr");
  pub fn is_url_attr(n) = is_ascii_lower!(n, b"src" | b"href" | b"cite" | b"data" | b"action" | b"poster" | b"formaction" | b"xlink:href");
  fn valid_name(n) = !n.is_empty() && name_len(n) == n.len();
  pub fn is_event_handler_attr(n) = n.len() > 2 && n.as_bytes()[..2].eq_ignore_ascii_case(b"on");
  pub fn is_srcdoc_attr(n) = n.eq_ignore_ascii_case("srcdoc");
  pub fn is_srcset_attr(n) = n.eq_ignore_ascii_case("srcset");
  fn is_font_breakout_attr(n) = is_ascii_lower!(n, b"color" | b"face" | b"size");
  fn is_annotation_xml_html_encoding(v) = v.eq_ignore_ascii_case("text/html") || v.eq_ignore_ascii_case("application/xhtml+xml");
);

fn is_foreign_breakout_tag_name(tag: &str) -> bool {
  const TAGS: &[&[u8]] = &[
    b"b", b"big", b"blockquote", b"body", b"br", b"center", b"code", b"dd", b"div", b"dl", b"dt", b"em", b"embed", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"head", b"hr", b"i", b"img", b"li",
    b"listing", b"menu", b"meta", b"nobr", b"ol", b"p", b"pre", b"ruby", b"s", b"small", b"span", b"strike", b"strong", b"sub", b"sup", b"table", b"tt", b"u", b"ul", b"var",
  ];
  lower_ascii(tag, &mut [0; 16]).is_some_and(|low| TAGS.binary_search(&low).is_ok())
}

type FindFn = fn(&str, usize) -> Option<usize>;
type EmitFn = fn(&str, usize, &mut String) -> usize;
fn write_rep(s: &str, mut p: usize, o: &mut String, find: FindFn, emit: EmitFn) {
  let mut last = 0;
  loop {
    o.push_str(&s[last..p]);
    last = p + emit(s, p, o);
    let Some(n) = find(s, last) else { break };
    p = n;
  }
  o.push_str(&s[last..]);
}
fn esc_byte(s: &str, p: usize, o: &mut String) -> usize {
  o.push_str(match s.as_bytes()[p] {
    b'&' => "&amp;",
    b'<' => "&lt;",
    b'>' => "&gt;",
    b'"' => "&quot;",
    _ => "&#39;",
  });
  1
}
fn find_attr_escape(s: &str, i: usize) -> Option<usize> {
  const LO: u64 = 0x0101_0101_0101_0101;
  const HI: u64 = 0x8080_8080_8080_8080;
  const AMP: u64 = LO * b'&' as u64;
  const LT: u64 = LO * b'<' as u64;
  const GT: u64 = LO * b'>' as u64;
  const QUOT: u64 = LO * b'"' as u64;
  const APOS: u64 = LO * b'\'' as u64;

  #[inline(always)]
  const fn has_zero(x: u64) -> u64 {
    x.wrapping_sub(LO) & !x & HI
  }

  let (chunks, tail) = s.as_bytes()[i..].as_chunks::<8>();
  let mut offset = 0;
  for chunk in chunks {
    let w = u64::from_le_bytes(*chunk);
    let m = has_zero(w ^ AMP) | has_zero(w ^ LT) | has_zero(w ^ GT) | has_zero(w ^ QUOT) | has_zero(w ^ APOS);
    if m != 0 {
      return Some(i + offset + (m.trailing_zeros() as usize >> 3));
    }
    offset += 8;
  }
  for (j, &b) in tail.iter().enumerate() {
    if matches!(b, b'&' | b'<' | b'>' | b'"' | b'\'') {
      return Some(i + offset + j);
    }
  }
  None
}

macro_rules! def_esc {
    ($($cow:ident, $write:ident, $find:expr, $emit:expr);* $(;)?) => {$(
        pub fn $write(s: &str, o: &mut String) { if let Some(f) = ($find)(s, 0) { write_rep(s, f, o, $find, $emit); } else { o.push_str(s); } }
        pub fn $cow(s: &str) -> Cow<'_, str> { ($find)(s, 0).map_or(Cow::Borrowed(s), |f| { let mut o = String::with_capacity(s.len() + 8); write_rep(s, f, &mut o, $find, $emit); Cow::Owned(o) }) }
    )*};
}
def_esc!(
    escape_text, write_escaped_text, |s: &str, i: usize| memchr3(b'&', b'<', b'>', &s.as_bytes()[i..]).map(|r| i + r), esc_byte;
    escape_attr, write_escaped_attr, find_attr_escape, esc_byte;
    escape_style, write_escaped_style, |s: &str, mut i: usize| { let b = s.as_bytes(); while let Some(r) = memchr(b'<', &b[i..]) { if b.get(i + r + 1) == Some(&b'/') { return Some(i + r); } i += r + 1; } None }, |_, _, o| { o.push_str("<\\/"); 2 };
    escape_script_json, write_escaped_script_json, |s: &str, i: usize| s[i..].find(['<', '>', '&', '\u{2028}', '\u{2029}']).map(|r| i + r), |s: &str, p: usize, o: &mut String| { let c = s[p..].chars().next().expect("valid"); o.push_str(match c { '<' => r"\u003c", '>' => r"\u003e", '&' => r"\u0026", '\u{2028}' => r"\u2028", _ => r"\u2029" }); c.len_utf8() };
);

fn hash_tag_ascii_lower(tag: &str) -> u64 {
  tag.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b.to_ascii_lowercase())).wrapping_mul(0x0100_0000_01b3))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Integration {
  None,
  Html,
  MathText,
}

const MAX_HTML_IN_FOREIGN: usize = 64;

#[derive(Clone, Copy)]
enum ScanScope {
  Template,
  Foreign { svg: bool, integration: Integration, tag_hash: u64, allow_cdata: bool },
  HtmlInForeign(u64),
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum LexMode {
  #[default]
  Data,
  RawText(&'static str),
  Noscript,
  Script(ScriptState),
  Plaintext,
  Comment,
  Cdata,
  BogusComment,
  FailClosed,
}

#[derive(Default)]
struct TemplateScanState {
  stack: Vec<ScanScope>,
  template_depth: usize,
  mode: LexMode,
}

impl TemplateScanState {
  fn in_foreign_for_start_tag(&self, tag: &str) -> bool {
    match self.stack.last() {
      Some(ScanScope::Foreign { integration: Integration::None, .. }) => true,
      Some(ScanScope::Foreign { integration: Integration::MathText, .. }) => tag.eq_ignore_ascii_case("mglyph") || tag.eq_ignore_ascii_case("malignmark"),
      _ => false,
    }
  }
  fn in_foreign_html_depth(&self) -> Option<usize> {
    let mut count = 0;
    for scope in self.stack.iter().rev() {
      match scope {
        ScanScope::HtmlInForeign(_) => count += 1,
        ScanScope::Foreign { .. } => return Some(count),
        ScanScope::Template => return None,
      }
    }
    None
  }
  fn pop_foreign_until_html_or_integration(&mut self) {
    while matches!(self.stack.last(), Some(ScanScope::Foreign { integration: Integration::None, .. })) {
      self.stack.pop();
    }
  }
  fn foreign_integration(svg: bool, tag: &str, html_encoding: bool) -> Integration {
    lower_ascii(tag, &mut [0; 16]).map_or(Integration::None, |low| match (svg, low) {
      (true, b"foreignobject" | b"desc" | b"title") => Integration::Html,
      (false, b"mi" | b"mo" | b"mn" | b"ms" | b"mtext") => Integration::MathText,
      (false, b"annotation-xml") if html_encoding => Integration::Html,
      _ => Integration::None,
    })
  }
  fn on_start_tag(&mut self, tag: &str, self_closing: bool, font_breakout: bool, html_encoding: bool, raw_text_self_contained: bool) -> bool {
    if self.in_foreign_for_start_tag(tag) {
      if is_foreign_breakout_tag_name(tag) || (tag.eq_ignore_ascii_case("font") && font_breakout) {
        self.pop_foreign_until_html_or_integration();
      } else {
        if !self_closing && let Some(&ScanScope::Foreign { svg, allow_cdata, .. }) = self.stack.last() {
          self.stack.push(ScanScope::Foreign { svg, integration: Self::foreign_integration(svg, tag, html_encoding), tag_hash: hash_tag_ascii_lower(tag), allow_cdata });
        }
        return false;
      }
    }
    if tag.eq_ignore_ascii_case("svg") || tag.eq_ignore_ascii_case("math") {
      if !self_closing {
        self.stack.push(ScanScope::Foreign { svg: tag.len() == 3, integration: Integration::None, tag_hash: hash_tag_ascii_lower(tag), allow_cdata: true });
      }
      return false;
    }
    if tag.eq_ignore_ascii_case("template") {
      self.stack.push(ScanScope::Template);
      self.template_depth += 1;
      return false;
    }
    if !raw_text_self_contained
      && !is_void_tag(tag)
      && let Some(depth) = self.in_foreign_html_depth()
    {
      if depth < MAX_HTML_IN_FOREIGN {
        self.stack.push(ScanScope::HtmlInForeign(hash_tag_ascii_lower(tag)));
      } else {
        self.mode = LexMode::FailClosed;
        return false;
      }
    }
    true
  }
  fn on_start_tag_raw(&mut self, tag: &str, attrs: &str, self_closing: bool) -> bool {
    let (mut font_breakout, mut html_encoding) = (false, false);
    if tag.eq_ignore_ascii_case("font") || tag.eq_ignore_ascii_case("annotation-xml") {
      let mut s = attrs;
      while let Some((name, val, rest)) = scan_html_attr(s) {
        s = rest;
        font_breakout |= is_font_breakout_attr(name);
        html_encoding |= name.eq_ignore_ascii_case("encoding") && val.is_some_and(is_annotation_xml_html_encoding);
      }
    }
    self.on_start_tag(tag, self_closing, font_breakout, html_encoding, raw_text_mode(tag).is_some())
  }
  fn on_element_open(&mut self, tag: &str, attrs: &[(Cow<'static, str>, Cow<'static, str>)]) {
    if self.mode != LexMode::Data {
      return;
    }
    let font_breakout = tag.eq_ignore_ascii_case("font") && attrs.iter().any(|(k, _)| is_font_breakout_attr(k));
    let html_encoding = tag.eq_ignore_ascii_case("annotation-xml") && attrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("encoding") && is_annotation_xml_html_encoding(v));
    let raw_mode = raw_text_mode(tag);
    if self.on_start_tag(tag, false, font_breakout, html_encoding, raw_mode.is_some())
      && let Some(mode) = raw_mode
    {
      self.mode = mode;
    }
  }
  fn can_close_template(&self) -> bool {
    self.template_depth > 0 && matches!(self.stack.last(), Some(ScanScope::Template))
  }
  fn on_template_close(&mut self) -> bool {
    let ok = self.can_close_template();
    if ok {
      self.stack.pop();
      self.template_depth -= 1;
    }
    ok
  }
  fn pop_foreign(&mut self, target: u64, end_exclusive: usize, unwound_html: bool) {
    let start = end_exclusive.saturating_sub(64);
    let mut hit_cap = !unwound_html && start > 0;
    for idx in (start..end_exclusive).rev() {
      match self.stack[idx] {
        ScanScope::Template | ScanScope::HtmlInForeign(_) => {
          hit_cap = false;
          break;
        }
        ScanScope::Foreign { tag_hash, .. } if tag_hash == target => {
          self.stack.truncate(idx);
          if unwound_html {
            for scope in self.stack.iter_mut().rev() {
              match scope {
                ScanScope::Foreign { allow_cdata, .. } if *allow_cdata => *allow_cdata = false,
                _ => break,
              }
            }
          }
          return;
        }
        ScanScope::Foreign { .. } => {}
      }
    }
    if hit_cap && matches!(self.stack.last(), Some(ScanScope::Foreign { integration, .. }) if *integration != Integration::None) {
      self.stack.pop();
    }
  }
  fn on_end_tag(&mut self, tag: &str) {
    match self.stack.last() {
      None | Some(ScanScope::Template) => {}
      Some(ScanScope::HtmlInForeign(_)) => {
        let target = hash_tag_ascii_lower(tag);
        for idx in (0..self.stack.len()).rev() {
          match self.stack[idx] {
            ScanScope::HtmlInForeign(h) if h == target => return self.stack.truncate(idx),
            ScanScope::HtmlInForeign(_) => {}
            ScanScope::Foreign { .. } => return self.pop_foreign(target, idx + 1, true),
            ScanScope::Template => break,
          }
        }
      }
      Some(ScanScope::Foreign { integration, .. }) => {
        if *integration == Integration::None && (tag.eq_ignore_ascii_case("br") || tag.eq_ignore_ascii_case("p")) {
          return self.pop_foreign_until_html_or_integration();
        }
        self.pop_foreign(hash_tag_ascii_lower(tag), self.stack.len(), false);
      }
    }
  }
  fn on_element_close(&mut self, tag: &str) -> bool {
    match self.mode {
      LexMode::Data => {
        if tag.eq_ignore_ascii_case("template") {
          self.on_template_close()
        } else {
          self.on_end_tag(tag);
          true
        }
      }
      LexMode::RawText(raw_tag) if tag.eq_ignore_ascii_case(raw_tag) => {
        self.mode = LexMode::Data;
        true
      }
      LexMode::Noscript if tag.eq_ignore_ascii_case("noscript") => {
        self.mode = LexMode::Data;
        true
      }
      LexMode::Script(ScriptState::Data | ScriptState::Escaped) if tag.eq_ignore_ascii_case("script") => {
        self.mode = LexMode::Data;
        true
      }
      LexMode::Script(ScriptState::DoubleEscaped) if tag.eq_ignore_ascii_case("script") => {
        self.mode = LexMode::Script(ScriptState::Escaped);
        true
      }
      _ => !tag.eq_ignore_ascii_case("template"),
    }
  }
  fn close_unclosed_templates(&self, out: &mut String) {
    (0..self.template_depth).for_each(|_| out.push_str("</template>"));
  }
}

fn is_template_close_at(rest: &str) -> bool {
  rest.strip_prefix("</").is_some_and(|a| has_ascii_prefix(a, b"template") && is_tag_boundary(a, 8, true))
}
fn escape_template_closes_in(s: &str, mut i: usize, emit: &mut impl FnMut(usize)) {
  while let Some(rel) = memchr(b'<', &s.as_bytes()[i..]) {
    let pos = i + rel;
    if is_template_close_at(&s[pos..]) {
      emit(pos);
      i = pos + 10;
    } else {
      i = pos + 1;
    }
  }
}

fn scan_raw_mode(s: &str, start: usize, mode: LexMode, state: &mut TemplateScanState, emit_escape: &mut impl FnMut(usize)) -> Option<usize> {
  let tail = &s[start..];
  let (res, unclosed_mode, escape_closed) = match mode {
    LexMode::Plaintext => (RawClose::Unclosed, LexMode::Plaintext, false),
    LexMode::Noscript => (find_non_script_raw_close(tail, "noscript"), LexMode::Noscript, true),
    LexMode::RawText(tag) => (find_non_script_raw_close(tail, tag), LexMode::RawText(tag), false),
    LexMode::Script(mut script_state) => {
      let res = find_script_tag_close_with_state(tail, &mut script_state);
      (res, LexMode::Script(script_state), false)
    }
    _ => return Some(start),
  };
  match res {
    RawClose::Closed(_, end) => {
      if escape_closed {
        escape_template_closes_in(&s[..start + end], start, emit_escape);
      }
      state.mode = LexMode::Data;
      Some(start + end)
    }
    RawClose::Unclosed | RawClose::SplitUnclosed => {
      state.mode = if matches!(res, RawClose::SplitUnclosed) { LexMode::FailClosed } else { unclosed_mode };
      escape_template_closes_in(s, start, emit_escape);
      None
    }
  }
}

fn scan_template_escapes(s: &str, state: &mut TemplateScanState, mut emit_escape: impl FnMut(usize)) {
  let (b, mut i) = (s.as_bytes(), 0);
  match state.mode {
    LexMode::Data => {}
    LexMode::FailClosed => return escape_template_closes_in(s, 0, &mut emit_escape),
    LexMode::Plaintext | LexMode::Noscript | LexMode::RawText(_) | LexMode::Script(_) => {
      let Some(next) = scan_raw_mode(s, 0, state.mode, state, &mut emit_escape) else { return };
      i = next;
    }
    LexMode::Comment => match scan_comment_end(s) {
      Some(end) => {
        state.mode = LexMode::Data;
        i = end;
      }
      None => {
        state.mode = comment_unclosed_mode(s);
        return escape_template_closes_in(s, 0, &mut emit_escape);
      }
    },
    LexMode::Cdata => match scan_cdata_end(s) {
      Some(end) => {
        state.mode = LexMode::Data;
        i = end;
      }
      None => {
        if s.ends_with(']') {
          state.mode = LexMode::FailClosed;
        }
        return escape_template_closes_in(s, 0, &mut emit_escape);
      }
    },
    LexMode::BogusComment => match memchr(b'>', b) {
      Some(gt) => {
        state.mode = LexMode::Data;
        i = gt + 1;
      }
      None => return escape_template_closes_in(s, 0, &mut emit_escape),
    },
  }
  while let Some(rel) = memchr(b'<', &b[i..]) {
    let (pos, rest, after_lt) = (i + rel, &s[i + rel..], &s[i + rel + 1..]);
    if after_lt.starts_with(['!', '?']) {
      let allow_cdata = matches!(state.stack.last(), Some(ScanScope::Foreign { allow_cdata: true, .. }));
      let (end, fail_off, unclosed_mode) = scan_markup_decl_inner(rest, allow_cdata);
      let Some(len) = end else {
        state.mode = unclosed_mode;
        return escape_template_closes_in(s, pos + fail_off, &mut emit_escape);
      };
      i = pos + len;
    } else if let Some(after_slash) = after_lt.strip_prefix('/') {
      if is_template_close_at(rest) && !state.can_close_template() {
        emit_escape(pos);
        i = pos + 10;
      } else if after_slash.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        let Some((header, tail, _)) = scan_tag_open(after_slash) else {
          state.mode = LexMode::FailClosed;
          return escape_template_closes_in(s, pos, &mut emit_escape);
        };
        let (next_i, n) = (s.len() - tail.len(), name_len(header));
        if is_tag_boundary(header, n, false) {
          let tag = &header[..n];
          if tag.eq_ignore_ascii_case("template") {
            let _ = state.on_template_close();
          } else {
            state.on_end_tag(tag);
          }
        }
        i = next_i;
      } else if let Some(gt) = memchr(b'>', after_slash.as_bytes()) {
        i = pos + 2 + gt + 1;
      } else {
        state.mode = LexMode::FailClosed;
        return escape_template_closes_in(s, pos + 2, &mut emit_escape);
      }
    } else if after_lt.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
      let Some((header, tail, self_closing)) = scan_tag_open(after_lt) else {
        state.mode = LexMode::FailClosed;
        return escape_template_closes_in(s, pos + 1, &mut emit_escape);
      };
      let (next_i, n) = (s.len() - tail.len(), name_len(header));
      let tag = &header[..n];
      i = next_i;
      if is_tag_boundary(header, n, false) {
        let enter_raw = state.on_start_tag_raw(tag, &header[n..], self_closing);
        if state.mode == LexMode::FailClosed {
          return escape_template_closes_in(s, next_i, &mut emit_escape);
        }
        if enter_raw && let Some(mode) = raw_text_mode(tag) {
          let Some(next) = scan_raw_mode(s, next_i, mode, state, &mut emit_escape) else { return };
          i = next;
        }
      }
    } else {
      if after_lt.is_empty() {
        state.mode = LexMode::FailClosed;
      }
      i = pos + 1;
    }
  }
}
fn write_escaped_template_with_state(s: &str, out: &mut String, state: &mut TemplateScanState) {
  if state.mode == LexMode::Data && memchr(b'<', s.as_bytes()).is_none() {
    return out.push_str(s);
  }
  let mut last = 0;
  scan_template_escapes(s, state, |pos| {
    out.extend([&s[last..pos], "&lt;"]);
    last = pos + 1;
  });
  out.push_str(&s[last..]);
}
pub fn write_escaped_template(s: &str, o: &mut String) {
  write_escaped_template_with_state(s, o, &mut TemplateScanState::default());
}
pub fn escape_template(s: &str) -> Cow<'_, str> {
  if memchr(b'<', s.as_bytes()).is_none() {
    return Cow::Borrowed(s);
  }
  let (mut state, mut out, mut last) = (TemplateScanState::default(), None::<String>, 0);
  scan_template_escapes(s, &mut state, |pos| {
    let buf = out.get_or_insert_with(|| String::with_capacity(s.len() + 8));
    buf.extend([&s[last..pos], "&lt;"]);
    last = pos + 1;
  });
  out.map_or(Cow::Borrowed(s), |mut buf| {
    buf.push_str(&s[last..]);
    Cow::Owned(buf)
  })
}

fn is_protocol_relative(t: &str) -> bool {
  let mut b = t.bytes().filter(|c| !matches!(c, b'\t' | b'\n' | b'\r'));
  matches!((b.next(), b.next()), (Some(b'/' | b'\\'), Some(b'/' | b'\\')))
}
pub fn sanitize_url_attr(url: &str) -> Cow<'_, str> {
  let t = url.trim_start_matches(|c: char| (c as u32) <= 0x20);
  let bad = |i| t.as_bytes()[i] == b':' && !is_safe_url_scheme(&t[..i]);
  Cow::Borrowed(if is_protocol_relative(t) || t.find([':', '/', '?', '#']).is_some_and(bad) { "about:blank" } else { t })
}
fn srcset_descriptor_end(t: &str) -> usize {
  let (b, mut i) = (t.as_bytes(), 0);
  while let Some(rel) = memchr2(b',', b'(', &b[i..]) {
    i += rel;
    if b[i] == b',' {
      return i + 1;
    }
    let Some(close) = memchr(b')', &b[i + 1..]) else {
      return b.len();
    };
    i += close + 2;
  }
  b.len()
}
pub fn sanitize_srcset_attr(srcset: &str) -> Cow<'_, str> {
  let (mut out, mut r, mut chg) = (String::new(), srcset, false);
  while !r.is_empty() {
    let (w, rest) = r.split_at(r.find(|c: char| !c.is_ascii_whitespace() && c != ',').unwrap_or(r.len()));
    out.push_str(w);
    if rest.is_empty() {
      break;
    }
    let (u, t) = rest.split_at(rest.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rest.len()));
    let trimmed = u.trim_end_matches(',');
    let cl = sanitize_url_attr(trimmed);
    chg |= cl.as_ref() != trimmed;
    out.extend([cl.as_ref(), &u[trimmed.len()..]]);
    let end = if trimmed.len() < u.len() { 0 } else { srcset_descriptor_end(t) };
    out.push_str(&t[..end]);
    r = &t[end..];
  }
  if chg { Cow::Owned(out) } else { Cow::Borrowed(srcset) }
}
fn clean_attr<'a>(n: &str, v: &'a str) -> Cow<'a, str> {
  if is_url_attr(n) {
    sanitize_url_attr(v)
  } else if is_srcset_attr(n) {
    sanitize_srcset_attr(v)
  } else {
    Cow::Borrowed(v)
  }
}

#[derive(Clone, Copy)]
enum TagState {
  TagName,
  BeforeAttrName,
  AttrName,
  AfterAttrName,
  BeforeAttrVal,
  UnquotedAttrVal,
}

/// Scans an HTML start-tag header starting immediately after `<`.
/// Returns `(header_before_close, rest_after_gt, self_closing)` while skipping quoted attribute values.
pub fn scan_tag_open(s: &str) -> Option<(&str, &str, bool)> {
  let (b, mut p, mut state) = (s.as_bytes(), 0, TagState::TagName);
  while p < b.len() {
    match (state, b[p]) {
      (_, b'>') => return Some((&s[..p], &s[p + 1..], false)),
      (TagState::TagName | TagState::BeforeAttrName | TagState::AttrName | TagState::AfterAttrName, b'/') if b.get(p + 1) == Some(&b'>') => {
        return Some((&s[..p], &s[p + 2..], true));
      }
      (TagState::TagName | TagState::BeforeAttrName | TagState::AttrName | TagState::AfterAttrName, b'/') => {
        state = TagState::BeforeAttrName;
        p += 1;
      }
      (TagState::TagName | TagState::UnquotedAttrVal, c) if c.is_ascii_whitespace() => {
        state = TagState::BeforeAttrName;
        p += 1;
      }
      (TagState::BeforeAttrName | TagState::AfterAttrName | TagState::BeforeAttrVal, c) if c.is_ascii_whitespace() => p += 1,
      (TagState::AttrName, c) if c.is_ascii_whitespace() => {
        state = TagState::AfterAttrName;
        p += 1;
      }
      (TagState::AttrName | TagState::AfterAttrName, b'=') => {
        state = TagState::BeforeAttrVal;
        p += 1;
      }
      (TagState::BeforeAttrName | TagState::AfterAttrName, _) => {
        state = TagState::AttrName;
        p += 1;
      }
      (TagState::BeforeAttrVal, b'"' | b'\'') => {
        p += memchr(b[p], &b[p + 1..])? + 2;
        state = TagState::BeforeAttrName;
      }
      (TagState::BeforeAttrVal, _) => {
        state = TagState::UnquotedAttrVal;
        p += 1;
      }
      (TagState::TagName | TagState::AttrName | TagState::UnquotedAttrVal, _) => p += 1,
    }
  }
  None
}

fn scan_comment_end(src: &str) -> Option<usize> {
  let (b, mut i) = (src.as_bytes(), 0);
  while let Some(rel) = memchr(b'>', &b[i..]) {
    let gt = i + rel;
    if b[..gt].ends_with(b"--") || b[..gt].ends_with(b"--!") {
      return Some(gt + 1);
    }
    i = gt + 1;
  }
  None
}

fn comment_unclosed_mode(src: &str) -> LexMode {
  let b = src.as_bytes();
  if b.ends_with(b"-") || b.ends_with(b"--!") { LexMode::FailClosed } else { LexMode::Comment }
}

fn scan_cdata_end(src: &str) -> Option<usize> {
  let (b, mut i) = (src.as_bytes(), 0);
  while let Some(rel) = memchr(b'>', &b[i..]) {
    let gt = i + rel;
    if b[..gt].ends_with(b"]]") {
      return Some(gt + 1);
    }
    i = gt + 1;
  }
  None
}

/// Scans an HTML comment starting at `<!--`, returning its byte length including `-->`, `--!>`,
/// or abruptly-closed `<!-->` / `<!--->` per HTML5.
pub fn scan_html_comment(src: &str) -> Option<usize> {
  let c = src.strip_prefix("<!--")?;
  if c.starts_with('>') {
    return Some(5);
  }
  if c.starts_with("->") {
    return Some(6);
  }
  scan_comment_end(c).map(|n| 4 + n)
}

fn scan_markup_decl_inner(src: &str, allow_cdata: bool) -> (Option<usize>, usize, LexMode) {
  let Some(r) = src.strip_prefix('<') else {
    return (None, 0, LexMode::FailClosed);
  };
  if r.starts_with("!--") {
    let end = scan_html_comment(src);
    (end, 4, if end.is_none() { comment_unclosed_mode(src) } else { LexMode::Data })
  } else if allow_cdata && r.starts_with("![CDATA[") {
    let end = scan_cdata_end(&r[8..]).map(|n| 9 + n);
    (end, 9, if end.is_none() { if src.ends_with(']') { LexMode::FailClosed } else { LexMode::Cdata } } else { LexMode::Data })
  } else if r.starts_with(['!', '?']) {
    let end = memchr(b'>', r.as_bytes()).map(|i| i + 2);
    let mode = if end.is_some() {
      LexMode::Data
    } else if "!--".starts_with(r) || (allow_cdata && "![CDATA[".starts_with(r)) {
      LexMode::FailClosed
    } else {
      LexMode::BogusComment
    };
    (end, 2, mode)
  } else {
    (None, 0, LexMode::FailClosed)
  }
}

/// Scans an HTML markup declaration (`<!...>` or `<?...>`, including comments and CDATA) starting at `<`.
/// Returns its byte length if properly terminated, or `None` if unclosed.
pub fn scan_markup_decl(src: &str) -> Option<usize> {
  scan_markup_decl_inner(src, true).0
}

/// Decodes HTML numeric character references and common named entities (`&amp;`, `&lt;`, `&gt;`,
/// `&quot;`, `&apos;`, `&colon;`, `&tab;`, `&newline;`, `&sol;`, `&bsol;`).
pub fn decode_entities(s: &str) -> Cow<'_, str> {
  const NAMED: [(&str, char); 10] = [("amp", '&'), ("lt", '<'), ("gt", '>'), ("quot", '"'), ("apos", '\''), ("colon", ':'), ("tab", '\t'), ("newline", '\n'), ("sol", '/'), ("bsol", '\\')];
  if memchr(b'&', s.as_bytes()).is_none() {
    return Cow::Borrowed(s);
  }
  let (mut out, mut r) = (String::with_capacity(s.len()), s);
  while let Some(i) = memchr(b'&', r.as_bytes()) {
    out.push_str(&r[..i]);
    r = &r[i + 1..];
    if let Some(n) = r.strip_prefix('#') {
      let (rad, d) = n.strip_prefix(['x', 'X']).map_or((10, n), |h| (16, h));
      let k = d.bytes().take_while(|b| b.is_ascii_digit() || (rad == 16 && b.is_ascii_hexdigit())).count();
      if k > 0 {
        out.push(u32::from_str_radix(&d[..k], rad).ok().filter(|&v| v > 0).and_then(char::from_u32).unwrap_or('\u{FFFD}'));
        r = d[k..].strip_prefix(';').unwrap_or(&d[k..]);
        continue;
      }
    } else if let Some(e) = memchr(b';', &r.as_bytes()[..r.len().min(8)])
      && let Some(c) = NAMED.iter().find_map(|&(k, v)| r[..e].eq_ignore_ascii_case(k).then_some(v))
    {
      out.push(c);
      r = &r[e + 1..];
      continue;
    }
    out.push('&');
  }
  out.push_str(r);
  Cow::Owned(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseTagScan {
  Matched(usize),
  NoMatch,
  NoGt,
}

impl CloseTagScan {
  const fn matched(self) -> Option<usize> {
    match self {
      Self::Matched(len) => Some(len),
      Self::NoMatch | Self::NoGt => None,
    }
  }
}

fn scan_close_tag_inner(src: &str, tag: &str, case_sensitive: bool) -> CloseTagScan {
  let Some(rest) = src.strip_prefix("</") else {
    return CloseTagScan::NoMatch;
  };
  let name_matches = if case_sensitive { rest.starts_with(tag) } else { has_ascii_prefix(rest, tag.as_bytes()) };
  if !name_matches {
    return CloseTagScan::NoMatch;
  }
  let after_name = &rest[tag.len()..];
  match after_name.as_bytes().first() {
    Some(b'>') => CloseTagScan::Matched(2 + tag.len() + 1),
    Some(b) if b.is_ascii_whitespace() || *b == b'/' => scan_tag_open(after_name).map_or(CloseTagScan::NoGt, |(_, tail, _)| CloseTagScan::Matched(src.len() - tail.len())),
    _ => CloseTagScan::NoMatch,
  }
}

/// Matches a closing tag `</tag([ \t\r\n\f/][^>]*)?>` at the start of `src` (ASCII case-insensitive),
/// returning its scan status (`Matched`, `NoMatch`, or `NoGt`).
pub fn scan_close_tag_status(src: &str, tag: &str) -> CloseTagScan {
  scan_close_tag_inner(src, tag, false)
}

/// Matches a closing tag `</tag([ \t\r\n\f/][^>]*)?>` at the start of `src` with exact case,
/// returning its scan status (`Matched`, `NoMatch`, or `NoGt`).
pub fn scan_close_tag_exact_status(src: &str, tag: &str) -> CloseTagScan {
  scan_close_tag_inner(src, tag, true)
}

/// Matches a closing tag `</tag([ \t\r\n\f/][^>]*)?>` at the start of `src` (ASCII case-insensitive),
/// returning its byte length.
pub fn scan_close_tag(src: &str, tag: &str) -> Option<usize> {
  scan_close_tag_status(src, tag).matched()
}

/// Matches a closing tag `</tag([ \t\r\n\f/][^>]*)?>` at the start of `src` with exact case,
/// returning its byte length.
pub fn scan_close_tag_exact(src: &str, tag: &str) -> Option<usize> {
  scan_close_tag_exact_status(src, tag).matched()
}

enum RawClose {
  Closed(usize, usize),
  Unclosed,
  SplitUnclosed,
}

fn ends_with_ascii_prefix_of(s: &str, needle: &[u8]) -> bool {
  let b = s.as_bytes();
  let max = b.len().min(needle.len());
  (1..=max).any(|k| b[b.len() - k..].eq_ignore_ascii_case(&needle[..k]))
}

fn ends_with_close_tag_prefix(s: &str, tag: &str) -> bool {
  let mut buf = [0u8; 16];
  buf[0] = b'<';
  buf[1] = b'/';
  let Some(dst) = buf.get_mut(2..2 + tag.len()) else {
    return false;
  };
  dst.copy_from_slice(tag.as_bytes());
  ends_with_ascii_prefix_of(s, &buf[..2 + tag.len()])
}

fn find_non_script_raw_close(src: &str, tag: &str) -> RawClose {
  let (b, mut i) = (src.as_bytes(), 0);
  while let Some(rel) = memchr(b'<', &b[i..]) {
    let pos = i + rel;
    match scan_close_tag_inner(&src[pos..], tag, false) {
      CloseTagScan::Matched(len) => return RawClose::Closed(pos, pos + len),
      CloseTagScan::NoGt => return RawClose::SplitUnclosed,
      CloseTagScan::NoMatch => i = pos + 1,
    }
  }
  if ends_with_close_tag_prefix(src, tag) { RawClose::SplitUnclosed } else { RawClose::Unclosed }
}

/// Finds the first `</tag([ \t\r\n\f/][^>]*)?>` closing tag in `src`, returning `(start_offset, end_offset)`
/// (applying HTML5 script-data comment rules for `script`).
pub fn find_raw_tag_close(src: &str, tag: &str) -> Option<(usize, usize)> {
  let res = if tag.eq_ignore_ascii_case("script") { find_script_tag_close_with_state(src, &mut ScriptState::Data) } else { find_non_script_raw_close(src, tag) };
  match res {
    RawClose::Closed(s, e) => Some((s, e)),
    RawClose::Unclosed | RawClose::SplitUnclosed => None,
  }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScriptState {
  Data,
  Escaped,
  DoubleEscaped,
}

fn is_script_boundary(b: &[u8], idx: usize) -> bool {
  b.get(idx).is_some_and(|&c| c.is_ascii_whitespace() || c == b'/' || c == b'>')
}

fn find_script_tag_close_with_state(src: &str, state: &mut ScriptState) -> RawClose {
  let (b, mut i, mut esc_start) = (src.as_bytes(), 0, 0);
  while i < b.len() {
    let Some(rel) = (if *state == ScriptState::Data { memchr(b'<', &b[i..]) } else { memchr2(b'<', b'>', &b[i..]) }) else {
      break;
    };
    let pos = i + rel;
    match *state {
      ScriptState::Data => {
        if src[pos..].starts_with("<!--") {
          let after = &src[pos + 4..];
          if after.starts_with('>') {
            i = pos + 5;
          } else if after.starts_with("->") {
            i = pos + 6;
          } else {
            *state = ScriptState::Escaped;
            esc_start = pos + 4;
            i = pos + 4;
          }
        } else {
          match scan_close_tag_inner(&src[pos..], "script", false) {
            CloseTagScan::Matched(len) => return RawClose::Closed(pos, pos + len),
            CloseTagScan::NoGt => return RawClose::SplitUnclosed,
            CloseTagScan::NoMatch => i = pos + 1,
          }
        }
      }
      ScriptState::Escaped if b[pos] == b'>' => {
        if pos >= esc_start + 2 && b[..pos].ends_with(b"--") {
          *state = ScriptState::Data;
        }
        i = pos + 1;
      }
      ScriptState::Escaped => match scan_close_tag_inner(&src[pos..], "script", false) {
        CloseTagScan::Matched(len) => return RawClose::Closed(pos, pos + len),
        CloseTagScan::NoGt => return RawClose::SplitUnclosed,
        CloseTagScan::NoMatch => {
          if has_ascii_prefix(&src[pos + 1..], b"script") && is_script_boundary(b, pos + 7) {
            *state = ScriptState::DoubleEscaped;
            esc_start = pos + 8;
            i = pos + 8;
          } else {
            i = pos + 1;
          }
        }
      },
      ScriptState::DoubleEscaped if b[pos] == b'>' => {
        if pos >= esc_start + 2 && b[..pos].ends_with(b"--") {
          *state = ScriptState::Data;
        }
        i = pos + 1;
      }
      ScriptState::DoubleEscaped => {
        if src[pos..].strip_prefix("</").is_some_and(|a| has_ascii_prefix(a, b"script")) && is_script_boundary(b, pos + 8) {
          *state = ScriptState::Escaped;
          esc_start = pos + 9;
          i = pos + 9;
        } else {
          i = pos + 1;
        }
      }
    }
  }
  let split = match *state {
    ScriptState::Data => ends_with_ascii_prefix_of(src, b"<!--") || ends_with_ascii_prefix_of(src, b"</script"),
    ScriptState::Escaped => b.last() == Some(&b'-') || ends_with_ascii_prefix_of(src, b"</script") || ends_with_ascii_prefix_of(src, b"<script"),
    ScriptState::DoubleEscaped => b.last() == Some(&b'-') || ends_with_ascii_prefix_of(src, b"</script"),
  };
  if split { RawClose::SplitUnclosed } else { RawClose::Unclosed }
}

/// Scans the next HTML attribute from a tag header slice, returning `(name, optional_value, rest)`.
pub fn scan_html_attr(mut s: &str) -> Option<(&str, Option<&str>, &str)> {
  loop {
    s = s.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
    if s.is_empty() {
      return None;
    }
    let nn = s.find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '/')).unwrap_or(s.len());
    if nn == 0 {
      s = &s[1..];
      continue;
    }
    let name = &s[..nn];
    s = s[nn..].trim_start();
    let val = s.strip_prefix('=').map(|a| {
      let a = a.trim_start();
      let (v, rest) = if let Some(&q @ (b'"' | b'\'')) = a.as_bytes().first() {
        let e = memchr(q, &a.as_bytes()[1..]).unwrap_or(a.len() - 1);
        (&a[1..1 + e], &a[(e + 2).min(a.len())..])
      } else {
        a.split_at(a.find(|c: char| c.is_ascii_whitespace()).unwrap_or(a.len()))
      };
      s = rest;
      v
    });
    return Some((name, val, s));
  }
}
