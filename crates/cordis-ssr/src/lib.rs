//! Escaped-by-default streaming server-side HTML renderer for Cordis.

#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits};

#[inline]
fn is_valid_http_token(s: &str) -> bool {
  !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'))
}

#[inline]
fn is_valid_http_field_value(value: &str) -> bool {
  value.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeadElement {
  Meta { name: String, content: String },
  Link { rel: String, href: String },
  Style(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HtmlNode {
  Text(String),
  Element { tag: String, attrs: Vec<(String, String)>, children: Vec<HtmlNode> },
}

impl HtmlNode {
  pub fn text(s: impl Into<String>) -> Self {
    Self::Text(s.into())
  }

  pub fn element(tag: impl Into<String>) -> Self {
    Self::Element { tag: tag.into(), attrs: Vec::new(), children: Vec::new() }
  }

  pub fn attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    if let Self::Element { ref mut attrs, .. } = self {
      attrs.push((name.into(), value.into()));
    }
    self
  }

  pub fn child(mut self, child: impl Into<Self>) -> Self {
    if let Self::Element { ref mut children, .. } = self {
      children.push(child.into());
    }
    self
  }

  pub fn children(mut self, items: impl IntoIterator<Item = impl Into<Self>>) -> Self {
    if let Self::Element { ref mut children, .. } = self {
      children.extend(items.into_iter().map(Into::into));
    }
    self
  }
}

impl From<String> for HtmlNode {
  fn from(s: String) -> Self {
    Self::Text(s)
  }
}

impl From<&str> for HtmlNode {
  fn from(s: &str) -> Self {
    Self::Text(s.to_owned())
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FragmentBody {
  Text(String),
  Nodes(Vec<HtmlNode>),
  Error(String),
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
pub struct FragmentResponse {
  pub slot_id: u64,
  pub head: Vec<HeadElement>,
  pub body: FragmentBody,
}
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
    let (k, m) = match self {
      Self::Deferred(m) => ("deferred", m),
      Self::Timeout(m) => ("timeout", m),
      Self::Codec(m) => ("codec", m),
    };
    write!(f, "{k}: {m}")
  }
}
impl std::error::Error for SsrError {}
macro_rules! impl_from { ($($t:ty => $to:ty: |$v:ident| $e:expr);* $(;)?) => {$(impl From<$t> for $to { fn from($v: $t) -> Self { $e } })*}; }
impl_from!(
    String => SsrError: |m| SsrError::Deferred(m);
    &str => SsrError: |m| SsrError::Deferred(m.to_owned());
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
  Visible(Option<Cow<'static, str>>),
  Media(Cow<'static, str>),
  Only(Option<Cow<'static, str>>),
}
impl ClientDirective {
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::Load => "load",
      Self::Idle => "idle",
      Self::Visible(_) => "visible",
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
  match lower_ascii(rel, &mut [0; 16])? {
    b"canonical" => Some((false, "lc".into())),
    b"stylesheet" => Some((true, format!("s:{}", href?))),
    b"modulepreload" => Some((true, format!("m:{}", href?))),
    b"preload" => {
      let t = as_attr.map_or_else(|| "0".into(), |v| format!("1{}", v.to_ascii_lowercase()));
      Some((true, format!("p:{t}\0{}", href?)))
    }
    _ => None,
  }
}
fn head_key(node: &Html) -> Option<HeadKey> {
  let Html::Element(tag, attrs, _) = node else {
    return None;
  };
  let a = |t| attrs.iter().find_map(|(k, v)| k.eq_ignore_ascii_case(t).then_some(v.as_ref()));
  match lower_ascii(tag, &mut [0; 16])? {
    b"title" => Some((false, "t".into())),
    b"meta" if a("charset").is_some() => Some((false, "mc".into())),
    b"meta" => a("name").map(|n| (false, format!("mn:{}", n.to_ascii_lowercase()))).or_else(|| a("property").map(|p| (false, format!("mp:{}", p.to_ascii_lowercase())))),
    b"link" => link_head_key(a("rel")?, a("href"), a("as")),
    _ => None,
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
fn drop_nested(mut stack: Vec<Html>) {
  while let Some(node) = stack.pop() {
    match node {
      Html::Fragment(v) | Html::Head(v) | Html::Element(_, _, v) => stack.extend(v),
      Html::Island(_, _, _, c) => stack.push(*c),
      Html::Suspense(fb, efb, _) => stack.extend([*fb].into_iter().chain(efb.map(|b| *b))),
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
      stack.push((0usize, root));
      while let Some((depth, n)) = stack.pop() {
        match n {
          Html::Empty => {}
          Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => stack.extend(v.into_iter().rev().map(|c| (depth + 1, c))),
          Html::Fragment(v) | Html::Head(v) => drop_nested(v),
          o => dedupe_push(&mut self.0, &mut self.1, head_key(&o), o),
        }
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
      let mut it = drop_idx.into_iter();
      self.0.retain(|_| !it.next().unwrap_or(false));
    }
    self.0
  }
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
type SyncHook = Box<dyn Fn(&PageInfo) -> Vec<Html> + Send + Sync>;
type AsyncHook = Box<dyn Fn(&PageInfo) -> BoxFuture<'static, Vec<Html>> + Send + Sync>;
enum HeadHook {
  Sync(SyncHook),
  Async(AsyncHook),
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
  pub fn register_async_fn<Fut: Future<Output = Vec<Html>> + Send + 'static>(&mut self, f: impl Fn(&PageInfo) -> Fut + Send + Sync + 'static) -> &mut Self {
    self.0.push(HeadHook::Async(Box::new(move |info| Box::pin(f(info)))));
    self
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
        let fut = h(info);
        futs.push(await_timeout(async move { Ok(fut.await) }, opts.boundary_timeout, opts.render_timeout, "head hook", i as u64));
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

impl IntoHtml for HtmlNode {
  type Output = Html;
  fn into_html(self) -> Html {
    match self {
      HtmlNode::Text(s) => Html::Text(s.into()),
      HtmlNode::Element { tag, attrs, children } => {
        let Some(canonical_tag) = allowlisted_fragment_tag(&tag) else {
          return Html::Empty;
        };
        let clean_attrs = attrs
          .into_iter()
          .filter(|(k, _)| valid_name(k) && (is_allowed_fragment_attr(k) || has_ascii_prefix(k, b"aria-") || has_ascii_prefix(k, b"data-")))
          .map(|(k, v)| (Cow::Owned(if k.bytes().any(|b| b.is_ascii_uppercase()) { k.to_ascii_lowercase() } else { k }), Cow::Owned(v)))
          .collect();
        let clean_children = if is_void_tag(canonical_tag) { Vec::new() } else { children.into_iter().map(IntoHtml::into_html).collect() };
        Html::Element(canonical_tag, clean_attrs, clean_children)
      }
    }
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
  let (mut out, mut has_island) = (String::new(), false);
  walk_v(elements.iter().cloned().map(HeadElement::into_html).collect(), &mut out, None, None, None, &mut has_island);
  out
}

pub const DEFAULT_BOUNDARY_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_RENDER_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSING_TAIL: &str = "</body></html>";
const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=(function(){var hk;function k(e){var n=e.tagName;if(n==='TITLE')return 't';if(n==='META'){if(e.hasAttribute('charset'))return 'mc';var a=e.getAttribute('name');if(a!==null)return 'mn:'+a.toLowerCase();a=e.getAttribute('property');if(a!==null)return 'mp:'+a.toLowerCase();}if(n==='LINK'){var r=(e.getAttribute('rel')||'').toLowerCase();if(r==='canonical')return 'lc';var u=e.getAttribute('href');if(u!==null){if(r==='stylesheet')return 'e:s:'+u;if(r==='modulepreload')return 'e:m:'+u;if(r==='preload'){var t=e.getAttribute('as');return 'e:p:'+(t===null?'0':'1'+t.toLowerCase())+'\\x00'+u;}}}return '';}function mh(h){if(!document.head)return;if(!hk){hk=Object.create(null);for(var c=document.head.firstElementChild;c;c=c.nextElementSibling){var y=k(c);if(y)hk[y]=c;}}while(h.content.firstChild){var n=h.content.firstChild;if(n.nodeType===1){var y=k(n);if(y){if(y.slice(0,2)==='e:'&&hk[y]){n.remove();continue;}var ex=hk[y];if(ex&&ex.parentNode){ex.replaceWith(n);hk[y]=n;continue;}hk[y]=n;}}document.head.appendChild(n);}h.remove();}return function(i){var h=document.getElementById('cordis-head-'+i);if(h)mh(h);var t=document.getElementById('cordis-c-'+i),s=document.getElementById('cordis-s-'+i);if(t&&s){var end='/cordis-s-'+i,a=document.activeElement,f=false,n=s.nextSibling;while(n){if(n.nodeType===8&&n.nodeValue===end){n.remove();break;}if(a&&(n===a||(n.contains&&n.contains(a))))f=true;var nx=n.nextSibling;n.remove();n=nx;}var al=!!t.content.querySelector('[role=\"alert\"]'),e=null,fb=false;if(f){e=t.content.querySelector('a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])');if(!e){e=t.content.firstElementChild;fb=true;}}s.replaceWith(t.content);t.remove();if(e){if(fb)e.setAttribute('tabindex','-1');if(e.focus)e.focus({preventScroll:true});}if(!al&&document.body){var lr=document.getElementById('cordis-live');if(!lr){lr=document.createElement('div');lr.id='cordis-live';lr.setAttribute('role','status');lr.setAttribute('aria-live','polite');lr.setAttribute('aria-atomic','true');lr.style.cssText='position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap';document.body.appendChild(lr);}lr.textContent='';setTimeout(function(){lr.textContent='Content updated';},0);}}if(document.currentScript)document.currentScript.remove();};})();if(document.currentScript)document.currentScript.remove();";
const ISLAND_RUNTIME_BODY: &str = "if(!customElements.get('cordis-island')){(function(){var q=Object.create(null);function enq(n,e){var s=q[n];if(!s)q[n]=s=new Set();s.add(e);e._p=n;}function deq(e){var n=e._p;if(n){var s=q[n];if(s){s.delete(e);if(!s.size)delete q[n];}e._p=null;}}function fl(n){var s=q[n];if(!s)return;delete q[n];s.forEach(function(e){e._p=null;if(e.isConnected)e._y();});}function wrap(r){return typeof Proxy==='function'?new Proxy(r,{set:function(t,k,v){t[k]=v;if(typeof v==='function')fl(k);return true;}}):r;}var b0=window.$cordisIslands;window.$cordisIslands=wrap(b0&&typeof b0==='object'?b0:Object.create(null));window.$cordisRegisterIsland=function(n,fn){var r=window.$cordisIslands;if(!r||typeof r!=='object')r=window.$cordisIslands=wrap(Object.create(null));r[n]=fn;if(typeof fn==='function')fl(n);};if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',function(){var r=window.$cordisIslands;if(!r)return;var ks=Object.keys(q);for(var i=0;i<ks.length;i++){var k=ks[i];if(Object.prototype.hasOwnProperty.call(r,k)&&typeof r[k]==='function')fl(k);}},{once:true});customElements.define('cordis-island',class extends HTMLElement{connectedCallback(){if(this._h)return;this._x();deq(this);var t=this,c=t.getAttribute('data-cordis-client')||'load';if(c==='idle'){if(window.requestIdleCallback){var i=requestIdleCallback(function(){t._y();});t._c=function(){cancelIdleCallback(i);};}else{var i=setTimeout(function(){t._y();},1);t._c=function(){clearTimeout(i);};}}else if(c==='visible'){if(window.IntersectionObserver){var mg=t.getAttribute('data-cordis-margin');var o=new IntersectionObserver(function(es){for(var i=0;i<es.length;i++)if(es[i].isIntersecting){t._y();break;}},mg?{rootMargin:mg}:undefined);o.observe(t);t._c=function(){o.disconnect();};}else t._y();}else if(c==='media'){var mq=t.getAttribute('data-cordis-media');if(mq&&window.matchMedia){var m=matchMedia(mq);if(m.matches)t._y();else{var f=function(e){if(e.matches)t._y();};m.addEventListener('change',f);t._c=function(){m.removeEventListener('change',f);};}}else t._y();}else t._y();}disconnectedCallback(){this._x();deq(this);}_x(){if(this._c){this._c();this._c=null;}}_y(){if(this._h)return;this._x();var n=this.getAttribute('data-cordis-island'),r=window.$cordisIslands,fn=n&&r&&Object.prototype.hasOwnProperty.call(r,n)&&r[n];if(typeof fn==='function'){deq(this);if(!this.isConnected)return;this._h=1;var p=this.getAttribute('data-cordis-props'),b;if(p){var s=atob(p);b=new Uint8Array(s.length);for(var i=0;i<s.length;i++)b[i]=s.charCodeAt(i);}else b=new Uint8Array(0);fn(this,b,{client:this.getAttribute('data-cordis-client'),media:this.getAttribute('data-cordis-media'),only:this.getAttribute('data-cordis-only'),margin:this.getAttribute('data-cordis-margin')});}else if(n&&this.isConnected)enq(n,this);}});})();}document.currentScript&&document.currentScript.remove();";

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
    Arc::ptr_eq(&self.0, &other.0) || {
      let a = lock(&self.0).clone();
      a == *lock(&other.0)
    }
  }
}
impl Eq for ResponseMeta {}

impl ResponseMeta {
  pub fn new() -> Self {
    Self::default()
  }
  fn mutate(&self, f: impl FnOnce(&mut ResponseMetaState)) -> bool {
    let mut g = lock(&self.0);
    if g.sealed {
      return false;
    }
    f(&mut g);
    true
  }
  pub fn set_status(&self, status: u16) -> bool {
    (100..=599).contains(&status) && self.mutate(|g| g.status = Some(status))
  }
  fn push_header(&self, name: String, value: String, replace: bool) -> bool {
    is_valid_http_token(&name)
      && is_valid_http_field_value(&value)
      && self.mutate(|g| {
        if replace {
          g.headers.retain(|(_, k, _)| !k.eq_ignore_ascii_case(&name));
        }
        g.headers.push((replace, name, value));
      })
  }
  pub fn insert_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), true)
  }
  pub fn append_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    self.push_header(name.into(), value.into(), false)
  }
  pub fn redirect(&self, status: u16, location: impl Into<String>) -> bool {
    let location = location.into();
    (300..=399).contains(&status)
      && is_valid_http_field_value(&location)
      && self.mutate(|g| {
        g.status = Some(status);
        g.headers.retain(|(_, k, _)| !k.eq_ignore_ascii_case("location"));
        g.headers.push((true, "location".into(), location));
      })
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
    #[cfg(not(target_arch = "wasm32"))]
    let nonce = (self.nonce_policy == NoncePolicy::PerRequest).then(generate_csp_nonce);
    #[cfg(target_arch = "wasm32")]
    let nonce = None;
    copy.nonce = nonce;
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
#[derive(Default)]
struct HeadState {
  hoisted: HeadCollector,
  pre: Option<String>,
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

#[cfg(not(target_arch = "wasm32"))]
fn remaining(to: To) -> Option<Duration> {
  to.1.map(|t| t.saturating_duration_since(tokio::time::Instant::now()))
}
#[cfg(target_arch = "wasm32")]
fn remaining(_: To) -> Option<Duration> {
  None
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
      ClientDirective::Visible(Some(m)) if !m.is_empty() => write_attr(o, "data-cordis-margin", m),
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
enum Mode<'a> {
  Ooo(Option<&'a mut Pend>),
  InOrder(&'a mut Vec<Seg>, &'a mut Pend),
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
        if let Some(state) = tmpl.as_deref_mut() {
          state.flush(out);
          state.on_element_close(t, out);
        } else {
          out.extend(["</", t, ">"]);
        }
      }
      Frame::EndSlot(id) => {
        if let Some(state) = tmpl.as_deref_mut() {
          state.flush(out);
        }
        let _ = write!(out, "<!--/cordis-s-{id}-->");
      }
      Frame::Node(Html::Empty) => {}
      Frame::Node(Html::Text(t)) => {
        if let Some(state) = tmpl.as_deref_mut() {
          state.flush(out);
        }
        write_escaped_text(&t, out);
      }
      Frame::Node(Html::Raw(r)) => {
        if let Some(state) = tmpl.as_deref_mut() {
          state.push_raw(&r, out);
        } else {
          out.push_str(&r);
        }
      }
      Frame::Node(Html::Fragment(v)) => push_rev(st, v),
      Frame::Node(Html::Head(v)) => match &mut mode {
        Mode::InOrder(segs, _) => push_seg(segs, out, Seg::Head(v)),
        Mode::Ooo(_) => {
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
        if let Some(state) = tmpl.as_deref_mut() {
          state.flush(out);
        }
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
              hs.hoisted.extend(ch);
              if hs.pre.is_none() {
                hs.pre = Some(std::mem::take(out));
              }
              out.extend(["</", tag, ">"]);
            } else {
              st.push(Frame::Close(tag));
              push_rev(st, ch);
            }
          } else {
            if let Some(state) = tmpl.as_deref_mut() {
              state.on_element_open(tag);
            }
            st.push(Frame::Close(tag));
            push_rev(st, ch);
          }
        }
      }
      Frame::Node(Html::Island(name, props, dir, ch)) => {
        if let Some(state) = tmpl.as_deref_mut() {
          state.flush(out);
        }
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
        Mode::Ooo(pend) => {
          if let Some((v, nid)) = pend.as_deref_mut() {
            if let Some(state) = tmpl.as_deref_mut() {
              state.flush(out);
            }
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
fn assemble_head(pre: Option<String>, mut head: String, mut post: String, extra: usize) -> String {
  match pre {
    Some(mut p) => {
      p.reserve(head.len() + post.len() + extra);
      p.push_str(&head);
      p.push_str(&post);
      p
    }
    None if head.is_empty() => {
      post.reserve(extra);
      post
    }
    None => match find_raw_tag_close(&post, "head").map_or(0, |(p, _)| p) {
      0 => {
        head.reserve(post.len() + extra);
        head.push_str(&post);
        head
      }
      s => {
        let mut o = String::with_capacity(post.len() + head.len() + extra);
        o.extend([&post[..s], &head, &post[s..]]);
        o
      }
    },
  }
}
fn script_open(nonce: Option<&str>) -> String {
  nonce.map_or_else(|| "<script>".into(), |n| format!("<script nonce=\"{}\">", escape_attr(n)))
}
fn maybe_append_island_runtime(html: &mut String, has_island: bool, nonce: Option<&str>) {
  if !has_island {
    return;
  }
  let tail = html.ends_with(CLOSING_TAIL);
  if tail {
    html.truncate(html.len() - CLOSING_TAIL.len());
  }
  let _ = write!(html, "{}{ISLAND_RUNTIME_BODY}</script>{}", script_open(nonce), if tail { CLOSING_TAIL } else { "" });
}
fn write_template(id_attr: impl fmt::Display, nodes: Vec<Html>, head: Option<&mut HeadState>, out: &mut String, p: Option<&mut Pend>, has_island: &mut bool) {
  let _ = write!(out, "<template {id_attr}>");
  let mut state = TemplateScanState::default();
  walk_v(nodes, out, head, Some(&mut state), p, has_island);
  state.finish(out);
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
#[cfg(not(target_arch = "wasm32"))]
fn make_to(opts: &RenderOptions) -> To {
  if tokio::runtime::Handle::try_current().is_err() { (None, None) } else { (opts.boundary_timeout, opts.render_timeout.map(|d| tokio::time::Instant::now() + d)) }
}
#[cfg(target_arch = "wasm32")]
fn make_to(opts: &RenderOptions) -> To {
  (opts.boundary_timeout, ())
}

struct OooState {
  queued: Option<Result<String, SsrError>>,
  tail: Option<String>,
  open: String,
  nid: u64,
  act: BTreeSet<u64>,
  em: HashSet<HeadKey>,
  inf: InFlight,
  err_fbs: HashMap<u64, Html>,
  island_emitted: bool,
  fb: Option<ErrorFallback>,
}
fn out_of_order_stream(html: Html, opts: RenderOptions) -> HtmlStream {
  let (mut shell, mut hs, mut pend, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), 0u64), false);
  walk_v(vec![html], &mut shell, Some(&mut hs), None, Some(&mut pend), &mut has_island);
  let em: HashSet<HeadKey> = hs.hoisted.1.keys().filter(|k| k.0).cloned().collect();
  let mut head_html = String::new();
  walk_v(hs.hoisted.0, &mut head_html, None, None, Some(&mut pend), &mut has_island);
  let (pending, nid) = pend;
  if pending.is_empty() {
    let mut init = assemble_head(hs.pre, head_html, shell, 0);
    maybe_append_island_runtime(&mut init, has_island, opts.nonce.as_deref());
    return Box::pin(iter((!init.is_empty()).then_some(Ok(init))));
  }
  let open = script_open(opts.nonce.as_deref());
  let tail = shell.ends_with(CLOSING_TAIL).then(|| shell.split_off(shell.len() - CLOSING_TAIL.len()));
  let extra = open.len() + SWAP_RUNTIME_BODY.len() + 9 + usize::from(has_island) * (open.len() + ISLAND_RUNTIME_BODY.len() + 9);
  let mut init = assemble_head(hs.pre, head_html, shell, extra);
  let _ = write!(init, "{open}{SWAP_RUNTIME_BODY}</script>");
  if has_island {
    let _ = write!(init, "{open}{ISLAND_RUNTIME_BODY}</script>");
  }
  let (to, mode) = (make_to(&opts), opts.error_mode);
  let mut st = OooState {
    queued: (!init.is_empty()).then_some(Ok(init)),
    tail,
    open,
    nid,
    act: BTreeSet::new(),
    em,
    inf: InFlight::new(),
    err_fbs: HashMap::new(),
    island_emitted: has_island,
    fb: opts.error_fallback,
  };
  spawn_all(pending, Some(&mut st.act), &mut st.err_fbs, &mut st.inf, to);
  Box::pin(unfold(st, move |mut s| async move {
    if let Some(r) = s.queued.take() {
      return Some((r, s));
    }
    let Some((id, res)) = s.inf.next().await else {
      return s.tail.take().map(|t| (Ok(t), s));
    };
    let slot_fb = s.err_fbs.remove(&id);
    let node = match res {
      Err(e) if mode == ErrorMode::Strict => {
        (s.inf, s.queued) = (InFlight::new(), Some(Err(e)));
        s.err_fbs.clear();
        let mut c = String::new();
        for rid in std::mem::take(&mut s.act) {
          write_slot(rid, raw(FALLBACK), &s.open, &mut s.em, &mut c, None, &mut s.island_emitted);
        }
        c.push_str(s.tail.take().as_deref().unwrap_or(""));
        return Some((Ok(c), s));
      }
      r => {
        s.act.remove(&id);
        r.unwrap_or_else(|e| slot_fb.unwrap_or_else(|| raw(fallback_html(s.fb.as_ref(), &e))))
      }
    };
    let (mut chunk, mut pend) = (String::new(), (Vec::new(), s.nid));
    write_slot(id, node, &s.open, &mut s.em, &mut chunk, Some(&mut pend), &mut s.island_emitted);
    s.nid = pend.1;
    spawn_all(pend.0, Some(&mut s.act), &mut s.err_fbs, &mut s.inf, to);
    if s.inf.is_empty() {
      chunk.push_str(s.tail.take().as_deref().unwrap_or(""));
    }
    Some((Ok(chunk), s))
  }))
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
  to: To,
  mode: ErrorMode,
  fb: Option<ErrorFallback>,
  nid: u64,
  inf: InFlight,
  ready: HashMap<u64, Result<Vec<Seg>, SsrError>>,
  err_fbs: HashMap<u64, Html>,
}
impl InOrderState {
  fn from_html(html: Html, opts: &RenderOptions) -> Self {
    let mut state =
      Self { out: String::with_capacity(initial_capacity(&html)), nonce: opts.nonce.clone(), to: make_to(opts), mode: opts.error_mode, fb: opts.error_fallback.clone(), ..Self::default() };
    state.q = VecDeque::from(state.walk(html));
    state
  }
  fn walk(&mut self, html: Html) -> Vec<Seg> {
    let (mut st, mut segs, mut pend, mut tail) = (vec![Frame::Node(html)], Vec::new(), (Vec::new(), self.nid), String::new());
    walk(&mut st, &mut tail, None, None, Mode::InOrder(&mut segs, &mut pend), &mut self.has_island);
    if !tail.is_empty() {
      segs.push(Seg::Html(tail));
    }
    self.nid = pend.1;
    spawn_all(pend.0, None, &mut self.err_fbs, &mut self.inf, self.to);
    segs
  }
  fn drain_queue(&mut self, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool) -> DrainStop {
    while let Some(seg) = q.pop_front() {
      match seg {
        Seg::Html(h) if out.is_empty() => *out = h,
        Seg::Html(h) => out.push_str(&h),
        Seg::Head(v) if hoist_head => {
          if !self.flushed {
            self.hs.hoisted.extend(v);
          }
        }
        Seg::Head(v) => {
          let mut hc = HeadCollector::default();
          hc.extend(v);
          let segs = self.walk(Html::Fragment(hc.0));
          prepend(q, segs);
        }
        Seg::HeadTag(tag, ch) if hoist_head && !self.flushed => {
          self.hs.hoisted.extend(ch);
          if self.hs.pre.is_none() {
            self.hs.pre = Some(std::mem::take(out));
          }
          out.extend(["</", tag, ">"]);
        }
        Seg::HeadTag(tag, ch) => {
          let mut segs = self.walk(Html::Fragment(ch));
          segs.push(Seg::Html(format!("</{tag}>")));
          prepend(q, segs);
        }
        Seg::Slot(id) => match self.ready.remove(&id) {
          Some(Err(e)) if self.mode == ErrorMode::Strict => return DrainStop::StrictErr(id, e),
          Some(Err(e)) => {
            if let Some(node) = self.err_fbs.remove(&id) {
              walk_v(vec![node], out, None, None, None, &mut self.has_island);
            } else {
              out.push_str(&fallback_html(self.fb.as_ref(), &e));
            }
          }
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
  async fn poll_next(&mut self) -> bool {
    let Some((id, res)) = self.inf.next().await else {
      return false;
    };
    let entry = res.map(|node| self.walk(node));
    self.ready.insert(id, entry);
    true
  }
  async fn drain_to_completion(&mut self, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool) -> Result<(), SsrError> {
    loop {
      match self.drain_queue(q, out, hoist_head) {
        DrainStop::Done => return Ok(()),
        DrainStop::StrictErr(_, e) => return Err(e),
        DrainStop::Blocked if !self.poll_next().await => return Ok(()),
        DrainStop::Blocked => {}
      }
    }
  }
  async fn flush_head(&mut self, is_final: bool) -> Result<Option<String>, SsrError> {
    let (nodes, pre) = (std::mem::take(&mut self.hs.hoisted).0, self.hs.pre.take());
    let mut head_html = String::new();
    if !nodes.is_empty() {
      let mut hq = VecDeque::from(self.walk(Html::Fragment(nodes)));
      self.drain_to_completion(&mut hq, &mut head_html, false).await?;
    }
    let mut chunk = (pre.is_some() || !self.out.is_empty() || !head_html.is_empty()).then(|| assemble_head(pre, head_html, std::mem::take(&mut self.out), 0));
    if is_final && self.has_island && !self.island_emitted {
      self.island_emitted = true;
      maybe_append_island_runtime(chunk.get_or_insert_with(String::new), true, self.nonce.as_deref());
    }
    Ok(chunk)
  }
  async fn render_buffered(mut self) -> Result<String, SsrError> {
    let (mut q, mut out) = (std::mem::take(&mut self.q), std::mem::take(&mut self.out));
    self.drain_to_completion(&mut q, &mut out, true).await?;
    self.out = out;
    Ok(self.flush_head(true).await?.unwrap_or_default())
  }
}
fn in_order_stream(html: Html, opts: RenderOptions) -> HtmlStream {
  Box::pin(unfold(InOrderState::from_html(html, &opts), |mut s| async move {
    loop {
      let (mut q, mut out) = (std::mem::take(&mut s.q), std::mem::take(&mut s.out));
      let stop = s.drain_queue(&mut q, &mut out, true);
      (s.q, s.out) = (q, out);
      if !matches!(stop, DrainStop::Done) {
        match s.flush_head(false).await {
          Ok(Some(b)) => {
            s.flushed = true;
            if let DrainStop::StrictErr(id, e) = stop {
              s.ready.insert(id, Err(e));
              s.q.push_front(Seg::Slot(id));
            }
            return Some((Ok(b), s));
          }
          Ok(None) => {}
          Err(e) => return Some((Err(e), InOrderState::default())),
        }
      }
      match stop {
        DrainStop::StrictErr(_, e) => return Some((Err(e), InOrderState::default())),
        DrainStop::Blocked if s.poll_next().await => {}
        _ => {
          return match s.flush_head(true).await {
            Ok(Some(b)) => Some((Ok(b), s)),
            Ok(None) => None,
            Err(e) => Some((Err(e), InOrderState::default())),
          };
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
  InOrderState::from_html(html, opts).render_buffered().await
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
pub fn html_tag_name_len(s: &str) -> usize {
  if s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) { 1 + name_len(&s[1..]) } else { 0 }
}
fn is_tag_boundary(s: &str, n: usize, allow_eof: bool) -> bool {
  match s.as_bytes().get(n) {
    Some(&c) => c.is_ascii_whitespace() || matches!(c, b'/' | b'>'),
    None => allow_eof,
  }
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
  pub fn is_raw_text_tag(t) = is_ascii_lower!(t, b"style" | b"script" | b"textarea" | b"title" | b"xmp" | b"noembed" | b"noframes" | b"plaintext");
  pub fn is_url_attr(n) = is_ascii_lower!(n, b"src" | b"href" | b"cite" | b"data" | b"action" | b"poster" | b"formaction" | b"xlink:href");
  fn valid_name(n) = !n.is_empty() && name_len(n) == n.len();
  pub fn is_event_handler_attr(n) = n.len() > 2 && n.as_bytes()[..2].eq_ignore_ascii_case(b"on");
  pub fn is_srcdoc_attr(n) = n.eq_ignore_ascii_case("srcdoc");
  pub fn is_srcset_attr(n) = n.eq_ignore_ascii_case("srcset");
);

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
  s.as_bytes()[i..].iter().position(|b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\'')).map(|r| i + r)
}
fn find_template_close(s: &str, mut i: usize) -> Option<usize> {
  let b = s.as_bytes();
  while let Some(rel) = memchr(b'<', &b[i..]) {
    let pos = i + rel;
    if s[pos..].strip_prefix("</").is_some_and(|a| has_ascii_prefix(a, b"template") && is_tag_boundary(a, 8, true)) {
      return Some(pos);
    }
    i = pos + 1;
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
    escape_template, write_escaped_template, find_template_close, |_, _, o| { o.push_str("&lt;"); 1 };
    escape_script_json, write_escaped_script_json, |s: &str, i: usize| s[i..].find(['<', '>', '&', '\u{2028}', '\u{2029}']).map(|r| i + r), |s: &str, p: usize, o: &mut String| { let c = s[p..].chars().next().expect("valid"); o.push_str(match c { '<' => r"\u003c", '>' => r"\u003e", '&' => r"\u0026", '\u{2028}' => r"\u2028", _ => r"\u2029" }); c.len_utf8() };
);

#[derive(Clone, Copy, PartialEq, Eq)]
enum TagPending {
  None,
  OpenTemplate,
  OpenForeign,
  CloseForeign,
  OpenRaw(&'static str),
  CloseRaw,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
  #[default]
  Data,
  Tag {
    state: u8,
    quote: u8,
    pending: TagPending,
  },
  Comment {
    start: u8,
    dashes: u8,
  },
  BogusDecl,
  Cdata {
    brackets: u8,
  },
}

#[derive(Clone, Copy)]
enum TokKind {
  CloseTemplate,
  OpenTemplate,
  OpenForeign,
  CloseForeign,
  OpenRaw(&'static str),
  CloseRaw,
  ScriptOpen,
  ScriptClose,
  Comment,
  Cdata,
  BogusDecl,
  GenericTag,
}

#[derive(Clone, Copy)]
enum Classify {
  None,
  Partial,
  Match(TokKind, usize),
}

fn raw_text_tag_name(tag: &str) -> Option<&'static str> {
  match lower_ascii(tag, &mut [0; 16])? {
    b"textarea" => Some("textarea"),
    b"style" => Some("style"),
    b"script" => Some("script"),
    b"title" => Some("title"),
    b"xmp" => Some("xmp"),
    b"iframe" => Some("iframe"),
    b"noembed" => Some("noembed"),
    b"noframes" => Some("noframes"),
    b"noscript" => Some("noscript"),
    b"plaintext" => Some("plaintext"),
    _ => None,
  }
}

fn is_boundary_byte(c: u8) -> bool {
  c.is_ascii_whitespace() || matches!(c, b'/' | b'>')
}

fn match_tag_tok(cand: &[u8], target: &[u8]) -> Option<bool> {
  let n = cand.len().min(target.len());
  if !cand[..n].eq_ignore_ascii_case(&target[..n]) {
    return None;
  }
  if cand.len() <= target.len() {
    return Some(false);
  }
  is_boundary_byte(cand[target.len()]).then_some(true)
}

fn match_exact_tok(cand: &[u8], target: &[u8]) -> Option<bool> {
  let n = cand.len().min(target.len());
  if cand[..n] != target[..n] {
    return None;
  }
  Some(cand.len() >= target.len())
}

#[derive(Default)]
struct TemplateScanState {
  depth: usize,
  foreign_depth: usize,
  raw_tag: Option<&'static str>,
  script_esc: u8,
  mode: ScanMode,
  buf: [u8; 10],
  buf_len: u8,
}

impl TemplateScanState {
  fn is_plain_html(&self) -> bool {
    self.mode == ScanMode::Data && self.raw_tag.is_none() && self.foreign_depth == 0
  }

  fn on_element_open(&mut self, tag: &str) {
    if self.raw_tag.is_some() {
      return;
    }
    if self.foreign_depth == 0 && tag.eq_ignore_ascii_case("template") {
      self.depth += 1;
    } else if tag.eq_ignore_ascii_case("svg") || tag.eq_ignore_ascii_case("math") {
      self.foreign_depth += 1;
    } else if let Some(rt) = raw_text_tag_name(tag) {
      self.raw_tag = Some(rt);
      self.script_esc = 0;
    }
  }

  fn on_element_close(&mut self, tag: &str, out: &mut String) {
    if tag.eq_ignore_ascii_case("template") && self.raw_tag.is_none() && self.foreign_depth == 0 {
      if self.depth > 0 {
        self.depth -= 1;
        out.extend(["</", tag, ">"]);
      } else {
        out.extend(["&lt;/", tag, ">"]);
      }
      return;
    }
    if self.raw_tag == Some("script") && tag.eq_ignore_ascii_case("script") {
      if self.script_esc >= 6 {
        self.script_esc = 3;
      } else {
        self.raw_tag = None;
        self.script_esc = 0;
      }
    } else if self.raw_tag.is_some_and(|rt| rt != "plaintext" && tag.eq_ignore_ascii_case(rt)) {
      self.raw_tag = None;
    } else if self.raw_tag.is_none() && (tag.eq_ignore_ascii_case("svg") || tag.eq_ignore_ascii_case("math")) {
      self.foreign_depth = self.foreign_depth.saturating_sub(1);
    }
    out.extend(["</", tag, ">"]);
  }

  fn flush(&mut self, out: &mut String) {
    let n = self.buf_len as usize;
    if n == 0 {
      return;
    }
    let slice = &self.buf[..n];
    let text = std::str::from_utf8(slice).expect("ascii prefix");
    if slice.eq_ignore_ascii_case(b"</template") {
      out.push_str("&lt;");
      out.push_str(&text[1..]);
    } else {
      out.push_str(text);
    }
    self.buf_len = 0;
  }

  fn finish(&mut self, out: &mut String) {
    self.flush(out);
    while self.depth > 0 {
      out.push_str("</template>");
      self.depth -= 1;
    }
  }

  fn classify(&self, cand: &[u8]) -> Classify {
    let mut partial = false;
    macro_rules! check_tag {
      ($target:expr, $kind:expr) => {
        match match_tag_tok(cand, $target) {
          Some(true) => return Classify::Match($kind, $target.len()),
          Some(false) => partial = true,
          None => {}
        }
      };
    }
    macro_rules! check_exact {
      ($target:expr, $kind:expr) => {
        match match_exact_tok(cand, $target) {
          Some(true) => return Classify::Match($kind, $target.len()),
          Some(false) => partial = true,
          None => {}
        }
      };
    }

    // Always detect </template in every mode.
    check_tag!(b"</template", TokKind::CloseTemplate);

    if self.mode != ScanMode::Data {
      return if partial { Classify::Partial } else { Classify::None };
    }

    if let Some(rt) = self.raw_tag {
      if rt == "script" {
        if self.script_esc == 0 {
          check_exact!(b"<!--", TokKind::Comment);
          check_tag!(b"</script", TokKind::CloseRaw);
        } else if self.script_esc < 6 {
          check_tag!(b"</script", TokKind::CloseRaw);
          check_tag!(b"<script", TokKind::ScriptOpen);
        } else {
          check_tag!(b"</script", TokKind::ScriptClose);
        }
      } else if rt != "plaintext" {
        let mut close_buf = [0u8; 11];
        close_buf[0] = b'<';
        close_buf[1] = b'/';
        close_buf[2..2 + rt.len()].copy_from_slice(rt.as_bytes());
        check_tag!(&close_buf[..2 + rt.len()], TokKind::CloseRaw);
      }
      return if partial { Classify::Partial } else { Classify::None };
    }

    // Data mode outside raw-text elements:
    check_exact!(b"<!--", TokKind::Comment);
    if self.foreign_depth > 0 {
      check_exact!(b"<![CDATA[", TokKind::Cdata);
    }
    if self.foreign_depth == 0 {
      check_tag!(b"<template", TokKind::OpenTemplate);
    }
    check_tag!(b"<svg", TokKind::OpenForeign);
    check_tag!(b"<math", TokKind::OpenForeign);
    if self.foreign_depth > 0 {
      check_tag!(b"</svg", TokKind::CloseForeign);
      check_tag!(b"</math", TokKind::CloseForeign);
    }
    for (pat, name) in [
      (&b"<textarea"[..], "textarea"),
      (b"<style", "style"),
      (b"<script", "script"),
      (b"<title", "title"),
      (b"<xmp", "xmp"),
      (b"<iframe", "iframe"),
      (b"<noembed", "noembed"),
      (b"<noframes", "noframes"),
      (b"<noscript", "noscript"),
      (b"<plaintext", "plaintext"),
    ] {
      check_tag!(pat, TokKind::OpenRaw(name));
    }
    if partial {
      return Classify::Partial;
    }
    if cand.len() >= 2 {
      match cand[1] {
        b'!' | b'?' => return Classify::Match(TokKind::BogusDecl, 2),
        b if b.is_ascii_alphabetic() => return Classify::Match(TokKind::GenericTag, 2),
        _ => {}
      }
    }
    Classify::None
  }

  fn apply_match(&mut self, kind: TokKind, tok: &str, out: &mut String) {
    match kind {
      TokKind::CloseTemplate => {
        if self.is_plain_html() && self.depth > 0 {
          self.depth -= 1;
          out.push_str(tok);
          self.mode = ScanMode::Tag { state: 1, quote: 0, pending: TagPending::None };
        } else {
          out.push_str("&lt;");
          out.push_str(&tok[1..]);
        }
      }
      TokKind::OpenTemplate => {
        out.push_str(tok);
        self.mode = ScanMode::Tag { state: 1, quote: 0, pending: TagPending::OpenTemplate };
      }
      TokKind::OpenForeign => {
        out.push_str(tok);
        self.mode = ScanMode::Tag { state: 1, quote: 0, pending: TagPending::OpenForeign };
      }
      TokKind::CloseForeign => {
        out.push_str(tok);
        self.mode = ScanMode::Tag { state: 1, quote: 0, pending: TagPending::CloseForeign };
      }
      TokKind::OpenRaw(rt) => {
        out.push_str(tok);
        self.mode = ScanMode::Tag { state: 1, quote: 0, pending: TagPending::OpenRaw(rt) };
      }
      TokKind::CloseRaw => {
        out.push_str(tok);
        self.mode = ScanMode::Tag { state: 1, quote: 0, pending: TagPending::CloseRaw };
      }
      TokKind::ScriptOpen => {
        out.push_str(tok);
        self.script_esc = 6;
      }
      TokKind::ScriptClose => {
        out.push_str(tok);
        self.script_esc = 3;
      }
      TokKind::Comment => {
        out.push_str(tok);
        if self.raw_tag == Some("script") {
          self.script_esc = 1;
        } else {
          self.mode = ScanMode::Comment { start: 0, dashes: 0 };
        }
      }
      TokKind::Cdata => {
        out.push_str(tok);
        self.mode = ScanMode::Cdata { brackets: 0 };
      }
      TokKind::BogusDecl => {
        out.push_str(tok);
        self.mode = ScanMode::BogusDecl;
      }
      TokKind::GenericTag => {
        out.push_str(tok);
        self.mode = ScanMode::Tag { state: 0, quote: 0, pending: TagPending::None };
      }
    }
  }

  fn finish_tag(&mut self, pending: TagPending, self_closing: bool) {
    self.mode = ScanMode::Data;
    match pending {
      TagPending::None => {}
      TagPending::OpenTemplate => self.depth += 1,
      TagPending::OpenForeign => {
        if !self_closing {
          self.foreign_depth += 1;
        }
      }
      TagPending::CloseForeign => self.foreign_depth = self.foreign_depth.saturating_sub(1),
      TagPending::OpenRaw(rt) => {
        self.raw_tag = Some(rt);
        self.script_esc = 0;
      }
      TagPending::CloseRaw => {
        self.raw_tag = None;
        self.script_esc = 0;
      }
    }
  }

  fn step_script_esc(&mut self, bytes: &[u8]) {
    for &c in bytes {
      self.script_esc = match (self.script_esc, c) {
        (1, b'-') => 2,
        (1, _) => 3,
        (2, b'-') => 5,
        (2, _) => 3,
        (3, b'-') => 4,
        (4 | 5, b'-') => 5,
        (3..=5, _) => 3,
        (6, b'-') => 7,
        (7 | 8, b'-') => 8,
        (6..=8, _) => 6,
        (other, _) => other,
      };
    }
  }

  fn step_comment(start: &mut u8, dashes: &mut u8, bytes: &[u8]) {
    let tail = if bytes.len() > 3 {
      *start = 2;
      *dashes = 0;
      &bytes[bytes.len() - 3..]
    } else {
      bytes
    };
    for &c in tail {
      if *start == 0 && c == b'-' {
        *start = 1;
      } else {
        *start = 2;
        *dashes = match (*dashes, c) {
          (_, b'-') => (*dashes + 1).min(2),
          (2, b'!') => 3,
          _ => 0,
        };
      }
    }
  }

  fn step_cdata(brackets: &mut u8, bytes: &[u8]) {
    let tail = if bytes.len() > 2 {
      *brackets = 0;
      &bytes[bytes.len() - 2..]
    } else {
      bytes
    };
    for &c in tail {
      *brackets = if c == b']' { (*brackets + 1).min(2) } else { 0 };
    }
  }

  fn scan_lt(&mut self, s: &str, pos: usize, out: &mut String) -> Option<usize> {
    let rem = &s.as_bytes()[pos..];
    let cand = &rem[..rem.len().min(11)];
    match self.classify(cand) {
      Classify::Partial => {
        self.buf[..cand.len()].copy_from_slice(cand);
        self.buf_len = cand.len() as u8;
        None
      }
      Classify::Match(kind, tok_len) => {
        self.apply_match(kind, &s[pos..pos + tok_len], out);
        Some(pos + tok_len)
      }
      Classify::None => {
        out.push('<');
        if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc > 0 {
          self.step_script_esc(b"<");
        }
        Some(pos + 1)
      }
    }
  }

  fn push_raw(&mut self, s: &str, out: &mut String) {
    let b = s.as_bytes();
    if b.is_empty() {
      return;
    }
    let mut i = 0usize;

    // Resolve any buffered prefix from the previous Html::Raw chunk.
    if self.buf_len > 0 {
      let old = self.buf_len as usize;
      let take = (11 - old).min(b.len());
      let mut tmp = [0u8; 11];
      tmp[..old].copy_from_slice(&self.buf[..old]);
      tmp[old..old + take].copy_from_slice(&b[..take]);
      let total = old + take;
      match self.classify(&tmp[..total]) {
        Classify::Partial => {
          self.buf[..total].copy_from_slice(&tmp[..total]);
          self.buf_len = total as u8;
          return;
        }
        Classify::Match(kind, tok_len) => {
          self.buf_len = 0;
          if tok_len >= old {
            let tok = std::str::from_utf8(&tmp[..tok_len]).expect("ascii token");
            self.apply_match(kind, tok, out);
            i = tok_len - old;
          } else {
            let tok = std::str::from_utf8(&tmp[..old]).expect("ascii prefix");
            self.apply_match(kind, tok, out);
          }
        }
        Classify::None => {
          let lit = std::str::from_utf8(&self.buf[..old]).expect("ascii prefix");
          out.push_str(lit);
          self.buf_len = 0;
        }
      }
    }

    while i < b.len() {
      match self.mode {
        ScanMode::Data => {
          if self.raw_tag == Some("script") && self.script_esc > 0 {
            let Some(rel) = memchr2(b'<', b'>', &b[i..]) else {
              self.step_script_esc(&b[i..]);
              out.push_str(&s[i..]);
              return;
            };
            let pos = i + rel;
            if pos > i {
              let tail_start = pos.saturating_sub(3).max(i);
              if tail_start > i {
                self.script_esc = if self.script_esc >= 6 { 6 } else { 3 };
              }
              self.step_script_esc(&b[tail_start..pos]);
              out.push_str(&s[i..pos]);
            }
            if b[pos] == b'>' {
              out.push('>');
              self.script_esc = if matches!(self.script_esc, 1 | 2 | 5 | 8) {
                0
              } else if self.script_esc >= 6 {
                6
              } else {
                3
              };
              i = pos + 1;
              continue;
            }
            i = pos;
          } else {
            let Some(rel) = memchr(b'<', &b[i..]) else {
              out.push_str(&s[i..]);
              return;
            };
            let pos = i + rel;
            if pos > i {
              out.push_str(&s[i..pos]);
            }
            i = pos;
          }
          let Some(next) = self.scan_lt(s, i, out) else { return };
          i = next;
        }
        ScanMode::Tag { mut state, mut quote, pending } => {
          if quote != 0 {
            let Some(rel) = memchr2(b'<', quote, &b[i..]) else {
              out.push_str(&s[i..]);
              return;
            };
            let pos = i + rel;
            out.push_str(&s[i..pos]);
            if b[pos] == quote {
              out.push(quote as char);
              self.mode = ScanMode::Tag { state: 1, quote: 0, pending };
              i = pos + 1;
            } else {
              let Some(next) = self.scan_lt(s, pos, out) else { return };
              i = next;
            }
            continue;
          }
          let start_i = i;
          while i < b.len() {
            let c = b[i];
            if c == b'>' {
              out.push_str(&s[start_i..=i]);
              self.finish_tag(pending, state == 6);
              i += 1;
              break;
            }
            if c == b'<' {
              out.push_str(&s[start_i..i]);
              self.mode = ScanMode::Tag { state: if state == 6 { 1 } else { state }, quote: 0, pending };
              let Some(next) = self.scan_lt(s, i, out) else { return };
              i = next;
              break;
            }
            if state <= 3 && c == b'/' {
              state = 6;
            } else if state == 4 && matches!(c, b'"' | b'\'') {
              quote = c;
              out.push_str(&s[start_i..=i]);
              self.mode = ScanMode::Tag { state: 1, quote, pending };
              i += 1;
              break;
            } else if c.is_ascii_whitespace() {
              state = if state == 2 {
                3
              } else if matches!(state, 0 | 5 | 6) {
                1
              } else {
                state
              };
            } else if matches!(state, 2 | 3) && c == b'=' {
              state = 4;
            } else if matches!(state, 1 | 3 | 6) {
              state = 2;
            } else if state == 4 {
              state = 5;
            }
            i += 1;
            if i == b.len() {
              out.push_str(&s[start_i..i]);
              self.mode = ScanMode::Tag { state, quote: 0, pending };
            }
          }
        }
        ScanMode::Comment { mut start, mut dashes } => {
          let Some(rel) = memchr2(b'<', b'>', &b[i..]) else {
            Self::step_comment(&mut start, &mut dashes, &b[i..]);
            out.push_str(&s[i..]);
            self.mode = ScanMode::Comment { start, dashes };
            return;
          };
          let pos = i + rel;
          if pos > i {
            Self::step_comment(&mut start, &mut dashes, &b[i..pos]);
            out.push_str(&s[i..pos]);
          }
          if b[pos] == b'>' {
            out.push('>');
            self.mode = if start < 2 || dashes >= 2 { ScanMode::Data } else { ScanMode::Comment { start: 2, dashes: 0 } };
            i = pos + 1;
          } else {
            self.mode = ScanMode::Comment { start: 2, dashes: 0 };
            let Some(next) = self.scan_lt(s, pos, out) else { return };
            i = next;
          }
        }
        ScanMode::BogusDecl => {
          let Some(rel) = memchr2(b'<', b'>', &b[i..]) else {
            out.push_str(&s[i..]);
            return;
          };
          let pos = i + rel;
          out.push_str(&s[i..pos]);
          if b[pos] == b'>' {
            out.push('>');
            self.mode = ScanMode::Data;
            i = pos + 1;
          } else {
            let Some(next) = self.scan_lt(s, pos, out) else { return };
            i = next;
          }
        }
        ScanMode::Cdata { mut brackets } => {
          let Some(rel) = memchr2(b'<', b'>', &b[i..]) else {
            Self::step_cdata(&mut brackets, &b[i..]);
            out.push_str(&s[i..]);
            self.mode = ScanMode::Cdata { brackets };
            return;
          };
          let pos = i + rel;
          if pos > i {
            Self::step_cdata(&mut brackets, &b[i..pos]);
            out.push_str(&s[i..pos]);
          }
          if b[pos] == b'>' {
            out.push('>');
            self.mode = if brackets >= 2 { ScanMode::Data } else { ScanMode::Cdata { brackets: 0 } };
            i = pos + 1;
          } else {
            self.mode = ScanMode::Cdata { brackets: 0 };
            let Some(next) = self.scan_lt(s, pos, out) else { return };
            i = next;
          }
        }
      }
    }
  }
}

fn is_protocol_relative(t: &str) -> bool {
  let mut b = t.bytes().filter(|c| !matches!(c, b'\t' | b'\n' | b'\r'));
  matches!((b.next(), b.next()), (Some(b'/' | b'\\'), Some(b'/' | b'\\')))
}
fn sanitize_url_slice(url: &str) -> &str {
  let t = url.trim_start_matches(|c: char| (c as u32) <= 0x20);
  let bad = |i| t.as_bytes()[i] == b':' && !is_safe_url_scheme(&t[..i]);
  if is_protocol_relative(t) || t.find([':', '/', '?', '#']).is_some_and(bad) { "about:blank" } else { t }
}
pub fn sanitize_url_attr(url: &str) -> Cow<'_, str> {
  Cow::Borrowed(sanitize_url_slice(url))
}
pub fn visit_sanitized_url_attr<E>(url: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  let sanitized = sanitize_url_slice(url);
  if !sanitized.is_empty() {
    emit(sanitized)?;
  }
  Ok(())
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
fn scan_srcset<E>(mut r: &str, mut on_part: impl FnMut(&str, bool) -> Result<(), E>) -> Result<(), E> {
  while !r.is_empty() {
    let (w, rest) = r.split_at(r.find(|c: char| !c.is_ascii_whitespace() && c != ',').unwrap_or(r.len()));
    if !w.is_empty() {
      on_part(w, false)?;
    }
    if rest.is_empty() {
      break;
    }
    let (u, t) = rest.split_at(rest.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rest.len()));
    let trimmed = u.trim_end_matches(',');
    let cl = sanitize_url_slice(trimmed);
    let changed = cl != trimmed;
    if changed || !cl.is_empty() {
      on_part(cl, changed)?;
    }
    let trailing = &u[trimmed.len()..];
    if !trailing.is_empty() {
      on_part(trailing, false)?;
    }
    let end = if trimmed.len() < u.len() { 0 } else { srcset_descriptor_end(t) };
    if end > 0 {
      on_part(&t[..end], false)?;
    }
    r = &t[end..];
  }
  Ok(())
}
pub fn visit_sanitized_srcset_attr<E>(srcset: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  scan_srcset(srcset, |seg, _| if seg.is_empty() { Ok(()) } else { emit(seg) })
}
pub fn sanitize_srcset_attr(srcset: &str) -> Cow<'_, str> {
  let (mut out, mut clean_len): (Option<String>, usize) = (None, 0);
  let Ok(()) = scan_srcset::<std::convert::Infallible>(srcset, |seg, changed| {
    if let Some(buf) = out.as_mut() {
      buf.push_str(seg);
    } else if changed {
      let mut buf = String::with_capacity(srcset.len().max(clean_len.saturating_add(seg.len())));
      buf.push_str(&srcset[..clean_len]);
      buf.push_str(seg);
      out = Some(buf);
    } else {
      clean_len += seg.len();
    }
    Ok(())
  });
  out.map_or(Cow::Borrowed(srcset), Cow::Owned)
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

/// Scans an HTML start-tag header starting immediately after `<`.
/// Returns `(header_before_close, rest_after_gt, self_closing)` while skipping quoted attribute values.
pub fn scan_tag_open(s: &str) -> Option<(&str, &str, bool)> {
  // States: 0=TagName, 1=BeforeAttrName, 2=AttrName, 3=AfterAttrName, 4=BeforeAttrVal, 5=UnquotedAttrVal.
  let (b, mut p, mut st) = (s.as_bytes(), 0, 0u8);
  while p < b.len() {
    let c = b[p];
    if c == b'>' {
      return Some((&s[..p], &s[p + 1..], false));
    }
    if st <= 3 && c == b'/' {
      if b.get(p + 1) == Some(&b'>') {
        return Some((&s[..p], &s[p + 2..], true));
      }
      st = 1;
    } else if st == 4 && matches!(c, b'"' | b'\'') {
      p += memchr(c, &b[p + 1..])? + 2;
      st = 1;
      continue;
    } else if c.is_ascii_whitespace() {
      st = if st == 2 {
        3
      } else if matches!(st, 0 | 5) {
        1
      } else {
        st
      };
    } else if matches!(st, 2 | 3) && c == b'=' {
      st = 4;
    } else if matches!(st, 1 | 3) {
      st = 2;
    } else if st == 4 {
      st = 5;
    }
    p += 1;
  }
  None
}

fn scan_gt_ending_with(src: &str, pred: impl Fn(&[u8]) -> bool) -> Option<usize> {
  let (b, mut i) = (src.as_bytes(), 0);
  while let Some(rel) = memchr(b'>', &b[i..]) {
    let gt = i + rel;
    if pred(&b[..gt]) {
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
  scan_gt_ending_with(c, |p| p.ends_with(b"--") || p.ends_with(b"--!")).map(|n| 4 + n)
}

/// Scans an HTML markup declaration (`<!...>` or `<?...>`, including comments and CDATA) starting at `<`.
/// Returns its byte length if properly terminated, or `None` if unclosed.
pub fn scan_markup_decl(src: &str) -> Option<usize> {
  let r = src.strip_prefix('<')?;
  if r.starts_with("!--") {
    scan_html_comment(src)
  } else if let Some(after) = r.strip_prefix("![CDATA[") {
    scan_gt_ending_with(after, |p| p.ends_with(b"]]")).map(|n| 9 + n)
  } else if r.starts_with(['!', '?']) {
    memchr(b'>', r.as_bytes()).map(|i| i + 2)
  } else {
    None
  }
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

fn scan_close_tag_inner(src: &str, tag: &str, exact: bool) -> CloseTagScan {
  let Some(rest) = src.strip_prefix("</") else { return CloseTagScan::NoMatch };
  if !(if exact { rest.starts_with(tag) } else { has_ascii_prefix(rest, tag.as_bytes()) }) {
    return CloseTagScan::NoMatch;
  }
  let after = &rest[tag.len()..];
  match after.as_bytes().first() {
    Some(b'>') => CloseTagScan::Matched(tag.len() + 3),
    Some(b) if b.is_ascii_whitespace() || *b == b'/' => scan_tag_open(after).map_or(CloseTagScan::NoGt, |(_, tail, _)| CloseTagScan::Matched(src.len() - tail.len())),
    _ => CloseTagScan::NoMatch,
  }
}

pub fn scan_close_tag_status(src: &str, tag: &str) -> CloseTagScan {
  scan_close_tag_inner(src, tag, false)
}
pub fn scan_close_tag_exact_status(src: &str, tag: &str) -> CloseTagScan {
  scan_close_tag_inner(src, tag, true)
}
pub fn scan_close_tag(src: &str, tag: &str) -> Option<usize> {
  match scan_close_tag_inner(src, tag, false) {
    CloseTagScan::Matched(n) => Some(n),
    _ => None,
  }
}
pub fn scan_close_tag_exact(src: &str, tag: &str) -> Option<usize> {
  match scan_close_tag_inner(src, tag, true) {
    CloseTagScan::Matched(n) => Some(n),
    _ => None,
  }
}

/// Finds the first `</tag([ \t\r\n\f/][^>]*)?>` closing tag in `src`, returning `(start_offset, end_offset)`
/// (applying HTML5 script-data comment rules for `script`).
pub fn find_raw_tag_close(src: &str, tag: &str) -> Option<(usize, usize)> {
  let (b, is_script, mut i, mut esc, mut esc_start) = (src.as_bytes(), tag.eq_ignore_ascii_case("script"), 0, 0u8, 0usize);
  while let Some(rel) = if esc == 0 { memchr(b'<', &b[i..]) } else { memchr2(b'<', b'>', &b[i..]) } {
    let pos = i + rel;
    if esc > 0 && b[pos] == b'>' {
      if pos >= esc_start + 2 && b[..pos].ends_with(b"--") {
        esc = 0;
      }
      i = pos + 1;
    } else if is_script && esc == 0 && src[pos..].starts_with("<!--") {
      let after = &src[pos + 4..];
      if after.starts_with('>') {
        i = pos + 5;
      } else if after.starts_with("->") {
        i = pos + 6;
      } else {
        (esc, esc_start, i) = (1, pos + 4, pos + 4);
      }
    } else if esc == 2 {
      if src[pos..].strip_prefix("</").is_some_and(|a| has_ascii_prefix(a, b"script") && is_tag_boundary(a, 6, false)) {
        (esc, esc_start, i) = (1, pos + 9, pos + 9);
      } else {
        i = pos + 1;
      }
    } else {
      match scan_close_tag_inner(&src[pos..], tag, false) {
        CloseTagScan::Matched(len) => return Some((pos, pos + len)),
        CloseTagScan::NoGt => return None,
        CloseTagScan::NoMatch if is_script && esc == 1 && has_ascii_prefix(&src[pos + 1..], b"script") && is_tag_boundary(&src[pos + 1..], 6, false) => {
          (esc, esc_start, i) = (2, pos + 8, pos + 8);
        }
        CloseTagScan::NoMatch => i = pos + 1,
      }
    }
  }
  None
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
