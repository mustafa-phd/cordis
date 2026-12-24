//! Escaped-by-default streaming server-side HTML renderer for Cordis.

#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits};
use futures_util::{
  FutureExt,
  future::{BoxFuture, join_all},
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
#[cfg(not(target_arch = "wasm32"))]
use std::{
  collections::hash_map::RandomState,
  hash::{BuildHasher, Hasher},
  sync::atomic::{AtomicU64, Ordering},
};

pub const MAX_HEAD_COLLECT_DEPTH: usize = 64;
pub const FALLBACK: &str = "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";
pub const DEFAULT_BOUNDARY_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_RENDER_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSING_TAIL: &str = "</body></html>";
const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=(function(){var hk;function k(e){var n=e.tagName;if(n==='TITLE')return 't';if(n==='META'){if(e.hasAttribute('charset'))return 'mc';var a=e.getAttribute('name');if(a!==null)return 'mn:'+a.toLowerCase();a=e.getAttribute('property');if(a!==null)return 'mp:'+a.toLowerCase();}if(n==='LINK'){var r=(e.getAttribute('rel')||'').toLowerCase();if(r==='canonical')return 'lc';var u=e.getAttribute('href');if(u!==null){if(r==='stylesheet')return 'e:s:'+u;if(r==='modulepreload')return 'e:m:'+u;if(r==='preload'){var t=e.getAttribute('as');return 'e:p:'+(t===null?'0':'1'+t.toLowerCase())+'\\x00'+u;}}}return '';}function mh(h){if(!document.head)return;if(!hk){hk=Object.create(null);for(var c=document.head.firstElementChild;c;c=c.nextElementSibling){var y=k(c);if(y)hk[y]=c;}}while(h.content.firstChild){var n=h.content.firstChild;if(n.nodeType===1){var y=k(n);if(y){if(y.slice(0,2)==='e:'&&hk[y]){n.remove();continue;}var ex=hk[y];if(ex&&ex.parentNode){ex.replaceWith(n);hk[y]=n;continue;}hk[y]=n;}}document.head.appendChild(n);}h.remove();}return function(i){var h=document.getElementById('cordis-head-'+i);if(h)mh(h);var t=document.getElementById('cordis-c-'+i),s=document.getElementById('cordis-s-'+i);if(t&&s){var end='/cordis-s-'+i,a=document.activeElement,f=false,n=s.nextSibling;while(n){if(n.nodeType===8&&n.nodeValue===end){n.remove();break;}if(a&&(n===a||(n.contains&&n.contains(a))))f=true;var nx=n.nextSibling;n.remove();n=nx;}var al=!!t.content.querySelector('[role=\"alert\"]'),e=null,fb=false;if(f){e=t.content.querySelector('a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])');if(!e){e=t.content.firstElementChild;fb=true;}}s.replaceWith(t.content);t.remove();if(e){if(fb)e.setAttribute('tabindex','-1');if(e.focus)e.focus({preventScroll:true});}if(!al&&document.body){var lr=document.getElementById('cordis-live');if(!lr){lr=document.createElement('div');lr.id='cordis-live';lr.setAttribute('role','status');lr.setAttribute('aria-live','polite');lr.setAttribute('aria-atomic','true');lr.style.cssText='position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap';document.body.appendChild(lr);}lr.textContent='';setTimeout(function(){lr.textContent='Content updated';},0);}}if(document.currentScript)document.currentScript.remove();};})();if(document.currentScript)document.currentScript.remove();";
const ISLAND_RUNTIME_BODY: &str = "if(!customElements.get('cordis-island')){(function(){var q=Object.create(null);function enq(n,e){var s=q[n];if(!s)q[n]=s=new Set();s.add(e);e._p=n;}function deq(e){var n=e._p;if(n){var s=q[n];if(s){s.delete(e);if(!s.size)delete q[n];}e._p=null;}}function fl(n){var s=q[n];if(!s)return;delete q[n];s.forEach(function(e){e._p=null;if(e.isConnected)e._y();});}function wrap(r){return typeof Proxy==='function'?new Proxy(r,{set:function(t,k,v){t[k]=v;if(typeof v==='function')fl(k);return true;}}):r;}var b0=window.$cordisIslands;window.$cordisIslands=wrap(b0&&typeof b0==='object'?b0:Object.create(null));window.$cordisRegisterIsland=function(n,fn){var r=window.$cordisIslands;if(!r||typeof r!=='object')r=window.$cordisIslands=wrap(Object.create(null));r[n]=fn;if(typeof fn==='function')fl(n);};if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',function(){var r=window.$cordisIslands;if(!r)return;var ks=Object.keys(q);for(var i=0;i<ks.length;i++){var k=ks[i];if(Object.prototype.hasOwnProperty.call(r,k)&&typeof r[k]==='function')fl(k);}},{once:true});customElements.define('cordis-island',class extends HTMLElement{connectedCallback(){if(this._h)return;this._x();deq(this);var t=this,c=t.getAttribute('data-cordis-client')||'load';if(c==='idle'){if(window.requestIdleCallback){var i=requestIdleCallback(function(){t._y();});t._c=function(){cancelIdleCallback(i);};}else{var i=setTimeout(function(){t._y();},1);t._c=function(){clearTimeout(i);};}}else if(c==='visible'){if(window.IntersectionObserver){var mg=t.getAttribute('data-cordis-margin');var o=new IntersectionObserver(function(es){for(var i=0;i<es.length;i++)if(es[i].isIntersecting){t._y();break;}},mg?{rootMargin:mg}:undefined);o.observe(t);t._c=function(){o.disconnect();};}else t._y();}else if(c==='media'){var mq=t.getAttribute('data-cordis-media');if(mq&&window.matchMedia){var m=matchMedia(mq);if(m.matches)t._y();else{var f=function(e){if(e.matches)t._y();};m.addEventListener('change',f);t._c=function(){m.removeEventListener('change',f);};}}else t._y();}else t._y();}disconnectedCallback(){this._x();deq(this);}_x(){if(this._c){this._c();this._c=null;}}_y(){if(this._h)return;this._x();var n=this.getAttribute('data-cordis-island'),r=window.$cordisIslands,fn=n&&r&&Object.prototype.hasOwnProperty.call(r,n)&&r[n];if(typeof fn==='function'){deq(this);if(!this.isConnected)return;this._h=1;var p=this.getAttribute('data-cordis-props'),b;if(p){var s=atob(p);b=new Uint8Array(s.length);for(var i=0;i<s.length;i++)b[i]=s.charCodeAt(i);}else b=new Uint8Array(0);fn(this,b,{client:this.getAttribute('data-cordis-client'),media:this.getAttribute('data-cordis-media'),only:this.getAttribute('data-cordis-only'),margin:this.getAttribute('data-cordis-margin')});}else if(n&&this.isConnected)enq(n,this);}});})();}document.currentScript&&document.currentScript.remove();";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
  m.lock().unwrap_or_else(|e| e.into_inner())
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
    if let Self::Element { attrs, .. } = &mut self {
      attrs.push((name.into(), value.into()));
    }
    self
  }
  pub fn child(self, child: impl Into<Self>) -> Self {
    self.children([child])
  }
  pub fn children(mut self, items: impl IntoIterator<Item = impl Into<Self>>) -> Self {
    if let Self::Element { children, .. } = &mut self {
      children.extend(items.into_iter().map(Into::into));
    }
    self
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

macro_rules! impl_from {
  ($($t:ty => $to:ty: |$v:ident| $e:expr);* $(;)?) => {$(impl From<$t> for $to { fn from($v: $t) -> Self { $e } })*};
}
impl_from!(
  String => HtmlNode: |s| HtmlNode::Text(s);
  &str => HtmlNode: |s| HtmlNode::Text(s.to_owned());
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
  let css = css.into();
  let esc = match escape_style(&css) {
    Cow::Borrowed(_) => css,
    Cow::Owned(s) => Cow::Owned(s),
  };
  h("style").child(Html::Raw(esc))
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
    if let Html::Element(_, a, _) = &mut self {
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

#[derive(Clone, PartialEq, Eq, Hash)]
enum HeadKey {
  Title,
  Charset,
  Canonical,
  MetaName(String),
  MetaProp(String),
  Stylesheet(String),
  ModulePreload(String),
  Preload(Option<String>, String),
}
impl HeadKey {
  const fn emit_once(&self) -> bool {
    matches!(self, Self::Stylesheet(_) | Self::ModulePreload(_) | Self::Preload(_, _))
  }
}
fn head_key(node: &Html) -> Option<HeadKey> {
  let Html::Element(tag, attrs, _) = node else { return None };
  let attr = |t| attrs.iter().find_map(|(k, v)| k.eq_ignore_ascii_case(t).then_some(v.as_ref()));
  match lower_ascii(tag, &mut [0; 16])? {
    b"title" => Some(HeadKey::Title),
    b"meta" if attr("charset").is_some() => Some(HeadKey::Charset),
    b"meta" => attr("name").map(|n| HeadKey::MetaName(n.to_ascii_lowercase())).or_else(|| attr("property").map(|p| HeadKey::MetaProp(p.to_ascii_lowercase()))),
    b"link" => match lower_ascii(attr("rel")?, &mut [0; 16])? {
      b"canonical" => Some(HeadKey::Canonical),
      b"stylesheet" => Some(HeadKey::Stylesheet(attr("href")?.to_owned())),
      b"modulepreload" => Some(HeadKey::ModulePreload(attr("href")?.to_owned())),
      b"preload" => Some(HeadKey::Preload(attr("as").map(str::to_ascii_lowercase), attr("href")?.to_owned())),
      _ => None,
    },
    _ => None,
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
struct HeadCollector(Vec<Html>, HashMap<HeadKey, usize>);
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
          o => match head_key(&o) {
            None => self.0.push(o),
            Some(k) => match self.1.get(&k).copied() {
              Some(i) if !k.emit_once() => self.0[i] = o,
              Some(_) => {}
              None => {
                self.1.insert(k, self.0.len());
                self.0.push(o);
              }
            },
          },
        }
      }
    }
  }
  fn filter_emit_once(mut self, em: &mut HashSet<HeadKey>) -> Vec<Html> {
    let mut drop_idx: Option<Vec<bool>> = None;
    for (k, i) in self.1 {
      if k.emit_once() && !em.insert(k) {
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
    let futs: Vec<_> = self
      .0
      .iter()
      .enumerate()
      .filter_map(|(i, e)| match e {
        HeadHook::Async(h) => {
          let fut = h(info);
          Some(await_timeout(async move { Ok(fut.await) }, opts.boundary_timeout, opts.render_timeout, "head hook", i as u64))
        }
        HeadHook::Sync(_) => None,
      })
      .collect();
    if futs.is_empty() {
      return Ok(self.collect(info));
    }
    let mut resolved = join_all(futs).await.into_iter();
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
      Self::Link { rel, href } => h("link").attr("rel", rel).attr("href", sanitize_url_slice(&href).to_owned()),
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
        let Some(canonical_tag) = allowlisted_fragment_tag(&tag) else { return Html::Empty };
        let clean_attrs = attrs
          .into_iter()
          .filter(|(k, _)| valid_name(k) && (is_allowed_fragment_attr(k) || has_ascii_prefix(k, b"aria-") || has_ascii_prefix(k, b"data-")))
          .map(|(k, v)| (Cow::Owned(if k.bytes().any(|b| b.is_ascii_uppercase()) { k.to_ascii_lowercase() } else { k }), Cow::Owned(v)))
          .collect();
        Html::Element(canonical_tag, clean_attrs, if is_void_tag(canonical_tag) { Vec::new() } else { children.into_iter().map(IntoHtml::into_html).collect() })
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
    Ok(if self.head.is_empty() { body } else { fragment([Html::Head(self.head.into_iter().map(IntoHtml::into_html).collect()), body]) })
  }
}

fn write_void_elem(out: &mut String, tag: &str, attrs: &[(&str, &str)]) {
  out.extend(["<", tag]);
  for &(k, v) in attrs {
    write_attr(out, k, v);
  }
  out.push('>');
}
pub fn render_head_elements(elements: &[HeadElement]) -> String {
  let mut out = String::new();
  for el in elements {
    match el {
      HeadElement::Meta { name, content } => write_void_elem(&mut out, "meta", &[("name", name), ("content", content)]),
      HeadElement::Link { rel, href } => write_void_elem(&mut out, "link", &[("rel", rel), ("href", sanitize_url_slice(href))]),
      HeadElement::Style(css) => {
        out.push_str("<style>");
        write_escaped_style(css, &mut out);
        out.push_str("</style>");
      }
    }
  }
  out
}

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
  fn set_header_locked(g: &mut ResponseMetaState, name: String, value: String, replace: bool) {
    if replace {
      g.headers.retain(|(_, k, _)| !k.eq_ignore_ascii_case(&name));
    }
    g.headers.push((replace, name, value));
  }
  fn push_header(&self, name: String, value: String, replace: bool) -> bool {
    is_valid_http_token(&name) && is_valid_http_field_value(&value) && self.mutate(|g| Self::set_header_locked(g, name, value, replace))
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
        Self::set_header_locked(g, "location".into(), location, true);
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
  #[default]
  PerRequest,
  Disabled,
}

/// Attempts to generate a fresh 128-bit cryptographic CSP nonce encoded as URL-safe base64 without padding.
#[cfg(not(target_arch = "wasm32"))]
pub fn try_generate_csp_nonce() -> Result<String, SsrError> {
  let mut bytes = [0u8; 16];
  getrandom::fill(&mut bytes).map_err(|e| SsrError::Deferred(format!("OS CSPRNG failed: {e}")))?;
  Ok(URL_SAFE_NO_PAD.encode(bytes))
}
/// Generates a fresh 128-bit cryptographic CSP nonce encoded as URL-safe base64 without padding.
#[cfg(not(target_arch = "wasm32"))]
pub fn generate_csp_nonce() -> String {
  try_generate_csp_nonce().unwrap_or_else(|_| {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut bytes = [0u8; 16];
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let (mut h1, mut h2) = (RandomState::new().build_hasher(), RandomState::new().build_hasher());
    h1.write_u64(n);
    h2.write_u64(n.wrapping_add(1));
    bytes[..8].copy_from_slice(&h1.finish().to_le_bytes());
    bytes[8..].copy_from_slice(&h2.finish().to_le_bytes());
    URL_SAFE_NO_PAD.encode(bytes)
  })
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
    let nonce = (self.nonce_policy == NoncePolicy::PerRequest).then(try_generate_csp_nonce).and_then(Result::ok);
    #[cfg(target_arch = "wasm32")]
    let nonce = None;
    copy.nonce = nonce;
    copy
  }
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
#[cfg(not(target_arch = "wasm32"))]
fn make_to(opts: &RenderOptions) -> To {
  if tokio::runtime::Handle::try_current().is_err() { (None, None) } else { (opts.boundary_timeout, opts.render_timeout.map(|d| tokio::time::Instant::now() + d)) }
}
#[cfg(target_arch = "wasm32")]
fn make_to(opts: &RenderOptions) -> To {
  (opts.boundary_timeout, ())
}

fn write_attr(o: &mut String, name: &str, val: &str) {
  o.extend([" ", name, "=\""]);
  write_escaped_attr(val, o);
  o.push('"');
}
fn write_island_open_prefix(n: &str, d: Option<&ClientDirective>, o: &mut String) {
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
}
pub fn write_island_open_with_encoded_props(n: &str, p: &str, d: Option<&ClientDirective>, o: &mut String) {
  write_island_open_prefix(n, d, o);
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
    Html::Text(s) | Html::Raw(s) => s.len(),
    Html::Fragment(v) if matches!(v.first(), Some(Html::Raw(r)) if has_ascii_prefix(r, b"<!doctype html>")) => 4096,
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
fn flush_tmpl(t: &mut Option<&mut TemplateScanState>, out: &mut String) {
  if let Some(s) = t.as_deref_mut() {
    s.flush(out);
  }
}
fn walk_v<I>(v: I, o: &mut String, h: Option<&mut HeadState>, t: Option<&mut TemplateScanState>, p: Option<&mut Pend>, has_island: &mut bool)
where
  I: IntoIterator<Item = Html>,
  I::IntoIter: DoubleEndedIterator + ExactSizeIterator,
{
  let it = v.into_iter();
  let mut st = Vec::with_capacity(it.len());
  st.extend(it.rev().map(Frame::Node));
  walk(&mut st, o, h, t, Mode::Ooo(p), has_island);
}
fn write_elem_attrs(attrs: &Attrs, out: &mut String) {
  for (n, v) in attrs {
    if !valid_name(n) || is_event_handler_attr(n) || is_srcdoc_attr(n) {
      continue;
    }
    if is_url_attr(n) {
      write_attr(out, n, sanitize_url_slice(v));
    } else if is_srcset_attr(n) {
      out.extend([" ", n.as_ref(), "=\""]);
      let Ok(()) = visit_sanitized_srcset_attr::<std::convert::Infallible>(v, |seg| {
        write_escaped_attr(seg, out);
        Ok(())
      });
      out.push('"');
    } else {
      write_attr(out, n, v);
    }
  }
}
fn walk(st: &mut Vec<Frame>, out: &mut String, mut head: Option<&mut HeadState>, mut tmpl: Option<&mut TemplateScanState>, mut mode: Mode<'_>, has_island: &mut bool) {
  while let Some(f) = st.pop() {
    match f {
      Frame::Close(t) => {
        if let Some(s) = tmpl.as_deref_mut() {
          s.flush(out);
          s.on_element_close(t, out);
        } else {
          out.extend(["</", t, ">"]);
        }
      }
      Frame::EndSlot(id) => {
        flush_tmpl(&mut tmpl, out);
        let _ = write!(out, "<!--/cordis-s-{id}-->");
      }
      Frame::Node(Html::Empty) => {}
      Frame::Node(Html::Text(t)) => {
        flush_tmpl(&mut tmpl, out);
        write_escaped_text(&t, out);
      }
      Frame::Node(Html::Raw(r)) => {
        if let Some(s) = tmpl.as_deref_mut() {
          s.push_raw(&r, out);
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
        flush_tmpl(&mut tmpl, out);
        out.extend(["<", tag]);
        write_elem_attrs(&attrs, out);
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
            if let Some(s) = tmpl.as_deref_mut() {
              s.on_element_open(tag);
            }
            st.push(Frame::Close(tag));
            push_rev(st, ch);
          }
        }
      }
      Frame::Node(Html::Island(name, props, dir, ch)) => {
        flush_tmpl(&mut tmpl, out);
        *has_island = true;
        write_island_open_prefix(&name, dir.as_ref(), out);
        out.push_str(" data-cordis-props=\"");
        STANDARD.encode_string(&props, out);
        out.push_str("\">");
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
            flush_tmpl(&mut tmpl, out);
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
      p.extend([head.as_str(), post.as_str()]);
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
fn write_script_open(out: &mut String, nonce: Option<&str>) {
  out.push_str("<script");
  if let Some(n) = nonce {
    write_attr(out, "nonce", n);
  }
  out.push('>');
}
fn maybe_append_island_runtime(html: &mut String, has_island: bool, nonce: Option<&str>) {
  if !has_island {
    return;
  }
  let tail = html.ends_with(CLOSING_TAIL);
  if tail {
    html.truncate(html.len() - CLOSING_TAIL.len());
  }
  write_script_open(html, nonce);
  html.extend([ISLAND_RUNTIME_BODY, "</script>", if tail { CLOSING_TAIL } else { "" }]);
}
fn write_template<I>(id_attr: impl fmt::Display, nodes: I, head: Option<&mut HeadState>, out: &mut String, p: Option<&mut Pend>, has_island: &mut bool)
where
  I: IntoIterator<Item = Html>,
  I::IntoIter: DoubleEndedIterator + ExactSizeIterator,
{
  let _ = write!(out, "<template {id_attr}>");
  let mut state = TemplateScanState::default();
  walk_v(nodes, out, head, Some(&mut state), p, has_island);
  state.finish(out);
  out.push_str("</template>");
}
fn write_slot(id: u64, body: Html, open: &str, em: &mut HashSet<HeadKey>, out: &mut String, mut p: Option<&mut Pend>, island_emitted: &mut bool) {
  let (mut hs, mut has_island) = (HeadState::default(), false);
  write_template(format_args!("id=\"cordis-c-{id}\" data-cordis-c=\"{id}\""), [body], Some(&mut hs), out, p.as_deref_mut(), &mut has_island);
  let nodes = hs.hoisted.filter_emit_once(em);
  if !nodes.is_empty() {
    write_template(format_args!("id=\"cordis-head-{id}\""), nodes, None, out, p, &mut has_island);
  }
  if has_island && !*island_emitted {
    *island_emitted = true;
    out.extend([open, ISLAND_RUNTIME_BODY, "</script>"]);
  }
  let _ = write!(out, "{open}$cordisRC({id})</script>");
}

#[derive(Default)]
struct StreamCore {
  nid: u64,
  inf: InFlight,
  err_fbs: HashMap<u64, Html>,
  island_emitted: bool,
  to: To,
  mode: ErrorMode,
  fb: Option<ErrorFallback>,
}
impl StreamCore {
  fn new(opts: &RenderOptions, nid: u64, island_emitted: bool) -> Self {
    Self { nid, to: make_to(opts), mode: opts.error_mode, fb: opts.error_fallback.clone(), island_emitted, ..Self::default() }
  }
  fn spawn(&mut self, ps: Vec<PendItem>, mut act: Option<&mut BTreeSet<u64>>) {
    let to = self.to;
    for (id, err_fb, content) in ps {
      if let Some(a) = act.as_deref_mut() {
        a.insert(id);
      }
      if let Some(efb) = err_fb {
        self.err_fbs.insert(id, efb);
      }
      self.inf.push(async move { (id, await_timeout(content, to.0, remaining(to), "boundary", id).await) }.boxed());
    }
  }
  fn fallback_html(&self, err: &SsrError) -> Cow<'static, str> {
    self.fb.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(err)))
  }
}

struct OooState {
  queued: Option<Result<String, SsrError>>,
  tail: Option<String>,
  open: String,
  act: BTreeSet<u64>,
  em: HashSet<HeadKey>,
  core: StreamCore,
}
fn out_of_order_stream(html: Html, opts: RenderOptions) -> HtmlStream {
  let (mut shell, mut hs, mut pend, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), 0u64), false);
  walk_v([html], &mut shell, Some(&mut hs), None, Some(&mut pend), &mut has_island);
  let em: HashSet<HeadKey> = hs.hoisted.1.keys().filter(|k| k.emit_once()).cloned().collect();
  let mut head_html = String::new();
  walk_v(hs.hoisted.0, &mut head_html, None, None, Some(&mut pend), &mut has_island);
  let (pending, nid) = pend;
  if pending.is_empty() {
    let mut init = assemble_head(hs.pre, head_html, shell, 0);
    maybe_append_island_runtime(&mut init, has_island, opts.nonce.as_deref());
    return Box::pin(iter((!init.is_empty()).then_some(Ok(init))));
  }
  let mut open = String::with_capacity(opts.nonce.as_ref().map_or(8, |n| n.len() + 18));
  write_script_open(&mut open, opts.nonce.as_deref());
  let tail = shell.ends_with(CLOSING_TAIL).then(|| shell.split_off(shell.len() - CLOSING_TAIL.len()));
  let extra = open.len() + SWAP_RUNTIME_BODY.len() + 9 + usize::from(has_island) * (open.len() + ISLAND_RUNTIME_BODY.len() + 9);
  let mut init = assemble_head(hs.pre, head_html, shell, extra);
  init.extend([open.as_str(), SWAP_RUNTIME_BODY, "</script>"]);
  if has_island {
    init.extend([open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
  }
  let mut st = OooState { queued: (!init.is_empty()).then_some(Ok(init)), tail, open, act: BTreeSet::new(), em, core: StreamCore::new(&opts, nid, has_island) };
  st.core.spawn(pending, Some(&mut st.act));
  Box::pin(unfold(st, |mut s| async move {
    if let Some(r) = s.queued.take() {
      return Some((r, s));
    }
    let Some((id, res)) = s.core.inf.next().await else {
      return s.tail.take().map(|t| (Ok(t), s));
    };
    let slot_fb = s.core.err_fbs.remove(&id);
    let node = match res {
      Err(e) if s.core.mode == ErrorMode::Strict => {
        (s.core.inf, s.queued) = (InFlight::new(), Some(Err(e)));
        s.core.err_fbs.clear();
        let mut c = String::new();
        for rid in std::mem::take(&mut s.act) {
          write_slot(rid, raw(FALLBACK), &s.open, &mut s.em, &mut c, None, &mut s.core.island_emitted);
        }
        c.push_str(s.tail.take().as_deref().unwrap_or(""));
        return Some((Ok(c), s));
      }
      r => {
        s.act.remove(&id);
        r.unwrap_or_else(|e| slot_fb.unwrap_or_else(|| raw(s.core.fallback_html(&e))))
      }
    };
    let (mut chunk, mut pend) = (String::new(), (Vec::new(), s.core.nid));
    write_slot(id, node, &s.open, &mut s.em, &mut chunk, Some(&mut pend), &mut s.core.island_emitted);
    s.core.nid = pend.1;
    s.core.spawn(pend.0, Some(&mut s.act));
    if s.core.inf.is_empty() {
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
  nonce: Option<String>,
  core: StreamCore,
  ready: HashMap<u64, Result<Vec<Seg>, SsrError>>,
}
impl InOrderState {
  fn from_html(html: Html, opts: &RenderOptions) -> Self {
    let mut state = Self { out: String::with_capacity(initial_capacity(&html)), nonce: opts.nonce.clone(), core: StreamCore::new(opts, 0, false), ..Self::default() };
    state.q = VecDeque::from(state.walk(html));
    state
  }
  fn walk(&mut self, html: Html) -> Vec<Seg> {
    let (mut st, mut segs, mut pend, mut tail) = (vec![Frame::Node(html)], Vec::new(), (Vec::new(), self.core.nid), String::new());
    walk(&mut st, &mut tail, None, None, Mode::InOrder(&mut segs, &mut pend), &mut self.has_island);
    if !tail.is_empty() {
      segs.push(Seg::Html(tail));
    }
    self.core.nid = pend.1;
    self.core.spawn(pend.0, None);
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
          Some(Err(e)) if self.core.mode == ErrorMode::Strict => return DrainStop::StrictErr(id, e),
          Some(Err(e)) => {
            if let Some(node) = self.core.err_fbs.remove(&id) {
              walk_v([node], out, None, None, None, &mut self.has_island);
            } else {
              out.push_str(&self.core.fallback_html(&e));
            }
          }
          Some(Ok(segs)) => {
            self.core.err_fbs.remove(&id);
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
    let Some((id, res)) = self.core.inf.next().await else { return false };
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
    if is_final && self.has_island && !self.core.island_emitted {
      self.core.island_emitted = true;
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
  render_to_string_with_options(html, &RenderOptions::default()).await.unwrap_or_default()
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
  Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
}

#[inline]
fn is_valid_http_token(s: &str) -> bool {
  !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'))
}
#[inline]
fn is_valid_http_field_value(value: &str) -> bool {
  value.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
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
  s.as_bytes().get(..prefix.len()).is_some_and(|h| h.eq_ignore_ascii_case(prefix))
}
fn name_len(s: &str) -> usize {
  s.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')).count()
}
pub fn html_tag_name_len(s: &str) -> usize {
  if s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) { 1 + name_len(&s[1..]) } else { 0 }
}
#[inline]
fn is_boundary_byte(c: u8) -> bool {
  c.is_ascii_whitespace() || matches!(c, b'/' | b'>')
}
fn is_tag_boundary(s: &str, n: usize, allow_eof: bool) -> bool {
  s.as_bytes().get(n).map_or(allow_eof, |&c| is_boundary_byte(c))
}

fn allowlisted_fragment_tag(tag: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &[
    "a", "abbr", "address", "article", "aside", "b", "bdi", "bdo", "blockquote", "br", "caption", "cite", "code", "col", "colgroup", "data", "dd", "del", "details", "dfn", "div", "dl", "dt", "em",
    "figcaption", "figure", "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "i", "img", "ins", "kbd", "li", "main", "mark", "nav", "ol", "p", "picture", "pre", "q", "rp",
    "rt", "ruby", "s", "samp", "search", "section", "small", "span", "strong", "sub", "summary", "sup", "table", "tbody", "td", "tfoot", "th", "thead", "time", "tr", "u", "ul", "var", "wbr",
  ];
  let mut buf = [0; 16];
  let low = lower_ascii(tag, &mut buf)?;
  ALLOWED.binary_search_by(|cand| cand.as_bytes().cmp(low)).ok().map(|i| ALLOWED[i])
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

fn write_rep(s: &str, mut p: usize, o: &mut String, find: fn(&str, usize) -> Option<usize>, emit: fn(&str, usize, &mut String) -> usize) {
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
fn esc_script_json_char(s: &str, p: usize, o: &mut String) -> usize {
  let Some(c) = s[p..].chars().next() else { return 0 };
  o.push_str(match c {
    '<' => r"\u003c",
    '>' => r"\u003e",
    '&' => r"\u0026",
    '\u{2028}' => r"\u2028",
    _ => r"\u2029",
  });
  c.len_utf8()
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
  escape_script_json, write_escaped_script_json, |s: &str, i: usize| s[i..].find(['<', '>', '&', '\u{2028}', '\u{2029}']).map(|r| i + r), esc_script_json_char;
);

const RAW_TAGS: &[&str] = &["textarea", "style", "script", "title", "xmp", "iframe", "noembed", "noframes", "noscript", "plaintext"];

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
  Tag(u8, u8, TagPending),
  Comment(u8, u8),
  BogusDecl,
  Cdata(u8),
}
#[derive(Clone, Copy)]
enum TokKind {
  CloseTemplate,
  Tag(TagPending),
  ScriptEsc(u8),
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

#[inline]
fn step_tag_attr_state(st: u8, c: u8) -> u8 {
  if c.is_ascii_whitespace() {
    match st {
      2 => 3,
      0 | 5 | 6 => 1,
      _ => st,
    }
  } else if matches!(st, 2 | 3) && c == b'=' {
    4
  } else if matches!(st, 1 | 3 | 6) {
    2
  } else if st == 4 {
    5
  } else {
    st
  }
}
fn match_tag_prefix(cand: &[u8], pre: &[u8], tag: &[u8]) -> Option<bool> {
  let total = pre.len() + tag.len();
  let n = cand.len().min(total);
  let p = n.min(pre.len());
  if cand[..p] != pre[..p] || !cand[p..n].eq_ignore_ascii_case(&tag[..n - p]) {
    return None;
  }
  if cand.len() <= total { Some(false) } else { is_boundary_byte(cand[total]).then_some(true) }
}
fn match_exact(cand: &[u8], target: &[u8]) -> Option<bool> {
  let n = cand.len().min(target.len());
  (cand[..n] == target[..n]).then_some(cand.len() >= target.len())
}
fn is_foreign_tag(tag: &str) -> bool {
  tag.eq_ignore_ascii_case("svg") || tag.eq_ignore_ascii_case("math")
}
fn advance(s: &str, i: usize, delim: u8, out: &mut String) -> Option<(usize, bool)> {
  let b = s.as_bytes();
  let Some(rel) = memchr2(b'<', delim, &b[i..]) else {
    out.push_str(&s[i..]);
    return None;
  };
  let pos = i + rel;
  out.push_str(&s[i..pos]);
  Some((pos, b[pos] == delim))
}
fn step_comment(start: &mut u8, dashes: &mut u8, bytes: &[u8]) {
  let tail = if bytes.len() > 3 {
    (*start, *dashes) = (2, 0);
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
  fn on_element_open(&mut self, tag: &str) {
    if self.raw_tag.is_some() {
      return;
    }
    let pending = if self.foreign_depth == 0 && tag.eq_ignore_ascii_case("template") {
      TagPending::OpenTemplate
    } else if is_foreign_tag(tag) {
      TagPending::OpenForeign
    } else if let Some(&rt) = RAW_TAGS.iter().find(|&&t| tag.eq_ignore_ascii_case(t)) {
      TagPending::OpenRaw(rt)
    } else {
      return;
    };
    self.finish_tag(pending, false);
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
        (self.raw_tag, self.script_esc) = (None, 0);
      }
    } else if self.raw_tag.is_some_and(|rt| rt != "plaintext" && tag.eq_ignore_ascii_case(rt)) {
      self.raw_tag = None;
    } else if self.raw_tag.is_none() && is_foreign_tag(tag) {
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
    let text = String::from_utf8_lossy(slice);
    if slice.eq_ignore_ascii_case(b"</template") {
      out.extend(["&lt;", &text[1..]]);
    } else {
      out.push_str(&text);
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
    let mut check = |pre: &[u8], name: &[u8], exact: bool, kind: TokKind| {
      let (res, len) = if exact { (match_exact(cand, pre), pre.len()) } else { (match_tag_prefix(cand, pre, name), pre.len() + name.len()) };
      match res {
        Some(true) => Some(Classify::Match(kind, len)),
        Some(false) => {
          partial = true;
          None
        }
        None => None,
      }
    };
    if let Some(m) = check(b"</", b"template", false, TokKind::CloseTemplate) {
      return m;
    }
    if self.mode != ScanMode::Data {
      return if partial { Classify::Partial } else { Classify::None };
    }
    if let Some(rt) = self.raw_tag {
      let m = match (rt, self.script_esc) {
        ("script", 0) => check(b"<!--", b"", true, TokKind::Comment).or_else(|| check(b"</", b"script", false, TokKind::Tag(TagPending::CloseRaw))),
        ("script", 1..=5) => check(b"</", b"script", false, TokKind::Tag(TagPending::CloseRaw)).or_else(|| check(b"<", b"script", false, TokKind::ScriptEsc(6))),
        ("script", _) => check(b"</", b"script", false, TokKind::ScriptEsc(3)),
        ("plaintext", _) => None,
        _ => check(b"</", rt.as_bytes(), false, TokKind::Tag(TagPending::CloseRaw)),
      };
      return m.unwrap_or(if partial { Classify::Partial } else { Classify::None });
    }
    if let Some(m) = check(b"<!--", b"", true, TokKind::Comment)
      .or_else(|| (self.foreign_depth > 0).then(|| check(b"<![CDATA[", b"", true, TokKind::Cdata)).flatten())
      .or_else(|| (self.foreign_depth == 0).then(|| check(b"<", b"template", false, TokKind::Tag(TagPending::OpenTemplate))).flatten())
      .or_else(|| check(b"<", b"svg", false, TokKind::Tag(TagPending::OpenForeign)))
      .or_else(|| check(b"<", b"math", false, TokKind::Tag(TagPending::OpenForeign)))
      .or_else(|| {
        (self.foreign_depth > 0).then(|| check(b"</", b"svg", false, TokKind::Tag(TagPending::CloseForeign)).or_else(|| check(b"</", b"math", false, TokKind::Tag(TagPending::CloseForeign)))).flatten()
      })
    {
      return m;
    }
    for &rt in RAW_TAGS {
      if let Some(m) = check(b"<", rt.as_bytes(), false, TokKind::Tag(TagPending::OpenRaw(rt))) {
        return m;
      }
    }
    if partial {
      return Classify::Partial;
    }
    match cand.get(1) {
      Some(b'!' | b'?') => Classify::Match(TokKind::BogusDecl, 2),
      Some(b) if b.is_ascii_alphabetic() => Classify::Match(TokKind::GenericTag, 2),
      _ => Classify::None,
    }
  }
  fn apply_match(&mut self, kind: TokKind, tok: &str, out: &mut String) {
    if let TokKind::CloseTemplate = kind {
      if self.mode == ScanMode::Data && self.raw_tag.is_none() && self.foreign_depth == 0 && self.depth > 0 {
        self.depth -= 1;
        out.push_str(tok);
        self.mode = ScanMode::Tag(1, 0, TagPending::None);
      } else {
        out.extend(["&lt;", &tok[1..]]);
      }
      return;
    }
    out.push_str(tok);
    match kind {
      TokKind::CloseTemplate => {}
      TokKind::Tag(p) => self.mode = ScanMode::Tag(1, 0, p),
      TokKind::ScriptEsc(v) => self.script_esc = v,
      TokKind::Comment if self.raw_tag == Some("script") => self.script_esc = 1,
      TokKind::Comment => self.mode = ScanMode::Comment(0, 0),
      TokKind::Cdata => self.mode = ScanMode::Cdata(0),
      TokKind::BogusDecl => self.mode = ScanMode::BogusDecl,
      TokKind::GenericTag => self.mode = ScanMode::Tag(0, 0, TagPending::None),
    }
  }
  fn finish_tag(&mut self, pending: TagPending, self_closing: bool) {
    self.mode = ScanMode::Data;
    match pending {
      TagPending::None => {}
      TagPending::OpenTemplate => self.depth += 1,
      TagPending::OpenForeign if !self_closing => self.foreign_depth += 1,
      TagPending::OpenForeign => {}
      TagPending::CloseForeign => self.foreign_depth = self.foreign_depth.saturating_sub(1),
      TagPending::OpenRaw(rt) => (self.raw_tag, self.script_esc) = (Some(rt), 0),
      TagPending::CloseRaw => (self.raw_tag, self.script_esc) = (None, 0),
    }
  }
  fn step_script_esc(&mut self, bytes: &[u8]) {
    let tail = if bytes.len() > 3 {
      self.script_esc = if self.script_esc >= 6 { 6 } else { 3 };
      &bytes[bytes.len() - 3..]
    } else {
      bytes
    };
    for &c in tail {
      self.script_esc = match (self.script_esc, c) {
        (1, b'-') => 2,
        (2 | 4 | 5, b'-') => 5,
        (3, b'-') => 4,
        (1..=5, _) => 3,
        (6, b'-') => 7,
        (7 | 8, b'-') => 8,
        (6..=8, _) => 6,
        (other, _) => other,
      };
    }
  }
  fn scan_lt(&mut self, s: &str, pos: usize, out: &mut String) -> Option<usize> {
    let cand = &s.as_bytes()[pos..s.len().min(pos + 11)];
    match self.classify(cand) {
      Classify::Partial => {
        self.buf[..cand.len()].copy_from_slice(cand);
        self.buf_len = cand.len() as u8;
        None
      }
      Classify::Match(kind, len) => {
        self.apply_match(kind, &s[pos..pos + len], out);
        Some(pos + len)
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
  fn step_delim(&mut self, s: &str, i: usize, delim: u8, out: &mut String) -> Option<usize> {
    let b = s.as_bytes();
    let res = advance(s, i, delim, out);
    let seg = &b[i..res.map_or(b.len(), |(pos, _)| pos)];
    match &mut self.mode {
      ScanMode::Data => self.step_script_esc(seg),
      ScanMode::Comment(st, da) => step_comment(st, da, seg),
      ScanMode::Cdata(br) => step_cdata(br, seg),
      ScanMode::Tag(..) | ScanMode::BogusDecl => {}
    }
    let (pos, hit) = res?;
    if hit {
      out.push(delim as char);
      match self.mode {
        ScanMode::Data => {
          self.script_esc = if matches!(self.script_esc, 1 | 2 | 5 | 8) {
            0
          } else if self.script_esc >= 6 {
            6
          } else {
            3
          };
        }
        ScanMode::Tag(_, _, p) => self.mode = ScanMode::Tag(1, 0, p),
        ScanMode::Comment(st, da) => self.mode = if st < 2 || da >= 2 { ScanMode::Data } else { ScanMode::Comment(2, 0) },
        ScanMode::BogusDecl => self.mode = ScanMode::Data,
        ScanMode::Cdata(br) => self.mode = if br >= 2 { ScanMode::Data } else { ScanMode::Cdata(0) },
      }
      Some(pos + 1)
    } else {
      match self.mode {
        ScanMode::Comment(..) => self.mode = ScanMode::Comment(2, 0),
        ScanMode::Cdata(..) => self.mode = ScanMode::Cdata(0),
        _ => {}
      }
      self.scan_lt(s, pos, out)
    }
  }
  fn push_raw(&mut self, s: &str, out: &mut String) {
    let b = s.as_bytes();
    if b.is_empty() {
      return;
    }
    let mut i = 0usize;
    if self.buf_len > 0 {
      let old = self.buf_len as usize;
      let take = (11 - old).min(b.len());
      let mut tmp = [0u8; 11];
      tmp[..old].copy_from_slice(&self.buf[..old]);
      tmp[old..old + take].copy_from_slice(&b[..take]);
      match self.classify(&tmp[..old + take]) {
        Classify::Partial => {
          self.buf[..old + take].copy_from_slice(&tmp[..old + take]);
          self.buf_len = (old + take) as u8;
          return;
        }
        Classify::Match(kind, len) => {
          self.buf_len = 0;
          self.apply_match(kind, &String::from_utf8_lossy(&tmp[..len.max(old)]), out);
          i = len.saturating_sub(old);
        }
        Classify::None => {
          out.push_str(&String::from_utf8_lossy(&self.buf[..old]));
          self.buf_len = 0;
        }
      }
    }
    while i < b.len() {
      match self.mode {
        ScanMode::Data if self.raw_tag != Some("script") || self.script_esc == 0 => {
          let Some(rel) = memchr(b'<', &b[i..]) else {
            out.push_str(&s[i..]);
            return;
          };
          out.push_str(&s[i..i + rel]);
          let Some(n) = self.scan_lt(s, i + rel, out) else { return };
          i = n;
        }
        ScanMode::Tag(mut st, 0, p) => {
          let start_i = i;
          while i < b.len() {
            match b[i] {
              b'>' => {
                out.push_str(&s[start_i..=i]);
                self.finish_tag(p, st == 6);
                i += 1;
                break;
              }
              b'<' => {
                out.push_str(&s[start_i..i]);
                self.mode = ScanMode::Tag(if st == 6 { 1 } else { st }, 0, p);
                let Some(n) = self.scan_lt(s, i, out) else { return };
                i = n;
                break;
              }
              b'/' if st <= 3 => st = 6,
              c @ (b'"' | b'\'') if st == 4 => {
                out.push_str(&s[start_i..=i]);
                self.mode = ScanMode::Tag(1, c, p);
                i += 1;
                break;
              }
              c => st = step_tag_attr_state(st, c),
            }
            i += 1;
            if i == b.len() {
              out.push_str(&s[start_i..i]);
              self.mode = ScanMode::Tag(st, 0, p);
            }
          }
        }
        ScanMode::Tag(_, q, _) => {
          let Some(n) = self.step_delim(s, i, q, out) else { return };
          i = n;
        }
        ScanMode::Data | ScanMode::Comment(..) | ScanMode::BogusDecl | ScanMode::Cdata(..) => {
          let Some(n) = self.step_delim(s, i, b'>', out) else { return };
          i = n;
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
  if is_protocol_relative(t) || t.find([':', '/', '?', '#']).is_some_and(|i| t.as_bytes()[i] == b':' && !is_safe_url_scheme(&t[..i])) { "about:blank" } else { t }
}
pub fn sanitize_url_attr(url: &str) -> Cow<'_, str> {
  Cow::Borrowed(sanitize_url_slice(url))
}
pub fn visit_sanitized_url_attr<E>(url: &str, mut emit: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  let s = sanitize_url_slice(url);
  if !s.is_empty() {
    emit(s)?;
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
    let Some(close) = memchr(b')', &b[i + 1..]) else { return b.len() };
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
      buf.extend([&srcset[..clean_len], seg]);
      out = Some(buf);
    } else {
      clean_len += seg.len();
    }
    Ok(())
  });
  out.map_or(Cow::Borrowed(srcset), Cow::Owned)
}

/// Scans an HTML start-tag header starting immediately after `<`.
pub fn scan_tag_open(s: &str) -> Option<(&str, &str, bool)> {
  let (b, mut p, mut st) = (s.as_bytes(), 0, 0u8);
  while p < b.len() {
    match b[p] {
      b'>' => return Some((&s[..p], &s[p + 1..], false)),
      b'/' if st <= 3 => {
        if b.get(p + 1) == Some(&b'>') {
          return Some((&s[..p], &s[p + 2..], true));
        }
        st = 1;
      }
      c @ (b'"' | b'\'') if st == 4 => {
        p += memchr(c, &b[p + 1..])? + 2;
        st = 1;
        continue;
      }
      c => st = step_tag_attr_state(st, c),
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

/// Scans an HTML comment starting at `<!--`, returning its byte length per HTML5.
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

/// Decodes HTML numeric character references and common named entities.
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
  fn matched(self) -> Option<usize> {
    if let Self::Matched(n) = self { Some(n) } else { None }
  }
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
  scan_close_tag_inner(src, tag, false).matched()
}
pub fn scan_close_tag_exact(src: &str, tag: &str) -> Option<usize> {
  scan_close_tag_inner(src, tag, true).matched()
}

/// Finds the first `</tag([ \t\r\n\f/][^>]*)?>` closing tag in `src`, returning `(start_offset, end_offset)`.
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
        CloseTagScan::NoMatch if is_script && esc == 1 && has_ascii_prefix(&src[pos + 1..], b"script") && is_tag_boundary(&src[pos + 1..], 6, false) => (esc, esc_start, i) = (2, pos + 8, pos + 8),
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
