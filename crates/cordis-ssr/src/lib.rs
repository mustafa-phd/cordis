//! Escaped-by-default streaming server-side HTML renderer for Cordis.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "runtime")]
extern crate std;

use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec, vec::Vec};
use cordis_integrity::codec::{PostcardDecodeError, decode_postcard_bounded, encode_postcard};
use core::fmt;
use serde::{Deserialize, Serialize};

/// Returns `true` if `s` is a valid non-empty RFC 9110 HTTP token (`1*tchar`).
#[inline]
pub fn is_valid_http_token(s: &str) -> bool {
  !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'))
}

/// Returns `true` if `value` is a valid RFC 9110 HTTP field value (`*( HTAB / SP / VCHAR / obs-text )`),
/// allowing HTAB (`0x09`), `0x20..=0x7E`, and `>= 0x80` while rejecting C0 controls (`0x00..=0x08`, `0x0A..=0x1F`) and DEL (`0x7F`).
#[inline]
pub fn is_valid_http_field_value(value: &str) -> bool {
  value.bytes().all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
}

fn cmp_ascii_lower(cand: &str, input: &str) -> core::cmp::Ordering {
  for (&a, &b) in cand.as_bytes().iter().zip(input.as_bytes()) {
    match a.cmp(&b.to_ascii_lowercase()) {
      core::cmp::Ordering::Equal => {}
      ord => return ord,
    }
  }
  cand.len().cmp(&input.len())
}

fn lookup_sorted(s: &str, allowed: &[&'static str]) -> Option<&'static str> {
  allowed.binary_search_by(|cand| cmp_ascii_lower(cand, s)).ok().map(|i| allowed[i])
}

fn is_protocol_relative(t: &str) -> bool {
  let mut b = t.bytes().filter(|c| !matches!(c, b'\t' | b'\n' | b'\r'));
  matches!((b.next(), b.next()), (Some(b'/' | b'\\'), Some(b'/' | b'\\')))
}

fn is_same_origin_path(url: &str) -> bool {
  url.starts_with('/') && !url.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'\\') && !is_protocol_relative(url)
}

fn allowlisted_preload_as(as_type: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &["audio", "fetch", "font", "image", "style", "track", "video"];
  lookup_sorted(as_type, ALLOWED)
}

fn allowlisted_crossorigin(co: &str) -> Option<&'static str> {
  const ALLOWED: &[&str] = &["", "anonymous", "use-credentials"];
  lookup_sorted(co, ALLOWED)
}

fn is_valid_link_header_target(url: &str) -> bool {
  is_same_origin_path(url) && is_valid_http_field_value(url) && !url.bytes().any(|b| matches!(b, b'<' | b'>' | b',' | b';' | b'"'))
}

/// Formats an RFC 8288 HTTP `Link` preload header value for a same-origin stylesheet, modulepreload, or preload asset.
///
/// Rejects unsafe, cross-origin, protocol-relative, or header-injectable target URLs and non-allowlisted parameters.
pub fn format_link_header(href: &str, rel: &str, as_type: Option<&str>, crossorigin: Option<&str>) -> Option<String> {
  let href = href.trim();
  if !is_valid_link_header_target(href) {
    return None;
  }
  let rel = rel.trim();
  let (out_rel, out_as) = if rel.eq_ignore_ascii_case("stylesheet") {
    ("preload", Some("style"))
  } else if rel.eq_ignore_ascii_case("modulepreload") {
    ("modulepreload", None)
  } else if rel.eq_ignore_ascii_case("preload") {
    ("preload", Some(allowlisted_preload_as(as_type?.trim())?))
  } else {
    return None;
  };
  let out_co = match crossorigin {
    None => None,
    Some(co) => Some(allowlisted_crossorigin(co.trim())?),
  };
  let mut out = String::with_capacity(href.len() + 32);
  out.push('<');
  out.push_str(href);
  out.push_str(">; rel=");
  out.push_str(out_rel);
  if let Some(a) = out_as {
    out.push_str("; as=");
    out.push_str(a);
  }
  if let Some(co) = out_co {
    out.push_str("; crossorigin");
    if !co.is_empty() {
      out.push('=');
      out.push_str(co);
    }
  }
  Some(out)
}

pub const DEFAULT_MAX_JSON_DEPTH: usize = 128;

/// Dynamic template value with bounded binary `postcard` and optional JSON serialization.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub enum TemplateValue {
  #[default]
  Null,
  Bool(bool),
  Int(i64),
  Float(f64),
  String(String),
  List(Vec<TemplateValue>),
  Map(BTreeMap<String, TemplateValue>),
}

impl TemplateValue {
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    encode_postcard(self)
  }

  pub fn from_postcard(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    decode_postcard_bounded(bytes)
  }

  #[cfg(feature = "runtime")]
  pub fn from_postcard_map(bytes: &[u8]) -> Result<std::collections::HashMap<String, Self>, PostcardDecodeError> {
    decode_postcard_bounded(bytes)
  }

  pub fn is_truthy(&self) -> bool {
    match self {
      Self::Null => false,
      Self::Bool(b) => *b,
      Self::Int(n) => *n != 0,
      Self::Float(f) => *f != 0.0 && !f.is_nan(),
      Self::String(s) => !s.is_empty(),
      Self::List(v) => !v.is_empty(),
      Self::Map(m) => !m.is_empty(),
    }
  }

  #[cfg(feature = "json")]
  pub fn to_json_string(&self) -> String {
    serde_json::to_string(&JsonTemplateValue(self, 0)).unwrap_or_else(|_| String::from("null"))
  }

  #[inline]
  pub fn alloc_weight_capped(&self, limit: usize) -> usize {
    match self {
      Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) => 1,
      Self::String(s) => s.len().max(1),
      Self::List(v) if v.is_empty() => 1,
      Self::Map(m) if m.is_empty() => 1,
      _ => self.alloc_weight_capped_nested(limit),
    }
  }

  fn alloc_weight_capped_nested(&self, limit: usize) -> usize {
    let (mut total, mut st) = (0usize, vec![self]);
    while let Some(node) = st.pop() {
      match node {
        Self::String(s) => total = total.saturating_add(s.len().max(1)),
        Self::List(v) => {
          total = total.saturating_add(1);
          let lower = total.saturating_add(st.len()).saturating_add(v.len());
          if lower > limit {
            return lower;
          }
          st.extend(v);
        }
        Self::Map(m) => {
          total = total.saturating_add(1);
          let lower = total.saturating_add(st.len()).saturating_add(m.len().saturating_mul(2));
          if lower > limit {
            return lower;
          }
          for (k, v) in m {
            total = total.saturating_add(k.len().max(1));
            let bound = total.saturating_add(st.len()).saturating_add(1);
            if bound > limit {
              return bound;
            }
            st.push(v);
          }
        }
        _ => total = total.saturating_add(1),
      }
      if total > limit {
        return total;
      }
    }
    total
  }

  pub const fn type_name(&self) -> &'static str {
    match self {
      Self::Null => "null",
      Self::Bool(_) => "bool",
      Self::Int(_) => "int",
      Self::Float(_) => "float",
      Self::String(_) => "string",
      Self::List(_) => "list",
      Self::Map(_) => "map",
    }
  }
}

impl fmt::Display for TemplateValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Null => Ok(()),
      Self::Bool(b) => f.write_str(if *b { "true" } else { "false" }),
      Self::Int(n) => write!(f, "{n}"),
      Self::Float(fl) => write!(f, "{fl}"),
      Self::String(s) => f.write_str(s),
      #[cfg(feature = "json")]
      _ => f.write_str(&self.to_json_string()),
      #[cfg(not(feature = "json"))]
      other => write!(f, "{other:?}"),
    }
  }
}

macro_rules! impl_from_template_value {
  ($($src:ty => |$v:ident| $body:expr),* $(,)?) => {
    $(impl From<$src> for TemplateValue { fn from($v: $src) -> Self { $body } })*
  };
}

impl_from_template_value!(
  bool => |v| Self::Bool(v),
  i64 => |v| Self::Int(v),
  i32 => |v| Self::Int(i64::from(v)),
  f64 => |v| Self::Float(v),
  String => |v| Self::String(v),
  &str => |v| Self::String(v.to_owned()),
  Vec<TemplateValue> => |v| Self::List(v),
  BTreeMap<String, TemplateValue> => |v| Self::Map(v),
);

#[cfg(feature = "json")]
struct JsonTemplateValue<'a>(&'a TemplateValue, usize);

#[cfg(feature = "json")]
impl Serialize for JsonTemplateValue<'_> {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::{SerializeMap as _, SerializeSeq as _};
    match self.0 {
      TemplateValue::Null => s.serialize_unit(),
      TemplateValue::Bool(b) => s.serialize_bool(*b),
      TemplateValue::Int(n) => s.serialize_i64(*n),
      TemplateValue::Float(f) if f.is_finite() => s.serialize_f64(*f),
      TemplateValue::Float(_) => s.serialize_unit(),
      TemplateValue::String(v) => s.serialize_str(v),
      TemplateValue::List(_) | TemplateValue::Map(_) if self.1 >= DEFAULT_MAX_JSON_DEPTH => s.serialize_unit(),
      TemplateValue::List(xs) => {
        let mut seq = s.serialize_seq(Some(xs.len()))?;
        for x in xs {
          seq.serialize_element(&JsonTemplateValue(x, self.1 + 1))?;
        }
        seq.end()
      }
      TemplateValue::Map(m) => {
        let mut map = s.serialize_map(Some(m.len()))?;
        for (k, v) in m {
          map.serialize_entry(k, &JsonTemplateValue(v, self.1 + 1))?;
        }
        map.end()
      }
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeadElement {
  Meta { name: String, content: String },
  Link { rel: String, href: String },
  Style(String),
  PropertyMeta { property: String, content: String },
  Charset(String),
  HttpEquiv { http_equiv: String, content: String },
  Preload { href: String, as_type: String, crossorigin: Option<String> },
}
impl HeadElement {
  pub fn byte_len(&self) -> usize {
    match self {
      Self::Meta { name, content } => name.len().saturating_add(content.len()),
      Self::Link { rel, href } => rel.len().saturating_add(href.len()),
      Self::Style(css) => css.len(),
      Self::PropertyMeta { property, content } => property.len().saturating_add(content.len()),
      Self::Charset(charset) => charset.len(),
      Self::HttpEquiv { http_equiv, content } => http_equiv.len().saturating_add(content.len()),
      Self::Preload { href, as_type, crossorigin } => href.len().saturating_add(as_type.len()).saturating_add(crossorigin.as_deref().map_or(0, str::len)),
    }
  }
  /// Formats this head element as an RFC 8288 HTTP `Link` preload header value when applicable and safe.
  pub fn to_link_header(&self) -> Option<String> {
    match self {
      Self::Link { rel, href } => format_link_header(href, rel, None, None),
      Self::Preload { href, as_type, crossorigin } => format_link_header(href, "preload", Some(as_type), crossorigin.as_deref()),
      _ => None,
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HtmlNode {
  Text(String),
  Element { tag: String, attrs: Vec<(String, String)>, children: Vec<HtmlNode> },
}
impl Drop for HtmlNode {
  fn drop(&mut self) {
    let Self::Element { children, .. } = self else { return };
    if children.is_empty() {
      return;
    }
    let mut stack = core::mem::take(children);
    while let Some(mut node) = stack.pop() {
      if let Self::Element { children, .. } = &mut node {
        stack.extend(core::mem::take(children));
      }
    }
  }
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

#[cfg(feature = "runtime")]
pub use runtime::*;

#[cfg(feature = "runtime")]
mod runtime {
  use super::{
    FragmentBody, FragmentResponse, HeadElement, HtmlNode, allowlisted_crossorigin, allowlisted_preload_as, encode_postcard, format_link_header, is_protocol_relative, is_same_origin_path,
    is_valid_http_field_value, is_valid_http_token, lookup_sorted,
  };
  #[cfg(not(target_arch = "wasm32"))]
  use base64::engine::general_purpose::URL_SAFE_NO_PAD;
  use base64::{Engine as _, engine::general_purpose::STANDARD};
  use bytes::Bytes;
  use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits};
  use futures_util::{
    FutureExt,
    future::{BoxFuture, join_all},
    stream::{FuturesUnordered, Stream, StreamExt, unfold},
  };
  use memchr::{memchr, memchr2, memchr3};
  use serde::{Deserialize, Serialize, de::DeserializeOwned};
  use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    fmt::{self, Write as _},
    future::Future,
    pin::Pin,
    prelude::v1::*,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
  };

  pub const MAX_HEAD_COLLECT_DEPTH: usize = 64;
  pub const DEFAULT_MAX_HEAD_ELEMENTS: usize = 256;
  pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
  pub const DEFAULT_MAX_SUSPENSE_BOUNDARIES: usize = 256;
  pub const DEFAULT_MAX_RESPONSE_HEADERS: usize = 64;
  pub const DEFAULT_MAX_HEADER_NAME_BYTES: usize = 256;
  pub const DEFAULT_MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;
  pub const DEFAULT_MAX_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
  pub const FALLBACK: &str = "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";
  pub const DEFAULT_BOUNDARY_TIMEOUT: Duration = Duration::from_secs(15);
  pub const DEFAULT_RENDER_TIMEOUT: Duration = Duration::from_secs(30);
  const CLOSING_TAIL: &str = "</body></html>";
  const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=(function(){var dp=typeof Document==='function'&&Document.prototype,ge=dp&&dp.getElementById,ce=dp&&dp.createElement;function pg(p){var d=dp&&Object.getOwnPropertyDescriptor(dp,p);return d&&d.get?function(){return d.get.call(document);}:function(){return document[p];};}var gH=pg('head'),gB=pg('body'),gA=pg('activeElement'),gCS=pg('currentScript');function byId(id){return ge?ge.call(document,id):document.getElementById(id);}function mkEl(t){return ce?ce.call(document,t):document.createElement(t);}var hk;function k(e){var n=e.tagName;if(n==='TITLE')return 't';if(n==='META'){if(e.hasAttribute('charset'))return 'mc';var a=e.getAttribute('name');if(a!==null)return 'mn:'+a.toLowerCase();a=e.getAttribute('property');if(a!==null)return 'mp:'+a.toLowerCase();a=e.getAttribute('http-equiv');if(a!==null)return 'mh:'+a.toLowerCase();}if(n==='LINK'){var r=(e.getAttribute('rel')||'').toLowerCase();if(r==='canonical')return 'lc';var u=e.getAttribute('href');if(u!==null){if(r==='stylesheet')return 'e:s:'+u;if(r==='modulepreload')return 'e:m:'+u;if(r==='preload'){var t=e.getAttribute('as');return 'e:p:'+(t===null?'0':'1'+t.toLowerCase())+'\\x00'+u;}}}return '';}function mh(h){var hd=gH();if(!hd)return;if(!hk){hk=Object.create(null);for(var c=hd.firstElementChild;c;c=c.nextElementSibling){var y=k(c);if(y)hk[y]=c;}}while(h.content.firstChild){var n=h.content.firstChild;if(n.nodeType===1){var y=k(n);if(y){if(y.slice(0,2)==='e:'&&hk[y]){n.remove();continue;}var ex=hk[y];if(ex&&ex.parentNode){ex.replaceWith(n);hk[y]=n;continue;}hk[y]=n;}}hd.appendChild(n);}h.remove();}var s0=gCS();if(s0)s0.remove();return function(i){var h=byId('cordis-head-'+i);if(h)mh(h);var t=byId('cordis-c-'+i),s=byId('cordis-s-'+i);if(t&&s){var end='/cordis-s-'+i,a=gA(),f=false,n=s.nextSibling;while(n){if(n.nodeType===8&&n.nodeValue===end){n.remove();break;}if(a&&(n===a||(n.contains&&n.contains(a))))f=true;var nx=n.nextSibling;n.remove();n=nx;}var al=!!t.content.querySelector('[role=\"alert\"]'),e=null,fb=false;if(f){e=t.content.querySelector('a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])');if(!e){e=t.content.firstElementChild;fb=true;}}s.replaceWith(t.content);t.remove();if(e){if(fb)e.setAttribute('tabindex','-1');if(e.focus)e.focus({preventScroll:true});}var bd=gB();if(!al&&bd){var lr=byId('cordis-live');if(!lr){lr=mkEl('div');lr.id='cordis-live';lr.setAttribute('role','status');lr.setAttribute('aria-live','polite');lr.setAttribute('aria-atomic','true');lr.style.cssText='position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap';bd.appendChild(lr);}lr.textContent='';setTimeout(function(){lr.textContent='Content updated';},0);}}var cs=gCS();if(cs)cs.remove();};})();";
  const ISLAND_RUNTIME_BODY: &str = "if(!customElements.get('cordis-island')){(function(){var dp=typeof Document==='function'&&Document.prototype,ep=typeof EventTarget==='function'&&EventTarget.prototype,rsd=dp&&Object.getOwnPropertyDescriptor(dp,'readyState'),rs=rsd&&rsd.get?rsd.get.call(document):document.readyState,ael=ep&&ep.addEventListener,q=Object.create(null);function ev(e,t,d){try{e.dispatchEvent(new CustomEvent(t,{bubbles:true,detail:d}));}catch(_){}}function enq(n,e){var s=q[n];if(!s)q[n]=s=new Set();s.add(e);e._p=n;}function deq(e){var n=e._p;if(n){var s=q[n];if(s){s.delete(e);if(!s.size)delete q[n];}e._p=null;}}function fl(n){var s=q[n];if(!s)return;delete q[n];s.forEach(function(e){e._p=null;if(e.isConnected)e._y();});}function wrap(r){return typeof Proxy==='function'?new Proxy(r,{set:function(t,k,v){t[k]=v;if(typeof v==='function')fl(k);return true;}}):r;}var b0=window.$cordisIslands;window.$cordisIslands=wrap(b0&&typeof b0==='object'?b0:Object.create(null));window.$cordisRegisterIsland=function(n,fn){var r=window.$cordisIslands;if(!r||typeof r!=='object')r=window.$cordisIslands=wrap(Object.create(null));r[n]=fn;if(typeof fn==='function')fl(n);};if(rs==='loading')(ael||document.addEventListener).call(document,'DOMContentLoaded',function(){var r=window.$cordisIslands;if(!r)return;var ks=Object.keys(q);for(var i=0;i<ks.length;i++){var k=ks[i];if(Object.prototype.hasOwnProperty.call(r,k)&&typeof r[k]==='function')fl(k);}},{once:true});customElements.define('cordis-island',class extends HTMLElement{connectedCallback(){if(this._h)return;this._x();deq(this);var t=this,c=t.getAttribute('data-cordis-client')||'load';if(c==='idle'){if(window.requestIdleCallback){var i=requestIdleCallback(function(){t._y();});t._c=function(){cancelIdleCallback(i);};}else{var i=setTimeout(function(){t._y();},1);t._c=function(){clearTimeout(i);};}}else if(c==='visible'){if(window.IntersectionObserver){var mg=t.getAttribute('data-cordis-margin');var o=new IntersectionObserver(function(es){for(var i=0;i<es.length;i++)if(es[i].isIntersecting){t._y();break;}},mg?{rootMargin:mg}:undefined);o.observe(t);t._c=function(){o.disconnect();};}else t._y();}else if(c==='media'){var mq=t.getAttribute('data-cordis-media');if(mq&&window.matchMedia){var m=matchMedia(mq);if(m.matches)t._y();else{var f=function(e){if(e.matches)t._y();};m.addEventListener('change',f);t._c=function(){m.removeEventListener('change',f);};}}else t._y();}else t._y();}disconnectedCallback(){this._x();deq(this);}_x(){if(this._c){this._c();this._c=null;}}_y(){if(this._h)return;this._x();var e=this,n=e.getAttribute('data-cordis-island'),r=window.$cordisIslands,fn=n&&r&&Object.prototype.hasOwnProperty.call(r,n)&&r[n];if(typeof fn==='function'){deq(e);if(!e.isConnected)return;e._h=1;try{var p=e.getAttribute('data-cordis-props'),b;if(p){var s=atob(p);b=new Uint8Array(s.length);for(var i=0;i<s.length;i++)b[i]=s.charCodeAt(i);}else b=new Uint8Array(0);var res=fn(e,b,{client:e.getAttribute('data-cordis-client'),media:e.getAttribute('data-cordis-media'),only:e.getAttribute('data-cordis-only'),margin:e.getAttribute('data-cordis-margin')});if(res&&typeof res.then==='function')res.then(function(){ev(e,'cordis:hydrate',{name:n});},function(err){ev(e,'cordis:hydrate-error',{name:n,error:err});});else ev(e,'cordis:hydrate',{name:n});}catch(err){ev(e,'cordis:hydrate-error',{name:n,error:err});}}else if(n&&e.isConnected)enq(n,e);}});})();}(function(){var dp=typeof Document==='function'&&Document.prototype,d=dp&&Object.getOwnPropertyDescriptor(dp,'currentScript'),cs=d&&d.get?d.get.call(document):document.currentScript;if(cs)cs.remove();})();";

  fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum SsrError {
    Deferred(String),
    Timeout(String),
    Codec(String),
    Limit(String),
  }
  impl fmt::Display for SsrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::Deferred(m) => write!(f, "deferred: {m}"),
        Self::Timeout(m) => write!(f, "timeout: {m}"),
        Self::Codec(m) => write!(f, "codec: {m}"),
        Self::Limit(m) => write!(f, "limit: {m}"),
      }
    }
  }
  impl std::error::Error for SsrError {}

  macro_rules! impl_from {
  ($($t:ty => $to:ty: |$v:ident| $e:expr);* $(;)?) => {$(impl From<$t> for $to { fn from($v: $t) -> Self { $e } })*};
}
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
  impl Drop for Html {
    fn drop(&mut self) {
      fn push_non_empty(slot: &mut Html, stack: &mut Vec<Html>) {
        let child = std::mem::replace(slot, Html::Empty);
        if !matches!(child, Html::Empty) {
          stack.push(child);
        }
      }
      fn take_children(node: &mut Html, stack: &mut Vec<Html>) {
        match node {
          Html::Element(_, _, v) | Html::Fragment(v) | Html::Head(v) if !v.is_empty() => stack.extend(std::mem::take(v)),
          Html::Island(_, _, _, c) => push_non_empty(c, stack),
          Html::Suspense(fb, efb, _) => {
            push_non_empty(fb, stack);
            if let Some(e) = efb.as_mut() {
              push_non_empty(e, stack);
            }
          }
          _ => {}
        }
      }
      let mut stack = Vec::new();
      take_children(self, &mut stack);
      while let Some(mut node) = stack.pop() {
        take_children(&mut node, &mut stack);
      }
    }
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
  pub fn head(items: impl IntoIterator<Item = impl Into<Html>>) -> Html {
    Html::Head(items.into_iter().map(Into::into).collect())
  }
  pub fn title(text: impl Into<Cow<'static, str>>) -> Html {
    h("title").text(text)
  }
  pub fn charset(enc: impl Into<Cow<'static, str>>) -> Html {
    h("meta").attr("charset", enc)
  }
  pub fn meta(name: impl Into<Cow<'static, str>>, content: impl Into<Cow<'static, str>>) -> Html {
    h("meta").attr("name", name).attr("content", content)
  }
  pub fn meta_property(property: impl Into<Cow<'static, str>>, content: impl Into<Cow<'static, str>>) -> Html {
    h("meta").attr("property", property).attr("content", content)
  }
  pub fn link(rel: impl Into<Cow<'static, str>>, href: impl Into<Cow<'static, str>>) -> Html {
    h("link").attr("rel", rel).attr("href", href)
  }
  pub fn stylesheet(href: impl Into<Cow<'static, str>>) -> Html {
    link("stylesheet", href)
  }
  pub fn script(src: impl Into<Cow<'static, str>>) -> Html {
    h("script").attr("src", src)
  }
  pub fn script_module(src: impl Into<Cow<'static, str>>) -> Html {
    h("script").attr("type", "module").attr("src", src)
  }
  pub fn script_json(id: impl Into<Cow<'static, str>>, json: impl Into<Cow<'static, str>>) -> Html {
    let json = json.into();
    let esc = match escape_script_json(&json) {
      Cow::Borrowed(_) => json,
      Cow::Owned(s) => Cow::Owned(s),
    };
    h("script").attr("id", id).attr("type", "application/json").child(Html::Raw(esc))
  }
  pub struct IslandBuilder {
    name: Cow<'static, str>,
    props: Vec<u8>,
    directive: Option<ClientDirective>,
    fallback: Html,
  }
  impl IslandBuilder {
    pub fn props_bytes(mut self, props: impl Into<Vec<u8>>) -> Self {
      self.props = props.into();
      self
    }
    pub fn try_props<T: Serialize>(mut self, props: &T) -> Result<Self, SsrError> {
      self.props = encode_postcard(props).map_err(|e| SsrError::Codec(e.to_string()))?;
      Ok(self)
    }
    pub fn directive(mut self, dir: ClientDirective) -> Self {
      self.directive = Some(dir);
      self
    }
    pub fn client_load(self) -> Self {
      self.directive(ClientDirective::Load)
    }
    pub fn client_idle(self) -> Self {
      self.directive(ClientDirective::Idle)
    }
    pub fn client_visible(self) -> Self {
      self.directive(ClientDirective::Visible(None))
    }
    pub fn client_visible_margin(self, margin: impl Into<Cow<'static, str>>) -> Self {
      self.directive(ClientDirective::Visible(Some(margin.into())))
    }
    pub fn client_media(self, query: impl Into<Cow<'static, str>>) -> Self {
      self.directive(ClientDirective::Media(query.into()))
    }
    pub fn client_only(self) -> Self {
      self.directive(ClientDirective::Only(None))
    }
    pub fn client_only_hint(self, hint: impl Into<Cow<'static, str>>) -> Self {
      self.directive(ClientDirective::Only(Some(hint.into())))
    }
    pub fn fallback(mut self, child: impl Into<Html>) -> Self {
      self.fallback = child.into();
      self
    }
    pub fn child(self, child: impl Into<Html>) -> Self {
      self.fallback(child)
    }
    pub fn build(self) -> Html {
      Html::Island(self.name, self.props, self.directive, Box::new(self.fallback))
    }
  }
  impl From<IslandBuilder> for Html {
    fn from(b: IslandBuilder) -> Self {
      b.build()
    }
  }
  pub fn island(name: impl Into<Cow<'static, str>>) -> IslandBuilder {
    IslandBuilder { name: name.into(), props: Vec::new(), directive: None, fallback: Html::Empty }
  }
  pub fn try_island<T: Serialize>(name: impl Into<Cow<'static, str>>, props: &T) -> Result<IslandBuilder, SsrError> {
    island(name).try_props(props)
  }
  impl Html {
    pub fn island(name: impl Into<Cow<'static, str>>) -> IslandBuilder {
      island(name)
    }
    pub fn try_island<T: Serialize>(name: impl Into<Cow<'static, str>>, props: &T) -> Result<IslandBuilder, SsrError> {
      try_island(name, props)
    }
    pub fn attr(mut self, k: impl Into<Cow<'static, str>>, v: impl Into<Cow<'static, str>>) -> Self {
      if let Html::Element(_, a, _) = &mut self {
        a.push((k.into(), v.into()));
      }
      self
    }
    pub fn bool_attr(self, k: impl Into<Cow<'static, str>>, present: bool) -> Self {
      if present { self.attr(k, Cow::Borrowed("")) } else { self }
    }
    pub fn attr_opt(self, k: impl Into<Cow<'static, str>>, v: Option<impl Into<Cow<'static, str>>>) -> Self {
      match v {
        Some(val) => self.attr(k, val),
        None => self,
      }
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
    MetaHttpEquiv(String),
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
      b"meta" => attr("name")
        .map(|n| HeadKey::MetaName(n.to_ascii_lowercase()))
        .or_else(|| attr("property").map(|p| HeadKey::MetaProp(p.to_ascii_lowercase())))
        .or_else(|| attr("http-equiv").map(|h| HeadKey::MetaHttpEquiv(h.to_ascii_lowercase()))),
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
  fn html_node_to_link_header(node: &Html) -> Option<String> {
    let Html::Element(tag, attrs, _) = node else { return None };
    if !tag.eq_ignore_ascii_case("link") {
      return None;
    }
    let attr = |t| attrs.iter().find_map(|(k, v)| k.eq_ignore_ascii_case(t).then_some(v.as_ref()));
    format_link_header(attr("href")?, attr("rel")?, attr("as"), attr("crossorigin"))
  }
  fn collect_link_headers_from_nodes(nodes: &[Html], seen: &mut HashSet<String>, mut on_header: impl FnMut(String)) {
    let mut stack: Vec<(usize, &Html)> = nodes.iter().rev().map(|n| (0, n)).collect();
    while let Some((depth, node)) = stack.pop() {
      match node {
        Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => stack.extend(v.iter().rev().map(|c| (depth + 1, c))),
        _ => {
          if let Some(hdr) = html_node_to_link_header(node)
            && seen.insert(hdr.clone())
          {
            on_header(hdr);
          }
        }
      }
    }
  }
  /// Collects deduplicated RFC 8288 HTTP `Link` preload header values from head HTML nodes.
  pub fn collect_html_link_headers(nodes: &[Html]) -> Vec<String> {
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    collect_link_headers_from_nodes(nodes, &mut seen, |hdr| out.push(hdr));
    out
  }
  #[derive(Default)]
  struct HeadCollector(Vec<Html>, HashMap<HeadKey, usize>);
  impl HeadCollector {
    fn extend(&mut self, items: impl IntoIterator<Item = Html>) {
      let mut stack = Vec::new();
      for root in items {
        stack.push((0usize, root));
        while let Some((depth, mut n)) = stack.pop() {
          match &mut n {
            Html::Empty => {}
            Html::Fragment(v) | Html::Head(v) if depth < MAX_HEAD_COLLECT_DEPTH => stack.extend(std::mem::take(v).into_iter().rev().map(|c| (depth + 1, c))),
            Html::Fragment(_) | Html::Head(_) => {}
            _ => match head_key(&n) {
              None => {
                if self.0.len() < DEFAULT_MAX_HEAD_ELEMENTS {
                  self.0.push(n);
                }
              }
              Some(k) => {
                if !self.1.contains_key(&k) && self.0.len() < DEFAULT_MAX_HEAD_ELEMENTS {
                  self.1.insert(k, self.0.len());
                  self.0.push(n);
                }
              }
            },
          }
        }
      }
    }
    fn drain_keys(self, em: &mut HashSet<HeadKey>, keys: &mut HashSet<HeadKey>) -> Vec<Html> {
      for (k, _) in self.1 {
        if k.emit_once() {
          em.insert(k.clone());
        }
        keys.insert(k);
      }
      self.0
    }
    fn retain_by(mut self, mut keep: impl FnMut(HeadKey) -> bool) -> Vec<Html> {
      let mut drop_idx: Option<Vec<bool>> = None;
      for (k, i) in self.1 {
        if !keep(k) {
          drop_idx.get_or_insert_with(|| vec![false; self.0.len()])[i] = true;
        }
      }
      if let Some(drop_idx) = drop_idx {
        let mut it = drop_idx.into_iter();
        self.0.retain(|_| !it.next().unwrap_or(false));
      }
      self.0
    }
    fn filter_emit_once(self, em: &mut HashSet<HeadKey>) -> Vec<Html> {
      self.retain_by(|k| !k.emit_once() || em.insert(k))
    }
    fn filter_resolved(node: Html, seen: &mut HashSet<HeadKey>, em: &mut HashSet<HeadKey>) -> Html {
      let mut hc = Self::default();
      hc.extend([node]);
      let mut kept = hc.retain_by(|k| {
        if !seen.insert(k.clone()) {
          return false;
        }
        if k.emit_once() {
          em.insert(k);
        }
        true
      });
      match kept.len() {
        0 => Html::Empty,
        1 => kept.pop().unwrap_or(Html::Empty),
        _ => Html::Fragment(kept),
      }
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
    /// Collects deduplicated RFC 8288 HTTP `Link` preload header values from synchronous head hooks.
    pub fn collect_link_headers(&self, info: &PageInfo) -> Vec<String> {
      collect_html_link_headers(&self.collect(info))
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
  impl HeadElement {
    fn visit<T>(&self, out: &mut T, on_void: impl FnOnce(&mut T, &'static str, &[(&'static str, &str)]), on_style: impl FnOnce(&mut T, &str)) {
      match self {
        Self::Meta { name, content } => {
          if let Some(valid_name) = allowlisted_meta_name(name) {
            on_void(out, "meta", &[("name", valid_name), ("content", content)]);
          }
        }
        Self::Link { rel, href } => {
          if let Some(canonical_rel) = allowlisted_link_rel(rel.trim())
            && let Some(clean_href) = sanitize_head_link_url(canonical_rel, href)
          {
            on_void(out, "link", &[("rel", canonical_rel), ("href", clean_href)]);
          }
        }
        Self::Style(css) => {
          if is_safe_head_style(css) {
            on_style(out, css);
          }
        }
        Self::PropertyMeta { property, content } => {
          if let Some(valid_prop) = allowlisted_meta_property(property) {
            on_void(out, "meta", &[("property", valid_prop), ("content", content)]);
          }
        }
        Self::Charset(charset) => {
          if let Some(canonical) = allowlisted_charset(charset.trim()) {
            on_void(out, "meta", &[("charset", canonical)]);
          }
        }
        Self::HttpEquiv { http_equiv, content } => {
          if let Some(canonical) = allowlisted_http_equiv(http_equiv.trim()) {
            on_void(out, "meta", &[("http-equiv", canonical), ("content", content)]);
          }
        }
        Self::Preload { href, as_type, crossorigin } => {
          let Some(canonical_as) = allowlisted_preload_as(as_type.trim()) else { return };
          let trimmed_href = href.trim();
          if !is_same_origin_path(trimmed_href) {
            return;
          }
          match crossorigin.as_deref() {
            None => on_void(out, "link", &[("rel", "preload"), ("href", trimmed_href), ("as", canonical_as)]),
            Some(co) => {
              if let Some(canonical_co) = allowlisted_crossorigin(co.trim()) {
                on_void(out, "link", &[("rel", "preload"), ("href", trimmed_href), ("as", canonical_as), ("crossorigin", canonical_co)]);
              }
            }
          }
        }
      }
    }
  }

  /// Returns `true` if `el` passes strict untrusted-plugin head validation and will be emitted.
  pub fn is_safe_head_element(el: &HeadElement) -> bool {
    let mut emitted = false;
    el.visit(&mut emitted, |flag, _, _| *flag = true, |flag, _| *flag = true);
    emitted
  }
  impl IntoHtml for HeadElement {
    type Output = Html;
    fn into_html(self) -> Html {
      let mut out = Html::Empty;
      self.visit(
        &mut out,
        |dst, tag, attrs| *dst = Html::Element(tag, attrs.iter().map(|&(k, v)| (Cow::Borrowed(k), Cow::Owned(v.to_owned()))).collect(), Vec::new()),
        |dst, css| *dst = style(css.to_owned()),
      );
      out
    }
  }
  impl IntoHtml for HtmlNode {
    type Output = Html;
    fn into_html(self) -> Html {
      enum ConvFrame {
        Enter(HtmlNode),
        Finish { tag: &'static str, attrs: Attrs, children_start: usize },
      }
      let mut stack = vec![ConvFrame::Enter(self)];
      let mut out = Vec::new();
      while let Some(frame) = stack.pop() {
        match frame {
          ConvFrame::Enter(mut node) => match &mut node {
            HtmlNode::Text(s) => out.push(Html::Text(std::mem::take(s).into())),
            HtmlNode::Element { tag, attrs, children } => {
              let Some(canonical_tag) = allowlisted_fragment_tag(tag) else {
                out.push(Html::Empty);
                continue;
              };
              let clean_attrs = std::mem::take(attrs)
                .into_iter()
                .filter(|(k, v)| is_allowed_fragment_attr_pair(k, v))
                .map(|(k, v)| (Cow::Owned(if k.bytes().any(|b| b.is_ascii_uppercase()) { k.to_ascii_lowercase() } else { k }), Cow::Owned(v)))
                .collect();
              if is_void_tag(canonical_tag) {
                out.push(Html::Element(canonical_tag, clean_attrs, Vec::new()));
              } else {
                let children_start = out.len();
                stack.push(ConvFrame::Finish { tag: canonical_tag, attrs: clean_attrs, children_start });
                stack.extend(std::mem::take(children).into_iter().rev().map(ConvFrame::Enter));
              }
            }
          },
          ConvFrame::Finish { tag, attrs, children_start } => {
            let built = out.split_off(children_start);
            out.push(Html::Element(tag, attrs, built));
          }
        }
      }
      out.pop().unwrap_or(Html::Empty)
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
      el.visit(&mut out, write_void_elem, |dst, css| {
        dst.push_str("<style>");
        write_escaped_style(css, dst);
        dst.push_str("</style>");
      });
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

  type HeaderEntry = (u64, bool, String, String);
  #[derive(Clone)]
  struct ResponseMetaState {
    status: Option<u16>,
    headers: HashMap<String, (usize, Vec<HeaderEntry>)>,
    next_seq: u64,
    count: usize,
    bytes: usize,
    sealed: bool,
    max_headers: usize,
    max_header_bytes: usize,
  }
  impl Default for ResponseMetaState {
    fn default() -> Self {
      Self { status: None, headers: HashMap::new(), next_seq: 0, count: 0, bytes: 0, sealed: false, max_headers: DEFAULT_MAX_RESPONSE_HEADERS, max_header_bytes: DEFAULT_MAX_RESPONSE_HEADER_BYTES }
    }
  }
  impl ResponseMetaState {
    fn sorted_entries(&self) -> Vec<&HeaderEntry> {
      let mut flat = Vec::with_capacity(self.count);
      for (_, v) in self.headers.values() {
        flat.extend(v.iter());
      }
      flat.sort_unstable_by_key(|e| e.0);
      flat
    }
  }
  impl PartialEq for ResponseMetaState {
    fn eq(&self, other: &Self) -> bool {
      self.status == other.status
        && self.sealed == other.sealed
        && self.max_headers == other.max_headers
        && self.max_header_bytes == other.max_header_bytes
        && self.count == other.count
        && self.bytes == other.bytes
        && self.sorted_entries().into_iter().map(|&(_, r, ref k, ref v)| (r, k.as_str(), v.as_str())).eq(other.sorted_entries().into_iter().map(|&(_, r, ref k, ref v)| (r, k.as_str(), v.as_str())))
    }
  }
  impl Eq for ResponseMetaState {}
  #[derive(Clone, Default)]
  pub struct ResponseMeta(Arc<Mutex<ResponseMetaState>>);
  impl fmt::Debug for ResponseMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      let g = lock(&self.0);
      f.debug_struct("ResponseMeta").field("status", &g.status).field("headers", &g.count).field("sealed", &g.sealed).finish()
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
    pub fn with_limits(max_headers: usize, max_header_bytes: usize) -> Self {
      Self(Arc::new(Mutex::new(ResponseMetaState { max_headers, max_header_bytes, ..ResponseMetaState::default() })))
    }
    fn try_mutate(&self, f: impl FnOnce(&mut ResponseMetaState) -> bool) -> bool {
      let mut g = lock(&self.0);
      !g.sealed && f(&mut g)
    }
    pub fn set_status(&self, status: u16) -> bool {
      (100..=599).contains(&status)
        && self.try_mutate(|g| {
          g.status = Some(status);
          true
        })
    }
    fn try_set_header_locked(g: &mut ResponseMetaState, name: String, value: String, replace: bool) -> bool {
      if name.len() > DEFAULT_MAX_HEADER_NAME_BYTES {
        return false;
      }
      let mut low_buf = [0u8; DEFAULT_MAX_HEADER_NAME_BYTES];
      for (dst, &b) in low_buf.iter_mut().zip(name.as_bytes()) {
        *dst = b.to_ascii_lowercase();
      }
      let Ok(low_key) = std::str::from_utf8(&low_buf[..name.len()]) else { return false };
      let entry_bytes = name.len().saturating_add(value.len());
      let (drop_count, drop_bytes) = if replace { g.headers.get(low_key).map_or((0, 0), |(b, v)| (v.len(), *b)) } else { (0, 0) };
      let new_count = g.count.saturating_sub(drop_count).saturating_add(1);
      let new_bytes = g.bytes.saturating_sub(drop_bytes).saturating_add(entry_bytes);
      if new_count > g.max_headers || new_bytes > g.max_header_bytes {
        return false;
      }
      let seq = g.next_seq;
      g.next_seq = g.next_seq.wrapping_add(1);
      if let Some((bts, vec)) = g.headers.get_mut(low_key) {
        if replace {
          vec.clear();
          *bts = entry_bytes;
        } else {
          *bts = bts.saturating_add(entry_bytes);
        }
        vec.push((seq, replace, name, value));
      } else {
        g.headers.insert(low_key.to_owned(), (entry_bytes, vec![(seq, replace, name, value)]));
      }
      (g.count, g.bytes) = (new_count, new_bytes);
      true
    }
    fn push_header(&self, name: String, value: String, replace: bool) -> bool {
      name.len() <= DEFAULT_MAX_HEADER_NAME_BYTES
        && value.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES
        && is_valid_http_token(&name)
        && is_valid_http_field_value(&value)
        && self.try_mutate(|g| Self::try_set_header_locked(g, name, value, replace))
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
        && location.len() <= DEFAULT_MAX_HEADER_VALUE_BYTES
        && is_valid_http_field_value(&location)
        && self.try_mutate(|g| {
          if !Self::try_set_header_locked(g, "location".into(), location, true) {
            return false;
          }
          g.status = Some(status);
          true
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
      lock(&self.0).sorted_entries().into_iter().map(|(_, _, k, v)| (k.clone(), v.clone())).collect()
    }
    pub fn apply_headers(&self, mut set: impl FnMut(&str, &str), mut append: impl FnMut(&str, &str)) {
      let ops: Vec<_> = {
        let g = lock(&self.0);
        if g.count == 0 {
          return;
        }
        g.sorted_entries().into_iter().map(|&(_, r, ref k, ref v)| (r, k.clone(), v.clone())).collect()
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
    try_generate_csp_nonce().expect("OS CSPRNG failed while generating CSP nonce")
  }
  #[inline]
  fn is_valid_csp_nonce(nonce: &str) -> bool {
    !nonce.is_empty() && nonce.bytes().all(|b| !b.is_ascii_control() && !b.is_ascii_whitespace() && b != b'\'' && b != b';')
  }
  fn require_script_nonce(nonce: Option<&str>, policy: NoncePolicy) -> Result<Option<&str>, SsrError> {
    match (nonce, policy) {
      (Some(n), _) => Ok(Some(n)),
      (None, NoncePolicy::Disabled) => Ok(None),
      (None, NoncePolicy::PerRequest) => Err(SsrError::Deferred("missing CSP nonce for NoncePolicy::PerRequest".into())),
    }
  }

  #[derive(Clone)]
  pub struct RenderOptions {
    pub nonce: Option<String>,
    pub nonce_policy: NoncePolicy,
    pub error_mode: ErrorMode,
    pub streaming_mode: StreamingMode,
    pub boundary_timeout: Option<Duration>,
    pub render_timeout: Option<Duration>,
    pub max_output_bytes: Option<usize>,
    pub max_suspense_boundaries: Option<usize>,
    pub error_fallback: Option<ErrorFallback>,
    pub response: ResponseMeta,
    pub emit_link_headers: bool,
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
        .field("max_output_bytes", &self.max_output_bytes)
        .field("max_suspense_boundaries", &self.max_suspense_boundaries)
        .field("error_fallback", &self.error_fallback.as_ref().map(|_| "<fn>"))
        .field("response", &self.response)
        .field("emit_link_headers", &self.emit_link_headers)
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
        max_output_bytes: Some(DEFAULT_MAX_OUTPUT_BYTES),
        max_suspense_boundaries: Some(DEFAULT_MAX_SUSPENSE_BOUNDARIES),
        error_fallback: None,
        response: ResponseMeta::new(),
        emit_link_headers: true,
      }
    }
  }
  macro_rules! opt_setters {
    ($($f:ident($field:ident: $t:ty => $e:expr)),* $(,)?) => {
      $(pub fn $f(mut self, $field: $t) -> Self { self.$field = $e; self })*
    };
  }
  impl RenderOptions {
    pub fn new() -> Self {
      Self::default()
    }
    opt_setters!(
      with_nonce(nonce: impl Into<String> => Some(nonce.into())),
      with_nonce_policy(nonce_policy: NoncePolicy => nonce_policy),
      with_error_mode(error_mode: ErrorMode => error_mode),
      with_streaming_mode(streaming_mode: StreamingMode => streaming_mode),
      with_boundary_timeout(boundary_timeout: Option<Duration> => boundary_timeout),
      with_render_timeout(render_timeout: Option<Duration> => render_timeout),
      with_max_output_bytes(max_output_bytes: Option<usize> => max_output_bytes),
      with_max_suspense_boundaries(max_suspense_boundaries: Option<usize> => max_suspense_boundaries),
      with_response_meta(response: ResponseMeta => response),
      with_emit_link_headers(emit_link_headers: bool => emit_link_headers),
    );
    pub fn with_error_fallback(mut self, f: impl Fn(&SsrError) -> String + Send + Sync + 'static) -> Self {
      self.error_fallback = Some(Arc::new(f));
      self
    }
    /// Applies response status, recorded headers (sealing `ResponseMeta`), CSP nonce header, and security defaults.
    pub fn apply_response_headers(&self, mut set_status: impl FnMut(u16), mut has_header: impl FnMut(&str) -> bool, mut set_header: impl FnMut(&str, &str), mut append_header: impl FnMut(&str, &str)) {
      if let Some(status) = self.response.status() {
        set_status(status);
      }
      self.response.apply_headers(&mut set_header, &mut append_header);
      self.response.seal();
      if let Some(nonce) = self.nonce.as_deref().filter(|n| is_valid_csp_nonce(n))
        && !has_header("content-security-policy")
      {
        let mut csp = String::with_capacity(20 + nonce.len());
        csp.push_str("script-src 'nonce-");
        csp.push_str(nonce);
        csp.push('\'');
        set_header("content-security-policy", &csp);
      }
      for (k, v) in [("content-type", "text/html; charset=utf-8"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")] {
        if !has_header(k) {
          set_header(k, v);
        }
      }
    }
    pub fn try_for_request_with<F>(&self, gen_nonce: F) -> Result<Self, SsrError>
    where
      F: FnOnce() -> Result<String, SsrError>,
    {
      let mut copy = self.clone();
      copy.response = ResponseMeta::new();
      copy.nonce = if self.nonce_policy == NoncePolicy::PerRequest {
        let nonce = gen_nonce()?;
        if nonce.is_empty() {
          return Err(SsrError::Deferred("CSP nonce generator returned empty nonce".into()));
        }
        if !is_valid_csp_nonce(&nonce) {
          return Err(SsrError::Deferred("CSP nonce generator returned invalid nonce".into()));
        }
        Some(nonce)
      } else {
        None
      };
      Ok(copy)
    }
    pub fn try_for_request(&self) -> Result<Self, SsrError> {
      #[cfg(not(target_arch = "wasm32"))]
      {
        self.try_for_request_with(try_generate_csp_nonce)
      }
      #[cfg(target_arch = "wasm32")]
      {
        self.try_for_request_with(|| Err(SsrError::Deferred("wasm32 has no OS CSPRNG; supply a nonce generator via try_for_request_with or set NoncePolicy::Disabled".into())))
      }
    }
    pub fn for_request(&self) -> Self {
      self.try_for_request().expect("OS CSPRNG failed to generate per-request CSP nonce")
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
    close_tag: Option<&'static str>,
  }
  impl HeadState {
    fn pre_len(&self) -> usize {
      self.pre.as_ref().map_or(0, String::len).saturating_add(self.close_tag.map_or(0, |t| t.len() + 3))
    }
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
    CloseHeadTemplate(u64),
  }
  enum Mode<'a> {
    Ooo(Option<&'a mut Pend>),
    InOrder(&'a mut Vec<Seg>, &'a mut Pend),
  }
  enum DrainStop {
    Done,
    Blocked,
    StrictErr(u64, SsrError),
    FatalErr(SsrError),
  }

  #[derive(Default)]
  struct WalkBudget {
    base_bytes: usize,
    max_bytes: Option<usize>,
    max_suspense: Option<usize>,
    err: Option<SsrError>,
  }
  impl WalkBudget {
    fn new(base_bytes: usize, max_bytes: Option<usize>, max_suspense: Option<usize>) -> Self {
      Self { base_bytes, max_bytes, max_suspense, err: None }
    }
    fn check_bytes(&mut self, current_out_len: usize) -> bool {
      if let Err(e) = check_max_bytes(self.base_bytes.saturating_add(current_out_len), self.max_bytes) {
        self.err = Some(e);
        return false;
      }
      true
    }
    fn check_suspense(&mut self, next_id: u64) -> bool {
      if let Some(max) = self.max_suspense
        && next_id >= max as u64
      {
        self.err = Some(SsrError::Limit(format!("max suspense boundaries ({max}) exceeded")));
        return false;
      }
      true
    }
  }

  fn initial_capacity(html: &Html) -> usize {
    match html {
      Html::Text(s) | Html::Raw(s) => s.len(),
      Html::Fragment(v) if matches!(v.first(), Some(Html::Raw(r)) if has_ascii_prefix(r, b"<!doctype html>")) => 4096,
      Html::Element(tag, _, _) if tag.eq_ignore_ascii_case("html") => 4096,
      _ => 0,
    }
  }
  fn take_prefix_keeping_cap(out: &mut String) -> String {
    if out.capacity() >= 512 && out.len().saturating_mul(4) <= out.capacity() {
      let s = out.as_str().to_owned();
      out.clear();
      s
    } else {
      std::mem::take(out)
    }
  }
  fn push_seg(segs: &mut Vec<Seg>, out: &mut String, seg: Seg, budget: &mut WalkBudget) {
    if !out.is_empty() {
      budget.base_bytes = budget.base_bytes.saturating_add(out.len());
      segs.push(Seg::Html(take_prefix_keeping_cap(out)));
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
  fn walk_v<I>(v: I, o: &mut String, h: Option<&mut HeadState>, t: Option<&mut TemplateScanState>, p: Option<&mut Pend>, has_island: &mut bool, budget: &mut WalkBudget)
  where
    I: IntoIterator<Item = Html>,
    I::IntoIter: DoubleEndedIterator + ExactSizeIterator,
  {
    let it = v.into_iter();
    let mut st = Vec::with_capacity(it.len());
    st.extend(it.rev().map(Frame::Node));
    walk(&mut st, o, h, t, Mode::Ooo(p), has_island, budget);
  }
  fn write_elem_attrs(attrs: &Attrs, out: &mut String) {
    let mut low = [0u8; 16];
    for (n, v) in attrs {
      let nb = n.as_bytes();
      if nb.is_empty() {
        continue;
      }
      let mut valid = true;
      for (i, &b) in nb.iter().enumerate() {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')) {
          valid = false;
          break;
        }
        if i < 16 {
          low[i] = b.to_ascii_lowercase();
        }
      }
      if !valid || (nb.len() > 2 && low[0] == b'o' && low[1] == b'n') || (nb.len() >= 11 && &low[..11] == b"data-cordis") {
        continue;
      }
      if nb.len() <= 11 {
        match &low[..nb.len()] {
          b"srcdoc" => continue,
          b"id" | b"name" if is_blocked_fragment_id(v) => continue,
          b"src" | b"href" | b"cite" | b"data" | b"action" | b"poster" | b"formaction" | b"xlink:href" | b"background" => {
            write_attr(out, n, sanitize_url_slice(v));
            continue;
          }
          b"srcset" | b"imagesrcset" => {
            out.push(' ');
            out.push_str(n);
            out.push_str("=\"");
            let Ok(()) = visit_sanitized_srcset_attr::<std::convert::Infallible>(v, |seg| {
              write_escaped_attr(seg, out);
              Ok(())
            });
            out.push('"');
            continue;
          }
          _ => {}
        }
      }
      write_attr(out, n, v);
    }
  }
  #[inline]
  fn emit_tpl(tmpl: &mut Option<&mut TemplateScanState>, out: &mut String, scratch: &mut String, write_fn: impl FnOnce(&mut String)) {
    if let Some(s) = tmpl.as_deref_mut() {
      s.flush(out);
      scratch.clear();
      write_fn(scratch);
      s.push_raw(scratch, out);
    } else {
      write_fn(out);
    }
  }
  fn walk(st: &mut Vec<Frame>, out: &mut String, mut head: Option<&mut HeadState>, mut tmpl: Option<&mut TemplateScanState>, mut mode: Mode<'_>, has_island: &mut bool, budget: &mut WalkBudget) {
    let mut rawtext_depth = 0usize;
    let mut scratch = String::new();
    while let Some(f) = st.pop() {
      if !budget.check_bytes(out.len()) {
        break;
      }
      match f {
        Frame::Close(t) => {
          if is_rawtext_or_rcdata_tag(t) {
            rawtext_depth = rawtext_depth.saturating_sub(1);
          }
          emit_tpl(&mut tmpl, out, &mut scratch, |o| o.extend(["</", t, ">"]));
        }
        Frame::EndSlot(id) => emit_tpl(&mut tmpl, out, &mut scratch, |o| {
          let _ = write!(o, "<!--/cordis-s-{id}-->");
        }),
        Frame::Node(mut node) => match &mut node {
          Html::Empty => {}
          Html::Text(t) => emit_tpl(&mut tmpl, out, &mut scratch, |o| write_escaped_text(t, o)),
          Html::Raw(r) => {
            if let Some(s) = tmpl.as_deref_mut() {
              s.push_raw(r, out);
            } else {
              out.push_str(r);
            }
          }
          Html::Fragment(v) => push_rev(st, std::mem::take(v)),
          Html::Head(v) => {
            let v = std::mem::take(v);
            match &mut mode {
              Mode::InOrder(segs, _) => push_seg(segs, out, Seg::Head(v), budget),
              Mode::Ooo(_) => {
                if let Some(hs) = head.as_deref_mut() {
                  hs.hoisted.extend(v);
                } else if v.len() <= 1 && v.first().is_none_or(|n| !matches!(n, Html::Fragment(_) | Html::Head(_))) {
                  push_rev(st, v);
                } else {
                  let mut hc = HeadCollector::default();
                  hc.extend(v);
                  push_rev(st, hc.0);
                }
              }
            }
          }
          Html::Element(tag, _, ch) if !valid_name(tag) => push_rev(st, std::mem::take(ch)),
          Html::Element(tag, attrs, ch) => {
            let tag = *tag;
            let skip_close = tmpl.as_deref().is_some_and(|s| tag.eq_ignore_ascii_case("plaintext") && s.mode == ScanMode::Data && s.raw_tag.is_none() && !s.in_foreign());
            emit_tpl(&mut tmpl, out, &mut scratch, |o| {
              o.extend(["<", tag]);
              write_elem_attrs(attrs, o);
              o.push('>');
            });
            if !is_void_tag(tag) {
              let ch = std::mem::take(ch);
              if tag.eq_ignore_ascii_case("head") && tmpl.is_none() {
                if let Mode::InOrder(segs, _) = &mut mode {
                  push_seg(segs, out, Seg::HeadTag(tag, ch), budget);
                } else if let Some(hs) = head.as_deref_mut() {
                  hs.hoisted.extend(ch);
                  if hs.pre.is_none() {
                    budget.base_bytes = budget.base_bytes.saturating_add(out.len());
                    hs.pre = Some(take_prefix_keeping_cap(out));
                  }
                  out.extend(["</", tag, ">"]);
                } else {
                  st.push(Frame::Close(tag));
                  push_rev(st, ch);
                }
              } else {
                if !skip_close {
                  if is_rawtext_or_rcdata_tag(tag) {
                    rawtext_depth += 1;
                  }
                  st.push(Frame::Close(tag));
                }
                push_rev(st, ch);
              }
            }
          }
          Html::Island(name, props, dir, ch) => {
            *has_island = true;
            emit_tpl(&mut tmpl, out, &mut scratch, |o| {
              write_island_open_prefix(name, dir.as_ref(), o);
              o.push_str(" data-cordis-props=\"");
              STANDARD.encode_string(props, o);
              o.push_str("\">");
            });
            let child = std::mem::replace(ch.as_mut(), Html::Empty);
            st.extend([Frame::Close("cordis-island"), Frame::Node(child)]);
          }
          Html::Suspense(fb, err_fb, content) => match &mut mode {
            Mode::InOrder(segs, (v, nid)) => {
              if !budget.check_suspense(*nid) {
                break;
              }
              let id = *nid;
              *nid += 1;
              let efb = err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty));
              let fut = std::mem::replace(content, Box::pin(std::future::pending()));
              v.push((id, efb, fut));
              push_seg(segs, out, Seg::Slot(id), budget);
            }
            Mode::Ooo(pend) => {
              if rawtext_depth == 0
                && let Some((v, nid)) = pend.as_deref_mut()
              {
                if !budget.check_suspense(*nid) {
                  break;
                }
                let id = *nid;
                *nid += 1;
                emit_tpl(&mut tmpl, out, &mut scratch, |o| {
                  let _ = write!(o, "<template id=\"cordis-s-{id}\" data-cordis-s=\"{id}\"></template>");
                });
                let efb = err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty));
                let fut = std::mem::replace(content, Box::pin(std::future::pending()));
                v.push((id, efb, fut));
                st.push(Frame::EndSlot(id));
              }
              let fb_node = std::mem::replace(fb.as_mut(), Html::Empty);
              st.push(Frame::Node(fb_node));
            }
          },
        },
      }
    }
    if budget.err.is_none() {
      budget.check_bytes(out.len());
    }
  }

  fn assemble_head(pre: Option<String>, close_tag: Option<&'static str>, mut head: String, mut post: String, extra: usize) -> String {
    match pre {
      Some(mut p) => {
        let close_len = close_tag.map_or(0, |t| t.len() + 3);
        p.reserve_exact(head.len() + close_len + post.len() + extra);
        p.push_str(&head);
        if let Some(tag) = close_tag {
          p.extend(["</", tag, ">"]);
        }
        p.push_str(&post);
        p
      }
      None if head.is_empty() => {
        post.reserve(extra);
        post
      }
      None => match find_raw_tag_close(&post, "head").map_or(0, |(p, _)| p) {
        0 => {
          head.reserve_exact(post.len() + extra);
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
  fn write_script(out: &mut String, nonce: Option<&str>, body: &str) {
    write_script_open(out, nonce);
    out.extend([body, "</script>"]);
  }
  fn check_max_bytes(total: usize, max_bytes: Option<usize>) -> Result<(), SsrError> {
    if let Some(max) = max_bytes
      && total > max
    {
      return Err(SsrError::Limit(format!("max output bytes ({max}) exceeded")));
    }
    Ok(())
  }
  fn maybe_append_island_runtime(html: &mut String, has_island: bool, nonce: Option<&str>, policy: NoncePolicy) -> Result<(), SsrError> {
    if !has_island {
      return Ok(());
    }
    let nonce = require_script_nonce(nonce, policy)?;
    let tail = html.ends_with(CLOSING_TAIL);
    if tail {
      html.truncate(html.len() - CLOSING_TAIL.len());
    }
    write_script(html, nonce, ISLAND_RUNTIME_BODY);
    if tail {
      html.push_str(CLOSING_TAIL);
    }
    Ok(())
  }
  fn write_template<I>(id_attr: impl fmt::Display, nodes: I, head: Option<&mut HeadState>, out: &mut String, p: Option<&mut Pend>, has_island: &mut bool, budget: &mut WalkBudget)
  where
    I: IntoIterator<Item = Html>,
    I::IntoIter: DoubleEndedIterator + ExactSizeIterator,
  {
    let _ = write!(out, "<template {id_attr}>");
    let mut state = TemplateScanState::default();
    walk_v(nodes, out, head, Some(&mut state), p, has_island, budget);
    if budget.err.is_some() {
      return;
    }
    state.finish(out);
    out.push_str("</template>");
  }

  #[derive(Default)]
  struct StreamCore {
    nid: u64,
    inf: InFlight,
    err_fbs: HashMap<u64, Html>,
    em: HashSet<HeadKey>,
    head_keys: HashSet<HeadKey>,
    head_slots: HashSet<u64>,
    emitted_links: HashSet<String>,
    island_emitted: bool,
    swap_emitted: bool,
    nonce: Option<String>,
    nonce_policy: NoncePolicy,
    emit_link_headers: bool,
    response: ResponseMeta,
    to: To,
    mode: ErrorMode,
    fb: Option<ErrorFallback>,
    emitted_bytes: usize,
    max_output_bytes: Option<usize>,
    max_suspense_boundaries: Option<usize>,
  }
  impl StreamCore {
    fn new(opts: &RenderOptions, nid: u64, island_emitted: bool) -> Self {
      Self {
        nid,
        nonce: opts.nonce.clone(),
        nonce_policy: opts.nonce_policy,
        emit_link_headers: opts.emit_link_headers,
        response: opts.response.clone(),
        to: make_to(opts),
        mode: opts.error_mode,
        fb: opts.error_fallback.clone(),
        island_emitted,
        max_output_bytes: opts.max_output_bytes,
        max_suspense_boundaries: opts.max_suspense_boundaries,
        ..Self::default()
      }
    }
    fn budget(&self, extra_base: usize) -> WalkBudget {
      WalkBudget::new(self.emitted_bytes.saturating_add(extra_base), self.max_output_bytes, self.max_suspense_boundaries)
    }
    fn check_total(&self, total: usize) -> Result<(), SsrError> {
      check_max_bytes(total, self.max_output_bytes)
    }
    fn account_bytes(&mut self, n: usize) -> Result<(), SsrError> {
      self.emitted_bytes = self.emitted_bytes.saturating_add(n);
      self.check_total(self.emitted_bytes)
    }
    fn synthesize_links(&mut self, nodes: &[Html]) {
      if !self.emit_link_headers {
        return;
      }
      collect_link_headers_from_nodes(nodes, &mut self.emitted_links, |hdr| {
        let _ = self.response.append_header("link", hdr);
      });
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
    fn filter_head_slot(&mut self, id: u64, mut body: Html) -> (Html, bool) {
      let is_head = self.head_slots.remove(&id);
      if is_head {
        body = HeadCollector::filter_resolved(body, &mut self.head_keys, &mut self.em);
      }
      (body, is_head)
    }
    fn fallback_html(&self, err: &SsrError) -> Cow<'static, str> {
      self.fb.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(err)))
    }
  }

  struct OooMode {
    queued: Option<Result<String, SsrError>>,
    tail: Option<String>,
    open: String,
    act: BTreeSet<u64>,
  }

  #[derive(Default)]
  struct InOrderMode {
    q: VecDeque<Seg>,
    out: String,
    hs: HeadState,
    flushed: bool,
    next_head_id: u64,
    has_island: bool,
    head_tmpl: Option<Box<TemplateScanState>>,
    ready: HashMap<u64, Result<Vec<Seg>, SsrError>>,
    limit_err: Option<SsrError>,
  }

  enum EngineMode {
    Ooo(OooMode),
    InOrder(InOrderMode),
    Done,
  }

  struct StreamEngine {
    core: StreamCore,
    mode: EngineMode,
  }

  impl StreamEngine {
    fn new(html: Html, opts: &RenderOptions, streaming_mode: StreamingMode) -> Self {
      match streaming_mode {
        StreamingMode::OutOfOrder => Self::init_ooo(html, opts),
        StreamingMode::InOrder => Self::init_in_order(html, opts),
      }
    }

    fn io(&self) -> &InOrderMode {
      let EngineMode::InOrder(s) = &self.mode else { unreachable!() };
      s
    }

    fn io_mut(&mut self) -> &mut InOrderMode {
      let EngineMode::InOrder(s) = &mut self.mode else { unreachable!() };
      s
    }

    fn init_ooo(html: Html, opts: &RenderOptions) -> Self {
      let fail = |e| Self { core: StreamCore::default(), mode: EngineMode::Ooo(OooMode { queued: Some(Err(e)), tail: None, open: String::new(), act: BTreeSet::new() }) };
      let (mut shell, mut hs, mut pend, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), 0u64), false);
      let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
      walk_v([html], &mut shell, Some(&mut hs), None, Some(&mut pend), &mut has_island, &mut budget);
      if let Some(e) = budget.err.take() {
        return fail(e);
      }
      let mut core = StreamCore::new(opts, 0, has_island);
      let hoisted_nodes = hs.hoisted.drain_keys(&mut core.em, &mut core.head_keys);
      core.synthesize_links(&hoisted_nodes);
      let mut head_html = String::new();
      budget.base_bytes = hs.pre.as_ref().map_or(0, String::len).saturating_add(shell.len());
      let head_pend_start = pend.0.len();
      walk_v(hoisted_nodes, &mut head_html, None, None, Some(&mut pend), &mut has_island, &mut budget);
      if let Some(e) = budget.err.take() {
        return fail(e);
      }
      for &(id, _, _) in &pend.0[head_pend_start..] {
        core.head_slots.insert(id);
      }
      let (pending, nid) = pend;
      core.nid = nid;
      core.island_emitted = has_island;
      if pending.is_empty() {
        let mut init = assemble_head(hs.pre, None, head_html, shell, 0);
        if let Err(e) = maybe_append_island_runtime(&mut init, has_island, opts.nonce.as_deref(), opts.nonce_policy).and_then(|()| check_max_bytes(init.len(), opts.max_output_bytes)) {
          return fail(e);
        }
        return Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail: None, open: String::new(), act: BTreeSet::new() }) };
      }
      let nonce = match require_script_nonce(opts.nonce.as_deref(), opts.nonce_policy) {
        Ok(n) => n,
        Err(e) => return fail(e),
      };
      let mut open = String::with_capacity(nonce.map_or(8, |n| n.len() + 18));
      write_script_open(&mut open, nonce);
      let tail = shell.ends_with(CLOSING_TAIL).then(|| shell.split_off(shell.len() - CLOSING_TAIL.len()));
      let extra = open.len() + SWAP_RUNTIME_BODY.len() + 9 + usize::from(has_island) * (open.len() + ISLAND_RUNTIME_BODY.len() + 9);
      let mut init = assemble_head(hs.pre, None, head_html, shell, extra);
      init.extend([open.as_str(), SWAP_RUNTIME_BODY, "</script>"]);
      if has_island {
        init.extend([open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
      }
      if let Err(e) = core.account_bytes(init.len()) {
        return fail(e);
      }
      let mut act = BTreeSet::new();
      core.spawn(pending, Some(&mut act));
      Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail, open, act }) }
    }

    fn init_in_order(html: Html, opts: &RenderOptions) -> Self {
      let cap = initial_capacity(&html);
      let mut engine = Self { core: StreamCore::new(opts, 0, false), mode: EngineMode::InOrder(InOrderMode::default()) };
      match engine.walk_in_order(html, 0, false, cap) {
        Ok(segs) => {
          if engine.core.emit_link_headers {
            for seg in &segs {
              if let Seg::Head(v) | Seg::HeadTag(_, v) = seg {
                engine.core.synthesize_links(v);
              }
            }
          }
          engine.io_mut().q = VecDeque::from(segs);
        }
        Err(e) => engine.io_mut().limit_err = Some(e),
      }
      engine
    }

    fn write_ooo_slot(core: &mut StreamCore, open: &str, id: u64, body: Html, out: &mut String, mut p: Option<&mut Pend>, budget: &mut WalkBudget) {
      let (body, is_head_slot) = core.filter_head_slot(id, body);
      let pend_start = p.as_deref().map_or(0, |(v, _)| v.len());
      let (mut hs, mut has_island) = (HeadState::default(), false);
      write_template(format_args!("id=\"cordis-c-{id}\" data-cordis-c=\"{id}\""), [body], Some(&mut hs), out, p.as_deref_mut(), &mut has_island, budget);
      if budget.err.is_some() {
        return;
      }
      if is_head_slot && let Some((v, _)) = p.as_deref() {
        for &(child_id, _, _) in &v[pend_start..] {
          core.head_slots.insert(child_id);
        }
      }
      let nodes = hs.hoisted.filter_emit_once(&mut core.em);
      if !nodes.is_empty() {
        let head_pend_start = p.as_deref().map_or(0, |(v, _)| v.len());
        write_template(format_args!("id=\"cordis-head-{id}\""), nodes, None, out, p.as_deref_mut(), &mut has_island, budget);
        if budget.err.is_some() {
          return;
        }
        if let Some((v, _)) = p.as_deref() {
          for &(child_id, _, _) in &v[head_pend_start..] {
            core.head_slots.insert(child_id);
          }
        }
      }
      if has_island && !core.island_emitted {
        core.island_emitted = true;
        out.extend([open, ISLAND_RUNTIME_BODY, "</script>"]);
      }
      let _ = write!(out, "{open}$cordisRC({id})</script>");
    }

    fn abort(mut self, e: SsrError) -> Option<(Result<String, SsrError>, Self)> {
      self.core.inf = InFlight::new();
      self.core.err_fbs.clear();
      self.core.head_slots.clear();
      self.mode = EngineMode::Done;
      Some((Err(e), self))
    }

    fn walk_in_order(&mut self, html: Html, extra_base: usize, is_head: bool, cap: usize) -> Result<Vec<Seg>, SsrError> {
      let (mut st, mut segs, mut pend, mut tail) = (vec![Frame::Node(html)], Vec::new(), (Vec::new(), self.core.nid), String::with_capacity(cap));
      let mut budget = self.core.budget(extra_base);
      walk(&mut st, &mut tail, None, None, Mode::InOrder(&mut segs, &mut pend), &mut self.io_mut().has_island, &mut budget);
      if let Some(e) = budget.err.take() {
        return Err(e);
      }
      if !tail.is_empty() {
        segs.push(Seg::Html(tail));
      }
      if is_head {
        for &(id, _, _) in &pend.0 {
          self.core.head_slots.insert(id);
        }
      }
      self.core.nid = pend.1;
      self.core.spawn(pend.0, None);
      Ok(segs)
    }

    fn check_in_order_limit(&self, out_len: usize) -> Option<SsrError> {
      self.core.check_total(self.core.emitted_bytes.saturating_add(out_len).saturating_add(self.io().hs.pre_len())).err()
    }

    fn drain_queue(&mut self, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool) -> DrainStop {
      if let Some(e) = self.io_mut().limit_err.take() {
        return DrainStop::FatalErr(e);
      }
      while let Some(seg) = q.pop_front() {
        if let Some(e) = self.check_in_order_limit(out.len()) {
          return DrainStop::FatalErr(e);
        }
        match seg {
          Seg::Html(h) => {
            if let Some(tmpl) = self.io_mut().head_tmpl.as_mut() {
              tmpl.push_raw(&h, out);
            } else if out.is_empty() {
              *out = h;
            } else {
              out.push_str(&h);
            }
          }
          Seg::Head(v) if hoist_head => {
            if !self.io().flushed {
              self.io_mut().hs.hoisted.extend(v);
            } else {
              let mut hc = HeadCollector::default();
              hc.extend(v);
              let nodes = hc.filter_emit_once(&mut self.core.em);
              if !nodes.is_empty() {
                if self.io().head_tmpl.is_some() {
                  match self.walk_in_order(Html::Fragment(nodes), out.len(), true, 0) {
                    Ok(segs) => prepend(q, segs),
                    Err(e) => return DrainStop::FatalErr(e),
                  }
                } else {
                  if let Err(e) = require_script_nonce(self.core.nonce.as_deref(), self.core.nonce_policy) {
                    return DrainStop::FatalErr(e);
                  }
                  let mut segs = match self.walk_in_order(Html::Fragment(nodes), out.len(), true, 0) {
                    Ok(segs) => segs,
                    Err(e) => return DrainStop::FatalErr(e),
                  };
                  let io = self.io_mut();
                  let hid = io.next_head_id;
                  io.next_head_id += 1;
                  let _ = write!(out, "<template id=\"cordis-head-{hid}\">");
                  io.head_tmpl = Some(Box::new(TemplateScanState::default()));
                  segs.push(Seg::CloseHeadTemplate(hid));
                  prepend(q, segs);
                }
              }
            }
          }
          Seg::CloseHeadTemplate(hid) => {
            if let Some(mut tmpl) = self.io_mut().head_tmpl.take() {
              tmpl.finish(out);
            }
            out.push_str("</template>");
            let nonce = match require_script_nonce(self.core.nonce.as_deref(), self.core.nonce_policy) {
              Ok(n) => n,
              Err(e) => return DrainStop::FatalErr(e),
            };
            if !self.core.swap_emitted {
              self.core.swap_emitted = true;
              write_script(out, nonce, SWAP_RUNTIME_BODY);
            }
            write_script_open(out, nonce);
            let _ = write!(out, "$cordisRC({hid})</script>");
          }
          Seg::Head(v) => {
            let mut hc = HeadCollector::default();
            hc.extend(v);
            match self.walk_in_order(Html::Fragment(hc.0), out.len(), false, 0) {
              Ok(segs) => prepend(q, segs),
              Err(e) => return DrainStop::FatalErr(e),
            }
          }
          Seg::HeadTag(tag, ch) if hoist_head && !self.io().flushed => {
            let hs = &mut self.io_mut().hs;
            hs.hoisted.extend(ch);
            if hs.pre.is_none() {
              hs.pre = Some(std::mem::take(out));
              hs.close_tag = Some(tag);
            } else {
              out.extend(["</", tag, ">"]);
            }
          }
          Seg::HeadTag(tag, ch) => match self.walk_in_order(Html::Fragment(ch), out.len(), false, 0) {
            Ok(mut segs) => {
              segs.push(Seg::Html(format!("</{tag}>")));
              prepend(q, segs);
            }
            Err(e) => return DrainStop::FatalErr(e),
          },
          Seg::Slot(id) => match self.io_mut().ready.remove(&id) {
            Some(Err(e @ SsrError::Limit(_))) => return DrainStop::FatalErr(e),
            Some(Err(e)) if self.core.mode == ErrorMode::Strict => return DrainStop::StrictErr(id, e),
            Some(Err(e)) => {
              if let Some(node) = self.core.err_fbs.remove(&id) {
                let (node, _) = self.core.filter_head_slot(id, node);
                let mut budget = self.core.budget(self.io().hs.pre_len());
                let EngineMode::InOrder(io) = &mut self.mode else { unreachable!() };
                walk_v([node], out, None, io.head_tmpl.as_deref_mut(), None, &mut io.has_island, &mut budget);
                if let Some(le) = budget.err.take() {
                  return DrainStop::FatalErr(le);
                }
              } else {
                self.core.head_slots.remove(&id);
                let fb = self.core.fallback_html(&e);
                if let Some(tmpl) = self.io_mut().head_tmpl.as_mut() {
                  tmpl.push_raw(&fb, out);
                } else {
                  out.push_str(&fb);
                }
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
      self.check_in_order_limit(out.len()).map_or(DrainStop::Done, DrainStop::FatalErr)
    }

    async fn poll_in_order(&mut self) -> Result<bool, SsrError> {
      let Some((id, res)) = self.core.inf.next().await else { return Ok(false) };
      let out_len = self.io().out.len();
      let entry = match res {
        Ok(node) => {
          let (node, is_head_slot) = self.core.filter_head_slot(id, node);
          match self.walk_in_order(node, out_len, is_head_slot, 0) {
            Ok(segs) => Ok(segs),
            Err(e @ SsrError::Limit(_)) => return Err(e),
            Err(e) => Err(e),
          }
        }
        Err(e) => Err(e),
      };
      self.io_mut().ready.insert(id, entry);
      Ok(true)
    }

    async fn drain_to_completion(&mut self, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool) -> Result<(), SsrError> {
      loop {
        match self.drain_queue(q, out, hoist_head) {
          DrainStop::Done => return Ok(()),
          DrainStop::StrictErr(_, e) | DrainStop::FatalErr(e) => return Err(e),
          DrainStop::Blocked if !self.poll_in_order().await? => return Ok(()),
          DrainStop::Blocked => {}
        }
      }
    }

    async fn flush_head(&mut self, is_final: bool) -> Result<Option<String>, SsrError> {
      let (nodes, pre, close_tag, pre_len, out_len) = {
        let EngineMode::InOrder(io) = &mut self.mode else { unreachable!() };
        let pre_len = io.hs.pre_len();
        (std::mem::take(&mut io.hs.hoisted).drain_keys(&mut self.core.em, &mut self.core.head_keys), io.hs.pre.take(), io.hs.close_tag.take(), pre_len, io.out.len())
      };
      self.core.synthesize_links(&nodes);
      let mut head_html = String::new();
      if !nodes.is_empty() {
        let extra = pre_len.saturating_add(out_len);
        let mut hq = VecDeque::from(self.walk_in_order(Html::Fragment(nodes), extra, true, 0)?);
        self.drain_to_completion(&mut hq, &mut head_html, false).await?;
      }
      let (has_island, out) = {
        let io = self.io_mut();
        (io.has_island, std::mem::take(&mut io.out))
      };
      let need_island = is_final && has_island && !self.core.island_emitted;
      let island_extra = if need_island { ISLAND_RUNTIME_BODY.len() + 26 + self.core.nonce.as_deref().map_or(0, str::len) } else { 0 };
      let mut chunk = (pre.is_some() || close_tag.is_some() || !out.is_empty() || !head_html.is_empty()).then(|| assemble_head(pre, close_tag, head_html, out, island_extra));
      if need_island {
        self.core.island_emitted = true;
        maybe_append_island_runtime(chunk.get_or_insert_with(String::new), true, self.core.nonce.as_deref(), self.core.nonce_policy)?;
      }
      if let Some(ref c) = chunk {
        self.core.account_bytes(c.len())?;
      }
      Ok(chunk)
    }

    async fn render_buffered(mut self) -> Result<String, SsrError> {
      let io = self.io_mut();
      if let Some(e) = io.limit_err.take() {
        return Err(e);
      }
      let (mut q, mut out) = (std::mem::take(&mut io.q), std::mem::take(&mut io.out));
      self.drain_to_completion(&mut q, &mut out, true).await?;
      self.io_mut().out = out;
      Ok(self.flush_head(true).await?.unwrap_or_default())
    }

    async fn next_chunk(mut self) -> Option<(Result<String, SsrError>, Self)> {
      match &mut self.mode {
        EngineMode::Done => None,
        EngineMode::Ooo(ooo) => {
          if let Some(r) = ooo.queued.take() {
            return Some((r, self));
          }
          let Some((id, res)) = self.core.inf.next().await else {
            let t = ooo.tail.take()?;
            return Some((self.core.account_bytes(t.len()).map(|()| t), self));
          };
          let slot_fb = self.core.err_fbs.remove(&id);
          let node = match res {
            Err(e) if self.core.mode == ErrorMode::Strict => {
              (self.core.inf, ooo.queued) = (InFlight::new(), Some(Err(e)));
              self.core.err_fbs.clear();
              let (mut c, mut budget) = (String::new(), self.core.budget(0));
              for rid in std::mem::take(&mut ooo.act) {
                Self::write_ooo_slot(&mut self.core, &ooo.open, rid, raw(FALLBACK), &mut c, None, &mut budget);
                if let Some(le) = budget.err.take() {
                  return self.abort(le);
                }
              }
              c.push_str(ooo.tail.take().as_deref().unwrap_or(""));
              if let Err(le) = self.core.account_bytes(c.len()) {
                return self.abort(le);
              }
              return Some((Ok(c), self));
            }
            r => {
              ooo.act.remove(&id);
              r.unwrap_or_else(|e| slot_fb.unwrap_or_else(|| raw(self.core.fallback_html(&e))))
            }
          };
          let (mut chunk, mut pend, mut budget) = (String::with_capacity(256), (Vec::new(), self.core.nid), self.core.budget(0));
          Self::write_ooo_slot(&mut self.core, &ooo.open, id, node, &mut chunk, Some(&mut pend), &mut budget);
          if let Some(e) = budget.err.take() {
            return self.abort(e);
          }
          self.core.nid = pend.1;
          self.core.spawn(pend.0, Some(&mut ooo.act));
          if self.core.inf.is_empty() {
            chunk.push_str(ooo.tail.take().as_deref().unwrap_or(""));
          }
          if let Err(e) = self.core.account_bytes(chunk.len()) {
            return self.abort(e);
          }
          Some((Ok(chunk), self))
        }
        EngineMode::InOrder(_) => {
          if let Some(e) = self.io_mut().limit_err.take() {
            return self.abort(e);
          }
          loop {
            let (mut q, mut out) = {
              let io = self.io_mut();
              (std::mem::take(&mut io.q), std::mem::take(&mut io.out))
            };
            let stop = self.drain_queue(&mut q, &mut out, true);
            {
              let io = self.io_mut();
              (io.q, io.out) = (q, out);
            }
            if let DrainStop::FatalErr(e) = stop {
              return self.abort(e);
            }
            if !matches!(stop, DrainStop::Done) {
              match self.flush_head(false).await {
                Ok(Some(b)) => {
                  let io = self.io_mut();
                  io.flushed = true;
                  if let DrainStop::StrictErr(id, e) = stop {
                    io.ready.insert(id, Err(e));
                    io.q.push_front(Seg::Slot(id));
                  }
                  return Some((Ok(b), self));
                }
                Ok(None) => {}
                Err(e) => return self.abort(e),
              }
            }
            match stop {
              DrainStop::StrictErr(_, e) | DrainStop::FatalErr(e) => return self.abort(e),
              DrainStop::Blocked => match self.poll_in_order().await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => return self.abort(e),
              },
              DrainStop::Done => {}
            }
            return match self.flush_head(true).await {
              Ok(Some(b)) => Some((Ok(b), self)),
              Ok(None) => None,
              Err(e) => self.abort(e),
            };
          }
        }
      }
    }

    fn into_stream(self) -> HtmlStream {
      Box::pin(unfold(self, Self::next_chunk))
    }
  }

  pub type HtmlStream = Pin<Box<dyn Stream<Item = Result<String, SsrError>> + Send>>;
  pub type BoxByteStream<E = SsrError> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;
  pub async fn render_to_string(html: Html) -> String {
    render_to_string_with_options(html, &RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await.unwrap_or_default()
  }
  pub async fn render_to_string_with_options(html: Html, opts: &RenderOptions) -> Result<String, SsrError> {
    StreamEngine::new(html, opts, StreamingMode::InOrder).render_buffered().await
  }
  pub fn render_stream(html: Html) -> HtmlStream {
    render_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled))
  }
  pub fn render_stream_with_options(html: Html, opts: RenderOptions) -> HtmlStream {
    StreamEngine::new(html, &opts, opts.streaming_mode).into_stream()
  }
  pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
    Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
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
    if s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) { 1 + s.as_bytes()[1..].iter().take_while(|&&b| !is_boundary_byte(b)).count() } else { 0 }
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
    lookup_sorted(tag, ALLOWED)
  }
  fn allowlisted_link_rel(rel: &str) -> Option<&'static str> {
    const ALLOWED: &[&str] = &["alternate", "author", "canonical", "dns-prefetch", "help", "icon", "license", "next", "nofollow", "noopener", "noreferrer", "preconnect", "prev"];
    lookup_sorted(rel, ALLOWED)
  }
  const MAX_META_KEY_LEN: usize = 64;
  fn is_meta_key_suffix_valid(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
  }
  fn clean_meta_key(s: &str) -> Option<&str> {
    if s.bytes().any(|b| b < 0x20 || b == 0x7F) {
      return None;
    }
    let t = s.trim_matches(' ');
    (!t.is_empty() && t.len() <= MAX_META_KEY_LEN && !t.bytes().any(|b| b == b' ')).then_some(t)
  }
  fn has_meta_prefix(t: &str, prefixes: &[&[u8]]) -> bool {
    prefixes.iter().any(|&p| has_ascii_prefix(t, p) && is_meta_key_suffix_valid(&t[p.len()..]))
  }
  fn allowlisted_meta_name(name: &str) -> Option<&str> {
    const EXACT: &[&str] =
      &["application-name", "author", "color-scheme", "creator", "description", "format-detection", "generator", "googlebot", "keywords", "publisher", "rating", "robots", "theme-color", "viewport"];
    const PREFIXES: &[&[u8]] = &[b"twitter:", b"og:", b"article:", b"book:", b"profile:", b"music:", b"video:", b"dc.", b"apple-mobile-web-app-"];
    let t = clean_meta_key(name)?;
    (lookup_sorted(t, EXACT).is_some() || has_meta_prefix(t, PREFIXES)).then_some(t)
  }
  fn allowlisted_meta_property(property: &str) -> Option<&str> {
    const PREFIXES: &[&[u8]] = &[b"og:", b"article:", b"book:", b"profile:", b"music:", b"video:", b"product:", b"twitter:", b"fb:"];
    let t = clean_meta_key(property)?;
    has_meta_prefix(t, PREFIXES).then_some(t)
  }
  fn is_http_or_https_url(url: &str) -> bool {
    (has_ascii_prefix(url, b"https://") || has_ascii_prefix(url, b"http://")) && !url.bytes().any(|b| b <= 0x20 || b == 0x7F)
  }
  fn sanitize_head_link_url<'a>(canonical_rel: &str, url: &'a str) -> Option<&'a str> {
    let t = url.trim_matches(|c: char| (c as u32) <= 0x20);
    if t.is_empty() {
      return None;
    }
    if matches!(canonical_rel, "dns-prefetch" | "preconnect") {
      return is_same_origin_path(t).then_some(t);
    }
    if is_same_origin_path(t) || is_http_or_https_url(t) {
      return Some(t);
    }
    if is_protocol_relative(t) {
      return Some("about:blank");
    }
    if let Some(i) = t.find([':', '/', '?', '#'])
      && t.as_bytes()[i] == b':'
    {
      let scheme = &t[..i];
      if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("mailto") || scheme.eq_ignore_ascii_case("tel") {
        return None;
      }
      return Some("about:blank");
    }
    None
  }
  fn is_css_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
  }
  fn contains_css_token(hay: &[u8], needle: &[u8], need_ident_boundary: bool, trailing: Option<u8>) -> bool {
    let mut i = 0;
    while let Some(rel) = memchr(needle[0], &hay[i..]) {
      let pos = i + rel;
      let boundary_ok = !need_ident_boundary || pos == 0 || !is_css_ident_byte(hay[pos - 1]);
      if boundary_ok && hay[pos..].starts_with(needle) {
        let mut after = pos + needle.len();
        match trailing {
          None => return true,
          Some(tc) => {
            while hay.get(after).is_some_and(u8::is_ascii_whitespace) {
              after += 1;
            }
            if hay.get(after) == Some(&tc) {
              return true;
            }
          }
        }
      }
      i = pos + 1;
    }
    false
  }
  fn is_safe_head_style(css: &str) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CssState {
      Normal,
      Comment,
      String(u8),
    }
    let b = css.as_bytes();
    if memchr(0, b).is_some() {
      return false;
    }
    let mut norm = Vec::with_capacity(b.len());
    let mut norm_stripped = Vec::new();
    let mut has_comment = false;
    let mut state = CssState::Normal;
    let mut i = 0;
    while i < b.len() {
      match state {
        CssState::Comment => {
          let Some(rel) = memchr(b'*', &b[i..]) else {
            return false;
          };
          i += rel + 1;
          if b.get(i) == Some(&b'/') {
            i += 1;
            state = CssState::Normal;
          }
        }
        CssState::Normal => {
          if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            if !has_comment {
              norm_stripped.reserve(b.len());
              norm_stripped.extend_from_slice(&norm);
              has_comment = true;
            }
            norm.push(b' ');
            i += 2;
            state = CssState::Comment;
          } else if matches!(b[i], b'"' | b'\'') {
            norm.push(b[i]);
            if has_comment {
              norm_stripped.push(b[i]);
            }
            state = CssState::String(b[i]);
            i += 1;
          } else if b[i] == b'\\' {
            i += 1;
            if i >= b.len() {
              break;
            }
            let start = norm.len();
            if !decode_css_escape(b, &mut i, &mut norm) {
              return false;
            }
            if has_comment {
              norm_stripped.extend_from_slice(&norm[start..]);
            }
          } else {
            let c = b[i].to_ascii_lowercase();
            norm.push(c);
            if has_comment {
              norm_stripped.push(c);
            }
            i += 1;
          }
        }
        CssState::String(quote) => {
          if b[i] == quote {
            norm.push(quote);
            if has_comment {
              norm_stripped.push(quote);
            }
            state = CssState::Normal;
            i += 1;
          } else if matches!(b[i], b'\n' | b'\r' | b'\x0C') {
            return false;
          } else if b[i] == b'\\' {
            i += 1;
            if i >= b.len() {
              return false;
            }
            let start = norm.len();
            if !decode_css_escape(b, &mut i, &mut norm) {
              return false;
            }
            if has_comment {
              norm_stripped.extend_from_slice(&norm[start..]);
            }
          } else {
            let c = b[i].to_ascii_lowercase();
            norm.push(c);
            if has_comment {
              norm_stripped.push(c);
            }
            i += 1;
          }
        }
      }
    }
    if state != CssState::Normal {
      return false;
    }
    const FORBIDDEN: &[(&[u8], bool, Option<u8>)] = &[
      (b"@import", false, None),
      (b"@charset", false, None),
      (b"javascript", true, Some(b':')),
      (b"vbscript", true, Some(b':')),
      (b"data", true, Some(b':')),
      (b"expression", true, Some(b'(')),
      (b"-moz-binding", true, None),
      (b"behavior", true, Some(b':')),
      (b"url", true, Some(b'(')),
      (b"image-set", true, Some(b'(')),
      (b"-webkit-image-set", true, Some(b'(')),
    ];
    !FORBIDDEN.iter().any(|&(needle, boundary, trailing)| contains_css_token(&norm, needle, boundary, trailing) || (has_comment && contains_css_token(&norm_stripped, needle, boundary, trailing)))
  }
  fn decode_css_escape(b: &[u8], i: &mut usize, norm: &mut Vec<u8>) -> bool {
    if b[*i] == b'\r' && b.get(*i + 1) == Some(&b'\n') {
      *i += 2;
      return true;
    }
    if matches!(b[*i], b'\n' | b'\r' | b'\x0C') {
      *i += 1;
      return true;
    }
    if b[*i].is_ascii_hexdigit() {
      let mut val = 0u32;
      let mut count = 0usize;
      while count < 6 && *i < b.len() && b[*i].is_ascii_hexdigit() {
        let d = match b[*i] {
          c @ b'0'..=b'9' => (c - b'0') as u32,
          c @ b'a'..=b'f' => (c - b'a' + 10) as u32,
          c => (c - b'A' + 10) as u32,
        };
        val = (val << 4) | d;
        *i += 1;
        count += 1;
      }
      if b.get(*i) == Some(&b'\r') && b.get(*i + 1) == Some(&b'\n') {
        *i += 2;
      } else if b.get(*i).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')) {
        *i += 1;
      }
      if val == 0 {
        return false;
      }
      norm.push(if val < 0x80 { (val as u8).to_ascii_lowercase() } else { 0xFF });
    } else {
      norm.push(b[*i].to_ascii_lowercase());
      *i += 1;
    }
    true
  }
  fn allowlisted_charset(charset: &str) -> Option<&'static str> {
    const ALLOWED: &[&str] = &["iso-8859-1", "us-ascii", "utf-8", "windows-1252"];
    lookup_sorted(charset, ALLOWED)
  }
  fn allowlisted_http_equiv(directive: &str) -> Option<&'static str> {
    const ALLOWED: &[&str] = &["content-language", "x-dns-prefetch-control", "x-ua-compatible"];
    lookup_sorted(directive, ALLOWED)
  }
  pub fn is_blocked_fragment_id(val: &str) -> bool {
    const BLOCKED_DOM_GLOBALS: &[&str] = &[
      "__proto__", "activeelement", "addeventlistener", "array", "atob", "body", "boolean", "caches", "cancelidlecallback", "cleartimeout", "constructor", "cookie", "createelement", "crypto",
      "currentscript", "customelements", "defaultview", "document", "documentelement", "domain", "eval", "fetch", "forms", "frames", "function", "getelementbyid", "hasownproperty", "head", "history",
      "images", "implementation", "indexeddb", "intersectionobserver", "links", "localstorage", "location", "map", "matchmedia", "navigator", "number", "object", "opener", "parent", "promise",
      "prototype", "proxy", "queryselector", "queryselectorall", "readystate", "referrer", "reflect", "requestidlecallback", "screen", "scripts", "self", "sessionstorage", "set", "settimeout",
      "string", "stylesheets", "symbol", "title", "top", "tostring", "url", "valueof", "window",
    ];
    let t = val.trim();
    t.is_empty() || has_ascii_prefix(t, b"cordis-") || has_ascii_prefix(t, b"$cordis") || t.eq_ignore_ascii_case("cordis") || lookup_sorted(t, BLOCKED_DOM_GLOBALS).is_some()
  }
  pub fn is_reserved_cordis_attr(n: &str) -> bool {
    has_ascii_prefix(n, b"data-cordis")
  }
  fn is_allowed_fragment_attr_pair(k: &str, v: &str) -> bool {
    if !valid_name(k) || is_reserved_cordis_attr(k) {
      return false;
    }
    if k.eq_ignore_ascii_case("id") {
      return !is_blocked_fragment_id(v);
    }
    is_allowed_fragment_attr(k) || has_ascii_prefix(k, b"data-") || has_ascii_prefix(k, b"aria-")
  }

  macro_rules! preds { ($($v:vis fn $f:ident($a:ident) = $e:expr;)*) => {$( $v fn $f($a: &str) -> bool { $e } )*}; }
  preds!(
    fn is_allowed_fragment_attr(n) = is_ascii_lower!(n, b"alt" | b"class" | b"href" | b"id" | b"rel" | b"role" | b"src" | b"srcset" | b"target" | b"title");
    fn is_safe_url_scheme(s) = is_ascii_lower!(s, b"http" | b"https" | b"mailto" | b"tel");
    pub fn is_void_tag(t) = is_ascii_lower!(t, b"area" | b"base" | b"br" | b"col" | b"embed" | b"hr" | b"img" | b"input" | b"link" | b"meta" | b"source" | b"track" | b"wbr");
    pub fn is_raw_text_tag(t) = is_ascii_lower!(t, b"style" | b"script" | b"textarea" | b"title" | b"xmp" | b"noembed" | b"noframes" | b"plaintext");
    fn is_rawtext_or_rcdata_tag(t) = is_ascii_lower!(t, b"textarea" | b"style" | b"script" | b"title" | b"xmp" | b"iframe" | b"noembed" | b"noframes" | b"noscript" | b"plaintext");
    pub fn is_url_attr(n) = is_ascii_lower!(n, b"src" | b"href" | b"cite" | b"data" | b"action" | b"poster" | b"formaction" | b"xlink:href" | b"background");
    fn valid_name(n) = !n.is_empty() && name_len(n) == n.len();
    pub fn is_event_handler_attr(n) = n.len() > 2 && n.as_bytes()[..2].eq_ignore_ascii_case(b"on");
    pub fn is_dom_id_attr(n) = n.eq_ignore_ascii_case("id") || n.eq_ignore_ascii_case("name");
    pub fn is_srcdoc_attr(n) = n.eq_ignore_ascii_case("srcdoc");
    pub fn is_srcset_attr(n) = n.eq_ignore_ascii_case("srcset") || n.eq_ignore_ascii_case("imagesrcset");
  );

  /// SIMD-accelerated single-byte search (delegates to `memchr`).
  #[inline]
  pub fn find_byte(needle: u8, hay: &[u8]) -> Option<usize> {
    memchr(needle, hay)
  }
  /// SIMD-accelerated 2-byte search (delegates to `memchr2`).
  #[inline]
  pub fn find_byte2(a: u8, b: u8, hay: &[u8]) -> Option<usize> {
    memchr2(a, b, hay)
  }
  /// SIMD-accelerated 3-byte search (delegates to `memchr3`).
  #[inline]
  pub fn find_byte3(a: u8, b: u8, c: u8, hay: &[u8]) -> Option<usize> {
    memchr3(a, b, c, hay)
  }

  #[inline]
  fn write_rep<F: Fn(&str, usize) -> Option<usize>, E: Fn(&str, usize, &mut String) -> usize>(s: &str, mut p: usize, o: &mut String, find: F, emit: E) {
    o.reserve(s.len().saturating_add(8));
    let mut last = 0;
    loop {
      o.push_str(&s[last..p]);
      last = p + emit(s, p, o);
      let Some(n) = find(s, last) else { break };
      p = n;
    }
    o.push_str(&s[last..]);
  }
  #[inline]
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
  fn write_escaped_attr_from(s: &str, mut next_a: Option<usize>, mut next_b: Option<usize>, o: &mut String) {
    let b = s.as_bytes();
    o.reserve(s.len().saturating_add(8));
    let mut last = 0;
    loop {
      let (pos, hit_b) = match (next_b, next_a) {
        (Some(pb), _) => (pb, true),
        (None, Some(pa)) => (pa, false),
        (None, None) => break,
      };
      o.push_str(&s[last..pos]);
      last = pos + esc_byte(s, pos, o);
      if hit_b {
        next_b = memchr2(b'"', b'\'', &b[last..next_a.unwrap_or(b.len())]).map(|r| last + r);
      } else {
        next_a = memchr3(b'&', b'<', b'>', &b[last..]).map(|r| last + r);
        next_b = memchr2(b'"', b'\'', &b[last..next_a.unwrap_or(b.len())]).map(|r| last + r);
      }
    }
    o.push_str(&s[last..]);
  }
  #[inline]
  fn find_attr_esc(s: &str) -> Option<(Option<usize>, Option<usize>)> {
    let b = s.as_bytes();
    let next_a = memchr3(b'&', b'<', b'>', b);
    let next_b = memchr2(b'"', b'\'', &b[..next_a.unwrap_or(b.len())]);
    (next_a.is_some() || next_b.is_some()).then_some((next_a, next_b))
  }
  pub fn write_escaped_attr(s: &str, o: &mut String) {
    if let Some((a, b)) = find_attr_esc(s) {
      write_escaped_attr_from(s, a, b, o);
    } else {
      o.push_str(s);
    }
  }
  pub fn escape_attr(s: &str) -> Cow<'_, str> {
    find_attr_esc(s).map_or(Cow::Borrowed(s), |(a, b)| {
      let mut o = String::with_capacity(s.len().saturating_add(8));
      write_escaped_attr_from(s, a, b, &mut o);
      Cow::Owned(o)
    })
  }
  #[inline]
  fn find_line_sep(b: &[u8], mut i: usize, limit: usize) -> Option<usize> {
    while let Some(e2) = memchr(0xE2, &b[i..limit]) {
      let pos = i + e2;
      if b.get(pos + 1) == Some(&0x80) && matches!(b.get(pos + 2), Some(0xA8 | 0xA9)) {
        return Some(pos);
      }
      i = pos + 1;
    }
    None
  }
  fn write_escaped_script_json_from(s: &str, mut next_a: Option<usize>, mut next_ls: Option<usize>, o: &mut String) {
    let b = s.as_bytes();
    o.reserve(s.len().saturating_add(8));
    let mut last = 0;
    loop {
      let (pos, hit_ls) = match (next_ls, next_a) {
        (Some(pl), _) => (pl, true),
        (None, Some(pa)) => (pa, false),
        (None, None) => break,
      };
      o.push_str(&s[last..pos]);
      last = pos + esc_script_json_char(s, pos, o);
      if hit_ls {
        next_ls = find_line_sep(b, last, next_a.unwrap_or(b.len()));
      } else {
        next_a = memchr3(b'<', b'>', b'&', &b[last..]).map(|r| last + r);
        next_ls = find_line_sep(b, last, next_a.unwrap_or(b.len()));
      }
    }
    o.push_str(&s[last..]);
  }
  #[inline]
  fn find_script_json_esc(s: &str) -> Option<(Option<usize>, Option<usize>)> {
    let b = s.as_bytes();
    let next_a = memchr3(b'<', b'>', b'&', b);
    let next_ls = find_line_sep(b, 0, next_a.unwrap_or(b.len()));
    (next_a.is_some() || next_ls.is_some()).then_some((next_a, next_ls))
  }
  pub fn write_escaped_script_json(s: &str, o: &mut String) {
    if let Some((a, ls)) = find_script_json_esc(s) {
      write_escaped_script_json_from(s, a, ls, o);
    } else {
      o.push_str(s);
    }
  }
  pub fn escape_script_json(s: &str) -> Cow<'_, str> {
    find_script_json_esc(s).map_or(Cow::Borrowed(s), |(a, ls)| {
      let mut o = String::with_capacity(s.len().saturating_add(8));
      write_escaped_script_json_from(s, a, ls, &mut o);
      Cow::Owned(o)
    })
  }
  fn is_tag_match(s: &str, pre: &str, tag: &[u8], allow_eof: bool) -> bool {
    s.strip_prefix(pre).is_some_and(|a| has_ascii_prefix(a, tag) && is_tag_boundary(a, tag.len(), allow_eof))
  }
  fn find_template_close(s: &str, mut i: usize) -> Option<usize> {
    let b = s.as_bytes();
    while let Some(rel) = memchr(b'<', &b[i..]) {
      let pos = i + rel;
      if is_tag_match(&s[pos..], "</", b"template", true) {
        return Some(pos);
      }
      i = pos + 1;
    }
    None
  }
  #[inline]
  fn esc_script_json_char(s: &str, p: usize, o: &mut String) -> usize {
    let b = s.as_bytes();
    let (rep, len) = match b[p] {
      b'<' => (r"\u003c", 1),
      b'>' => (r"\u003e", 1),
      b'&' => (r"\u0026", 1),
      _ => (if b.get(p + 2) == Some(&0xA8) { r"\u2028" } else { r"\u2029" }, 3),
    };
    o.push_str(rep);
    len
  }
  macro_rules! def_esc {
  ($($cow:ident, $write:ident, $find:expr, $emit:expr);* $(;)?) => {$(
    pub fn $write(s: &str, o: &mut String) { if let Some(f) = ($find)(s, 0) { write_rep(s, f, o, $find, $emit); } else { o.push_str(s); } }
    pub fn $cow(s: &str) -> Cow<'_, str> { ($find)(s, 0).map_or(Cow::Borrowed(s), |f| { let mut o = String::with_capacity(s.len() + 8); write_rep(s, f, &mut o, $find, $emit); Cow::Owned(o) }) }
  )*};
}
  def_esc!(
    escape_text, write_escaped_text, |s: &str, i: usize| memchr3(b'&', b'<', b'>', &s.as_bytes()[i..]).map(|r| i + r), esc_byte;
    escape_style, write_escaped_style, |s: &str, mut i: usize| { let b = s.as_bytes(); while let Some(r) = memchr(b'<', &b[i..]) { if b.get(i + r + 1) == Some(&b'/') { return Some(i + r); } i += r + 1; } None }, |_, _, o| { o.push_str("<\\/"); 2 };
    escape_template, write_escaped_template, find_template_close, |_, _, o| { o.push_str("&lt;"); 1 };
  );

  #[derive(Default, Clone, Copy, PartialEq, Eq)]
  struct ScriptEsc(u8);
  impl ScriptEsc {
    const NONE: Self = Self(0);
    const COMMENT_START: Self = Self(1);
    const ESCAPED: Self = Self(3);
    const DOUBLE: Self = Self(6);
    const fn is_active(self) -> bool {
      self.0 > 0
    }
    const fn is_double(self) -> bool {
      self.0 >= 6
    }
    fn step(&mut self, bytes: &[u8]) {
      if bytes.len() > 3 {
        self.0 = if self.0 >= 6 { 6 } else { 3 };
      }
      for &c in bytes.get(bytes.len().saturating_sub(3)..).unwrap_or(bytes) {
        self.0 = match (self.0, c) {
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
    fn on_gt(&mut self) {
      self.0 = match self.0 {
        1 | 2 | 5 | 8 => 0,
        6.. => 6,
        _ => 3,
      };
    }
  }

  #[derive(Default, Clone, Copy, PartialEq, Eq)]
  struct CommentState(u8, u8);
  impl CommentState {
    fn reset_body(&mut self) {
      (self.0, self.1) = (2, 0);
    }
    fn step(&mut self, bytes: &[u8]) {
      if bytes.len() > 3 {
        self.reset_body();
      }
      for &c in bytes.get(bytes.len().saturating_sub(3)..).unwrap_or(bytes) {
        if self.0 == 0 && c == b'-' {
          (self.0, self.1) = (1, 1);
        } else {
          self.0 = 2;
          self.1 = match (self.1, c) {
            (3, b'-') => 1,
            (_, b'-') => (self.1 + 1).min(2),
            (2, b'!') => 3,
            _ => 0,
          };
        }
      }
    }
    fn on_gt(&mut self) -> bool {
      self.0 < 2 || self.1 >= 2 || {
        self.reset_body();
        false
      }
    }
    const fn close_suffix(self) -> &'static str {
      ["-->", "->", ">"][if self.1 >= 2 { 2 } else { self.1 as usize }]
    }
  }

  #[derive(Default, Clone, Copy, PartialEq, Eq)]
  struct CdataState(u8);
  impl CdataState {
    fn step(&mut self, bytes: &[u8]) {
      if bytes.len() > 2 {
        self.0 = 0;
      }
      for &c in bytes.get(bytes.len().saturating_sub(2)..).unwrap_or(bytes) {
        self.0 = if c == b']' { (self.0 + 1).min(2) } else { 0 };
      }
    }
    fn on_gt(&mut self) -> bool {
      self.0 >= 2 || {
        self.0 = 0;
        false
      }
    }
    const fn close_suffix(self) -> &'static str {
      ["]]>", "]>", ">"][if self.0 >= 2 { 2 } else { self.0 as usize }]
    }
  }

  #[derive(Default, Clone, Copy, PartialEq, Eq)]
  enum NsFrame {
    #[default]
    Svg,
    Math,
    MathMglyph,
    MathMalignmark,
    SvgForeignObject,
    SvgDesc,
    SvgTitle,
    MathAnnotationXml,
    MathMi,
    MathMo,
    MathMn,
    MathMs,
    MathMtext,
  }
  impl NsFrame {
    const fn is_foreign(self) -> bool {
      matches!(self, Self::Svg | Self::Math | Self::MathMglyph | Self::MathMalignmark)
    }
    const fn is_math_text_ip(self) -> bool {
      matches!(self, Self::MathMi | Self::MathMo | Self::MathMn | Self::MathMs | Self::MathMtext)
    }
    const fn is_math_ns(self) -> bool {
      matches!(self, Self::Math | Self::MathMglyph | Self::MathMalignmark | Self::MathAnnotationXml | Self::MathMi | Self::MathMo | Self::MathMn | Self::MathMs | Self::MathMtext)
    }
    const fn tag_bytes(self) -> &'static [u8] {
      match self {
        Self::Svg => b"svg",
        Self::Math => b"math",
        Self::MathMglyph => b"mglyph",
        Self::MathMalignmark => b"malignmark",
        Self::SvgForeignObject => b"foreignobject",
        Self::SvgDesc => b"desc",
        Self::SvgTitle => b"title",
        Self::MathAnnotationXml => b"annotation-xml",
        Self::MathMi => b"mi",
        Self::MathMo => b"mo",
        Self::MathMn => b"mn",
        Self::MathMs => b"ms",
        Self::MathMtext => b"mtext",
      }
    }
  }
  const FOREIGN_BREAKOUT_TAGS: &[&[u8]] = &[
    b"b", b"big", b"blockquote", b"body", b"br", b"center", b"code", b"dd", b"div", b"dl", b"dt", b"em", b"embed", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"head", b"hr", b"i", b"img", b"li",
    b"listing", b"menu", b"meta", b"nobr", b"ol", b"p", b"pre", b"ruby", b"s", b"small", b"span", b"strike", b"strong", b"sub", b"sup", b"table", b"tt", b"u", b"ul", b"var",
  ];
  const SVG_INTEGRATION_POINTS: &[(NsFrame, &[u8])] = &[(NsFrame::SvgForeignObject, b"foreignobject"), (NsFrame::SvgDesc, b"desc"), (NsFrame::SvgTitle, b"title")];
  const MATH_INTEGRATION_POINTS: &[(NsFrame, &[u8])] = &[(NsFrame::MathMi, b"mi"), (NsFrame::MathMo, b"mo"), (NsFrame::MathMn, b"mn"), (NsFrame::MathMs, b"ms"), (NsFrame::MathMtext, b"mtext")];
  const SCAN_BUF_CAP: usize = 16;
  const SCAN_LOOKAHEAD: usize = SCAN_BUF_CAP + 1;
  const NS_STACK_CAP: usize = 64;

  #[derive(Clone, Copy, PartialEq, Eq)]
  enum TagPending {
    None,
    OpenTemplate,
    OpenNs(NsFrame),
    CloseNs(NsFrame),
    BreakoutForeign,
    ForeignFont,
    MathAnnotationXml,
    OpenRaw(&'static str),
    CloseRaw,
  }
  impl TagPending {
    const fn tracks_attrs(self) -> bool {
      matches!(self, Self::ForeignFont | Self::MathAnnotationXml)
    }
  }
  #[derive(Default, Clone, Copy)]
  struct TagAttrTrack {
    name: [u8; 10],
    name_len: u8,
    name_overflow: bool,
    val: [u8; 24],
    val_len: u8,
    val_overflow: bool,
    capture_val: bool,
    encoding_seen: bool,
    matched: bool,
  }
  impl TagAttrTrack {
    fn reset(&mut self) {
      *self = Self::default();
    }
    fn push_name(&mut self, c: u8) {
      if (self.name_len as usize) < self.name.len() {
        self.name[self.name_len as usize] = c.to_ascii_lowercase();
        self.name_len += 1;
      } else {
        self.name_overflow = true;
      }
    }
    fn finish_name(&mut self, pending: TagPending) {
      if self.name_len == 0 && !self.name_overflow {
        return;
      }
      if !self.name_overflow {
        let name = &self.name[..self.name_len as usize];
        match pending {
          TagPending::ForeignFont if matches!(name, b"color" | b"face" | b"size") => self.matched = true,
          TagPending::MathAnnotationXml if !self.encoding_seen && name == b"encoding" => {
            self.encoding_seen = true;
            self.capture_val = true;
            self.val_len = 0;
            self.val_overflow = false;
          }
          _ => {}
        }
      }
      self.name_len = 0;
      self.name_overflow = false;
    }
    fn push_val(&mut self, c: u8) {
      if !self.capture_val {
        return;
      }
      if (self.val_len as usize) < self.val.len() {
        self.val[self.val_len as usize] = c.to_ascii_lowercase();
        self.val_len += 1;
      } else {
        self.val_overflow = true;
      }
    }
    fn push_val_slice(&mut self, seg: &[u8]) {
      if !self.capture_val {
        return;
      }
      for &c in seg {
        self.push_val(c);
      }
    }
    fn finish_val(&mut self) {
      if !self.capture_val {
        return;
      }
      if !self.val_overflow && matches!(&self.val[..self.val_len as usize], b"text/html" | b"application/xhtml+xml") {
        self.matched = true;
      }
      self.capture_val = false;
      self.val_len = 0;
      self.val_overflow = false;
    }
    fn step_unquoted(&mut self, prev_st: u8, next_st: u8, c: u8, pending: TagPending) {
      if prev_st == 2 && next_st != 2 {
        self.finish_name(pending);
      }
      if prev_st == 5 && next_st != 5 {
        self.finish_val();
      }
      if prev_st == 3 && next_st != 4 {
        self.capture_val = false;
      }
      match next_st {
        2 => self.push_name(c),
        5 => self.push_val(c),
        _ => {}
      }
    }
    fn finish(&mut self, pending: TagPending) -> bool {
      self.finish_name(pending);
      self.finish_val();
      self.matched
    }
  }
  #[derive(Default, Clone, Copy, PartialEq, Eq)]
  enum ScanMode {
    #[default]
    Data,
    Tag(u8, u8, TagPending),
    Comment(CommentState),
    BogusDecl,
    Cdata(CdataState),
  }
  #[derive(Clone, Copy)]
  enum TokKind {
    CloseTemplate,
    Tag(TagPending),
    ScriptEsc(ScriptEsc),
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
  enum TagStop {
    Gt(usize, bool),
    Quote(usize, u8),
    Lt(usize),
    Eof,
  }
  fn scan_tag_unquoted(b: &[u8], mut i: usize, st: &mut u8, mut track: Option<(TagPending, &mut TagAttrTrack)>) -> TagStop {
    while i < b.len() {
      let prev = *st;
      match b[i] {
        b'>' => return TagStop::Gt(i, prev == 6),
        b'<' => return TagStop::Lt(i),
        b'/' if prev <= 3 => {
          *st = 6;
          if let Some((pending, t)) = track.as_mut() {
            t.step_unquoted(prev, 6, b'/', *pending);
          }
        }
        c @ (b'"' | b'\'') if prev == 4 => return TagStop::Quote(i, c),
        c => {
          let next = step_tag_attr_state(prev, c);
          *st = next;
          if let Some((pending, t)) = track.as_mut() {
            t.step_unquoted(prev, next, c, *pending);
          }
        }
      }
      i += 1;
    }
    TagStop::Eof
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

  struct TemplateScanState {
    depth: usize,
    ns_stack: [NsFrame; NS_STACK_CAP],
    ns_len: u8,
    ns_overflow: usize,
    raw_tag: Option<&'static str>,
    script_esc: ScriptEsc,
    mode: ScanMode,
    attr_track: TagAttrTrack,
    buf: [u8; SCAN_BUF_CAP],
    buf_len: u8,
  }
  impl Default for TemplateScanState {
    fn default() -> Self {
      Self {
        depth: 0,
        ns_stack: [NsFrame::Svg; NS_STACK_CAP],
        ns_len: 0,
        ns_overflow: 0,
        raw_tag: None,
        script_esc: ScriptEsc::NONE,
        mode: ScanMode::Data,
        attr_track: TagAttrTrack::default(),
        buf: [0; SCAN_BUF_CAP],
        buf_len: 0,
      }
    }
  }
  impl TemplateScanState {
    fn top_ns(&self) -> Option<NsFrame> {
      self.ns_len.checked_sub(1).map(|i| self.ns_stack[i as usize])
    }
    fn in_foreign(&self) -> bool {
      self.ns_overflow > 0 || self.top_ns().is_some_and(NsFrame::is_foreign)
    }
    fn push_ns(&mut self, frame: NsFrame) {
      let len = self.ns_len as usize;
      if self.ns_overflow == 0 && len < NS_STACK_CAP {
        self.ns_stack[len] = frame;
        self.ns_len += 1;
      } else if frame.is_foreign() {
        self.ns_overflow = self.ns_overflow.saturating_add(1);
      }
    }
    fn pop_ns(&mut self, frame: NsFrame) {
      if self.ns_overflow > 0 {
        if frame.is_foreign() {
          self.ns_overflow -= 1;
        }
        return;
      }
      if self.top_ns() == Some(frame) {
        self.ns_len -= 1;
        return;
      }
      if frame.is_math_ns() && self.in_foreign() {
        let mut idx = self.ns_len as usize;
        while idx > 0 {
          idx -= 1;
          let cur = self.ns_stack[idx];
          if cur == frame {
            self.ns_len = idx as u8;
            return;
          }
          if !cur.is_math_ns() {
            break;
          }
        }
      }
    }
    fn pop_foreign(&mut self) {
      self.ns_overflow = 0;
      while self.top_ns().is_some_and(NsFrame::is_foreign) {
        self.ns_len -= 1;
      }
    }
    fn flush(&mut self, out: &mut String) {
      let n = self.buf_len as usize;
      if n == 0 {
        return;
      }
      let buf = self.buf;
      let slice = &buf[..n];
      self.buf_len = 0;
      if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc.is_active() {
        self.script_esc.step(slice);
      }
      let text = std::str::from_utf8(slice).map_or_else(|_| String::from_utf8_lossy(slice), Cow::Borrowed);
      if let Some(rest) = text.strip_prefix('<') {
        out.push_str("&lt;");
        out.push_str(rest);
      } else {
        out.push_str(&text);
      }
    }
    fn finish(&mut self, out: &mut String) {
      self.flush(out);
      match self.mode {
        ScanMode::Data => {}
        ScanMode::Tag(st, q, p) => {
          if q != 0 {
            out.push(q as char);
          }
          out.push('>');
          self.finish_tag(p, st == 6 && q == 0);
        }
        ScanMode::Comment(c) => out.push_str(c.close_suffix()),
        ScanMode::BogusDecl => out.push('>'),
        ScanMode::Cdata(cd) => out.push_str(cd.close_suffix()),
      }
      self.mode = ScanMode::Data;
      if let Some(rt) = self.raw_tag.take() {
        if rt == "script" {
          if self.script_esc.is_double() {
            out.push_str("</script>");
          }
          out.push_str("</script>");
          self.script_esc = ScriptEsc::NONE;
        } else if rt != "plaintext" {
          out.extend(["</", rt, ">"]);
        }
      }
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
        let m = match rt {
          "script" if !self.script_esc.is_active() => check(b"<!--", b"", true, TokKind::Comment).or_else(|| check(b"</", b"script", false, TokKind::Tag(TagPending::CloseRaw))),
          "script" if !self.script_esc.is_double() => {
            check(b"</", b"script", false, TokKind::Tag(TagPending::CloseRaw)).or_else(|| check(b"<", b"script", false, TokKind::ScriptEsc(ScriptEsc::DOUBLE)))
          }
          "script" => check(b"</", b"script", false, TokKind::ScriptEsc(ScriptEsc::ESCAPED)),
          "plaintext" => None,
          _ => check(b"</", rt.as_bytes(), false, TokKind::Tag(TagPending::CloseRaw)),
        };
        return m.unwrap_or(if partial { Classify::Partial } else { Classify::None });
      }
      let foreign = self.in_foreign();
      let top = self.top_ns();
      if let Some(m) = check(b"<!--", b"", true, TokKind::Comment)
        .or_else(|| foreign.then(|| check(b"<![CDATA[", b"", true, TokKind::Cdata)).flatten())
        .or_else(|| (!foreign).then(|| check(b"<", b"template", false, TokKind::Tag(TagPending::OpenTemplate))).flatten())
        .or_else(|| (!foreign || top == Some(NsFrame::Svg)).then(|| check(b"<", b"svg", false, TokKind::Tag(TagPending::OpenNs(NsFrame::Svg)))).flatten())
        .or_else(|| (!foreign || top == Some(NsFrame::Math)).then(|| check(b"<", b"math", false, TokKind::Tag(TagPending::OpenNs(NsFrame::Math)))).flatten())
      {
        return m;
      }
      if foreign {
        if let Some(m) = check(b"</", b"svg", false, TokKind::Tag(TagPending::CloseNs(NsFrame::Svg)))
          .or_else(|| check(b"</", b"math", false, TokKind::Tag(TagPending::CloseNs(NsFrame::Math))))
          .or_else(|| check(b"</", b"br", false, TokKind::Tag(TagPending::BreakoutForeign)))
          .or_else(|| check(b"</", b"p", false, TokKind::Tag(TagPending::BreakoutForeign)))
          .or_else(|| check(b"<", b"font", false, TokKind::Tag(TagPending::ForeignFont)))
        {
          return m;
        }
        if self.ns_overflow == 0 {
          if matches!(top, Some(NsFrame::MathMglyph | NsFrame::MathMalignmark)) {
            if let Some(t) = top
              && let Some(m) = check(b"</", t.tag_bytes(), false, TokKind::Tag(TagPending::CloseNs(t)))
            {
              return m;
            }
            for &(frame, name) in MATH_INTEGRATION_POINTS {
              if let Some(m) = check(b"</", name, false, TokKind::Tag(TagPending::CloseNs(frame))) {
                return m;
              }
            }
          }
          if top == Some(NsFrame::Math)
            && let Some(m) = check(b"<", b"annotation-xml", false, TokKind::Tag(TagPending::MathAnnotationXml))
          {
            return m;
          }
          let ips = match top {
            Some(NsFrame::Svg) => SVG_INTEGRATION_POINTS,
            Some(NsFrame::Math) => MATH_INTEGRATION_POINTS,
            _ => &[],
          };
          for &(frame, name) in ips {
            if let Some(m) = check(b"<", name, false, TokKind::Tag(TagPending::OpenNs(frame))) {
              return m;
            }
          }
        }
        if let Some(&b1) = cand.get(1) {
          let low = b1.to_ascii_lowercase();
          for &tag in FOREIGN_BREAKOUT_TAGS {
            if tag[0] == low
              && let Some(m) = check(b"<", tag, false, TokKind::Tag(TagPending::BreakoutForeign))
            {
              return m;
            }
          }
        }
      } else {
        if let Some(top) = top
          && !top.is_foreign()
        {
          if let Some(m) = check(b"</", top.tag_bytes(), false, TokKind::Tag(TagPending::CloseNs(top))) {
            return m;
          }
          if top.is_math_text_ip()
            && let Some(m) = check(b"<", b"mglyph", false, TokKind::Tag(TagPending::OpenNs(NsFrame::MathMglyph)))
              .or_else(|| check(b"<", b"malignmark", false, TokKind::Tag(TagPending::OpenNs(NsFrame::MathMalignmark))))
          {
            return m;
          }
        }
        if let Some(&b1) = cand.get(1) {
          let raw_cands: &[&'static str] = match b1.to_ascii_lowercase() {
            b't' => &["textarea", "title"],
            b's' => &["style", "script"],
            b'x' => &["xmp"],
            b'i' => &["iframe"],
            b'n' => &["noembed", "noframes", "noscript"],
            b'p' => &["plaintext"],
            _ => &[],
          };
          for &rt in raw_cands {
            if let Some(m) = check(b"<", rt.as_bytes(), false, TokKind::Tag(TagPending::OpenRaw(rt))) {
              return m;
            }
          }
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
        if self.mode == ScanMode::Data && self.raw_tag.is_none() && !self.in_foreign() && self.depth > 0 {
          self.depth -= 1;
          out.push_str(tok);
          self.mode = ScanMode::Tag(1, 0, TagPending::None);
        } else {
          out.extend(["&lt;", &tok[1..]]);
        }
        return;
      }
      if let TokKind::Tag(TagPending::OpenRaw("plaintext")) = kind {
        out.extend(["&lt;", &tok[1..]]);
        return;
      }
      out.push_str(tok);
      match kind {
        TokKind::CloseTemplate => {}
        TokKind::Tag(p) => {
          if p.tracks_attrs() {
            self.attr_track.reset();
          }
          self.mode = ScanMode::Tag(1, 0, p);
        }
        TokKind::ScriptEsc(v) => self.script_esc = v,
        TokKind::Comment if self.raw_tag == Some("script") => self.script_esc = ScriptEsc::COMMENT_START,
        TokKind::Comment => self.mode = ScanMode::Comment(CommentState::default()),
        TokKind::Cdata => self.mode = ScanMode::Cdata(CdataState(0)),
        TokKind::BogusDecl => self.mode = ScanMode::BogusDecl,
        TokKind::GenericTag => self.mode = ScanMode::Tag(0, 0, TagPending::None),
      }
    }
    fn finish_tag(&mut self, pending: TagPending, self_closing: bool) {
      self.mode = ScanMode::Data;
      match pending {
        TagPending::None => {}
        TagPending::OpenTemplate => self.depth += 1,
        TagPending::OpenNs(frame) if !self_closing => self.push_ns(frame),
        TagPending::OpenNs(_) => {}
        TagPending::CloseNs(frame) => self.pop_ns(frame),
        TagPending::BreakoutForeign => self.pop_foreign(),
        TagPending::ForeignFont => {
          if self.attr_track.finish(pending) {
            self.pop_foreign();
          }
        }
        TagPending::MathAnnotationXml => {
          if self.attr_track.finish(pending) && !self_closing {
            self.push_ns(NsFrame::MathAnnotationXml);
          }
        }
        TagPending::OpenRaw(rt) => (self.raw_tag, self.script_esc) = (Some(rt), ScriptEsc::NONE),
        TagPending::CloseRaw => (self.raw_tag, self.script_esc) = (None, ScriptEsc::NONE),
      }
    }
    fn scan_lt(&mut self, s: &str, pos: usize, out: &mut String) -> Option<usize> {
      let cand = &s.as_bytes()[pos..s.len().min(pos + SCAN_LOOKAHEAD)];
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
          if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc.is_active() {
            self.script_esc.step(b"<");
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
        ScanMode::Data => self.script_esc.step(seg),
        ScanMode::Comment(c) => c.step(seg),
        ScanMode::Cdata(cd) => cd.step(seg),
        ScanMode::Tag(_, q, p) if *q != 0 && p.tracks_attrs() => self.attr_track.push_val_slice(seg),
        ScanMode::Tag(..) | ScanMode::BogusDecl => {}
      }
      let (pos, hit) = res?;
      if hit {
        out.push(delim as char);
        match self.mode {
          ScanMode::Data => self.script_esc.on_gt(),
          ScanMode::Tag(_, _, p) => {
            if p.tracks_attrs() {
              self.attr_track.finish_val();
            }
            self.mode = ScanMode::Tag(1, 0, p);
          }
          ScanMode::Comment(mut c) => self.mode = if c.on_gt() { ScanMode::Data } else { ScanMode::Comment(c) },
          ScanMode::BogusDecl => self.mode = ScanMode::Data,
          ScanMode::Cdata(mut cd) => self.mode = if cd.on_gt() { ScanMode::Data } else { ScanMode::Cdata(cd) },
        }
        Some(pos + 1)
      } else {
        match &mut self.mode {
          ScanMode::Comment(c) => c.reset_body(),
          ScanMode::Cdata(cd) => cd.0 = 0,
          ScanMode::Tag(_, q, p) if *q != 0 && p.tracks_attrs() => self.attr_track.push_val(b'<'),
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
        let take = (SCAN_LOOKAHEAD - old).min(b.len());
        let mut tmp = [0u8; SCAN_LOOKAHEAD];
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
            if self.mode == ScanMode::Data && self.raw_tag == Some("script") && self.script_esc.is_active() {
              self.script_esc.step(&tmp[..old]);
            }
          }
        }
      }
      while i < b.len() {
        match self.mode {
          ScanMode::Data if self.raw_tag != Some("script") || !self.script_esc.is_active() => {
            let Some(rel) = memchr(b'<', &b[i..]) else {
              out.push_str(&s[i..]);
              return;
            };
            out.push_str(&s[i..i + rel]);
            let Some(n) = self.scan_lt(s, i + rel, out) else { return };
            i = n;
          }
          ScanMode::Tag(mut st, 0, p) => {
            let stop = scan_tag_unquoted(b, i, &mut st, p.tracks_attrs().then_some((p, &mut self.attr_track)));
            match stop {
              TagStop::Gt(pos, self_closing) => {
                out.push_str(&s[i..=pos]);
                self.finish_tag(p, self_closing);
                i = pos + 1;
              }
              TagStop::Lt(pos) => {
                out.push_str(&s[i..pos]);
                self.mode = ScanMode::Tag(if st == 6 { 1 } else { st }, 0, p);
                let Some(n) = self.scan_lt(s, pos, out) else { return };
                i = n;
              }
              TagStop::Quote(pos, c) => {
                out.push_str(&s[i..=pos]);
                self.mode = ScanMode::Tag(1, c, p);
                i = pos + 1;
              }
              TagStop::Eof => {
                out.push_str(&s[i..]);
                self.mode = ScanMode::Tag(st, 0, p);
                return;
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

  /// Scans `bytes` outside quoted string literals (`"..."` / `'...'` with `\` escapes),
  /// returning the first byte index where `f(idx, byte)` returns `true`.
  pub fn scan_unquoted_bytes(bytes: &[u8], mut f: impl FnMut(usize, u8) -> bool) -> Option<usize> {
    let (mut quote, mut esc) = (None::<u8>, false);
    for (i, &b) in bytes.iter().enumerate() {
      match quote {
        Some(_) if esc => esc = false,
        Some(_) if b == b'\\' => esc = true,
        Some(q) if b == q => quote = None,
        Some(_) => {}
        None if matches!(b, b'"' | b'\'') => quote = Some(b),
        None if f(i, b) => return Some(i),
        None => {}
      }
    }
    None
  }

  /// Finds the matching `}` for an already-opened `{`, skipping nested `{...}` and quoted strings.
  pub fn find_closing_brace(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    scan_unquoted_bytes(text.as_bytes(), |_, b| match b {
      b'{' => {
        depth += 1;
        false
      }
      b'}' if depth == 0 => true,
      b'}' => {
        depth -= 1;
        false
      }
      _ => false,
    })
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum TagOpenError {
    UnclosedQuote(usize),
    UnbalancedBrace(usize),
    UnclosedTag,
  }

  /// Scans an HTML or component start-tag header starting immediately after `<` (or `<TagName`),
  /// optionally invoking `brace_hook` on `{` to skip balanced template interpolations.
  pub fn scan_tag_open_with(s: &str, brace_hook: Option<fn(&str) -> Option<usize>>) -> Result<(&str, &str, bool), TagOpenError> {
    let b = s.as_bytes();
    let (mut p, mut st) = (0usize, 0u8);
    while p < b.len() {
      match b[p] {
        b'>' => {
          let self_closing = st == 6;
          let end = if self_closing { p - 1 } else { p };
          return Ok((&s[..end], &s[p + 1..], self_closing));
        }
        b'/' if st <= 3 => {
          st = 6;
          p += 1;
        }
        c @ (b'"' | b'\'') if st == 4 => {
          p = p + memchr(c, &b[p + 1..]).ok_or(TagOpenError::UnclosedQuote(p))? + 2;
          st = 1;
        }
        b'{' if brace_hook.is_some() => {
          let Some(hook) = brace_hook else { unreachable!() };
          p += 2 + hook(&s[p + 1..]).ok_or(TagOpenError::UnbalancedBrace(p))?;
          st = 1;
        }
        c => {
          st = step_tag_attr_state(st, c);
          p += 1;
        }
      }
    }
    Err(TagOpenError::UnclosedTag)
  }

  /// Scans an HTML start-tag header starting immediately after `<`.
  pub fn scan_tag_open(s: &str) -> Option<(&str, &str, bool)> {
    scan_tag_open_with(s, None).ok()
  }

  fn scan_gt_state(b: &[u8], mut step_gt: impl FnMut(&[u8]) -> bool) -> Option<usize> {
    let mut i = 0;
    while let Some(rel) = memchr(b'>', &b[i..]) {
      let gt = i + rel;
      if step_gt(&b[i..gt]) {
        return Some(gt + 1);
      }
      i = gt + 1;
    }
    None
  }

  /// Scans an HTML comment starting at `<!--`, returning its byte length per HTML5.
  pub fn scan_html_comment(src: &str) -> Option<usize> {
    let mut st = CommentState::default();
    scan_gt_state(src.strip_prefix("<!--")?.as_bytes(), |seg| {
      st.step(seg);
      st.on_gt()
    })
    .map(|n| 4 + n)
  }

  /// Scans an HTML markup declaration (`<!...>` or `<?...>`, including comments and CDATA) starting at `<`.
  pub fn scan_markup_decl(src: &str) -> Option<usize> {
    let r = src.strip_prefix('<')?;
    if r.starts_with("!--") {
      scan_html_comment(src)
    } else if let Some(after) = r.strip_prefix("![CDATA[") {
      let mut st = CdataState(0);
      scan_gt_state(after.as_bytes(), |seg| {
        st.step(seg);
        st.on_gt()
      })
      .map(|n| 9 + n)
    } else if r.starts_with(['!', '?']) {
      memchr(b'>', r.as_bytes()).map(|i| i + 2)
    } else {
      None
    }
  }

  /// Decodes HTML numeric character references and common named entities.
  pub fn decode_entities(s: &str) -> Cow<'_, str> {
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
        && let Some(c) = lower_ascii(&r[..e], &mut [0; 16]).and_then(|l| match l {
          b"amp" => Some('&'),
          b"lt" => Some('<'),
          b"gt" => Some('>'),
          b"quot" => Some('"'),
          b"apos" => Some('\''),
          b"colon" => Some(':'),
          b"tab" => Some('\t'),
          b"newline" => Some('\n'),
          b"sol" => Some('/'),
          b"bsol" => Some('\\'),
          _ => None,
        })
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
      Some(b) if b.is_ascii_whitespace() || *b == b'/' => memchr(b'>', after.as_bytes()).map_or(CloseTagScan::NoGt, |pos| CloseTagScan::Matched(tag.len() + 2 + pos + 1)),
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
    let (b, is_script, mut i, mut esc) = (src.as_bytes(), tag.eq_ignore_ascii_case("script"), 0, ScriptEsc::NONE);
    while let Some(rel) = if esc.is_active() { memchr2(b'<', b'>', &b[i..]) } else { memchr(b'<', &b[i..]) } {
      let pos = i + rel;
      if esc.is_active() {
        esc.step(&b[i..pos]);
      }
      if esc.is_active() && b[pos] == b'>' {
        esc.on_gt();
        i = pos + 1;
      } else if is_script && !esc.is_active() && src[pos..].starts_with("<!--") {
        (esc, i) = (ScriptEsc::COMMENT_START, pos + 4);
      } else if esc.is_double() {
        if is_tag_match(&src[pos..], "</", b"script", false) {
          (esc, i) = (ScriptEsc::ESCAPED, pos + 8);
        } else {
          esc.step(b"<");
          i = pos + 1;
        }
      } else {
        match scan_close_tag_inner(&src[pos..], tag, false) {
          CloseTagScan::Matched(len) => return Some((pos, pos + len)),
          CloseTagScan::NoGt => return None,
          CloseTagScan::NoMatch if is_script && esc.is_active() && is_tag_match(&src[pos..], "<", b"script", false) => (esc, i) = (ScriptEsc::DOUBLE, pos + 7),
          CloseTagScan::NoMatch => {
            if esc.is_active() {
              esc.step(b"<");
            }
            i = pos + 1;
          }
        }
      }
    }
    None
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct HtmlAttr<'a> {
    pub name: &'a str,
    pub after_name: usize,
    pub val: Option<(usize, Option<char>, usize, usize)>,
    pub next: usize,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum AttrScanError {
    MissingValue(usize),
    UnclosedQuote(usize),
    UnquotedQuote(usize),
    UnbalancedBrace(usize),
  }

  /// Scans one HTML attribute starting at `start` within `src[..end]`.
  ///
  /// When `{` is encountered inside an attribute value, `on_brace(&src[p..end], is_quoted)` is called:
  /// - `Ok(Some(len))` advances past the brace construct by `len` bytes,
  /// - `Ok(None)` terminates an unquoted value at `p` (e.g., template block delimiter),
  /// - `Err(())` reports [`AttrScanError::UnbalancedBrace`].
  pub fn scan_html_attr_with<'a>(src: &'a str, start: usize, end: usize, mut on_brace: impl FnMut(&str, bool) -> Result<Option<usize>, ()>) -> Result<Option<HtmlAttr<'a>>, AttrScanError> {
    let (bytes, mut p) = (src.as_bytes(), start);
    while p < end && !bytes[p].is_ascii_whitespace() && !matches!(bytes[p], b'=' | b'>' | b'/' | b'"' | b'\'' | b'{' | b'}') {
      p += 1;
    }
    if p == start {
      return Ok(None);
    }
    let (name, after_name) = (&src[start..p], p);
    while p < end && bytes[p].is_ascii_whitespace() {
      p += 1;
    }
    if p >= end || bytes[p] != b'=' {
      return Ok(Some(HtmlAttr { name, after_name, val: None, next: after_name }));
    }
    p += 1;
    while p < end && bytes[p].is_ascii_whitespace() {
      p += 1;
    }
    if p >= end {
      return Err(AttrScanError::MissingValue(p));
    }
    let (val_start, qb) = (p, bytes[p]);
    let quote = matches!(qb, b'"' | b'\'').then_some(qb);
    let mut cur = val_start + usize::from(quote.is_some());
    while cur < end {
      let b = bytes[cur];
      if let Some(q) = quote {
        if b == q {
          return Ok(Some(HtmlAttr { name, after_name, val: Some((val_start, Some(q as char), val_start + 1, cur)), next: cur + 1 }));
        }
      } else if b.is_ascii_whitespace() || b == b'>' || (b == b'/' && cur + 1 < end && bytes[cur + 1] == b'>') {
        break;
      } else if matches!(b, b'"' | b'\'') {
        return Err(AttrScanError::UnquotedQuote(cur));
      }
      if b == b'{' {
        match on_brace(&src[cur..end], quote.is_some()) {
          Ok(Some(adv)) => cur += adv,
          Ok(None) => break,
          Err(()) => return Err(AttrScanError::UnbalancedBrace(cur)),
        }
      } else {
        cur += 1;
      }
    }
    if quote.is_some() {
      return Err(AttrScanError::UnclosedQuote(val_start));
    }
    if val_start == cur {
      return Err(AttrScanError::MissingValue(val_start));
    }
    Ok(Some(HtmlAttr { name, after_name, val: Some((val_start, None, val_start, cur)), next: cur }))
  }

  /// Scans the next HTML attribute from a tag header slice, returning `(name, optional_value, rest)`.
  pub fn scan_html_attr(mut s: &str) -> Option<(&str, Option<&str>, &str)> {
    loop {
      s = s.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
      if s.is_empty() {
        return None;
      }
      match scan_html_attr_with(s, 0, s.len(), |_, _| Ok(Some(1))) {
        Ok(Some(a)) => return Some((a.name, a.val.map(|(_, _, vs, ve)| &s[vs..ve]), &s[a.next..])),
        Ok(None) => s = &s[1..],
        Err(AttrScanError::UnclosedQuote(vs)) => return Some((s[..vs].trim_end_matches(|c: char| c.is_ascii_whitespace() || c == '='), Some(&s[vs + 1..]), "")),
        Err(AttrScanError::MissingValue(p)) => return Some((s[..p].trim_end_matches(|c: char| c.is_ascii_whitespace() || c == '='), Some(""), &s[p..])),
        Err(AttrScanError::UnquotedQuote(_)) => {
          let (lhs, rhs) = s.split_once('=')?;
          let rhs = rhs.trim_start();
          let (v, rest) = rhs.split_at(rhs.find(|c: char| c.is_ascii_whitespace()).unwrap_or(rhs.len()));
          return Some((lhs.trim_end(), Some(v), rest));
        }
        Err(AttrScanError::UnbalancedBrace(_)) => return None,
      }
    }
  }
}
