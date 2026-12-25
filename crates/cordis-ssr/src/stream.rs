use crate::{
  error::SsrError,
  escape::{escape_text, write_attr, write_escaped_attr, write_escaped_text},
  head::{HeadCollector, HeadKeySet, SmallStringSet, collect_link_headers_from_nodes},
  html::{Attrs, ClientDirective, Html, raw},
  response::{DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_SUSPENSE_BOUNDARIES, ErrorFallback, ErrorMode, NoncePolicy, RenderOptions, ResponseMeta, StreamingMode, TimeoutFuture, require_script_nonce},
  sanitize::{
    AttrKind, classify_attr, classify_tag, has_ascii_prefix, is_blocked_fragment_id, is_rawtext_or_rcdata_tag, lower_ascii, sanitize_island_module_url, sanitize_url_slice, visit_sanitized_srcset_attr,
  },
  scan::find_head_close,
  template_scan::TemplateScanState,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::{
  future::BoxFuture,
  stream::{FuturesUnordered, Stream, StreamExt},
};
use std::{
  borrow::Cow,
  collections::VecDeque,
  fmt::{self, Write as _},
  future::Future,
  pin::Pin,
  prelude::v1::*,
  task::{Context, Poll},
  time::Duration,
};

pub const FALLBACK: &str = "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";
const CLOSING_TAIL: &str = "</body></html>";
const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=(function(){var dp=typeof Document==='function'&&Document.prototype,ge=dp&&dp.getElementById,ce=dp&&dp.createElement;function pg(p){var d=dp&&Object.getOwnPropertyDescriptor(dp,p);return d&&d.get?function(){return d.get.call(document);}:function(){return document[p];};}var gH=pg('head'),gB=pg('body'),gA=pg('activeElement'),gCS=pg('currentScript');function byId(id){return ge?ge.call(document,id):document.getElementById(id);}function mkEl(t){return ce?ce.call(document,t):document.createElement(t);}var hk;function k(e){var n=e.tagName;if(n==='TITLE')return 't';if(n==='META'){if(e.hasAttribute('charset'))return 'mc';var a=e.getAttribute('name');if(a!==null)return 'mn:'+a.toLowerCase();a=e.getAttribute('property');if(a!==null)return 'mp:'+a.toLowerCase();a=e.getAttribute('http-equiv');if(a!==null)return 'mh:'+a.toLowerCase();}if(n==='LINK'){var r=(e.getAttribute('rel')||'').toLowerCase();if(r==='canonical')return 'lc';var u=e.getAttribute('href');if(u!==null){if(r==='stylesheet')return 'e:s:'+u;if(r==='modulepreload')return 'e:m:'+u;if(r==='preload'){var t=e.getAttribute('as');return 'e:p:'+(t===null?'0':'1'+t.toLowerCase())+'\\x00'+u;}}}return '';}function mh(h){var hd=gH();if(!hd)return;if(!hk){hk=Object.create(null);for(var c=hd.firstElementChild;c;c=c.nextElementSibling){var y=k(c);if(y)hk[y]=c;}}while(h.content.firstChild){var n=h.content.firstChild;if(n.nodeType===1){var y=k(n);if(y){if(y.slice(0,2)==='e:'&&hk[y]){n.remove();continue;}var ex=hk[y];if(ex&&ex.parentNode){ex.replaceWith(n);hk[y]=n;continue;}hk[y]=n;}}hd.appendChild(n);}h.remove();}var s0=gCS();if(s0)s0.remove();return function(i){var h=byId('cordis-head-'+i);if(h)mh(h);var t=byId('cordis-c-'+i),s=byId('cordis-s-'+i);if(t&&s){var end='/cordis-s-'+i,a=gA(),f=false,n=s.nextSibling;while(n){if(n.nodeType===8&&n.nodeValue===end){n.remove();break;}if(a&&(n===a||(n.contains&&n.contains(a))))f=true;var nx=n.nextSibling;n.remove();n=nx;}var al=!!t.content.querySelector('[role=\"alert\"]'),e=null,fb=false;if(f){e=t.content.querySelector('a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])');if(!e){e=t.content.firstElementChild;fb=true;}}s.replaceWith(t.content);t.remove();if(e){if(fb)e.setAttribute('tabindex','-1');if(e.focus)e.focus({preventScroll:true});}var bd=gB();if(!al&&bd){var lr=byId('cordis-live');if(!lr){lr=mkEl('div');lr.id='cordis-live';lr.setAttribute('role','status');lr.setAttribute('aria-live','polite');lr.setAttribute('aria-atomic','true');lr.style.cssText='position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap';bd.appendChild(lr);}lr.textContent='';setTimeout(function(){lr.textContent='Content updated';},0);}}var cs=gCS();if(cs)cs.remove();};})();";
const ISLAND_RUNTIME_BODY: &str = "if(!customElements.get('cordis-island')){(function(){var dp=typeof Document==='function'&&Document.prototype,ep=typeof EventTarget==='function'&&EventTarget.prototype,rsd=dp&&Object.getOwnPropertyDescriptor(dp,'readyState'),rs=rsd&&rsd.get?rsd.get.call(document):document.readyState,ael=ep&&ep.addEventListener,q=Object.create(null),im=Object.create(null);function ev(e,t,d){try{e.dispatchEvent(new CustomEvent(t,{bubbles:true,detail:d}));}catch(_){}}function enq(n,e){var s=q[n];if(!s)q[n]=s=new Set();s.add(e);e._p=n;}function deq(e){var n=e._p;if(n){var s=q[n];if(s){s.delete(e);if(!s.size)delete q[n];}e._p=null;}}function fl(n){var s=q[n];if(!s)return;delete q[n];s.forEach(function(e){e._p=null;if(e.isConnected)e._y();});}function wrap(r){return typeof Proxy==='function'?new Proxy(r,{set:function(t,k,v){t[k]=v;if(typeof v==='function')fl(k);return true;}}):r;}var b0=window.$cordisIslands;window.$cordisIslands=wrap(b0&&typeof b0==='object'?b0:Object.create(null));window.$cordisRegisterIsland=function(n,fn){var r=window.$cordisIslands;if(!r||typeof r!=='object')r=window.$cordisIslands=wrap(Object.create(null));r[n]=fn;if(typeof fn==='function')fl(n);};if(rs==='loading')(ael||document.addEventListener).call(document,'DOMContentLoaded',function(){var r=window.$cordisIslands;if(!r)return;var ks=Object.keys(q);for(var i=0;i<ks.length;i++){var k=ks[i];if(Object.prototype.hasOwnProperty.call(r,k)&&typeof r[k]==='function')fl(k);}},{once:true});customElements.define('cordis-island',class extends HTMLElement{connectedCallback(){if(this._h)return;this._x();deq(this);var t=this,c=t.getAttribute('data-cordis-client')||'load';if(c==='idle'){var to=Number(t.getAttribute('data-cordis-timeout'));if(window.requestIdleCallback){var i=requestIdleCallback(function(){t._y();},to>0&&isFinite(to)?{timeout:to}:undefined);t._c=function(){cancelIdleCallback(i);};}else{var i=setTimeout(function(){t._y();},1);t._c=function(){clearTimeout(i);};}}else if(c==='visible'){if(window.IntersectionObserver){var mg=t.getAttribute('data-cordis-margin');var o=new IntersectionObserver(function(es){for(var i=0;i<es.length;i++)if(es[i].isIntersecting){t._y();break;}},mg?{rootMargin:mg}:undefined);o.observe(t);t._c=function(){o.disconnect();};}else t._y();}else if(c==='media'){var mq=t.getAttribute('data-cordis-media');if(mq&&window.matchMedia){var m=matchMedia(mq);if(m.matches)t._y();else{var f=function(e){if(e.matches)t._y();};m.addEventListener('change',f);t._c=function(){m.removeEventListener('change',f);};}}else t._y();}else t._y();}disconnectedCallback(){this._x();deq(this);this._l=null;}_x(){if(this._c){this._c();this._c=null;}}_y(){if(this._h)return;this._x();var e=this,n=e.getAttribute('data-cordis-island'),r=window.$cordisIslands,fn=n&&r&&Object.prototype.hasOwnProperty.call(r,n)&&r[n];if(typeof fn==='function'){deq(e);if(!e.isConnected)return;e._h=1;try{var p=e.getAttribute('data-cordis-props'),b;if(p){var s=atob(p);b=new Uint8Array(s.length);for(var i=0;i<s.length;i++)b[i]=s.charCodeAt(i);}else b=new Uint8Array(0);var res=fn(e,b,{client:e.getAttribute('data-cordis-client'),media:e.getAttribute('data-cordis-media'),only:e.getAttribute('data-cordis-only'),margin:e.getAttribute('data-cordis-margin')});if(res&&typeof res.then==='function')res.then(function(){ev(e,'cordis:hydrate',{name:n});},function(err){ev(e,'cordis:hydrate-error',{name:n,error:err});});else ev(e,'cordis:hydrate',{name:n});}catch(err){ev(e,'cordis:hydrate-error',{name:n,error:err});}}else if(n&&e.isConnected){enq(n,e);var u=e.getAttribute('data-cordis-url');if(u&&e._l!==u){e._l=u;var pr=im[u];if(!pr)pr=im[u]=import(u).catch(function(err){delete im[u];throw err;});pr.then(function(m){e._l=null;if(e._h||!e.isConnected)return;var h=m&&(Object.prototype.hasOwnProperty.call(m,n)&&typeof m[n]==='function'?m[n]:typeof m.default==='function'?m.default:null);if(h){window.$cordisRegisterIsland(n,h);if(!e._h&&e.isConnected)e._y();}else{deq(e);ev(e,'cordis:hydrate-error',{name:n,error:new Error('Missing island handler: '+n)});}},function(err){e._l=null;if(e._h||!e.isConnected)return;deq(e);ev(e,'cordis:hydrate-error',{name:n,error:err});});}}}});})();}(function(){var dp=typeof Document==='function'&&Document.prototype,d=dp&&Object.getOwnPropertyDescriptor(dp,'currentScript'),cs=d&&d.get?d.get.call(document):document.currentScript;if(cs)cs.remove();})();";

#[cfg(not(target_arch = "wasm32"))]
type Deadline = Option<tokio::time::Instant>;
#[cfg(target_arch = "wasm32")]
type Deadline = ();
type To = (Option<Duration>, Deadline, bool);
type SuspFut = BoxFuture<'static, Result<Html, SsrError>>;
type PendItem = (u64, Option<Html>, SuspFut);
type Pend = (Vec<PendItem>, u64);

struct PendingBoundary {
  id: u64,
  fut: TimeoutFuture<SuspFut>,
}

impl Future for PendingBoundary {
  type Output = (u64, Result<Html, SsrError>);
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.fut).poll(cx).map(|res| (self.id, res))
  }
}

const IN_FLIGHT_SMALL_CAP: usize = 16;

enum InFlight {
  Small(Vec<PendingBoundary>),
  Large(FuturesUnordered<PendingBoundary>),
}

impl Default for InFlight {
  fn default() -> Self {
    Self::Small(Vec::new())
  }
}

impl InFlight {
  fn new() -> Self {
    Self::default()
  }
  fn is_empty(&self) -> bool {
    match self {
      Self::Small(v) => v.is_empty(),
      Self::Large(f) => f.is_empty(),
    }
  }
  fn push(&mut self, item: PendingBoundary) {
    match self {
      Self::Small(v) if v.len() < IN_FLIGHT_SMALL_CAP => v.push(item),
      Self::Small(v) => {
        let f = FuturesUnordered::new();
        for b in v.drain(..) {
          f.push(b);
        }
        f.push(item);
        *self = Self::Large(f);
      }
      Self::Large(f) => f.push(item),
    }
  }
  fn poll_next_item(&mut self, cx: &mut Context<'_>) -> Poll<Option<(u64, Result<Html, SsrError>)>> {
    match self {
      Self::Small(v) => {
        if v.is_empty() {
          return Poll::Ready(None);
        }
        for i in 0..v.len() {
          if let Poll::Ready(res) = Pin::new(&mut v[i]).poll(cx) {
            v.swap_remove(i);
            return Poll::Ready(Some(res));
          }
        }
        Poll::Pending
      }
      Self::Large(f) => Pin::new(f).poll_next(cx),
    }
  }
}

impl Stream for InFlight {
  type Item = (u64, Result<Html, SsrError>);
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    self.get_mut().poll_next_item(cx)
  }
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
  if tokio::runtime::Handle::try_current().is_err() { (None, None, false) } else { (opts.boundary_timeout, opts.render_timeout.map(|d| tokio::time::Instant::now() + d), true) }
}
#[cfg(target_arch = "wasm32")]
fn make_to(opts: &RenderOptions) -> To {
  (opts.boundary_timeout, (), false)
}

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

fn write_island_open_prefix(n: &str, d: Option<&ClientDirective>, url: Option<&str>, o: &mut String) {
  o.push_str("<cordis-island");
  write_attr(o, "data-cordis-island", n);
  if let Some(d) = d {
    write_attr(o, "data-cordis-client", d.as_str());
    match d {
      ClientDirective::Idle(Some(ms)) if *ms > 0 => {
        let _ = write!(o, " data-cordis-timeout=\"{ms}\"");
      }
      ClientDirective::Visible(Some(m)) if !m.is_empty() => write_attr(o, "data-cordis-margin", m),
      ClientDirective::Media(q) => write_attr(o, "data-cordis-media", q),
      ClientDirective::Only(Some(h)) => write_attr(o, "data-cordis-only", h),
      _ => {}
    }
  }
  if let Some(u) = url.and_then(sanitize_island_module_url) {
    write_attr(o, "data-cordis-url", u);
  }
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
  rawtext_depth: usize,
  err: Option<SsrError>,
}

impl WalkBudget {
  fn new(base_bytes: usize, max_bytes: Option<usize>, max_suspense: Option<usize>) -> Self {
    Self { base_bytes, max_bytes, max_suspense, rawtext_depth: 0, err: None }
  }
  fn check(&mut self, res: Result<(), SsrError>) -> bool {
    if let Err(e) = res {
      self.err = Some(e);
      return false;
    }
    true
  }
  fn check_bytes(&mut self, current_out_len: usize) -> bool {
    self.check(check_max_bytes(self.base_bytes.saturating_add(current_out_len), self.max_bytes))
  }
  fn check_suspense(&mut self, next_id: u64) -> bool {
    self.check(check_max_suspense(next_id, self.max_suspense))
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
  segs.into_iter().rev().for_each(|seg| q.push_front(seg));
}

fn push_rev(st: &mut Vec<Frame>, v: Vec<Html>) {
  st.extend(v.into_iter().rev().map(Frame::Node));
}

const REC_WALK_DEPTH: usize = 64;

#[inline]
fn push_pend_item((v, nid): &mut Pend, err_fb: Option<Box<Html>>, content: SuspFut, budget: &mut WalkBudget) -> Option<u64> {
  budget.check_suspense(*nid).then(|| {
    let id = *nid;
    *nid += 1;
    v.push((id, err_fb.map(|b| *b), content));
    id
  })
}

fn walk_ooo_rec(mut node: Html, out: &mut String, head: &mut Option<&mut HeadState>, pend: &mut Option<&mut Pend>, has_island: &mut bool, budget: &mut WalkBudget, depth: usize) {
  if !budget.check_bytes(out.len()) {
    return;
  }
  if depth == 0 {
    let mut st = vec![Frame::Node(node)];
    walk(&mut st, out, head.as_deref_mut(), None, Mode::Ooo(pend.as_deref_mut()), has_island, budget);
    return;
  }
  match &mut node {
    Html::Empty => {}
    Html::Text(t) => {
      if !budget.check_bytes(out.len().saturating_add(t.len())) {
        return;
      }
      write_escaped_text(t, out);
    }
    Html::Raw(r) => {
      if !budget.check_bytes(out.len().saturating_add(r.len())) {
        return;
      }
      out.push_str(r);
    }
    Html::Fragment(v) => {
      for child in std::mem::take(v) {
        walk_ooo_rec(child, out, head, pend, has_island, budget, depth - 1);
        if budget.err.is_some() {
          return;
        }
      }
    }
    Html::Head(v) => {
      let v = std::mem::take(v);
      if let Some(hs) = head.as_deref_mut() {
        hs.hoisted.extend(v);
      } else {
        let nodes = if v.len() <= 1 && v.first().is_none_or(|n| !matches!(n, Html::Fragment(_) | Html::Head(_))) {
          v
        } else {
          let mut hc = HeadCollector::default();
          hc.extend(v);
          hc.0
        };
        for child in nodes {
          walk_ooo_rec(child, out, head, pend, has_island, budget, depth - 1);
          if budget.err.is_some() {
            return;
          }
        }
      }
    }
    Html::Element(tag, attrs, ch) => {
      let tag = *tag;
      let flags = classify_tag(tag);
      if !flags.is_valid() {
        for child in std::mem::take(ch) {
          walk_ooo_rec(child, out, head, pend, has_island, budget, depth - 1);
          if budget.err.is_some() {
            return;
          }
        }
        return;
      }
      out.push('<');
      out.push_str(tag);
      if !attrs.is_empty() {
        write_elem_attrs(attrs, out);
      }
      out.push('>');
      if !flags.is_void() {
        let ch = std::mem::take(ch);
        if flags.is_head()
          && let Some(hs) = head.as_deref_mut()
        {
          hs.hoisted.extend(ch);
          if hs.pre.is_none() {
            budget.base_bytes = budget.base_bytes.saturating_add(out.len());
            hs.pre = Some(take_prefix_keeping_cap(out));
          }
          out.push_str("</");
          out.push_str(tag);
          out.push('>');
        } else {
          let entered_raw = pend.is_some() && flags.is_rawtext_or_rcdata();
          if entered_raw {
            budget.rawtext_depth += 1;
          }
          for child in ch {
            walk_ooo_rec(child, out, head, pend, has_island, budget, depth - 1);
            if budget.err.is_some() {
              if entered_raw {
                budget.rawtext_depth = budget.rawtext_depth.saturating_sub(1);
              }
              return;
            }
          }
          if entered_raw {
            budget.rawtext_depth = budget.rawtext_depth.saturating_sub(1);
          }
          out.push_str("</");
          out.push_str(tag);
          out.push('>');
        }
      }
    }
    Html::Island(island) => {
      *has_island = true;
      write_island_open_prefix(&island.name, island.directive.as_ref(), island.module_url.as_deref(), out);
      out.push_str(" data-cordis-props=\"");
      STANDARD.encode_string(&island.props, out);
      out.push_str("\">");
      let child = if matches!(island.directive, Some(ClientDirective::Only(_))) { island.fallback.take().unwrap_or(Html::Empty) } else { std::mem::replace(&mut island.child, Html::Empty) };
      if !matches!(child, Html::Empty) {
        walk_ooo_rec(child, out, head, pend, has_island, budget, depth - 1);
        if budget.err.is_some() {
          return;
        }
      }
      out.push_str("</cordis-island>");
    }
    Html::Suspense(..) | Html::Blocking(..) => {
      let (fb_node, err_fb, content) = match &mut node {
        Html::Suspense(fb, e, c) => (Some(std::mem::replace(fb.as_mut(), Html::Empty)), e.take(), std::mem::replace(c, Box::pin(std::future::pending()))),
        Html::Blocking(e, c) => (None, e.take(), std::mem::replace(c, Box::pin(std::future::pending()))),
        _ => unreachable!(),
      };
      let slot_id = if budget.rawtext_depth == 0
        && let Some(p) = pend.as_deref_mut()
      {
        let Some(id) = push_pend_item(p, err_fb, content, budget) else { return };
        let _ = write!(out, "<template id=\"cordis-s-{id}\" data-cordis-s=\"{id}\"></template>");
        Some(id)
      } else {
        None
      };
      if let Some(fb) = fb_node {
        walk_ooo_rec(fb, out, head, pend, has_island, budget, depth - 1);
        if budget.err.is_some() {
          return;
        }
      }
      if let Some(id) = slot_id {
        let _ = write!(out, "<!--/cordis-s-{id}-->");
      }
    }
  }
}

fn walk_in_order_rec(mut node: Html, out: &mut String, segs: &mut Vec<Seg>, pend: &mut Pend, has_island: &mut bool, budget: &mut WalkBudget, depth: usize) {
  if !budget.check_bytes(out.len()) {
    return;
  }
  if depth == 0 {
    let mut st = vec![Frame::Node(node)];
    walk(&mut st, out, None, None, Mode::InOrder(segs, pend), has_island, budget);
    return;
  }
  match &mut node {
    Html::Empty => {}
    Html::Text(t) => {
      if !budget.check_bytes(out.len().saturating_add(t.len())) {
        return;
      }
      write_escaped_text(t, out);
    }
    Html::Raw(r) => {
      if !budget.check_bytes(out.len().saturating_add(r.len())) {
        return;
      }
      out.push_str(r);
    }
    Html::Fragment(v) => {
      for child in std::mem::take(v) {
        walk_in_order_rec(child, out, segs, pend, has_island, budget, depth - 1);
        if budget.err.is_some() {
          return;
        }
      }
    }
    Html::Head(v) => push_seg(segs, out, Seg::Head(std::mem::take(v)), budget),
    Html::Element(tag, attrs, ch) => {
      let tag = *tag;
      let flags = classify_tag(tag);
      if !flags.is_valid() {
        for child in std::mem::take(ch) {
          walk_in_order_rec(child, out, segs, pend, has_island, budget, depth - 1);
          if budget.err.is_some() {
            return;
          }
        }
        return;
      }
      out.push('<');
      out.push_str(tag);
      if !attrs.is_empty() {
        write_elem_attrs(attrs, out);
      }
      out.push('>');
      if !flags.is_void() {
        let ch = std::mem::take(ch);
        if flags.is_head() {
          push_seg(segs, out, Seg::HeadTag(tag, ch), budget);
        } else {
          for child in ch {
            walk_in_order_rec(child, out, segs, pend, has_island, budget, depth - 1);
            if budget.err.is_some() {
              return;
            }
          }
          out.push_str("</");
          out.push_str(tag);
          out.push('>');
        }
      }
    }
    Html::Island(island) => {
      *has_island = true;
      write_island_open_prefix(&island.name, island.directive.as_ref(), island.module_url.as_deref(), out);
      out.push_str(" data-cordis-props=\"");
      STANDARD.encode_string(&island.props, out);
      out.push_str("\">");
      let child = if matches!(island.directive, Some(ClientDirective::Only(_))) { island.fallback.take().unwrap_or(Html::Empty) } else { std::mem::replace(&mut island.child, Html::Empty) };
      if !matches!(child, Html::Empty) {
        walk_in_order_rec(child, out, segs, pend, has_island, budget, depth - 1);
        if budget.err.is_some() {
          return;
        }
      }
      out.push_str("</cordis-island>");
    }
    Html::Suspense(_, err_fb, content) | Html::Blocking(err_fb, content) => {
      let Some(id) = push_pend_item(pend, err_fb.take(), std::mem::replace(content, Box::pin(std::future::pending())), budget) else {
        return;
      };
      push_seg(segs, out, Seg::Slot(id), budget);
    }
  }
}

fn walk_v<I>(v: I, o: &mut String, mut h: Option<&mut HeadState>, t: Option<&mut TemplateScanState>, mut p: Option<&mut Pend>, has_island: &mut bool, budget: &mut WalkBudget)
where
  I: IntoIterator<Item = Html>,
  I::IntoIter: DoubleEndedIterator + ExactSizeIterator,
{
  if t.is_none() {
    for node in v {
      walk_ooo_rec(node, o, &mut h, &mut p, has_island, budget, REC_WALK_DEPTH);
      if budget.err.is_some() {
        return;
      }
    }
    budget.check_bytes(o.len());
    return;
  }
  let it = v.into_iter();
  let mut st = Vec::with_capacity(it.len().max(16));
  st.extend(it.rev().map(Frame::Node));
  walk(&mut st, o, h, t, Mode::Ooo(p), has_island, budget);
}

fn write_elem_attrs(attrs: &Attrs, out: &mut String) {
  for (n, v) in attrs {
    match classify_attr(n) {
      AttrKind::Blocked => continue,
      AttrKind::DomId => {
        if is_blocked_fragment_id(v) {
          continue;
        }
        write_attr(out, n, v);
      }
      AttrKind::Url => write_attr(out, n, sanitize_url_slice(v)),
      AttrKind::Srcset => {
        out.extend([" ", n, "=\""]);
        let Ok(()) = visit_sanitized_srcset_attr::<std::convert::Infallible>(v, |seg| {
          write_escaped_attr(seg, out);
          Ok(())
        });
        out.push('"');
      }
      AttrKind::Normal => write_attr(out, n, v),
    }
  }
}

fn segs_bytes(segs: &[Seg]) -> usize {
  segs.iter().map(|s| if let Seg::Html(h) = s { h.len() } else { 0 }).fold(0usize, usize::saturating_add)
}

fn is_template_scan_special_tag(tag: &str) -> bool {
  lower_ascii(tag, &mut [0; 16])
    .is_some_and(|l| matches!(l, b"template" | b"svg" | b"math" | b"script" | b"style" | b"textarea" | b"title" | b"xmp" | b"iframe" | b"noembed" | b"noframes" | b"noscript" | b"plaintext"))
}

#[inline]
fn emit_tpl(tmpl: &mut Option<&mut TemplateScanState>, out: &mut String, scratch: &mut String, direct: impl FnOnce(&TemplateScanState) -> bool, write_fn: impl FnOnce(&mut String)) {
  if let Some(s) = tmpl.as_deref_mut() {
    s.flush(out);
    if direct(s) {
      write_fn(out);
    } else {
      scratch.clear();
      write_fn(scratch);
      s.push_raw(scratch, out);
    }
  } else {
    write_fn(out);
  }
}

#[inline]
fn emit_suspense_placeholder(tmpl: &mut Option<&mut TemplateScanState>, out: &mut String, scratch: &mut String, id: u64) {
  let close = if tmpl.as_deref().is_some_and(TemplateScanState::in_foreign) { "/>" } else { "></template>" };
  emit_tpl(tmpl, out, scratch, TemplateScanState::is_root_html_data, |o| {
    let _ = write!(o, "<template id=\"cordis-s-{id}\" data-cordis-s=\"{id}\"{close}");
  });
}

fn walk(st: &mut Vec<Frame>, out: &mut String, mut head: Option<&mut HeadState>, mut tmpl: Option<&mut TemplateScanState>, mut mode: Mode<'_>, has_island: &mut bool, budget: &mut WalkBudget) {
  let track_rawtext = matches!(mode, Mode::Ooo(Some(_)));
  let mut scratch = String::new();
  while let Some(f) = st.pop() {
    if !budget.check_bytes(out.len()) {
      break;
    }
    match f {
      Frame::Close(t) => {
        if track_rawtext && is_rawtext_or_rcdata_tag(t) {
          budget.rawtext_depth = budget.rawtext_depth.saturating_sub(1);
        }
        emit_tpl(&mut tmpl, out, &mut scratch, |s| !is_template_scan_special_tag(t) && s.is_root_html_data(), |o| o.extend(["</", t, ">"]));
      }
      Frame::EndSlot(id) => emit_tpl(&mut tmpl, out, &mut scratch, TemplateScanState::is_root_html_data, |o| {
        let _ = write!(o, "<!--/cordis-s-{id}-->");
      }),
      Frame::Node(mut node) => match &mut node {
        Html::Empty => {}
        Html::Text(t) | Html::Raw(t) if !budget.check_bytes(out.len().saturating_add(t.len())) => break,
        Html::Text(t) => emit_tpl(&mut tmpl, out, &mut scratch, TemplateScanState::can_emit_plain_text, |o| write_escaped_text(t, o)),
        Html::Raw(r) => match tmpl.as_deref_mut() {
          Some(s) => s.push_raw(r, out),
          None => out.push_str(r),
        },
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
        Html::Element(tag, attrs, ch) => {
          let tag = *tag;
          let flags = classify_tag(tag);
          if !flags.is_valid() {
            push_rev(st, std::mem::take(ch));
            continue;
          }
          let skip_close = flags.is_plaintext() && tmpl.as_deref().is_some_and(TemplateScanState::is_html_data);
          emit_tpl(
            &mut tmpl,
            out,
            &mut scratch,
            |s| !flags.is_special_tmpl() && s.is_root_html_data(),
            |o| {
              o.extend(["<", tag]);
              write_elem_attrs(attrs, o);
              o.push('>');
            },
          );
          if !flags.is_void() {
            let ch = std::mem::take(ch);
            if flags.is_head() && tmpl.is_none() {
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
                if track_rawtext && flags.is_rawtext_or_rcdata() {
                  budget.rawtext_depth += 1;
                }
                st.push(Frame::Close(tag));
              }
              push_rev(st, ch);
            }
          }
        }
        Html::Island(island) => {
          *has_island = true;
          emit_tpl(&mut tmpl, out, &mut scratch, TemplateScanState::is_root_html_data, |o| {
            write_island_open_prefix(&island.name, island.directive.as_ref(), island.module_url.as_deref(), o);
            o.push_str(" data-cordis-props=\"");
            STANDARD.encode_string(&island.props, o);
            o.push_str("\">");
          });
          let child = if matches!(island.directive, Some(ClientDirective::Only(_))) { island.fallback.take().unwrap_or(Html::Empty) } else { std::mem::replace(&mut island.child, Html::Empty) };
          st.push(Frame::Close("cordis-island"));
          if !matches!(child, Html::Empty) {
            st.push(Frame::Node(child));
          }
        }
        Html::Suspense(..) | Html::Blocking(..) => {
          let (fb_node, err_fb, content) = match &mut node {
            Html::Suspense(fb, e, c) => (Some(std::mem::replace(fb.as_mut(), Html::Empty)), e, c),
            Html::Blocking(e, c) => (None, e, c),
            _ => unreachable!(),
          };
          let in_rawtext = budget.rawtext_depth != 0;
          let mut push_pend = |(v, nid): &mut Pend| {
            budget.check_suspense(*nid).then(|| {
              let id = *nid;
              *nid += 1;
              v.push((id, err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty)), std::mem::replace(content, Box::pin(std::future::pending()))));
              id
            })
          };
          match &mut mode {
            Mode::InOrder(segs, pend) => {
              let Some(id) = push_pend(pend) else { break };
              push_seg(segs, out, Seg::Slot(id), budget);
            }
            Mode::Ooo(pend) => {
              if !in_rawtext && let Some(p) = pend.as_deref_mut() {
                let Some(id) = push_pend(p) else { break };
                emit_suspense_placeholder(&mut tmpl, out, &mut scratch, id);
                st.push(Frame::EndSlot(id));
              }
              if let Some(fb) = fb_node {
                st.push(Frame::Node(fb));
              }
            }
          }
        }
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
      let prefix_len = p.len() + head.len() + close_len;
      if post.capacity() >= prefix_len + post.len() + extra {
        if head.is_empty() && close_tag.is_none() {
          post.insert_str(0, &p);
          return post;
        }
        if prefix_len <= 1024 {
          let mut buf = [0u8; 1024];
          let mut n = 0;
          buf[n..n + p.len()].copy_from_slice(p.as_bytes());
          n += p.len();
          buf[n..n + head.len()].copy_from_slice(head.as_bytes());
          n += head.len();
          if let Some(tag) = close_tag {
            buf[n..n + 2].copy_from_slice(b"</");
            n += 2;
            buf[n..n + tag.len()].copy_from_slice(tag.as_bytes());
            n += tag.len();
            buf[n] = b'>';
            n += 1;
          }
          if let Ok(prefix) = std::str::from_utf8(&buf[..n]) {
            post.insert_str(0, prefix);
            return post;
          }
        }
        p.reserve(head.len() + close_len);
        p.push_str(&head);
        if let Some(tag) = close_tag {
          p.extend(["</", tag, ">"]);
        }
        post.insert_str(0, &p);
        return post;
      }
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
    None => match find_head_close(&post) {
      None | Some(0) => {
        if post.capacity() >= post.len() + head.len() + extra {
          post.insert_str(0, &head);
          post
        } else {
          head.reserve_exact(post.len() + extra);
          head.push_str(&post);
          head
        }
      }
      Some(s) => {
        if post.capacity() >= post.len() + head.len() + extra {
          post.insert_str(s, &head);
          post
        } else {
          let mut o = String::with_capacity(post.len() + head.len() + extra);
          o.extend([&post[..s], &head, &post[s..]]);
          o
        }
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
  max_bytes.filter(|&max| total > max).map_or(Ok(()), |max| Err(SsrError::Limit(format!("max output bytes ({max}) exceeded"))))
}

fn check_max_suspense(next_id: u64, max_suspense: Option<usize>) -> Result<(), SsrError> {
  max_suspense.filter(|&max| next_id >= max as u64).map_or(Ok(()), |max| Err(SsrError::Limit(format!("max suspense boundaries ({max}) exceeded"))))
}

fn island_runtime_extra(has_island: bool, nonce: Option<&str>) -> usize {
  if has_island { ISLAND_RUNTIME_BODY.len() + 26 + nonce.map_or(0, str::len) } else { 0 }
}

fn finalize_sync_html(
  pre: Option<String>, head_html: String, body: String, has_island: bool, nonce: Option<&str>, nonce_policy: NoncePolicy, max_output_bytes: Option<usize>,
) -> Result<String, SsrError> {
  let mut res = assemble_head(pre, None, head_html, body, island_runtime_extra(has_island, nonce));
  maybe_append_island_runtime(&mut res, has_island, nonce, nonce_policy)?;
  check_max_bytes(res.len(), max_output_bytes)?;
  Ok(res)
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
  err_fbs: Vec<(u64, Html)>,
  em: HeadKeySet,
  head_keys: HeadKeySet,
  head_slots: Vec<u64>,
  emitted_links: SmallStringSet,
  link_headers: Vec<String>,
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
  fn new(opts: &RenderOptions, nid: u64, island_emitted: bool, to: To) -> Self {
    Self {
      nid,
      nonce: opts.nonce.clone(),
      nonce_policy: opts.nonce_policy,
      emit_link_headers: opts.emit_link_headers,
      response: opts.response.clone(),
      to,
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
    if !self.emit_link_headers || nodes.is_empty() {
      return;
    }
    collect_link_headers_from_nodes(nodes, &mut self.emitted_links, |hdr| {
      if self.response.append_header("link", hdr.clone()) {
        self.link_headers.push(hdr);
      }
    });
  }
  fn spawn(&mut self, ps: Vec<PendItem>, mut act: Option<&mut Vec<u64>>) {
    if ps.is_empty() {
      return;
    }
    let to = self.to;
    let rem = remaining(to);
    for (id, err_fb, content) in ps {
      if let Some(a) = act.as_deref_mut() {
        a.push(id);
      }
      if let Some(efb) = err_fb {
        self.err_fbs.push((id, efb));
      }
      self.inf.push(PendingBoundary { id, fut: TimeoutFuture::new_checked(content, to.0, rem, "boundary", id, to.2) });
    }
  }
  fn take_err_fb(&mut self, id: u64) -> Option<Html> {
    self.err_fbs.iter().position(|(k, _)| *k == id).map(|i| self.err_fbs.swap_remove(i).1)
  }
  fn mark_head_slots(&mut self, items: &[PendItem]) {
    self.head_slots.extend(items.iter().map(|&(id, _, _)| id));
  }
  fn remove_head_slot(&mut self, id: u64) -> bool {
    if let Some(i) = self.head_slots.iter().position(|&k| k == id) {
      self.head_slots.swap_remove(i);
      true
    } else {
      false
    }
  }
  fn filter_head_slot(&mut self, id: u64, mut body: Html) -> (Html, bool) {
    let is_head = self.remove_head_slot(id);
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
  act: Vec<u64>,
}

struct HeadFlushPending {
  hq: VecDeque<Seg>,
  head_html: String,
  pre: Option<String>,
  close_tag: Option<&'static str>,
  is_final: bool,
  deferred_strict: Option<(u64, SsrError)>,
}

#[derive(Default)]
struct InOrderMode {
  q: VecDeque<Seg>,
  out: String,
  hs: HeadState,
  flushed: bool,
  next_head_id: u64,
  has_island: bool,
  head_tmpl: Option<TemplateScanState>,
  ready: Vec<(u64, Result<Vec<Seg>, SsrError>)>,
  buffered_bytes: usize,
  limit_err: Option<SsrError>,
  head_flush: Option<HeadFlushPending>,
}

impl InOrderMode {
  fn take_ready(&mut self, id: u64) -> Option<Result<Vec<Seg>, SsrError>> {
    self.ready.iter().position(|(k, _)| *k == id).map(|i| self.ready.swap_remove(i).1)
  }
  fn insert_ready(&mut self, id: u64, entry: Result<Vec<Seg>, SsrError>) {
    if let Some(slot) = self.ready.iter_mut().find(|(k, _)| *k == id) {
      slot.1 = entry;
    } else {
      self.ready.push((id, entry));
    }
  }
  fn requeue_strict_err(&mut self, id: u64, e: SsrError) {
    self.insert_ready(id, Err(e));
    self.q.push_front(Seg::Slot(id));
  }
  fn finish_flushed_chunk(&mut self, deferred_strict: Option<(u64, SsrError)>) {
    self.flushed = true;
    if let Some((id, e)) = deferred_strict {
      self.requeue_strict_err(id, e);
    }
  }
}

enum PreparedHeadFlush {
  Ready { pre: Option<String>, close_tag: Option<&'static str>, head_html: String },
  Pending { pre: Option<String>, close_tag: Option<&'static str>, hq: VecDeque<Seg> },
}

type HeadFlushResult = Result<(Option<String>, bool, Option<(u64, SsrError)>), SsrError>;

enum EngineMode {
  Ooo(OooMode),
  InOrder(Box<InOrderMode>),
  Done,
}

struct StreamEngine {
  core: StreamCore,
  mode: EngineMode,
}

impl StreamEngine {
  fn new(html: Html, opts: &RenderOptions, streaming_mode: StreamingMode, start_id: u64, to: To) -> Self {
    match streaming_mode {
      StreamingMode::OutOfOrder => Self::init_ooo(html, opts, start_id, to),
      StreamingMode::InOrder => Self::init_in_order(html, opts, start_id, to),
    }
  }

  fn take_init_error(&mut self) -> Option<SsrError> {
    match &mut self.mode {
      EngineMode::Ooo(ooo) if matches!(ooo.queued, Some(Err(_))) => ooo.queued.take().and_then(Result::err),
      EngineMode::InOrder(io) => io.limit_err.take(),
      _ => None,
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

  fn init_ooo(mut html: Html, opts: &RenderOptions, start_id: u64, to: To) -> Self {
    let fail = |e| Self { core: StreamCore::default(), mode: EngineMode::Ooo(OooMode { queued: Some(Err(e)), tail: None, open: String::new(), act: Vec::new() }) };
    if let Html::Raw(ref mut s) = html {
      let mut core = StreamCore::new(opts, start_id, false, to);
      return match core.account_bytes(s.len()) {
        Ok(()) => Self { core, mode: EngineMode::Ooo(OooMode { queued: (!s.is_empty()).then(|| Ok(std::mem::take(s).into_owned())), tail: None, open: String::new(), act: Vec::new() }) },
        Err(e) => fail(e),
      };
    }
    let (mut shell, mut hs, mut pend, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), start_id), false);
    let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
    walk_v([html], &mut shell, Some(&mut hs), None, Some(&mut pend), &mut has_island, &mut budget);
    if let Some(e) = budget.err.take() {
      return fail(e);
    }
    let mut core = StreamCore::new(opts, start_id, has_island, to);
    let hoisted_nodes = hs.hoisted.drain_keys(&mut core.em, &mut core.head_keys);
    core.synthesize_links(&hoisted_nodes);
    let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
    budget.base_bytes = hs.pre.as_ref().map_or(0, String::len).saturating_add(shell.len());
    let head_pend_start = pend.0.len();
    walk_v(hoisted_nodes, &mut head_html, None, None, Some(&mut pend), &mut has_island, &mut budget);
    if let Some(e) = budget.err.take() {
      return fail(e);
    }
    core.mark_head_slots(&pend.0[head_pend_start..]);
    let (pending, nid) = pend;
    core.nid = nid;
    core.island_emitted = has_island;
    if pending.is_empty() {
      return match finalize_sync_html(hs.pre, head_html, shell, has_island, opts.nonce.as_deref(), opts.nonce_policy, opts.max_output_bytes) {
        Ok(init) => Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail: None, open: String::new(), act: Vec::new() }) },
        Err(e) => fail(e),
      };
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
    let mut act = Vec::with_capacity(pending.len());
    core.spawn(pending, Some(&mut act));
    Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail, open, act }) }
  }

  fn init_in_order(html: Html, opts: &RenderOptions, start_id: u64, to: To) -> Self {
    let cap = initial_capacity(&html);
    let mut engine = Self { core: StreamCore::new(opts, start_id, false, to), mode: EngineMode::InOrder(Box::default()) };
    match engine.walk_in_order(html, 0, false, cap) {
      Ok(segs) => {
        if engine.core.emit_link_headers {
          for seg in &segs {
            if let Seg::Head(v) | Seg::HeadTag(_, v) = seg {
              engine.core.synthesize_links(v);
            }
          }
        }
        let bytes = segs_bytes(&segs);
        let io = engine.io_mut();
        io.buffered_bytes = io.buffered_bytes.saturating_add(bytes);
        io.q = VecDeque::from(segs);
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
      core.mark_head_slots(&v[pend_start..]);
    }
    let nodes = hs.hoisted.filter_emit_once(&mut core.em);
    if !nodes.is_empty() {
      let head_pend_start = p.as_deref().map_or(0, |(v, _)| v.len());
      write_template(format_args!("id=\"cordis-head-{id}\""), nodes, None, out, p.as_deref_mut(), &mut has_island, budget);
      if budget.err.is_some() {
        return;
      }
      if let Some((v, _)) = p.as_deref() {
        core.mark_head_slots(&v[head_pend_start..]);
      }
    }
    if has_island && !core.island_emitted {
      core.island_emitted = true;
      out.extend([open, ISLAND_RUNTIME_BODY, "</script>"]);
    }
    let _ = write!(out, "{open}$cordisRC({id})</script>");
  }

  fn abort_in_place(&mut self, e: SsrError) -> Poll<Option<Result<String, SsrError>>> {
    self.core.inf = InFlight::new();
    self.core.err_fbs.clear();
    self.core.head_slots.clear();
    self.mode = EngineMode::Done;
    Poll::Ready(Some(Err(e)))
  }

  fn walk_in_order(&mut self, html: Html, extra_base: usize, is_head: bool, cap: usize) -> Result<Vec<Seg>, SsrError> {
    let base = self.io().buffered_bytes.saturating_add(self.io().hs.pre_len()).saturating_add(extra_base);
    let (mut segs, mut pend, mut tail) = (Vec::new(), (Vec::new(), self.core.nid), String::with_capacity(cap));
    let mut budget = self.core.budget(base);
    walk_in_order_rec(html, &mut tail, &mut segs, &mut pend, &mut self.io_mut().has_island, &mut budget, REC_WALK_DEPTH);
    if budget.err.is_none() {
      budget.check_bytes(tail.len());
    }
    if let Some(e) = budget.err.take() {
      return Err(e);
    }
    if !tail.is_empty() {
      segs.push(Seg::Html(tail));
    }
    if is_head {
      self.core.mark_head_slots(&pend.0);
    }
    self.core.nid = pend.1;
    self.core.spawn(pend.0, None);
    Ok(segs)
  }

  fn enqueue_walk(&mut self, q: &mut VecDeque<Seg>, nodes: Vec<Html>, out_len: usize, is_head: bool, extra: Option<Seg>) -> Result<(), SsrError> {
    let mut segs = self.walk_in_order(Html::Fragment(nodes), out_len, is_head, 0)?;
    if let Some(seg) = extra {
      segs.push(seg);
    }
    self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(segs_bytes(&segs));
    prepend(q, segs);
    Ok(())
  }

  fn check_in_order_limit(&self, out_len: usize) -> Option<SsrError> {
    self.core.check_total(self.core.emitted_bytes.saturating_add(out_len).saturating_add(self.io().buffered_bytes).saturating_add(self.io().hs.pre_len())).err()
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
          self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_sub(h.len());
          if let Some(tmpl) = self.io_mut().head_tmpl.as_mut() {
            tmpl.push_raw(&h, out);
          } else if out.is_empty() {
            *out = h;
          } else {
            out.push_str(&h);
          }
        }
        Seg::Head(v) if hoist_head && !self.io().flushed => self.io_mut().hs.hoisted.extend(v),
        Seg::Head(v) => {
          let mut hc = HeadCollector::default();
          hc.extend(v);
          let nodes = if hoist_head { hc.filter_emit_once(&mut self.core.em) } else { hc.0 };
          if !nodes.is_empty() {
            let extra = if !hoist_head || self.io().head_tmpl.is_some() {
              None
            } else {
              if let Err(e) = require_script_nonce(self.core.nonce.as_deref(), self.core.nonce_policy) {
                return DrainStop::FatalErr(e);
              }
              let io = self.io_mut();
              let hid = io.next_head_id;
              io.next_head_id += 1;
              let _ = write!(out, "<template id=\"cordis-head-{hid}\">");
              io.head_tmpl = Some(TemplateScanState::default());
              Some(Seg::CloseHeadTemplate(hid))
            };
            if let Err(e) = self.enqueue_walk(q, nodes, out.len(), hoist_head, extra) {
              return DrainStop::FatalErr(e);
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
        Seg::HeadTag(tag, ch) => {
          if let Err(e) = self.enqueue_walk(q, ch, out.len(), false, Some(Seg::Html(format!("</{tag}>")))) {
            return DrainStop::FatalErr(e);
          }
        }
        Seg::Slot(id) => match self.io_mut().take_ready(id) {
          Some(Err(e @ SsrError::Limit(_))) => return DrainStop::FatalErr(e),
          Some(Err(e)) if self.core.mode == ErrorMode::Strict => return DrainStop::StrictErr(id, e),
          Some(Err(e)) => {
            if let Some(node) = self.core.take_err_fb(id) {
              let (node, _) = self.core.filter_head_slot(id, node);
              let mut budget = self.core.budget(self.io().buffered_bytes.saturating_add(self.io().hs.pre_len()));
              let EngineMode::InOrder(io) = &mut self.mode else { unreachable!() };
              walk_v([node], out, None, io.head_tmpl.as_mut(), None, &mut io.has_island, &mut budget);
              if let Some(le) = budget.err.take() {
                return DrainStop::FatalErr(le);
              }
            } else {
              self.core.remove_head_slot(id);
              let fb = self.core.fallback_html(&e);
              if let Some(tmpl) = self.io_mut().head_tmpl.as_mut() {
                tmpl.push_raw(&fb, out);
              } else {
                out.push_str(&fb);
              }
            }
          }
          Some(Ok(segs)) => {
            self.core.take_err_fb(id);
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

  fn record_resolved_in_order(&mut self, id: u64, res: Result<Html, SsrError>) -> Result<(), SsrError> {
    let out_len = self.io().out.len();
    let entry = match res {
      Ok(node) => {
        let (node, is_head_slot) = self.core.filter_head_slot(id, node);
        match self.walk_in_order(node, out_len, is_head_slot, 256) {
          Ok(segs) => {
            let bytes = segs_bytes(&segs);
            self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(bytes);
            Ok(segs)
          }
          Err(e @ SsrError::Limit(_)) => return Err(e),
          Err(e) => Err(e),
        }
      }
      Err(e) => Err(e),
    };
    self.io_mut().insert_ready(id, entry);
    Ok(())
  }

  async fn poll_in_order(&mut self) -> Result<bool, SsrError> {
    let Some((id, res)) = self.core.inf.next().await else { return Ok(false) };
    self.record_resolved_in_order(id, res)?;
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

  fn finish_head_chunk(&mut self, pre: Option<String>, close_tag: Option<&'static str>, head_html: String, is_final: bool) -> Result<Option<String>, SsrError> {
    let (has_island, out) = {
      let io = self.io_mut();
      (io.has_island, std::mem::take(&mut io.out))
    };
    let need_island = is_final && has_island && !self.core.island_emitted;
    let island_extra = island_runtime_extra(need_island, self.core.nonce.as_deref());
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

  fn prepare_head_flush(&mut self) -> Result<PreparedHeadFlush, SsrError> {
    let (nodes, pre, close_tag, out_len) = {
      let EngineMode::InOrder(io) = &mut self.mode else { unreachable!() };
      (std::mem::take(&mut io.hs.hoisted).drain_keys(&mut self.core.em, &mut self.core.head_keys), io.hs.pre.take(), io.hs.close_tag.take(), io.out.len())
    };
    let pre_len = pre.as_ref().map_or(0, String::len).saturating_add(close_tag.map_or(0, |t| t.len() + 3));
    self.core.synthesize_links(&nodes);
    if nodes.is_empty() {
      return Ok(PreparedHeadFlush::Ready { pre, close_tag, head_html: String::new() });
    }
    let mut segs = self.walk_in_order(Html::Fragment(nodes), pre_len.saturating_add(out_len), true, 256)?;
    if segs.len() == 1 && matches!(segs.first(), Some(Seg::Html(_))) {
      let head_html = match segs.pop() {
        Some(Seg::Html(h)) => h,
        _ => String::new(),
      };
      return Ok(PreparedHeadFlush::Ready { pre, close_tag, head_html });
    }
    self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(segs_bytes(&segs));
    Ok(PreparedHeadFlush::Pending { pre, close_tag, hq: VecDeque::from(segs) })
  }

  async fn flush_head(&mut self, is_final: bool) -> Result<Option<String>, SsrError> {
    let (pre, close_tag, head_html) = match self.prepare_head_flush()? {
      PreparedHeadFlush::Ready { pre, close_tag, head_html } => (pre, close_tag, head_html),
      PreparedHeadFlush::Pending { pre, close_tag, mut hq } => {
        let mut head_html = String::new();
        self.drain_to_completion(&mut hq, &mut head_html, false).await?;
        (pre, close_tag, head_html)
      }
    };
    self.finish_head_chunk(pre, close_tag, head_html, is_final)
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

  fn poll_head_flush(&mut self, cx: &mut Context<'_>) -> Poll<HeadFlushResult> {
    loop {
      let Some(mut hf) = self.io_mut().head_flush.take() else {
        return Poll::Ready(Ok((None, false, None)));
      };
      let stop = self.drain_queue(&mut hf.hq, &mut hf.head_html, false);
      match stop {
        DrainStop::Done => {
          let chunk = self.finish_head_chunk(hf.pre, hf.close_tag, hf.head_html, hf.is_final)?;
          return Poll::Ready(Ok((chunk, hf.is_final, hf.deferred_strict)));
        }
        DrainStop::StrictErr(_, e) | DrainStop::FatalErr(e) => return Poll::Ready(Err(e)),
        DrainStop::Blocked => match self.core.inf.poll_next_item(cx) {
          Poll::Pending => {
            self.io_mut().head_flush = Some(hf);
            return Poll::Pending;
          }
          Poll::Ready(Some((id, res))) => {
            self.io_mut().head_flush = Some(hf);
            self.record_resolved_in_order(id, res)?;
          }
          Poll::Ready(None) => {
            let chunk = self.finish_head_chunk(hf.pre, hf.close_tag, hf.head_html, hf.is_final)?;
            return Poll::Ready(Ok((chunk, hf.is_final, hf.deferred_strict)));
          }
        },
      }
    }
  }

  fn begin_head_flush(&mut self, is_final: bool, deferred_strict: &mut Option<(u64, SsrError)>) -> Result<Option<String>, SsrError> {
    match self.prepare_head_flush()? {
      PreparedHeadFlush::Ready { pre, close_tag, head_html } => self.finish_head_chunk(pre, close_tag, head_html, is_final),
      PreparedHeadFlush::Pending { pre, close_tag, hq } => {
        self.io_mut().head_flush = Some(HeadFlushPending { hq, head_html: String::new(), pre, close_tag, is_final, deferred_strict: deferred_strict.take() });
        Ok(None)
      }
    }
  }

  fn into_stream(self) -> HtmlStream {
    Box::pin(self)
  }
}

impl Stream for StreamEngine {
  type Item = Result<String, SsrError>;

  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    match &mut this.mode {
      EngineMode::Done => Poll::Ready(None),
      EngineMode::Ooo(ooo) => {
        if let Some(r) = ooo.queued.take() {
          return Poll::Ready(Some(r));
        }
        let (id, res) = match this.core.inf.poll_next_item(cx) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(None) => {
            let Some(t) = ooo.tail.take() else { return Poll::Ready(None) };
            return Poll::Ready(Some(this.core.account_bytes(t.len()).map(|()| t)));
          }
          Poll::Ready(Some(item)) => item,
        };
        let slot_fb = this.core.take_err_fb(id);
        let node = match res {
          Err(e) if this.core.mode == ErrorMode::Strict => {
            (this.core.inf, ooo.queued) = (InFlight::new(), Some(Err(e)));
            this.core.err_fbs.clear();
            let (mut c, mut budget) = (String::new(), this.core.budget(0));
            for rid in std::mem::take(&mut ooo.act) {
              Self::write_ooo_slot(&mut this.core, &ooo.open, rid, raw(FALLBACK), &mut c, None, &mut budget);
              if let Some(le) = budget.err.take() {
                return this.abort_in_place(le);
              }
            }
            c.push_str(ooo.tail.take().as_deref().unwrap_or(""));
            if let Err(le) = this.core.account_bytes(c.len()) {
              return this.abort_in_place(le);
            }
            return Poll::Ready(Some(Ok(c)));
          }
          r => {
            if let Some(pos) = ooo.act.iter().position(|&x| x == id) {
              ooo.act.remove(pos);
            }
            r.unwrap_or_else(|e| slot_fb.unwrap_or_else(|| raw(this.core.fallback_html(&e))))
          }
        };
        let (mut chunk, mut pend, mut budget) = (String::with_capacity(256), (Vec::new(), this.core.nid), this.core.budget(0));
        Self::write_ooo_slot(&mut this.core, &ooo.open, id, node, &mut chunk, Some(&mut pend), &mut budget);
        if let Some(e) = budget.err.take() {
          return this.abort_in_place(e);
        }
        this.core.nid = pend.1;
        this.core.spawn(pend.0, Some(&mut ooo.act));
        if this.core.inf.is_empty() {
          chunk.push_str(ooo.tail.take().as_deref().unwrap_or(""));
        }
        if let Err(e) = this.core.account_bytes(chunk.len()) {
          return this.abort_in_place(e);
        }
        Poll::Ready(Some(Ok(chunk)))
      }
      EngineMode::InOrder(_) => {
        if let Some(e) = this.io_mut().limit_err.take() {
          return this.abort_in_place(e);
        }
        loop {
          if this.io().head_flush.is_some() {
            match this.poll_head_flush(cx) {
              Poll::Pending => return Poll::Pending,
              Poll::Ready(Err(e)) => return this.abort_in_place(e),
              Poll::Ready(Ok((chunk, is_final, deferred_strict))) => {
                if let Some(b) = chunk {
                  if !is_final {
                    this.io_mut().finish_flushed_chunk(deferred_strict);
                  }
                  return Poll::Ready(Some(Ok(b)));
                }
                if is_final {
                  return Poll::Ready(None);
                }
                if let Some((_, e)) = deferred_strict {
                  return this.abort_in_place(e);
                }
                continue;
              }
            }
          }
          let (mut q, mut out) = (std::mem::take(&mut this.io_mut().q), std::mem::take(&mut this.io_mut().out));
          let stop = this.drain_queue(&mut q, &mut out, true);
          (this.io_mut().q, this.io_mut().out) = (q, out);
          if let DrainStop::FatalErr(e) = stop {
            return this.abort_in_place(e);
          }
          let mut stop = stop;
          if !matches!(stop, DrainStop::Done) {
            if this.io().flushed {
              if !this.io().out.is_empty() {
                let b = std::mem::take(&mut this.io_mut().out);
                if let Err(e) = this.core.account_bytes(b.len()) {
                  return this.abort_in_place(e);
                }
                if let DrainStop::StrictErr(id, e) = stop {
                  this.io_mut().requeue_strict_err(id, e);
                }
                return Poll::Ready(Some(Ok(b)));
              }
            } else {
              let mut deferred_strict = match stop {
                DrainStop::StrictErr(id, e) => {
                  stop = DrainStop::Done;
                  Some((id, e))
                }
                _ => None,
              };
              match this.begin_head_flush(false, &mut deferred_strict) {
                Ok(Some(b)) => {
                  this.io_mut().finish_flushed_chunk(deferred_strict);
                  return Poll::Ready(Some(Ok(b)));
                }
                Ok(None) if this.io().head_flush.is_some() => continue,
                Ok(None) => {
                  if let Some((id, e)) = deferred_strict {
                    stop = DrainStop::StrictErr(id, e);
                  }
                }
                Err(e) => return this.abort_in_place(e),
              }
            }
          }
          match stop {
            DrainStop::StrictErr(_, e) | DrainStop::FatalErr(e) => return this.abort_in_place(e),
            DrainStop::Blocked => match this.core.inf.poll_next_item(cx) {
              Poll::Pending => return Poll::Pending,
              Poll::Ready(Some((id, res))) => {
                if let Err(e) = this.record_resolved_in_order(id, res) {
                  return this.abort_in_place(e);
                }
                continue;
              }
              Poll::Ready(None) => {}
            },
            DrainStop::Done => {}
          }
          if this.io().flushed && !(this.io().has_island && !this.core.island_emitted) {
            if this.io().out.is_empty() {
              return Poll::Ready(None);
            }
            let b = std::mem::take(&mut this.io_mut().out);
            return match this.core.account_bytes(b.len()) {
              Ok(()) => Poll::Ready(Some(Ok(b))),
              Err(e) => this.abort_in_place(e),
            };
          }
          let mut no_strict = None;
          match this.begin_head_flush(true, &mut no_strict) {
            Ok(Some(b)) => return Poll::Ready(Some(Ok(b))),
            Ok(None) if this.io().head_flush.is_some() => continue,
            Ok(None) => return Poll::Ready(None),
            Err(e) => return this.abort_in_place(e),
          }
        }
      }
    }
  }
}

pub type HtmlStream = Pin<Box<dyn Stream<Item = Result<String, SsrError>> + Send>>;
pub type BoxByteStream<E = SsrError> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;

/// A prepared streaming SSR response whose critical [`Html::Blocking`] boundaries have resolved
/// and whose HTTP metadata (status, custom headers, and synthesized RFC 8288 `Link` preload headers)
/// is ready to commit before streaming non-critical suspense chunks.
pub struct PreparedStream {
  options: RenderOptions,
  stream: HtmlStream,
  link_headers: Vec<String>,
}

impl PreparedStream {
  pub fn response(&self) -> &ResponseMeta {
    &self.options.response
  }
  pub fn options(&self) -> &RenderOptions {
    &self.options
  }
  pub fn link_headers(&self) -> &[String] {
    &self.link_headers
  }
  pub fn apply_response_headers(&self, set_status: impl FnMut(u16), has_header: impl FnMut(&str) -> bool, set_header: impl FnMut(&str, &str), append_header: impl FnMut(&str, &str)) {
    self.options.apply_response_headers(set_status, has_header, set_header, append_header);
  }
  pub fn into_stream(self) -> HtmlStream {
    self.stream
  }
  pub fn into_parts(self) -> (RenderOptions, HtmlStream) {
    (self.options, self.stream)
  }
  pub fn into_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(self, map_err: F) -> BoxByteStream<E> {
    Box::pin(self.stream.map(move |r| r.map(Bytes::from).map_err(&map_err)))
  }
}

async fn resolve_blocking_tree(mut root: Html, opts: &RenderOptions, to: To) -> Result<(Html, u64), SsrError> {
  let mut total_boundaries = 0u64;
  let mut frontier: Vec<&mut Html> = vec![&mut root];
  loop {
    let mut targets: Vec<&mut Html> = Vec::new();
    let mut pending: Vec<PendItem> = Vec::new();
    while let Some(node) = frontier.pop() {
      match node {
        Html::Blocking(err_fb, fut) => {
          check_max_suspense(total_boundaries, opts.max_suspense_boundaries)?;
          let id = total_boundaries;
          total_boundaries += 1;
          pending.push((id, err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty)), std::mem::replace(fut, Box::pin(std::future::pending()))));
          targets.push(node);
        }
        Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => frontier.extend(ch.iter_mut().rev()),
        Html::Island(island) => {
          if matches!(island.directive, Some(ClientDirective::Only(_))) {
            if let Some(fb) = island.fallback.as_mut() {
              frontier.push(fb);
            }
          } else {
            frontier.push(&mut island.child);
          }
        }
        Html::Suspense(..) | Html::Text(_) | Html::Raw(_) | Html::Empty => {}
      }
    }
    if pending.is_empty() {
      break;
    }
    let wave_len = pending.len();
    let wave_start = total_boundaries - wave_len as u64;
    let mut err_fbs: Vec<Option<Html>> = Vec::with_capacity(wave_len);
    let mut inf = InFlight::new();
    let rem = remaining(to);
    for (id, efb, fut) in pending {
      err_fbs.push(efb);
      inf.push(PendingBoundary { id, fut: TimeoutFuture::new_checked(fut, to.0, rem, "blocking", id, to.2) });
    }
    let mut resolved: Vec<Option<Html>> = (0..wave_len).map(|_| None).collect();
    while let Some((id, res)) = inf.next().await {
      let idx = (id - wave_start) as usize;
      let fb = err_fbs[idx].take();
      let node = match res {
        Ok(n) => n,
        Err(e) if opts.error_mode == ErrorMode::Strict => return Err(e),
        Err(e) => fb.unwrap_or_else(|| raw(opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(&e))))),
      };
      resolved[idx] = Some(node);
    }
    for (target, rep) in targets.into_iter().zip(resolved).rev() {
      if let Some(node) = rep {
        *target = node;
      }
      frontier.push(target);
    }
  }
  drop(frontier);
  Ok((root, total_boundaries))
}

fn has_async_boundary_rec(node: &Html, depth: usize) -> bool {
  if depth == 0 {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
      match n {
        Html::Suspense(..) | Html::Blocking(..) => return true,
        Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => stack.extend(ch.iter()),
        Html::Island(island) => {
          if matches!(island.directive, Some(ClientDirective::Only(_))) {
            if let Some(fb) = island.fallback.as_ref() {
              stack.push(fb);
            }
          } else {
            stack.push(&island.child);
          }
        }
        Html::Text(_) | Html::Raw(_) | Html::Empty => {}
      }
    }
    return false;
  }
  match node {
    Html::Suspense(..) | Html::Blocking(..) => true,
    Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => ch.iter().any(|c| has_async_boundary_rec(c, depth - 1)),
    Html::Island(island) => {
      if matches!(island.directive, Some(ClientDirective::Only(_))) {
        island.fallback.as_ref().is_some_and(|fb| has_async_boundary_rec(fb, depth - 1))
      } else {
        has_async_boundary_rec(&island.child, depth - 1)
      }
    }
    Html::Text(_) | Html::Raw(_) | Html::Empty => false,
  }
}

fn has_async_boundary(root: &Html) -> bool {
  has_async_boundary_rec(root, 32)
}

fn render_sync_inner(
  mut html: Html, nonce: Option<&str>, nonce_policy: NoncePolicy, max_output_bytes: Option<usize>, max_suspense_boundaries: Option<usize>, link_target: Option<&ResponseMeta>,
) -> Result<String, SsrError> {
  match &mut html {
    Html::Empty => return Ok(String::new()),
    Html::Raw(s) => {
      check_max_bytes(s.len(), max_output_bytes)?;
      return Ok(std::mem::take(s).into_owned());
    }
    Html::Text(s) => {
      check_max_bytes(s.len(), max_output_bytes)?;
      let out = match escape_text(s) {
        Cow::Borrowed(_) => std::mem::take(s).into_owned(),
        Cow::Owned(esc) => esc,
      };
      check_max_bytes(out.len(), max_output_bytes)?;
      return Ok(out);
    }
    _ => {}
  }
  let (mut out, mut hs, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), false);
  let mut budget = WalkBudget::new(0, max_output_bytes, max_suspense_boundaries);
  walk_v([html], &mut out, Some(&mut hs), None, None, &mut has_island, &mut budget);
  if let Some(e) = budget.err.take() {
    return Err(e);
  }
  let hoisted_nodes = hs.hoisted.0;
  if let Some(response) = link_target
    && !hoisted_nodes.is_empty()
  {
    let mut seen = SmallStringSet::default();
    collect_link_headers_from_nodes(&hoisted_nodes, &mut seen, |hdr| {
      response.append_header("link", hdr);
    });
  }
  let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
  if !hoisted_nodes.is_empty() {
    budget.base_bytes = hs.pre.as_ref().map_or(0, String::len).saturating_add(out.len());
    walk_v(hoisted_nodes, &mut head_html, None, None, None, &mut has_island, &mut budget);
    if let Some(e) = budget.err.take() {
      return Err(e);
    }
  }
  finalize_sync_html(hs.pre, head_html, out, has_island, nonce, nonce_policy, max_output_bytes)
}

pub async fn render_to_string(html: Html) -> String {
  if !has_async_boundary(&html) {
    return render_sync_inner(html, None, NoncePolicy::Disabled, Some(DEFAULT_MAX_OUTPUT_BYTES), Some(DEFAULT_MAX_SUSPENSE_BOUNDARIES), None).unwrap_or_default();
  }
  render_to_string_with_options(html, &RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await.unwrap_or_default()
}

pub async fn render_to_string_with_options(html: Html, opts: &RenderOptions) -> Result<String, SsrError> {
  if !has_async_boundary(&html) {
    return render_sync_inner(html, opts.nonce.as_deref(), opts.nonce_policy, opts.max_output_bytes, opts.max_suspense_boundaries, opts.emit_link_headers.then_some(&opts.response));
  }
  StreamEngine::new(html, opts, StreamingMode::InOrder, 0, make_to(opts)).render_buffered().await
}

pub fn render_stream(html: Html) -> HtmlStream {
  render_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled))
}

pub fn render_stream_with_options(html: Html, opts: RenderOptions) -> HtmlStream {
  let to = make_to(&opts);
  StreamEngine::new(html, &opts, opts.streaming_mode, 0, to).into_stream()
}

/// Prepares a streaming HTML response by resolving all critical [`Html::Blocking`] boundaries
/// and synthesizing RFC 8288 `Link` preload headers before HTTP status and headers commit,
/// while non-critical [`Html::Suspense`] boundaries stream according to `opts.streaming_mode`.
pub async fn prepare_stream(html: Html) -> Result<PreparedStream, SsrError> {
  prepare_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await
}

/// Prepares a streaming HTML response with custom [`RenderOptions`].
pub async fn prepare_stream_with_options(html: Html, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  let to = make_to(&opts);
  let (resolved, blocking_count) = resolve_blocking_tree(html, &opts, to).await?;
  let mut engine = StreamEngine::new(resolved, &opts, opts.streaming_mode, blocking_count, to);
  if let Some(err) = engine.take_init_error() {
    return Err(err);
  }
  let link_headers = std::mem::take(&mut engine.core.link_headers);
  Ok(PreparedStream { options: opts, stream: engine.into_stream(), link_headers })
}

pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
