use crate::{
  error::SsrError,
  escape::{write_attr, write_escaped_attr, write_escaped_text},
  head::{HeadCollector, HeadKey, collect_link_headers_from_nodes},
  html::{Attrs, ClientDirective, Html, raw},
  response::{ErrorFallback, ErrorMode, NoncePolicy, RenderOptions, ResponseMeta, StreamingMode, await_timeout, require_script_nonce},
  sanitize::{has_ascii_prefix, is_blocked_fragment_id, is_rawtext_or_rcdata_tag, is_void_tag, lower_ascii, sanitize_url_slice, valid_name, visit_sanitized_srcset_attr},
  scan::find_raw_tag_close,
  template_scan::TemplateScanState,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::{
  FutureExt,
  future::BoxFuture,
  stream::{FuturesUnordered, Stream, StreamExt, unfold},
};
use std::{
  borrow::Cow,
  collections::{BTreeSet, HashMap, HashSet, VecDeque},
  fmt::{self, Write as _},
  pin::Pin,
  prelude::v1::*,
  time::Duration,
};

pub const FALLBACK: &str = "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";
const CLOSING_TAIL: &str = "</body></html>";
const SWAP_RUNTIME_BODY: &str = "window.$cordisRC=(function(){var dp=typeof Document==='function'&&Document.prototype,ge=dp&&dp.getElementById,ce=dp&&dp.createElement;function pg(p){var d=dp&&Object.getOwnPropertyDescriptor(dp,p);return d&&d.get?function(){return d.get.call(document);}:function(){return document[p];};}var gH=pg('head'),gB=pg('body'),gA=pg('activeElement'),gCS=pg('currentScript');function byId(id){return ge?ge.call(document,id):document.getElementById(id);}function mkEl(t){return ce?ce.call(document,t):document.createElement(t);}var hk;function k(e){var n=e.tagName;if(n==='TITLE')return 't';if(n==='META'){if(e.hasAttribute('charset'))return 'mc';var a=e.getAttribute('name');if(a!==null)return 'mn:'+a.toLowerCase();a=e.getAttribute('property');if(a!==null)return 'mp:'+a.toLowerCase();a=e.getAttribute('http-equiv');if(a!==null)return 'mh:'+a.toLowerCase();}if(n==='LINK'){var r=(e.getAttribute('rel')||'').toLowerCase();if(r==='canonical')return 'lc';var u=e.getAttribute('href');if(u!==null){if(r==='stylesheet')return 'e:s:'+u;if(r==='modulepreload')return 'e:m:'+u;if(r==='preload'){var t=e.getAttribute('as');return 'e:p:'+(t===null?'0':'1'+t.toLowerCase())+'\\x00'+u;}}}return '';}function mh(h){var hd=gH();if(!hd)return;if(!hk){hk=Object.create(null);for(var c=hd.firstElementChild;c;c=c.nextElementSibling){var y=k(c);if(y)hk[y]=c;}}while(h.content.firstChild){var n=h.content.firstChild;if(n.nodeType===1){var y=k(n);if(y){if(y.slice(0,2)==='e:'&&hk[y]){n.remove();continue;}var ex=hk[y];if(ex&&ex.parentNode){ex.replaceWith(n);hk[y]=n;continue;}hk[y]=n;}}hd.appendChild(n);}h.remove();}var s0=gCS();if(s0)s0.remove();return function(i){var h=byId('cordis-head-'+i);if(h)mh(h);var t=byId('cordis-c-'+i),s=byId('cordis-s-'+i);if(t&&s){var end='/cordis-s-'+i,a=gA(),f=false,n=s.nextSibling;while(n){if(n.nodeType===8&&n.nodeValue===end){n.remove();break;}if(a&&(n===a||(n.contains&&n.contains(a))))f=true;var nx=n.nextSibling;n.remove();n=nx;}var al=!!t.content.querySelector('[role=\"alert\"]'),e=null,fb=false;if(f){e=t.content.querySelector('a[href],button:not([disabled]),input:not([disabled]):not([type=\"hidden\"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex=\"-1\"])');if(!e){e=t.content.firstElementChild;fb=true;}}s.replaceWith(t.content);t.remove();if(e){if(fb)e.setAttribute('tabindex','-1');if(e.focus)e.focus({preventScroll:true});}var bd=gB();if(!al&&bd){var lr=byId('cordis-live');if(!lr){lr=mkEl('div');lr.id='cordis-live';lr.setAttribute('role','status');lr.setAttribute('aria-live','polite');lr.setAttribute('aria-atomic','true');lr.style.cssText='position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap';bd.appendChild(lr);}lr.textContent='';setTimeout(function(){lr.textContent='Content updated';},0);}}var cs=gCS();if(cs)cs.remove();};})();";
const ISLAND_RUNTIME_BODY: &str = "if(!customElements.get('cordis-island')){(function(){var dp=typeof Document==='function'&&Document.prototype,ep=typeof EventTarget==='function'&&EventTarget.prototype,rsd=dp&&Object.getOwnPropertyDescriptor(dp,'readyState'),rs=rsd&&rsd.get?rsd.get.call(document):document.readyState,ael=ep&&ep.addEventListener,q=Object.create(null);function ev(e,t,d){try{e.dispatchEvent(new CustomEvent(t,{bubbles:true,detail:d}));}catch(_){}}function enq(n,e){var s=q[n];if(!s)q[n]=s=new Set();s.add(e);e._p=n;}function deq(e){var n=e._p;if(n){var s=q[n];if(s){s.delete(e);if(!s.size)delete q[n];}e._p=null;}}function fl(n){var s=q[n];if(!s)return;delete q[n];s.forEach(function(e){e._p=null;if(e.isConnected)e._y();});}function wrap(r){return typeof Proxy==='function'?new Proxy(r,{set:function(t,k,v){t[k]=v;if(typeof v==='function')fl(k);return true;}}):r;}var b0=window.$cordisIslands;window.$cordisIslands=wrap(b0&&typeof b0==='object'?b0:Object.create(null));window.$cordisRegisterIsland=function(n,fn){var r=window.$cordisIslands;if(!r||typeof r!=='object')r=window.$cordisIslands=wrap(Object.create(null));r[n]=fn;if(typeof fn==='function')fl(n);};if(rs==='loading')(ael||document.addEventListener).call(document,'DOMContentLoaded',function(){var r=window.$cordisIslands;if(!r)return;var ks=Object.keys(q);for(var i=0;i<ks.length;i++){var k=ks[i];if(Object.prototype.hasOwnProperty.call(r,k)&&typeof r[k]==='function')fl(k);}},{once:true});customElements.define('cordis-island',class extends HTMLElement{connectedCallback(){if(this._h)return;this._x();deq(this);var t=this,c=t.getAttribute('data-cordis-client')||'load';if(c==='idle'){if(window.requestIdleCallback){var i=requestIdleCallback(function(){t._y();});t._c=function(){cancelIdleCallback(i);};}else{var i=setTimeout(function(){t._y();},1);t._c=function(){clearTimeout(i);};}}else if(c==='visible'){if(window.IntersectionObserver){var mg=t.getAttribute('data-cordis-margin');var o=new IntersectionObserver(function(es){for(var i=0;i<es.length;i++)if(es[i].isIntersecting){t._y();break;}},mg?{rootMargin:mg}:undefined);o.observe(t);t._c=function(){o.disconnect();};}else t._y();}else if(c==='media'){var mq=t.getAttribute('data-cordis-media');if(mq&&window.matchMedia){var m=matchMedia(mq);if(m.matches)t._y();else{var f=function(e){if(e.matches)t._y();};m.addEventListener('change',f);t._c=function(){m.removeEventListener('change',f);};}}else t._y();}else t._y();}disconnectedCallback(){this._x();deq(this);}_x(){if(this._c){this._c();this._c=null;}}_y(){if(this._h)return;this._x();var e=this,n=e.getAttribute('data-cordis-island'),r=window.$cordisIslands,fn=n&&r&&Object.prototype.hasOwnProperty.call(r,n)&&r[n];if(typeof fn==='function'){deq(e);if(!e.isConnected)return;e._h=1;try{var p=e.getAttribute('data-cordis-props'),b;if(p){var s=atob(p);b=new Uint8Array(s.length);for(var i=0;i<s.length;i++)b[i]=s.charCodeAt(i);}else b=new Uint8Array(0);var res=fn(e,b,{client:e.getAttribute('data-cordis-client'),media:e.getAttribute('data-cordis-media'),only:e.getAttribute('data-cordis-only'),margin:e.getAttribute('data-cordis-margin')});if(res&&typeof res.then==='function')res.then(function(){ev(e,'cordis:hydrate',{name:n});},function(err){ev(e,'cordis:hydrate-error',{name:n,error:err});});else ev(e,'cordis:hydrate',{name:n});}catch(err){ev(e,'cordis:hydrate-error',{name:n,error:err});}}else if(n&&e.isConnected)enq(n,e);}});})();}(function(){var dp=typeof Document==='function'&&Document.prototype,d=dp&&Object.getOwnPropertyDescriptor(dp,'currentScript'),cs=d&&d.get?d.get.call(document):document.currentScript;if(cs)cs.remove();})();";

#[cfg(not(target_arch = "wasm32"))]
type Deadline = Option<tokio::time::Instant>;
#[cfg(target_arch = "wasm32")]
type Deadline = ();
type To = (Option<Duration>, Deadline);
type SuspFut = BoxFuture<'static, Result<Html, SsrError>>;
type PendItem = (u64, Option<Html>, SuspFut);
type Pend = (Vec<PendItem>, u64);
type InFlight = FuturesUnordered<BoxFuture<'static, (u64, Result<Html, SsrError>)>>;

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

enum Frame {
  Node(Html),
  Close(&'static str),
  EndSlot(u64),
  MarkHeadClose(&'static str),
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

fn segs_bytes(segs: &[Seg]) -> usize {
  segs.iter().fold(0usize, |acc, seg| match seg {
    Seg::Html(s) => acc.saturating_add(s.len()),
    _ => acc,
  })
}

fn is_template_scan_special_tag(tag: &str) -> bool {
  lower_ascii(tag, &mut [0; 16])
    .is_some_and(|l| matches!(l, b"template" | b"svg" | b"math" | b"script" | b"style" | b"textarea" | b"title" | b"xmp" | b"iframe" | b"noembed" | b"noframes" | b"noscript" | b"plaintext"))
}

#[inline]
fn emit_tpl_direct_if_root(tmpl: &mut Option<&mut TemplateScanState>, out: &mut String, scratch: &mut String, allow_direct: bool, write_fn: impl FnOnce(&mut String)) {
  if let Some(s) = tmpl.as_deref_mut() {
    if allow_direct && s.is_root_html_data() {
      s.flush(out);
      write_fn(out);
    } else {
      s.flush(out);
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
  emit_tpl_direct_if_root(tmpl, out, scratch, true, |o| {
    let _ = write!(o, "<template id=\"cordis-s-{id}\" data-cordis-s=\"{id}\"{close}");
  });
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
        emit_tpl_direct_if_root(&mut tmpl, out, &mut scratch, !is_template_scan_special_tag(t), |o| o.extend(["</", t, ">"]));
      }
      Frame::EndSlot(id) => emit_tpl_direct_if_root(&mut tmpl, out, &mut scratch, true, |o| {
        let _ = write!(o, "<!--/cordis-s-{id}-->");
      }),
      Frame::MarkHeadClose(t) => match &mut mode {
        Mode::InOrder(segs, _) => push_seg(segs, out, Seg::HeadTag(t, Vec::new()), budget),
        Mode::Ooo(_) => out.extend(["</", t, ">"]),
      },
      Frame::Node(mut node) => match &mut node {
        Html::Empty => {}
        Html::Text(t) => {
          if !budget.check_bytes(out.len().saturating_add(t.len())) {
            break;
          }
          if let Some(s) = tmpl.as_deref_mut() {
            if s.can_emit_plain_text() {
              s.flush(out);
              write_escaped_text(t, out);
            } else {
              s.flush(out);
              scratch.clear();
              write_escaped_text(t, &mut scratch);
              s.push_raw(&scratch, out);
            }
          } else {
            write_escaped_text(t, out);
          }
        }
        Html::Raw(r) => {
          if !budget.check_bytes(out.len().saturating_add(r.len())) {
            break;
          }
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
          let skip_close = tmpl.as_deref().is_some_and(|s| tag.eq_ignore_ascii_case("plaintext") && s.is_html_data());
          emit_tpl_direct_if_root(&mut tmpl, out, &mut scratch, !is_template_scan_special_tag(tag), |o| {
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
          emit_tpl_direct_if_root(&mut tmpl, out, &mut scratch, true, |o| {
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
              emit_suspense_placeholder(&mut tmpl, out, &mut scratch, id);
              let efb = err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty));
              let fut = std::mem::replace(content, Box::pin(std::future::pending()));
              v.push((id, efb, fut));
              st.push(Frame::EndSlot(id));
            }
            let fb_node = std::mem::replace(fb.as_mut(), Html::Empty);
            st.push(Frame::Node(fb_node));
          }
        },
        Html::Blocking(err_fb, content) => match &mut mode {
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
              emit_suspense_placeholder(&mut tmpl, out, &mut scratch, id);
              let efb = err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty));
              let fut = std::mem::replace(content, Box::pin(std::future::pending()));
              v.push((id, efb, fut));
              st.push(Frame::EndSlot(id));
            }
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
      if self.response.append_header("link", hdr.clone()) {
        self.link_headers.push(hdr);
      }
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
  buffered_bytes: usize,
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
    Self::new_with_start_id(html, opts, streaming_mode, 0)
  }

  fn new_with_start_id(html: Html, opts: &RenderOptions, streaming_mode: StreamingMode, start_id: u64) -> Self {
    match streaming_mode {
      StreamingMode::OutOfOrder => Self::init_ooo(html, opts, start_id),
      StreamingMode::InOrder => Self::init_in_order(html, opts, start_id),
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

  fn init_ooo(html: Html, opts: &RenderOptions, start_id: u64) -> Self {
    let fail = |e| Self { core: StreamCore::default(), mode: EngineMode::Ooo(OooMode { queued: Some(Err(e)), tail: None, open: String::new(), act: BTreeSet::new() }) };
    let (mut shell, mut hs, mut pend, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), start_id), false);
    let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
    walk_v([html], &mut shell, Some(&mut hs), None, Some(&mut pend), &mut has_island, &mut budget);
    if let Some(e) = budget.err.take() {
      return fail(e);
    }
    let mut core = StreamCore::new(opts, start_id, has_island);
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

  fn init_in_order(html: Html, opts: &RenderOptions, start_id: u64) -> Self {
    let cap = initial_capacity(&html);
    let mut engine = Self { core: StreamCore::new(opts, start_id, false), mode: EngineMode::InOrder(InOrderMode::default()) };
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
    let base = self.io().buffered_bytes.saturating_add(self.io().hs.pre_len()).saturating_add(extra_base);
    let (mut st, mut segs, mut pend, mut tail) = (vec![Frame::Node(html)], Vec::new(), (Vec::new(), self.core.nid), String::with_capacity(cap));
    let mut budget = self.core.budget(base);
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
                  Ok(segs) => {
                    self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(segs_bytes(&segs));
                    prepend(q, segs);
                  }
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
                self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(segs_bytes(&segs));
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
            Ok(segs) => {
              self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(segs_bytes(&segs));
              prepend(q, segs);
            }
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
            self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(segs_bytes(&segs));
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
              let mut budget = self.core.budget(self.io().buffered_bytes.saturating_add(self.io().hs.pre_len()));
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
    let (nodes, pre, close_tag, out_len) = {
      let EngineMode::InOrder(io) = &mut self.mode else { unreachable!() };
      (std::mem::take(&mut io.hs.hoisted).drain_keys(&mut self.core.em, &mut self.core.head_keys), io.hs.pre.take(), io.hs.close_tag.take(), io.out.len())
    };
    let pre_len = pre.as_ref().map_or(0, String::len).saturating_add(close_tag.map_or(0, |t| t.len() + 3));
    self.core.synthesize_links(&nodes);
    let mut head_html = String::new();
    if !nodes.is_empty() {
      let segs = self.walk_in_order(Html::Fragment(nodes), pre_len.saturating_add(out_len), true, 0)?;
      self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(segs_bytes(&segs));
      let mut hq = VecDeque::from(segs);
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
  loop {
    let mut pending: Vec<PendItem> = Vec::new();
    let mut stack: Vec<&mut Html> = vec![&mut root];
    while let Some(node) = stack.pop() {
      match node {
        Html::Blocking(err_fb, fut) => {
          if let Some(max) = opts.max_suspense_boundaries
            && total_boundaries >= max as u64
          {
            return Err(SsrError::Limit(format!("max suspense boundaries ({max}) exceeded")));
          }
          let id = total_boundaries;
          total_boundaries += 1;
          let efb = err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty));
          let f = std::mem::replace(fut, Box::pin(std::future::pending()));
          pending.push((id, efb, f));
        }
        Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => {
          stack.extend(ch.iter_mut().rev());
        }
        Html::Island(_, _, _, ch) => stack.push(ch.as_mut()),
        Html::Suspense(..) | Html::Text(_) | Html::Raw(_) | Html::Empty => {}
      }
    }
    if pending.is_empty() {
      return Ok((root, total_boundaries));
    }
    let mut err_fbs: HashMap<u64, Html> = HashMap::new();
    let mut inf: InFlight = FuturesUnordered::new();
    for (id, efb, fut) in pending {
      if let Some(fb) = efb {
        err_fbs.insert(id, fb);
      }
      inf.push(async move { (id, await_timeout(fut, to.0, remaining(to), "blocking", id).await) }.boxed());
    }
    let mut resolved: HashMap<u64, Html> = HashMap::with_capacity(inf.len());
    while let Some((id, res)) = inf.next().await {
      let fb = err_fbs.remove(&id);
      let node = match res {
        Ok(n) => n,
        Err(e) if opts.error_mode == ErrorMode::Strict => return Err(e),
        Err(e) => fb.unwrap_or_else(|| raw(opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(&e))))),
      };
      resolved.insert(id, node);
    }
    let mut next_idx = total_boundaries - resolved.len() as u64;
    let mut stack: Vec<&mut Html> = vec![&mut root];
    while let Some(node) = stack.pop() {
      match node {
        Html::Blocking(..) => {
          if let Some(rep) = resolved.remove(&next_idx) {
            *node = rep;
          }
          next_idx += 1;
        }
        Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => {
          stack.extend(ch.iter_mut().rev());
        }
        Html::Island(_, _, _, ch) => stack.push(ch.as_mut()),
        Html::Suspense(..) | Html::Text(_) | Html::Raw(_) | Html::Empty => {}
      }
    }
  }
}

struct BufferedHandoff {
  out: String,
  st: Vec<Frame>,
  head_close_pos: Option<usize>,
  in_head_depth: usize,
  head_keys: HashSet<HeadKey>,
  em: HashSet<HeadKey>,
  late_hoisted: HeadCollector,
  emitted_links: HashSet<String>,
  has_island: bool,
}

async fn render_buffered_handoff(mut state: BufferedHandoff, opts: &RenderOptions) -> Result<String, SsrError> {
  let mut engine = StreamEngine { core: StreamCore::new(opts, 0, false), mode: EngineMode::InOrder(InOrderMode::default()) };
  engine.core.head_keys = state.head_keys;
  engine.core.em = state.em;
  engine.core.emitted_links = state.emitted_links;
  let mut initial_segs = Vec::new();
  if let Some(pos) = state.head_close_pos {
    let body_prefix = state.out.split_off(pos);
    let io = engine.io_mut();
    io.hs.pre = Some(state.out);
    io.hs.hoisted = state.late_hoisted;
    io.has_island = state.has_island;
    if !body_prefix.is_empty() {
      initial_segs.push(Seg::Html(body_prefix));
    }
  } else {
    let io = engine.io_mut();
    io.hs.hoisted = state.late_hoisted;
    io.has_island = state.has_island;
    if !state.out.is_empty() {
      initial_segs.push(Seg::Html(state.out));
    }
  }
  let base = segs_bytes(&initial_segs).saturating_add(engine.io().hs.pre_len());
  let (mut segs, mut pend, mut tail) = (Vec::new(), (Vec::new(), engine.core.nid), String::new());
  let mut budget = engine.core.budget(base);
  walk(&mut state.st, &mut tail, None, None, Mode::InOrder(&mut segs, &mut pend), &mut engine.io_mut().has_island, &mut budget);
  if let Some(e) = budget.err.take() {
    return Err(e);
  }
  if !tail.is_empty() {
    segs.push(Seg::Html(tail));
  }
  if state.in_head_depth > 0 {
    for seg in &segs {
      match seg {
        Seg::Slot(id) => {
          engine.core.head_slots.insert(*id);
        }
        Seg::HeadTag(..) => break,
        _ => {}
      }
    }
  }
  if engine.core.emit_link_headers {
    for seg in &segs {
      if let Seg::Head(v) | Seg::HeadTag(_, v) = seg {
        engine.core.synthesize_links(v);
      }
    }
  }
  engine.core.nid = pend.1;
  engine.core.spawn(pend.0, None);
  initial_segs.extend(segs);
  let bytes = segs_bytes(&initial_segs);
  let io = engine.io_mut();
  io.buffered_bytes = io.buffered_bytes.saturating_add(bytes);
  io.q = VecDeque::from(initial_segs);
  engine.render_buffered().await
}

pub async fn render_to_string(html: Html) -> String {
  render_to_string_with_options(html, &RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await.unwrap_or_default()
}

pub async fn render_to_string_with_options(html: Html, opts: &RenderOptions) -> Result<String, SsrError> {
  let mut out = String::with_capacity(initial_capacity(&html));
  let mut st = vec![Frame::Node(html)];
  let mut head_close_pos: Option<usize> = None;
  let mut in_head_depth = 0usize;
  let mut head_keys = HashSet::new();
  let mut em = HashSet::new();
  let mut head_count = 0usize;
  let mut late_hoisted = HeadCollector::default();
  let mut emitted_links = HashSet::new();
  let mut has_island = false;
  let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);

  while let Some(f) = st.pop() {
    if !budget.check_bytes(out.len()) {
      break;
    }
    match f {
      Frame::Close(t) => out.extend(["</", t, ">"]),
      Frame::EndSlot(_) => {}
      Frame::MarkHeadClose(t) => {
        in_head_depth = in_head_depth.saturating_sub(1);
        head_close_pos = Some(out.len());
        out.extend(["</", t, ">"]);
      }
      Frame::Node(mut node) => match &mut node {
        Html::Empty => {}
        Html::Text(t) => {
          if !budget.check_bytes(out.len().saturating_add(t.len())) {
            break;
          }
          write_escaped_text(t, &mut out);
        }
        Html::Raw(r) => {
          if !budget.check_bytes(out.len().saturating_add(r.len())) {
            break;
          }
          out.push_str(r);
        }
        Html::Fragment(v) => push_rev(&mut st, std::mem::take(v)),
        Html::Head(v) => {
          let v = std::mem::take(v);
          if opts.emit_link_headers {
            collect_link_headers_from_nodes(&v, &mut emitted_links, |hdr| {
              let _ = opts.response.append_header("link", hdr);
            });
          }
          late_hoisted.extend_excluding(v, &head_keys, head_count);
        }
        Html::Element(tag, _, ch) if !valid_name(tag) => push_rev(&mut st, std::mem::take(ch)),
        Html::Element(tag, attrs, ch) => {
          let tag = *tag;
          out.extend(["<", tag]);
          write_elem_attrs(attrs, &mut out);
          out.push('>');
          if !is_void_tag(tag) {
            let ch = std::mem::take(ch);
            if tag.eq_ignore_ascii_case("head") {
              if head_close_pos.is_none() && in_head_depth == 0 {
                let mut hc = std::mem::take(&mut late_hoisted);
                hc.extend(ch);
                let nodes = hc.drain_keys(&mut em, &mut head_keys);
                head_count = nodes.len();
                if opts.emit_link_headers {
                  collect_link_headers_from_nodes(&nodes, &mut emitted_links, |hdr| {
                    let _ = opts.response.append_header("link", hdr);
                  });
                }
                in_head_depth += 1;
                st.push(Frame::MarkHeadClose(tag));
                push_rev(&mut st, nodes);
              } else {
                if opts.emit_link_headers {
                  collect_link_headers_from_nodes(&ch, &mut emitted_links, |hdr| {
                    let _ = opts.response.append_header("link", hdr);
                  });
                }
                late_hoisted.extend_excluding(ch, &head_keys, head_count);
                out.extend(["</", tag, ">"]);
              }
            } else {
              st.push(Frame::Close(tag));
              push_rev(&mut st, ch);
            }
          }
        }
        Html::Island(name, props, dir, ch) => {
          has_island = true;
          write_island_open_prefix(name, dir.as_ref(), &mut out);
          out.push_str(" data-cordis-props=\"");
          STANDARD.encode_string(props, &mut out);
          out.push_str("\">");
          let child = std::mem::replace(ch.as_mut(), Html::Empty);
          st.extend([Frame::Close("cordis-island"), Frame::Node(child)]);
        }
        Html::Suspense(..) | Html::Blocking(..) => {
          st.push(Frame::Node(node));
          return render_buffered_handoff(BufferedHandoff { out, st, head_close_pos, in_head_depth, head_keys, em, late_hoisted, emitted_links, has_island }, opts).await;
        }
      },
    }
  }
  if let Some(e) = budget.err.take() {
    return Err(e);
  }
  if !late_hoisted.0.is_empty() {
    let mut late_nodes = late_hoisted.drain_keys(&mut em, &mut head_keys);
    let mut extra_head = String::new();
    let mut late_st: Vec<Frame> = late_nodes.drain(..).rev().map(Frame::Node).collect();
    budget.base_bytes = out.len();
    while let Some(f) = late_st.pop() {
      if !budget.check_bytes(extra_head.len()) {
        break;
      }
      match f {
        Frame::Close(t) => extra_head.extend(["</", t, ">"]),
        Frame::EndSlot(_) | Frame::MarkHeadClose(_) => {}
        Frame::Node(mut node) => match &mut node {
          Html::Empty => {}
          Html::Text(t) => {
            if !budget.check_bytes(extra_head.len().saturating_add(t.len())) {
              break;
            }
            write_escaped_text(t, &mut extra_head);
          }
          Html::Raw(r) => {
            if !budget.check_bytes(extra_head.len().saturating_add(r.len())) {
              break;
            }
            extra_head.push_str(r);
          }
          Html::Fragment(v) | Html::Head(v) => push_rev(&mut late_st, std::mem::take(v)),
          Html::Element(tag, _, ch) if !valid_name(tag) => push_rev(&mut late_st, std::mem::take(ch)),
          Html::Element(tag, attrs, ch) => {
            let tag = *tag;
            extra_head.extend(["<", tag]);
            write_elem_attrs(attrs, &mut extra_head);
            extra_head.push('>');
            if !is_void_tag(tag) {
              late_st.push(Frame::Close(tag));
              push_rev(&mut late_st, std::mem::take(ch));
            }
          }
          Html::Island(name, props, dir, ch) => {
            has_island = true;
            write_island_open_prefix(name, dir.as_ref(), &mut extra_head);
            extra_head.push_str(" data-cordis-props=\"");
            STANDARD.encode_string(props, &mut extra_head);
            extra_head.push_str("\">");
            let child = std::mem::replace(ch.as_mut(), Html::Empty);
            late_st.extend([Frame::Close("cordis-island"), Frame::Node(child)]);
          }
          Html::Suspense(..) | Html::Blocking(..) => {
            let mut remaining_late = vec![node];
            while let Some(rf) = late_st.pop() {
              if let Frame::Node(rn) = rf {
                remaining_late.push(rn);
              }
            }
            let mut hc = HeadCollector::default();
            if !extra_head.is_empty() {
              hc.extend([raw(extra_head)]);
            }
            hc.extend(remaining_late);
            return render_buffered_handoff(BufferedHandoff { out, st: Vec::new(), head_close_pos, in_head_depth: 0, head_keys, em, late_hoisted: hc, emitted_links, has_island }, opts).await;
          }
        },
      }
    }
    if let Some(e) = budget.err.take() {
      return Err(e);
    }
    if !extra_head.is_empty() {
      let pos = head_close_pos.unwrap_or_else(|| find_raw_tag_close(&out, "head").map_or(0, |(p, _)| p));
      out.insert_str(pos, &extra_head);
    }
  }
  maybe_append_island_runtime(&mut out, has_island, opts.nonce.as_deref(), opts.nonce_policy)?;
  check_max_bytes(out.len(), opts.max_output_bytes)?;
  Ok(out)
}

pub fn render_stream(html: Html) -> HtmlStream {
  render_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled))
}

pub fn render_stream_with_options(html: Html, opts: RenderOptions) -> HtmlStream {
  StreamEngine::new(html, &opts, opts.streaming_mode).into_stream()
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
  let mut engine = StreamEngine::new_with_start_id(resolved, &opts, opts.streaming_mode, blocking_count);
  if let Some(err) = engine.take_init_error() {
    return Err(err);
  }
  let link_headers = std::mem::take(&mut engine.core.link_headers);
  Ok(PreparedStream { options: opts, stream: engine.into_stream(), link_headers })
}

pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
