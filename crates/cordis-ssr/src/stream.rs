//! Streaming `Suspense` engine (`OutOfOrder` and JS-free `InOrder`), buffered `render_to_string`, and HTML writer.

use crate::codec::write_base64;
use crate::escape::*;
use crate::{ClientDirective, FALLBACK, HeadCollector, HeadKey, Html, SsrError, raw};
use bytes::Bytes;
use cordis_core::lock::lock;
use futures_util::{
  FutureExt,
  future::BoxFuture,
  stream::{FuturesUnordered, Stream, StreamExt, TryStreamExt, unfold},
};
use std::{
  borrow::Cow,
  collections::{BTreeSet, HashMap, HashSet, VecDeque},
  fmt::{self, Write as _},
  pin::Pin,
  sync::{Arc, Mutex},
  time::Duration,
};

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderOp {
  Set(String, String),
  Append(String, String),
}
impl HeaderOp {
  fn name(&self) -> &str {
    match self {
      Self::Set(k, _) | Self::Append(k, _) => k,
    }
  }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ResponseMetaState {
  status: Option<u16>,
  headers: Vec<HeaderOp>,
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
    let b = lock(&other.0);
    a == *b
  }
}
impl Eq for ResponseMeta {}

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
  pub fn insert_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    let name = name.into();
    if name.is_empty() {
      return false;
    }
    let mut g = lock(&self.0);
    if g.sealed {
      return false;
    }
    g.headers.retain(|op| !op.name().eq_ignore_ascii_case(&name));
    g.headers.push(HeaderOp::Set(name, value.into()));
    true
  }
  pub fn append_header(&self, name: impl Into<String>, value: impl Into<String>) -> bool {
    let name = name.into();
    if name.is_empty() {
      return false;
    }
    let mut g = lock(&self.0);
    if g.sealed {
      return false;
    }
    g.headers.push(HeaderOp::Append(name, value.into()));
    true
  }
  pub fn redirect(&self, status: u16, location: impl Into<String>) -> bool {
    if !(300..=399).contains(&status) {
      return false;
    }
    let mut g = lock(&self.0);
    if g.sealed {
      return false;
    }
    g.status = Some(status);
    g.headers.retain(|op| !op.name().eq_ignore_ascii_case("location"));
    g.headers.push(HeaderOp::Set("location".into(), location.into()));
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
    lock(&self.0)
      .headers
      .iter()
      .map(|op| match op {
        HeaderOp::Set(k, v) | HeaderOp::Append(k, v) => (k.clone(), v.clone()),
      })
      .collect()
  }
  pub fn apply_headers(&self, mut set: impl FnMut(&str, &str), mut append: impl FnMut(&str, &str)) {
    let ops = lock(&self.0).headers.clone();
    for op in &ops {
      match op {
        HeaderOp::Set(k, v) => set(k, v),
        HeaderOp::Append(k, v) => append(k, v),
      }
    }
  }
}

#[derive(Clone)]
pub struct RenderOptions {
  pub nonce: Option<String>,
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
    Self {
      nonce: self.nonce.clone(),
      error_mode: self.error_mode,
      streaming_mode: self.streaming_mode,
      boundary_timeout: self.boundary_timeout,
      render_timeout: self.render_timeout,
      error_fallback: self.error_fallback.clone(),
      response: ResponseMeta::new(),
    }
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
type HeadState = (HeadCollector, Option<usize>);

pub(crate) async fn await_head_hook<F: std::future::Future<Output = Vec<Html>>>(fut: F, opts: &RenderOptions, idx: usize) -> Result<Vec<Html>, SsrError> {
  #[cfg(not(target_arch = "wasm32"))]
  if tokio::runtime::Handle::try_current().is_ok()
    && let Some(dur) = opts.boundary_timeout.into_iter().chain(opts.render_timeout).min()
  {
    let err = || SsrError::Timeout(format!("head hook {idx} timeout ({}ms)", dur.as_millis()));
    if dur.is_zero() && opts.render_timeout == Some(Duration::ZERO) {
      return Err(err());
    }
    return tokio::time::timeout(dur, fut).await.map_err(|_| err());
  }
  #[cfg(target_arch = "wasm32")]
  let _ = (opts, idx);
  Ok(fut.await)
}

async fn await_to(fut: SuspFut, to: To, id: u64) -> Result<Html, SsrError> {
  #[cfg(not(target_arch = "wasm32"))]
  if tokio::runtime::Handle::try_current().is_ok() {
    let o = to.1.map(|t| t.saturating_duration_since(tokio::time::Instant::now()));
    if let Some(dur) = to.0.into_iter().chain(o).min() {
      let err = || SsrError::Timeout(format!("boundary {id} timeout ({}ms)", dur.as_millis()));
      if dur.is_zero() && o == Some(Duration::ZERO) {
        return Err(err());
      }
      return tokio::time::timeout(dur, fut).await.unwrap_or_else(|_| Err(err()));
    }
  }
  #[cfg(target_arch = "wasm32")]
  let _ = (to, id);
  fut.await
}
pub fn write_island_open_with_encoded_props(n: &str, p: &str, d: Option<&ClientDirective>, o: &mut String) {
  o.push_str("<cordis-island data-cordis-island=\"");
  write_escaped_attr(n, o);
  o.push('"');
  if let Some(d) = d {
    o.push_str(" data-cordis-client=\"");
    o.push_str(d.as_str());
    o.push('"');
    if let ClientDirective::Media(q) = d {
      o.push_str(" data-cordis-media=\"");
      write_escaped_attr(q, o);
      o.push('"');
    } else if let ClientDirective::Only(Some(h)) = d {
      o.push_str(" data-cordis-only=\"");
      write_escaped_attr(h, o);
      o.push('"');
    }
  }
  o.push_str(" data-cordis-props=\"");
  write_escaped_attr(p, o);
  o.push_str("\">");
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
fn walk_v(v: Vec<Html>, o: &mut String, h: Option<&mut HeadState>, t: Option<&mut usize>, p: Option<&mut Pend>) {
  let mut st = Vec::with_capacity(v.len());
  push_rev(&mut st, v);
  walk(&mut st, o, h, t, Mode::Ooo(p));
}
fn walk(st: &mut Vec<Frame>, out: &mut String, mut head: Option<&mut HeadState>, mut tmpl: Option<&mut usize>, mut mode: Mode<'_>) {
  while let Some(f) = st.pop() {
    match f {
      Frame::Close(t) => {
        if let Some(d) = tmpl.as_deref_mut()
          && t.eq_ignore_ascii_case("template")
        {
          if *d == 0 {
            out.extend(["&lt;/", t, ">"]);
            continue;
          }
          *d -= 1;
        }
        out.extend(["</", t, ">"]);
      }
      Frame::EndSlot(id) => {
        let _ = write!(out, "<!--/cordis-s-{id}-->");
      }
      Frame::Node(Html::Empty) => {}
      Frame::Node(Html::Text(t)) => write_escaped_text(&t, out),
      Frame::Node(Html::Raw(r)) => {
        if let Some(d) = tmpl.as_deref_mut() {
          write_escaped_template_with_depth(&r, out, d);
        } else {
          out.push_str(&r);
        }
      }
      Frame::Node(Html::Fragment(v)) => push_rev(st, v),
      Frame::Node(Html::Head(v)) => match &mut mode {
        Mode::InOrder(segs, _) => push_seg(segs, out, Seg::Head(v)),
        Mode::Ooo(_) => {
          if let Some((h, _)) = head.as_deref_mut() {
            h.extend(v);
          } else {
            push_rev(st, v);
          }
        }
      },
      Frame::Node(Html::Element(tag, _, ch)) if !valid_name(tag) => push_rev(st, ch),
      Frame::Node(Html::Element(tag, attrs, ch)) => {
        out.push('<');
        out.push_str(tag);
        for (n, v) in &attrs {
          if valid_name(n) && !is_event_handler_attr(n) && !is_srcdoc_attr(n) {
            let cleaned = clean_attr(n, v);
            out.push(' ');
            out.push_str(n);
            out.push_str("=\"");
            write_escaped_attr(&cleaned, out);
            out.push('"');
          }
        }
        out.push('>');
        if !is_void_tag(tag) {
          if tag.eq_ignore_ascii_case("head") && tmpl.is_none() {
            if let Mode::InOrder(segs, _) = &mut mode {
              push_seg(segs, out, Seg::HeadTag(tag, ch));
            } else if let Some((h, off)) = head.as_deref_mut() {
              h.extend(ch);
              off.get_or_insert(out.len());
              out.extend(["</", tag, ">"]);
            } else {
              st.push(Frame::Close(tag));
              push_rev(st, ch);
            }
          } else {
            if let Some(d) = tmpl.as_deref_mut()
              && tag.eq_ignore_ascii_case("template")
            {
              *d += 1;
            }
            st.push(Frame::Close(tag));
            push_rev(st, ch);
          }
        }
      }
      Frame::Node(Html::Island(name, props, dir, ch)) => {
        let mut b64 = String::new();
        write_base64(&props, &mut b64);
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
fn splice_head(mut html: String, head: &str, off: Option<usize>) -> String {
  if head.is_empty() {
    return html;
  }
  let pos = off.filter(|&p| p <= html.len() && html.is_char_boundary(p)).or_else(|| html.find("</head>")).unwrap_or(0);
  html.insert_str(pos, head);
  html
}
fn write_slot(id: u64, body: Html, open: &str, em: &mut HashSet<HeadKey>, out: &mut String, mut p: Option<&mut Pend>) {
  let _ = write!(out, "<template id=\"cordis-c-{id}\" data-cordis-c=\"{id}\">");
  let mut hs = HeadState::default();
  let mut depth = 0usize;
  walk_v(vec![body], out, Some(&mut hs), Some(&mut depth), p.as_deref_mut());
  for _ in 0..depth {
    out.push_str("</template>");
  }
  out.push_str("</template>");
  let nodes = hs.0.filter_emit_once(em);
  if !nodes.is_empty() {
    let _ = write!(out, "<template id=\"cordis-head-{id}\">");
    let mut head_depth = 0usize;
    walk_v(nodes, out, None, Some(&mut head_depth), p);
    for _ in 0..head_depth {
      out.push_str("</template>");
    }
    out.push_str("</template>");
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
    inf.push(async move { (id, await_to(content, to, id).await) }.boxed());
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
  let (mut shell, mut hs, mut pend) = (String::new(), HeadState::default(), (Vec::new(), 0u64));
  walk_v(vec![html], &mut shell, Some(&mut hs), None, Some(&mut pend));
  let em: HashSet<HeadKey> = hs.0.1.keys().filter(|k| k.0).cloned().collect();
  let mut hbuf = String::new();
  walk_v(hs.0.0, &mut hbuf, None, None, Some(&mut pend));
  let (pending, nid) = pend;
  let open = opts.nonce.as_deref().map_or_else(|| "<script>".into(), |n| format!("<script nonce=\"{}\">", escape_attr(n)));
  let tail = (!pending.is_empty() && shell.ends_with(CLOSING_TAIL)).then(|| shell.split_off(shell.len() - CLOSING_TAIL.len()));
  let mut init = splice_head(shell, &hbuf, hs.1);
  if !pending.is_empty() {
    let _ = write!(init, "{open}{SWAP_RUNTIME_BODY}</script>");
  }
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
fn walk_in_order(html: Html, nid: &mut u64, err_fbs: &mut HashMap<u64, Html>, inf: &mut InFlight, to: To) -> Vec<Seg> {
  let (mut st, mut out, mut segs, mut pend) = (vec![Frame::Node(html)], String::new(), Vec::new(), (Vec::new(), *nid));
  walk(&mut st, &mut out, None, None, Mode::InOrder(&mut segs, &mut pend));
  if !out.is_empty() {
    segs.push(Seg::Html(out));
  }
  *nid = pend.1;
  spawn_all(pend.0, None, err_fbs, inf, to);
  segs
}
async fn flush_head_async(s: &mut InOrderState, to: To, mode: ErrorMode, fb: Option<&ErrorFallback>) -> Result<Option<String>, SsrError> {
  let nodes = std::mem::take(&mut s.hs.0).0;
  let off = s.hs.1.take();
  let mut head = String::new();
  if !nodes.is_empty() {
    let mut hq = VecDeque::from(walk_in_order(Html::Fragment(nodes), &mut s.nid, &mut s.err_fbs, &mut s.inf, to));
    loop {
      while let Some(seg) = hq.pop_front() {
        match seg {
          Seg::Html(h) => head.push_str(&h),
          Seg::Head(v) => {
            let mut hc = HeadCollector::default();
            hc.extend(v);
            prepend(&mut hq, walk_in_order(Html::Fragment(hc.0), &mut s.nid, &mut s.err_fbs, &mut s.inf, to));
          }
          Seg::HeadTag(tag, ch) => {
            let mut segs = walk_in_order(Html::Fragment(ch), &mut s.nid, &mut s.err_fbs, &mut s.inf, to);
            segs.push(Seg::Html(format!("</{tag}>")));
            prepend(&mut hq, segs);
          }
          Seg::Slot(id) => match s.ready.remove(&id) {
            Some(Err(e)) if mode == ErrorMode::Strict => return Err(e),
            Some(Err(e)) => {
              if let Some(node) = s.err_fbs.remove(&id) {
                walk_v(vec![node], &mut head, None, None, None);
              } else {
                head.push_str(&fallback_html(fb, &e));
              }
            }
            Some(Ok(segs)) => {
              s.err_fbs.remove(&id);
              prepend(&mut hq, segs);
            }
            None => {
              hq.push_front(Seg::Slot(id));
              break;
            }
          },
        }
      }
      if hq.is_empty() {
        break;
      }
      let Some((id, res)) = s.inf.next().await else {
        break;
      };
      let entry = res.map(|node| walk_in_order(node, &mut s.nid, &mut s.err_fbs, &mut s.inf, to));
      s.ready.insert(id, entry);
    }
  }
  Ok((!s.out.is_empty() || !head.is_empty()).then(|| splice_head(std::mem::take(&mut s.out), &head, off)))
}
fn in_order_stream(html: Html, opts: RenderOptions, buf_all: bool) -> HtmlStream {
  let (to, mode, fb) = (make_to(&opts), opts.error_mode, opts.error_fallback);
  let mut st = InOrderState::default();
  st.q = VecDeque::from(walk_in_order(html, &mut st.nid, &mut st.err_fbs, &mut st.inf, to));
  Box::pin(unfold(st, move |mut s| {
    let fb = fb.clone();
    async move {
      loop {
        while let Some(seg) = s.q.pop_front() {
          match seg {
            Seg::Html(h) => s.out.push_str(&h),
            Seg::Head(v) if !s.flushed => s.hs.0.extend(v),
            Seg::Head(_) => {}
            Seg::HeadTag(tag, ch) if !s.flushed => {
              s.hs.0.extend(ch);
              s.hs.1.get_or_insert(s.out.len());
              s.out.extend(["</", tag, ">"]);
            }
            Seg::HeadTag(tag, ch) => {
              let mut segs = walk_in_order(Html::Fragment(ch), &mut s.nid, &mut s.err_fbs, &mut s.inf, to);
              segs.push(Seg::Html(format!("</{tag}>")));
              prepend(&mut s.q, segs);
            }
            Seg::Slot(id) => match s.ready.remove(&id) {
              Some(Err(e)) if mode == ErrorMode::Strict => {
                if !buf_all {
                  match flush_head_async(&mut s, to, mode, fb.as_ref()).await {
                    Ok(Some(b)) => {
                      s.flushed = true;
                      s.ready.insert(id, Err(e));
                      s.q.push_front(Seg::Slot(id));
                      return Some((Ok(b), s));
                    }
                    Ok(None) => {}
                    Err(he) => return Some((Err(he), InOrderState::default())),
                  }
                }
                return Some((Err(e), InOrderState::default()));
              }
              Some(Err(e)) => {
                if let Some(node) = s.err_fbs.remove(&id) {
                  walk_v(vec![node], &mut s.out, None, None, None);
                } else {
                  s.out.push_str(&fallback_html(fb.as_ref(), &e));
                }
              }
              Some(Ok(segs)) => {
                s.err_fbs.remove(&id);
                prepend(&mut s.q, segs);
              }
              None => {
                s.q.push_front(Seg::Slot(id));
                if !buf_all {
                  match flush_head_async(&mut s, to, mode, fb.as_ref()).await {
                    Ok(Some(b)) => {
                      s.flushed = true;
                      return Some((Ok(b), s));
                    }
                    Ok(None) => {}
                    Err(e) => return Some((Err(e), InOrderState::default())),
                  }
                }
                break;
              }
            },
          }
        }
        if s.q.is_empty() {
          return match flush_head_async(&mut s, to, mode, fb.as_ref()).await {
            Ok(Some(b)) => Some((Ok(b), s)),
            Ok(None) => None,
            Err(e) => Some((Err(e), InOrderState::default())),
          };
        }
        let Some((id, res)) = s.inf.next().await else {
          return match flush_head_async(&mut s, to, mode, fb.as_ref()).await {
            Ok(Some(b)) => Some((Ok(b), s)),
            Ok(None) => None,
            Err(e) => Some((Err(e), InOrderState::default())),
          };
        };
        let entry = res.map(|node| walk_in_order(node, &mut s.nid, &mut s.err_fbs, &mut s.inf, to));
        s.ready.insert(id, entry);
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
  in_order_stream(html, opts.clone(), true).try_collect().await
}
pub fn render_stream(html: Html) -> HtmlStream {
  render_stream_with_options(html, RenderOptions::default())
}
pub fn render_stream_with_options(html: Html, opts: RenderOptions) -> HtmlStream {
  match opts.streaming_mode {
    StreamingMode::OutOfOrder => out_of_order_stream(html, opts),
    StreamingMode::InOrder => in_order_stream(html, opts, false),
  }
}
pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  let s = render_stream_with_options(html, options);
  Box::pin(s.map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
