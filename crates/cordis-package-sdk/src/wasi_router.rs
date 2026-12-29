//! Compact `#![no_std]` + `alloc` segment-trie HTTP router for WASI HTTP (`wasi:http@0.2.0`).
use super::{HttpError, IntoResponse, Method, Request, Response, ResponseWriter, StreamingRequest};
use alloc::{borrow::Cow, boxed::Box, collections::BTreeSet, format, string::String, sync::Arc, vec::Vec};
use core::{fmt, str::FromStr};
const INLINE_PARAM_SLOTS: usize = 4;
const INLINE_PARAM_BYTES: usize = 48;
#[derive(Clone, Default)]
enum ParamValues {
  #[default]
  Empty,
  Inline([u8; INLINE_PARAM_BYTES], [u8; INLINE_PARAM_SLOTS], u8),
  Heap(Vec<String>),
}
impl ParamValues {
  #[inline]
  fn get(&self, idx: usize) -> Option<&str> {
    match self {
      Self::Inline(buf, ends, len) if idx < usize::from(*len) => {
        let start = if idx == 0 { 0 } else { usize::from(ends[idx - 1]) };
        core::str::from_utf8(&buf[start..usize::from(ends[idx])]).ok()
      }
      Self::Heap(v) => v.get(idx).map(String::as_str),
      _ => None,
    }
  }
}
/// Extracted path parameters from a matched route (e.g. `:id`, `{id}`, `*rest`).
#[derive(Clone, Default)]
pub struct RouteParams {
  names: Option<Arc<[Box<str>]>>,
  values: ParamValues,
}
impl PartialEq for RouteParams {
  fn eq(&self, other: &Self) -> bool {
    self.len() == other.len() && self.iter().eq(other.iter())
  }
}
impl Eq for RouteParams {}
impl fmt::Debug for RouteParams {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_map().entries(self.iter()).finish()
  }
}
impl RouteParams {
  pub fn new() -> Self {
    Self::default()
  }
  #[inline]
  pub fn get(&self, name: &str) -> Option<&str> {
    self.values.get(self.names.as_deref()?.iter().position(|k| &**k == name)?)
  }
  #[inline]
  pub fn get_index(&self, idx: usize) -> Option<&str> {
    (idx < self.len()).then(|| self.values.get(idx)).flatten()
  }
  #[inline]
  pub(super) fn get_pair(&self, idx: usize) -> Option<(&str, &str)> {
    let names = self.names.as_deref()?;
    let name = names.get(idx)?;
    let value = self.values.get(idx)?;
    Some((name, value))
  }
  pub fn len(&self) -> usize {
    let vlen = match &self.values {
      ParamValues::Empty => 0,
      ParamValues::Inline(_, _, len) => usize::from(*len),
      ParamValues::Heap(v) => v.len(),
    };
    self.names.as_deref().map_or(0, |n| n.len()).min(vlen)
  }
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
  pub fn parse<T: FromStr<Err: fmt::Display>>(&self, name: &str) -> Result<T, String> {
    let raw = self.get(name).ok_or_else(|| format!("missing route parameter `{name}`"))?;
    raw.parse::<T>().map_err(|e| format!("invalid route parameter `{name}` ({raw:?}): {e}"))
  }
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    let names = self.names.as_deref().unwrap_or(&[]);
    (0..self.len()).filter_map(move |i| Some((&*names[i], self.values.get(i)?)))
  }
}
fn strip_query(path: &str) -> &str {
  path.split_once('?').map_or(path, |(p, _)| p)
}
#[inline(always)]
fn split_seg(rem: &str) -> Option<(&str, &str)> {
  let (b, mut i) = (rem.as_bytes(), 0);
  while i < b.len() && b[i] != b'/' {
    i += 1;
  }
  (!b.is_empty()).then(|| if i < b.len() { (&rem[..i], &rem[i + 1..]) } else { (rem, "") })
}
fn normalize_wildcard(rem: &str) -> Cow<'_, str> {
  let t = rem.trim_matches('/');
  if !t.contains("//") {
    return Cow::Borrowed(t);
  }
  let mut out = String::with_capacity(t.len());
  for seg in t.split('/').filter(|s| !s.is_empty()) {
    if !out.is_empty() {
      out.push('/');
    }
    out.push_str(seg);
  }
  Cow::Owned(out)
}
#[derive(Clone, Default)]
struct MatchValues<'p> {
  inline: [&'p str; INLINE_PARAM_SLOTS],
  len: usize,
  heap: Vec<&'p str>,
}
impl<'p> MatchValues<'p> {
  #[inline(always)]
  fn len(&self) -> usize {
    if self.heap.is_empty() { self.len } else { self.heap.len() }
  }
  #[cold]
  fn spill_push(&mut self, val: &'p str) {
    if self.heap.is_empty() {
      self.heap.extend_from_slice(&self.inline[..self.len]);
      self.len = 0;
    }
    self.heap.push(val);
  }
  #[inline(always)]
  fn push(&mut self, val: &'p str) {
    if self.heap.is_empty() && self.len < INLINE_PARAM_SLOTS {
      self.inline[self.len] = val;
      self.len += 1;
    } else {
      self.spill_push(val);
    }
  }
  #[inline(always)]
  fn truncate(&mut self, mark: usize) {
    if self.heap.is_empty() { self.len = self.len.min(mark) } else { self.heap.truncate(mark) }
  }
  #[inline]
  fn into_param_values(self, count: usize) -> ParamValues {
    let vals: &[&str] = if self.heap.is_empty() { &self.inline[..self.len] } else { &self.heap };
    let n = count.min(vals.len());
    if n == 0 {
      return ParamValues::Empty;
    }
    if n <= INLINE_PARAM_SLOTS {
      let (mut buf, mut ends, mut pos, mut fits) = ([0u8; INLINE_PARAM_BYTES], [0u8; INLINE_PARAM_SLOTS], 0usize, true);
      for (i, &raw) in vals[..n].iter().enumerate() {
        let norm = normalize_wildcard(raw);
        if pos.saturating_add(norm.len()) > INLINE_PARAM_BYTES {
          fits = false;
          break;
        }
        buf[pos..pos + norm.len()].copy_from_slice(norm.as_bytes());
        pos += norm.len();
        ends[i] = pos as u8;
      }
      if fits {
        return ParamValues::Inline(buf, ends, n as u8);
      }
    }
    ParamValues::Heap(vals[..n].iter().map(|&s| normalize_wildcard(s).into_owned()).collect())
  }
}
const STANDARD_METHOD_NAMES: [&str; 9] = ["CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"];
#[derive(Default)]
struct AllowedMethods<'a> {
  mask: u16,
  custom: Vec<&'a str>,
}
impl<'a> AllowedMethods<'a> {
  #[cold]
  fn add(&mut self, method: &'a Method) {
    if let Method::Other(s) = method {
      self.custom.push(s.as_str());
    } else if let Some(i) = STANDARD_METHOD_NAMES.iter().position(|&n| n == method.as_str()) {
      self.mask |= (1 << i) | if *method == Method::Get { 1 << 3 } else { 0 };
    }
  }
}
struct RouteEntry<H> {
  handler: H,
  param_names: Option<Arc<[Box<str>]>>,
}
type FallbackMatch<'a, 'p, H> = (&'a RouteEntry<H>, MatchValues<'p>);
struct MatchCtx<'a, 'p, 'm, H> {
  method: &'m Method,
  values: MatchValues<'p>,
  allowed: AllowedMethods<'a>,
  fallback: Option<Box<FallbackMatch<'a, 'p, H>>>,
  failed_probes: Option<BTreeSet<(usize, usize)>>,
}
impl<'a, 'p, H> MatchCtx<'a, 'p, '_, H> {
  #[cold]
  fn record_fb(&mut self, fb: &'a RouteEntry<H>) {
    let mut prefix = self.values.clone();
    prefix.truncate(fb.param_names.as_deref().map_or(0, |n| n.len()));
    self.fallback = Some(Box::new((fb, prefix)));
  }
}
#[inline(always)]
fn hash_seg(bytes: &[u8]) -> u64 {
  let mut h: u64 = 0xcbf2_9ce4_8422_2325;
  for &b in bytes {
    h ^= u64::from(b);
    h = h.wrapping_mul(0x0100_0000_01b3);
  }
  h ^= h >> 33;
  h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
  h ^= h >> 33;
  h
}
struct StaticSlot<H> {
  hash: u64,
  key: Box<str>,
  node: TrieNode<H>,
}
struct StaticChildren<H> {
  slots: Vec<Option<StaticSlot<H>>>,
  len: usize,
}
impl<H> Default for StaticChildren<H> {
  fn default() -> Self {
    Self { slots: Vec::new(), len: 0 }
  }
}
impl<H> StaticChildren<H> {
  #[inline(always)]
  fn is_empty(&self) -> bool {
    self.len == 0
  }
  #[inline(always)]
  fn find(&self, seg: &str) -> Option<&TrieNode<H>> {
    let cap = self.slots.len();
    if cap == 0 {
      return None;
    }
    let hash = hash_seg(seg.as_bytes());
    let mask = cap - 1;
    let mut idx = (hash as usize) & mask;
    loop {
      match &self.slots[idx] {
        Some(slot) if slot.hash == hash && slot.key.as_bytes() == seg.as_bytes() => return Some(&slot.node),
        Some(_) => idx = (idx + 1) & mask,
        None => return None,
      }
    }
  }
  fn grow(&mut self, new_cap: usize) {
    let mut new_slots: Vec<Option<StaticSlot<H>>> = Vec::with_capacity(new_cap);
    new_slots.resize_with(new_cap, || None);
    let mask = new_cap - 1;
    for slot in self.slots.drain(..).flatten() {
      let mut idx = (slot.hash as usize) & mask;
      while new_slots[idx].is_some() {
        idx = (idx + 1) & mask;
      }
      new_slots[idx] = Some(slot);
    }
    self.slots = new_slots;
  }
  fn get_or_insert(&mut self, seg: &str) -> &mut TrieNode<H> {
    if self.slots.is_empty() {
      self.grow(4);
    }
    let hash = hash_seg(seg.as_bytes());
    let mut mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    loop {
      match &self.slots[idx] {
        Some(slot) if slot.hash == hash && slot.key.as_bytes() == seg.as_bytes() => break,
        Some(_) => idx = (idx + 1) & mask,
        None => {
          let cap = self.slots.len();
          if self.len >= cap - (cap >> 2) {
            self.grow(cap * 2);
            mask = self.slots.len() - 1;
            idx = (hash as usize) & mask;
            while self.slots[idx].is_some() {
              idx = (idx + 1) & mask;
            }
          }
          self.len += 1;
          return &mut self.slots[idx].insert(StaticSlot { hash, key: Box::from(seg), node: TrieNode::default() }).node;
        }
      }
    }
    match &mut self.slots[idx] {
      Some(slot) => &mut slot.node,
      None => unreachable!(),
    }
  }
  fn map_handlers<H2>(self, wrap: &impl Fn(H) -> H2) -> StaticChildren<H2> {
    StaticChildren { slots: self.slots.into_iter().map(|s| s.map(|slot| StaticSlot { hash: slot.hash, key: slot.key, node: slot.node.map_handlers(wrap) })).collect(), len: self.len }
  }
  fn into_iter(self) -> impl Iterator<Item = (Box<str>, TrieNode<H>)> {
    self.slots.into_iter().flatten().map(|slot| (slot.key, slot.node))
  }
}
struct TrieNode<H> {
  static_children: StaticChildren<H>,
  param_child: Option<Box<TrieNode<H>>>,
  wildcard_child: Option<Box<TrieNode<H>>>,
  exact_handlers: Vec<(Method, RouteEntry<H>)>,
  any_handler: Option<RouteEntry<H>>,
  fallback: Option<Box<RouteEntry<H>>>,
}
impl<H> Default for TrieNode<H> {
  fn default() -> Self {
    Self { static_children: StaticChildren::default(), param_child: None, wildcard_child: None, exact_handlers: Vec::new(), any_handler: None, fallback: None }
  }
}
impl<H> TrieNode<H> {
  fn upsert_exact(&mut self, method: Method, entry: RouteEntry<H>) {
    if let Some((_, e)) = self.exact_handlers.iter_mut().find(|(m, _)| *m == method) { *e = entry } else { self.exact_handlers.push((method, entry)) }
  }
  fn get_or_insert_static(&mut self, seg: &str) -> &mut Self {
    self.static_children.get_or_insert(seg)
  }
  #[inline(always)]
  fn find_static(&self, seg: &str) -> Option<&Self> {
    self.static_children.find(seg)
  }
  fn insert(&mut self, path: &str, method: Option<Method>, handler: H) {
    let mut params = Vec::new();
    let leaf = self.walk_mut(path, &mut params);
    let entry = RouteEntry { handler, param_names: (!params.is_empty()).then(|| Arc::<[Box<str>]>::from(params)) };
    if let Some(m) = method { leaf.upsert_exact(m, entry) } else { leaf.any_handler = Some(entry) }
  }
  fn walk_mut(&mut self, mut path: &str, params: &mut Vec<Box<str>>) -> &mut Self {
    let mut cur = self;
    while let Some((seg, rest)) = split_seg(path.trim_start_matches('/')) {
      let brace = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')).filter(|s| !s.is_empty());
      if let Some(r) = brace.and_then(|s| s.strip_prefix('*')).or_else(|| seg.strip_prefix('*')) {
        params.push(Box::from(if r.is_empty() { "*" } else { r }));
        cur = cur.wildcard_child.get_or_insert_with(Default::default);
      } else if let Some(name) = seg.strip_prefix(':').filter(|s| !s.is_empty()).or(brace) {
        params.push(Box::from(name));
        cur = cur.param_child.get_or_insert_with(Default::default);
      } else {
        cur = cur.get_or_insert_static(seg);
      }
      path = rest;
    }
    cur
  }
  fn map_handlers<H2>(self, wrap: &impl Fn(H) -> H2) -> TrieNode<H2> {
    let map_e = |e: RouteEntry<H>| RouteEntry { handler: wrap(e.handler), param_names: e.param_names };
    TrieNode {
      static_children: self.static_children.map_handlers(wrap),
      param_child: self.param_child.map(|c| Box::new(c.map_handlers(wrap))),
      wildcard_child: self.wildcard_child.map(|c| Box::new(c.map_handlers(wrap))),
      exact_handlers: self.exact_handlers.into_iter().map(|(m, e)| (m, map_e(e))).collect(),
      any_handler: self.any_handler.map(map_e),
      fallback: self.fallback.map(|e| Box::new(map_e(*e))),
    }
  }
  fn merge_from(&mut self, other: Self, prefix: &[Box<str>]) {
    let prepend = |mut e: RouteEntry<H>| {
      if !prefix.is_empty() {
        e.param_names = Some(Arc::from(prefix.iter().chain(e.param_names.iter().flat_map(|x| x.iter())).cloned().collect::<Vec<_>>()));
      }
      e
    };
    other.exact_handlers.into_iter().for_each(|(m, e)| self.upsert_exact(m, prepend(e)));
    self.any_handler = other.any_handler.map(prepend).or_else(|| self.any_handler.take());
    self.fallback = other.fallback.map(|e| Box::new(prepend(*e))).or_else(|| self.fallback.take());
    other.static_children.into_iter().for_each(|(seg, child)| self.get_or_insert_static(&seg).merge_from(child, prefix));
    for (dst, src) in [(&mut self.param_child, other.param_child), (&mut self.wildcard_child, other.wildcard_child)] {
      if let Some(c) = src {
        dst.get_or_insert_with(Default::default).merge_from(*c, prefix);
      }
    }
  }
  #[inline(always)]
  fn match_leaf<'a>(&'a self, ctx: &mut MatchCtx<'a, '_, '_, H>) -> Option<&'a RouteEntry<H>> {
    let exact = self.exact_handlers.iter().find(|(m, _)| m == ctx.method).map(|(_, e)| e);
    let head = || (*ctx.method == Method::Head).then(|| self.exact_handlers.iter().find(|(m, _)| *m == Method::Get).map(|(_, e)| e)).flatten();
    exact.or_else(head).or(self.any_handler.as_ref()).or_else(|| {
      self.exact_handlers.iter().for_each(|(m, _)| ctx.allowed.add(m));
      None
    })
  }
  #[inline(always)]
  fn match_wildcard_leaf<'a, 'p>(&'a self, tail: &'p str, ctx: &mut MatchCtx<'a, 'p, '_, H>) -> Option<&'a RouteEntry<H>> {
    if let Some(hit) = self.match_leaf(ctx) {
      ctx.values.push(tail);
      return Some(hit);
    }
    if let Some(fb) = ctx.fallback.is_none().then_some(self.fallback.as_ref()).flatten() {
      let mark = ctx.values.len();
      ctx.values.push(tail);
      ctx.record_fb(fb);
      ctx.values.truncate(mark);
    }
    None
  }
  #[inline(always)]
  fn probe_children<'a, 'p>(&'a self, seg: &'p str, next_tail: &'p str, full_rem: &'p str, ctx: &mut MatchCtx<'a, 'p, '_, H>) -> Option<&'a RouteEntry<H>> {
    let probe_key = (core::ptr::from_ref(self) as usize, full_rem.len() << 1);
    if ctx.failed_probes.as_ref().is_some_and(|f| f.contains(&probe_key)) {
      return None;
    }
    let mark = ctx.values.len();
    if let Some(hit) = self.find_static(seg).and_then(|c| c.resolve(next_tail, ctx)) {
      return Some(hit);
    }
    ctx.values.truncate(mark);
    if let Some(child) = &self.param_child {
      ctx.values.push(seg);
      if let Some(hit) = child.resolve(next_tail, ctx) {
        return Some(hit);
      }
      ctx.values.truncate(mark);
    }
    if let Some(child) = &self.wildcard_child {
      let has_kids = !child.static_children.is_empty() || child.param_child.is_some() || child.wildcard_child.is_some();
      let hit = if has_kids { child.resolve_wildcard_nested(full_rem, ctx) } else { child.match_wildcard_leaf(full_rem, ctx) };
      if hit.is_some() {
        return hit;
      }
    }
    if let Some(failed) = &mut ctx.failed_probes {
      failed.insert(probe_key);
    }
    None
  }
  #[cold]
  fn resolve_wildcard_nested<'a, 'p>(&'a self, rem: &'p str, ctx: &mut MatchCtx<'a, 'p, '_, H>) -> Option<&'a RouteEntry<H>> {
    let nested_key = (core::ptr::from_ref(self) as usize, (rem.len() << 1) | 1);
    if ctx.failed_probes.get_or_insert_with(BTreeSet::new).contains(&nested_key) {
      return None;
    }
    let (mark, mut scan) = (ctx.values.len(), rem);
    while let Some((seg, next_tail)) = split_seg(scan) {
      let consumed = rem.len() - scan.len();
      ctx.values.push(&rem[..consumed]);
      if let Some(hit) = self.probe_children(seg, next_tail, scan, ctx) {
        return Some(hit);
      }
      ctx.values.truncate(mark);
      scan = next_tail.trim_start_matches('/');
    }
    if let Some(hit) = self.match_wildcard_leaf(rem, ctx) {
      return Some(hit);
    }
    if let Some(failed) = &mut ctx.failed_probes {
      failed.insert(nested_key);
    }
    None
  }
  #[inline]
  fn resolve<'a, 'p>(&'a self, mut rem: &'p str, ctx: &mut MatchCtx<'a, 'p, '_, H>) -> Option<&'a RouteEntry<H>> {
    let mut node = self;
    loop {
      rem = rem.trim_start_matches('/');
      if let Some((head, tail)) = split_seg(rem) {
        if node.fallback.is_none() && node.wildcard_child.is_none() {
          if let Some(c) = node.param_child.is_none().then(|| node.find_static(head)).flatten() {
            (node, rem) = (c, tail);
            continue;
          }
          if let Some(c) = node.static_children.is_empty().then_some(node.param_child.as_deref()).flatten() {
            ctx.values.push(head);
            (node, rem) = (c, tail);
            continue;
          }
        }
        if let Some(hit) = node.probe_children(head, tail, rem, ctx) {
          return Some(hit);
        }
      } else if let Some(hit) = node.match_leaf(ctx).or_else(|| node.wildcard_child.as_ref()?.match_wildcard_leaf("", ctx)) {
        return Some(hit);
      }
      if let Some(fb) = ctx.fallback.is_none().then_some(node.fallback.as_ref()).flatten() {
        ctx.record_fb(fb);
      }
      return None;
    }
  }
}
fn build_route_params(names: &Option<Arc<[Box<str>]>>, values: MatchValues<'_>) -> RouteParams {
  names.as_ref().map_or_else(RouteParams::default, |n| RouteParams { names: Some(Arc::clone(n)), values: values.into_param_values(n.len()) })
}
#[cold]
fn method_not_allowed_response(allowed: &AllowedMethods<'_>) -> Response {
  let mut names: Vec<&str> = (0..STANDARD_METHOD_NAMES.len()).filter(|&i| (allowed.mask & (1 << i)) != 0).map(|i| STANDARD_METHOD_NAMES[i]).collect();
  if !allowed.custom.is_empty() {
    names.extend_from_slice(&allowed.custom);
    names.sort_unstable();
    names.dedup();
  }
  Response::method_not_allowed("Method Not Allowed").header("allow", names.join(", "))
}
pub type RouteHandler = Box<dyn Fn(Request, RouteParams) -> Response>;
pub type RouteNext<'a> = &'a dyn Fn(Request, RouteParams) -> Response;
pub type RouteMiddleware = Arc<dyn Fn(Request, RouteParams, RouteNext<'_>) -> Response>;
pub type StatefulRouteHandler<S> = Box<dyn Fn(Request, RouteParams, &S) -> Response>;
pub type StatefulRouteNext<'a, S> = &'a dyn Fn(Request, RouteParams, &S) -> Response;
pub type StatefulRouteMiddleware<S> = Arc<dyn Fn(Request, RouteParams, &S, StatefulRouteNext<'_, S>) -> Response>;
pub type StreamingRouteHandler = Box<dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>>;
pub type StreamingRouteNext<'a> = &'a dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>;
pub type StreamingRouteMiddleware = Arc<dyn Fn(StreamingRequest, RouteParams, ResponseWriter, StreamingRouteNext<'_>) -> Result<(), HttpError>>;
pub type StatefulStreamingRouteHandler<S> = Box<dyn Fn(StreamingRequest, RouteParams, ResponseWriter, &S) -> Result<(), HttpError>>;
pub type StatefulStreamingRouteNext<'a, S> = &'a dyn Fn(StreamingRequest, RouteParams, ResponseWriter, &S) -> Result<(), HttpError>;
pub type StatefulStreamingRouteMiddleware<S> = Arc<dyn Fn(StreamingRequest, RouteParams, ResponseWriter, &S, StatefulStreamingRouteNext<'_, S>) -> Result<(), HttpError>>;
macro_rules! define_router {
  ($name:ident, $handler_ty:ident, $mw_ty:ident, $next_ty:ident, $stateful_next:ident, ($($arg:ident : $aty:ty),+), [$($r_gen:ident : $r_bound:path),*], $ret_ty:ty, $h_ret:ty;
   box_handler($bh:ident) => $box_expr:expr;
   box_stateful($bs:ident) => $box_stateful_expr:expr;
   arc_mw($amw:ident) => $arc_expr:expr;
   arc_stateful_mw($asmw:ident) => $arc_stateful_expr:expr;
   handle($self:ident, $req:ident: $req_ty:ty $(, $w:ident: $w_ty:ty)?) {
     $(init => $init:stmt;)?
     found($e:ident, $p:ident) => $found:expr,
     fallback($fb:ident, $fb_p:ident) => $fb_expr:expr,
     err($r:ident) => $err:expr,
     finish($out:pat_param) => $finish:expr
   }) => {
    pub struct $name<S = ()> {
      root: TrieNode<$handler_ty<S>>,
      middlewares: Vec<$mw_ty<S>>,
      state: S,
    }
    impl Default for $name<()> {
      fn default() -> Self {
        Self::with_state(())
      }
    }
    impl $name<()> {
      pub fn new() -> Self {
        Self::default()
      }
    }
    impl<S: 'static> $name<S> {
      pub fn with_state(state: S) -> Self {
        Self { root: TrieNode::default(), middlewares: Vec::new(), state }
      }
      #[inline]
      pub fn state(&self) -> &S {
        &self.state
      }
      #[inline]
      pub fn state_mut(&mut self) -> &mut S {
        &mut self.state
      }
      fn dispatch_mw(mws: &[$mw_ty<S>], $($arg: $aty),+, state: &S, leaf: $stateful_next<'_, S>) -> $h_ret {
        match mws {
          [] => leaf($($arg),+, state),
          [first, rest @ ..] => first($($arg),+, state, &|$($arg),+, s| Self::dispatch_mw(rest, $($arg),+, s, leaf)),
        }
      }
      #[inline]
      fn run_mw(&self, $($arg: $aty),+, leaf: impl Fn($($aty),+, &S) -> $h_ret) -> $h_ret {
        if self.middlewares.is_empty() { leaf($($arg),+, &self.state) } else { Self::dispatch_mw(&self.middlewares, $($arg),+, &self.state, &leaf) }
      }
      fn into_wrapped_root_parts(root: TrieNode<$handler_ty<S>>, middlewares: Vec<$mw_ty<S>>) -> TrieNode<$handler_ty<S>> {
        if middlewares.is_empty() {
          root
        } else {
          let mws: Arc<[$mw_ty<S>]> = Arc::from(middlewares);
          root.map_handlers(&|h| {
            let mws = Arc::clone(&mws);
            Box::new(move |$($arg),+, state: &S| Self::dispatch_mw(&mws, $($arg),+, state, &*h)) as $handler_ty<S>
          })
        }
      }
      pub fn merge(&mut self, other: Self) -> &mut Self {
        self.nest("", other)
      }
      pub fn merge_with_state<S2: 'static>(&mut self, other: $name<S2>) -> &mut Self {
        self.nest_with_state("", other)
      }
      pub fn route<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, method: Method, path: &str, $bh: F) -> &mut Self {
        self.root.insert(strip_query(path), Some(method), $box_expr);
        self
      }
      pub fn route_with_state<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+, &S) -> $ret_ty + 'static>(&mut self, method: Method, path: &str, $bs: F) -> &mut Self {
        self.root.insert(strip_query(path), Some(method), $box_stateful_expr);
        self
      }
      pub fn any<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, path: &str, $bh: F) -> &mut Self {
        self.root.insert(strip_query(path), None, $box_expr);
        self
      }
      pub fn any_with_state<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+, &S) -> $ret_ty + 'static>(&mut self, path: &str, $bs: F) -> &mut Self {
        self.root.insert(strip_query(path), None, $box_stateful_expr);
        self
      }
      pub fn fallback<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, $bh: F) -> &mut Self {
        self.root.fallback = Some(Box::new(RouteEntry { handler: $box_expr, param_names: None }));
        self
      }
      pub fn fallback_with_state<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+, &S) -> $ret_ty + 'static>(&mut self, $bs: F) -> &mut Self {
        self.root.fallback = Some(Box::new(RouteEntry { handler: $box_stateful_expr, param_names: None }));
        self
      }
      pub fn middleware<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, $next_ty<'_>) -> $ret_ty + 'static>(&mut self, $amw: M) -> &mut Self {
        self.middlewares.push($arc_expr);
        self
      }
      pub fn middleware_with_state<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, &S, $stateful_next<'_, S>) -> $ret_ty + 'static>(&mut self, $asmw: M) -> &mut Self {
        self.middlewares.push($arc_stateful_expr);
        self
      }
      pub fn layer<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, $next_ty<'_>) -> $ret_ty + 'static>(&mut self, mw: M) -> &mut Self {
        self.middleware(mw)
      }
      pub fn layer_with_state<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, &S, $stateful_next<'_, S>) -> $ret_ty + 'static>(&mut self, mw: M) -> &mut Self {
        self.middleware_with_state(mw)
      }
      pub fn nest(&mut self, prefix: &str, sub: Self) -> &mut Self {
        let sub_root = Self::into_wrapped_root_parts(sub.root, sub.middlewares);
        let mut params = Vec::new();
        self.root.walk_mut(strip_query(prefix), &mut params).merge_from(sub_root, &params);
        self
      }
      pub fn nest_with_state<S2: 'static>(&mut self, prefix: &str, sub: $name<S2>) -> &mut Self {
        let state = Arc::new(sub.state);
        let bound_root = $name::<S2>::into_wrapped_root_parts(sub.root, sub.middlewares).map_handlers(&|h| {
          let state = Arc::clone(&state);
          Box::new(move |$($arg),+, _: &S| h($($arg),+, &state)) as $handler_ty<S>
        });
        let mut params = Vec::new();
        self.root.walk_mut(strip_query(prefix), &mut params).merge_from(bound_root, &params);
        self
      }
      pub fn into_stateless(self) -> $name<()> {
        let state = Arc::new(self.state);
        let root = self.root.map_handlers(&|h| {
          let state = Arc::clone(&state);
          Box::new(move |$($arg),+, _: &()| h($($arg),+, &state)) as $handler_ty<()>
        });
        let middlewares = self
          .middlewares
          .into_iter()
          .map(|mw| {
            let state = Arc::clone(&state);
            Arc::new(move |$($arg),+, _: &(), next: $stateful_next<'_, ()>| mw($($arg),+, &state, &|$($arg),+, _| next($($arg),+, &()))) as $mw_ty<()>
          })
          .collect();
        $name { root, middlewares, state: () }
      }
      define_router!(@verbs ($($aty),+), [$($r_gen : $r_bound),*], $ret_ty;
        get/get_with_state => Get, post/post_with_state => Post, put/put_with_state => Put,
        patch/patch_with_state => Patch, delete/delete_with_state => Delete,
        head/head_with_state => Head, options/options_with_state => Options
      );
      #[inline]
      pub fn handle(&$self, $req: $req_ty $(, $w: $w_ty)?) -> $h_ret {
        $($init)?
        let mut ctx = MatchCtx { method: &$req.method, values: MatchValues::default(), allowed: AllowedMethods::default(), fallback: None, failed_probes: None };
        let $out = if let Some($e) = $self.root.resolve($req.path(), &mut ctx) {
          let $p = build_route_params(&$e.param_names, ctx.values);
          $found
        } else if ctx.allowed.mask != 0 || !ctx.allowed.custom.is_empty() {
          let $r = method_not_allowed_response(&ctx.allowed);
          $err
        } else if let Some(fb_match) = ctx.fallback {
          let ($fb, $fb_p) = (&fb_match.0.handler, build_route_params(&fb_match.0.param_names, fb_match.1));
          $fb_expr
        } else {
          let $r = Response::not_found("Not Found");
          $err
        };
        $finish
      }
    }
  };
  (@verbs ($($aty:ty),+), [$($r_gen:ident : $r_bound:path),*], $ret_ty:ty;) => {};
  (@verbs ($($aty:ty),+), [$($r_gen:ident : $r_bound:path),*], $ret_ty:ty; $verb_fn:ident/$state_verb_fn:ident => $verb_var:ident $(, $rest_fn:ident/$rest_state_fn:ident => $rest_var:ident)*) => {
    pub fn $verb_fn<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, path: &str, handler: F) -> &mut Self {
      self.route(Method::$verb_var, path, handler)
    }
    pub fn $state_verb_fn<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+, &S) -> $ret_ty + 'static>(&mut self, path: &str, handler: F) -> &mut Self {
      self.route_with_state(Method::$verb_var, path, handler)
    }
    define_router!(@verbs ($($aty),+), [$($r_gen : $r_bound),*], $ret_ty; $($rest_fn/$rest_state_fn => $rest_var),*);
  };
}
define_router!(
  Router, StatefulRouteHandler, StatefulRouteMiddleware, RouteNext, StatefulRouteNext, (req: Request, params: RouteParams), [R: IntoResponse], R, Response;
  box_handler(handler) => Box::new(move |req, params, _: &S| handler(req, params).into_response());
  box_stateful(handler) => Box::new(move |req, params, state: &S| handler(req, params, state).into_response());
  arc_mw(mw) => Arc::new(move |req, params, state: &S, next: StatefulRouteNext<'_, S>| mw(req, params, &|r, p| next(r, p, state)).into_response());
  arc_stateful_mw(mw) => Arc::new(move |req, params, state: &S, next: StatefulRouteNext<'_, S>| mw(req, params, state, next).into_response());
  handle(self, request: Request) {
    init => let is_head = request.method == Method::Head;
    found(e, params) => self.run_mw(request, params, |req, p, s| (e.handler)(req, p, s)),
    fallback(fb, params) => self.run_mw(request, params, fb),
    err(resp) => self.run_mw(request, RouteParams::default(), |_, _, _| resp.clone()),
    finish(resp) => super::finalize_response(resp, is_head)
  }
);
macro_rules! impl_typed_verbs {
  ($($fn_name:ident => $method:ident),+ $(,)?) => {
    $(
      pub fn $fn_name<T, H: super::Handler<T, S>>(&mut self, path: &str, handler: H) -> &mut Self {
        self.route_typed(Method::$method, path, handler)
      }
    )+
  };
}
impl<S: 'static> Router<S> {
  pub fn route_typed<T, H: super::Handler<T, S>>(&mut self, method: Method, path: &str, handler: H) -> &mut Self {
    self.root.insert(strip_query(path), Some(method), Box::new(move |req, params, state: &S| handler.call(req, params, state)));
    self
  }
  pub fn any_typed<T, H: super::Handler<T, S>>(&mut self, path: &str, handler: H) -> &mut Self {
    self.root.insert(strip_query(path), None, Box::new(move |req, params, state: &S| handler.call(req, params, state)));
    self
  }
  pub fn fallback_typed<T, H: super::Handler<T, S>>(&mut self, handler: H) -> &mut Self {
    self.root.fallback = Some(Box::new(RouteEntry { handler: Box::new(move |req, params, state: &S| handler.call(req, params, state)), param_names: None }));
    self
  }
  impl_typed_verbs!(
    get_typed => Get,
    post_typed => Post,
    put_typed => Put,
    patch_typed => Patch,
    delete_typed => Delete,
    head_typed => Head,
    options_typed => Options,
  );
}
define_router!(
  StreamingRouter, StatefulStreamingRouteHandler, StatefulStreamingRouteMiddleware, StreamingRouteNext, StatefulStreamingRouteNext,
    (req: StreamingRequest, params: RouteParams, writer: ResponseWriter), [], Result<(), HttpError>, Result<(), HttpError>;
  box_handler(handler) => Box::new(move |req, params, writer, _: &S| handler(req, params, writer));
  box_stateful(handler) => Box::new(handler);
  arc_mw(mw) => Arc::new(move |req, params, writer, state: &S, next: StatefulStreamingRouteNext<'_, S>| mw(req, params, writer, &|r, p, w| next(r, p, w, state)));
  arc_stateful_mw(mw) => Arc::new(mw);
  handle(self, request: StreamingRequest, writer: ResponseWriter) {
    init => let writer = if request.method == Method::Head { writer.suppress_body() } else { writer };
    found(e, params) => self.run_mw(request, params, writer, |r, p, w, s| (e.handler)(r, p, w, s)),
    fallback(fb, params) => self.run_mw(request, params, writer, fb),
    err(resp) => self.run_mw(request, RouteParams::default(), writer, |_, _, w, _| w.send(resp.clone())),
    finish(res) => res
  }
);
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
impl<S: 'static> StreamingRouter<S> {
  pub fn handle_buffered(&self, request: Request) -> Result<Response, HttpError> {
    super::imp::run_in_memory_streaming(request, |req, writer| self.handle(req, writer))
  }
}
