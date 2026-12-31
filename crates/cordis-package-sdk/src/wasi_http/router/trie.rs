use super::super::{Method, Response};
use alloc::{borrow::Cow, boxed::Box, collections::BTreeSet, format, string::String, sync::Arc, vec::Vec};
use cordis_integrity::HeapTable;
use core::{fmt, str::FromStr};

const INLINE_PARAM_SLOTS: usize = 4;
const INLINE_PARAM_BYTES: usize = 48;
const SMALL_STATIC_CHILDREN_CAP: usize = 8;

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
  matched_path: Option<Arc<str>>,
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
  pub(in crate::wasi_http) fn get_pair(&self, idx: usize) -> Option<(&str, &str)> {
    let names = self.names.as_deref()?;
    Some((names.get(idx)?, self.values.get(idx)?))
  }
  pub fn len(&self) -> usize {
    let vlen = match &self.values {
      ParamValues::Empty => 0,
      ParamValues::Inline(_, _, len) => usize::from(*len),
      ParamValues::Heap(v) => v.len(),
    };
    self.names.as_deref().map_or(0, <[Box<str>]>::len).min(vlen)
  }
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
  pub fn parse<T: FromStr<Err: fmt::Display>>(&self, name: &str) -> Result<T, String> {
    let raw = self.get(name).ok_or_else(|| format!("missing route parameter `{name}`"))?;
    raw.parse::<T>().map_err(|e| format!("invalid route parameter `{name}` ({raw:?}): {e}"))
  }
  #[inline]
  pub fn matched_path(&self) -> Option<&str> {
    self.matched_path.as_deref()
  }
  #[inline]
  pub(in crate::wasi_http) fn matched_path_arc(&self) -> Option<Arc<str>> {
    self.matched_path.clone()
  }
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    let names = self.names.as_deref().unwrap_or(&[]);
    (0..self.len()).filter_map(move |i| Some((&*names[i], self.values.get(i)?)))
  }
}

#[inline]
pub(super) fn strip_query(path: &str) -> &str {
  path.split_once('?').map_or(path, |(p, _)| p)
}

pub(super) fn normalize_route_path(path: &str) -> String {
  let mut out = String::new();
  for seg in strip_query(path).split('/').filter(|s| !s.is_empty()) {
    out.push('/');
    out.push_str(seg);
  }
  if out.is_empty() {
    out.push('/');
  }
  out
}

#[inline(always)]
fn split_seg(rem: &str) -> Option<(&str, &str)> {
  let (b, mut i) = (rem.as_bytes(), 0);
  while i < b.len() && b[i] != b'/' {
    i += 1;
  }
  (!b.is_empty()).then(|| if i < b.len() { (&rem[..i], &rem[i + 1..]) } else { (rem, "") })
}

#[inline]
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
pub(super) struct MatchValues<'p> {
  inline: [&'p str; INLINE_PARAM_SLOTS],
  len: usize,
  wildcard_mask: u8,
  heap: Vec<(&'p str, bool)>,
}

impl<'p> MatchValues<'p> {
  #[inline(always)]
  fn len(&self) -> usize {
    if self.heap.is_empty() { self.len } else { self.heap.len() }
  }
  #[cold]
  fn spill_push(&mut self, val: &'p str, is_wildcard: bool) {
    if self.heap.is_empty() {
      self.heap.reserve(self.len + 1);
      for i in 0..self.len {
        self.heap.push((self.inline[i], (self.wildcard_mask & (1u8 << i)) != 0));
      }
      self.len = 0;
    }
    self.heap.push((val, is_wildcard));
  }
  #[inline(always)]
  fn push(&mut self, val: &'p str, is_wildcard: bool) {
    if self.heap.is_empty() && self.len < INLINE_PARAM_SLOTS {
      self.inline[self.len] = val;
      if is_wildcard {
        self.wildcard_mask |= 1u8 << self.len;
      } else {
        self.wildcard_mask &= !(1u8 << self.len);
      }
      self.len += 1;
    } else {
      self.spill_push(val, is_wildcard);
    }
  }
  #[inline(always)]
  fn truncate(&mut self, mark: usize) {
    if self.heap.is_empty() {
      self.len = self.len.min(mark);
    } else {
      self.heap.truncate(mark);
    }
  }
  #[inline]
  fn into_param_values(self, count: usize) -> Result<ParamValues, &'static str> {
    let n = count.min(self.len());
    if n == 0 {
      return Ok(ParamValues::Empty);
    }
    if self.heap.is_empty() {
      let (mut buf, mut ends, mut pos, mut fits) = ([0u8; INLINE_PARAM_BYTES], [0u8; INLINE_PARAM_SLOTS], 0usize, true);
      for i in 0..n {
        let raw = self.inline[i];
        let is_wild = (self.wildcard_mask & (1u8 << i)) != 0;
        let norm = if is_wild { normalize_wildcard(raw) } else { Cow::Borrowed(raw) };
        let nb = norm.as_bytes();
        if !nb.contains(&b'%') {
          if pos + nb.len() <= INLINE_PARAM_BYTES {
            buf[pos..pos + nb.len()].copy_from_slice(nb);
            pos += nb.len();
            ends[i] = pos as u8;
            continue;
          }
          fits = false;
          break;
        }
        match cordis_integrity::http::decode_percent_strict_into(&norm, &mut buf[pos..]) {
          Ok(written) => {
            pos += written;
            ends[i] = pos as u8;
          }
          Err("destination buffer too small") => {
            fits = false;
            break;
          }
          Err(err) => return Err(err),
        }
      }
      if fits {
        return Ok(ParamValues::Inline(buf, ends, n as u8));
      }
      let mut out = Vec::with_capacity(n);
      for i in 0..n {
        let raw = self.inline[i];
        let norm = if (self.wildcard_mask & (1u8 << i)) != 0 { normalize_wildcard(raw) } else { Cow::Borrowed(raw) };
        out.push(cordis_integrity::http::decode_percent_strict_cow(&norm)?.into_owned());
      }
      return Ok(ParamValues::Heap(out));
    }
    let mut out = Vec::with_capacity(n);
    for &(s, is_wild) in &self.heap[..n] {
      let norm = if is_wild { normalize_wildcard(s) } else { Cow::Borrowed(s) };
      out.push(cordis_integrity::http::decode_percent_strict_cow(&norm)?.into_owned());
    }
    Ok(ParamValues::Heap(out))
  }
}

const STANDARD_METHOD_NAMES: [&str; 9] = ["CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"];

#[derive(Default)]
pub(super) struct AllowedMethods<'a> {
  pub(super) mask: u16,
  pub(super) custom: Vec<&'a str>,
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

pub(super) struct RouteEntry<H> {
  pub(super) handler: H,
  pub(super) param_names: Option<Arc<[Box<str>]>>,
  pub(super) matched_path: Option<Arc<str>>,
}

pub(super) type FallbackMatch<'a, 'p, H> = (&'a RouteEntry<H>, MatchValues<'p>);

pub(super) struct MatchCtx<'a, 'p, 'm, H> {
  pub(super) method: &'m Method,
  pub(super) values: MatchValues<'p>,
  pub(super) allowed: AllowedMethods<'a>,
  pub(super) fallback: Option<Box<FallbackMatch<'a, 'p, H>>>,
  pub(super) failed_probes: Option<BTreeSet<(usize, usize)>>,
}

impl<'a, 'p, H> MatchCtx<'a, 'p, '_, H> {
  #[cold]
  fn record_fb(&mut self, fb: &'a RouteEntry<H>) {
    let mut prefix = self.values.clone();
    prefix.truncate(fb.param_names.as_deref().map_or(0, <[Box<str>]>::len));
    self.fallback = Some(Box::new((fb, prefix)));
  }
}

/// Cache-friendly hybrid static child table: zero heap overhead for 0 children,
/// single-branch direct compare for 1 child, flat linear scan for <= 8 children,
/// and `HeapTable` (O(1) FxHash with `fx_process_seed()`) for large fan-out nodes.
#[derive(Default)]
enum StaticChildren<H> {
  #[default]
  Empty,
  One(Box<str>, Box<TrieNode<H>>),
  Small(Vec<(Box<str>, TrieNode<H>)>),
  Map(HeapTable<Box<str>, TrieNode<H>>),
}

impl<H> StaticChildren<H> {
  #[inline(always)]
  fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  #[inline(always)]
  fn get(&self, seg: &str) -> Option<&TrieNode<H>> {
    match self {
      Self::Empty => None,
      Self::One(k, v) => (&**k == seg).then_some(v),
      Self::Small(xs) => xs.iter().find_map(|(k, v)| (&**k == seg).then_some(v)),
      Self::Map(m) => m.get(seg),
    }
  }
  fn get_or_insert(&mut self, seg: &str) -> &mut TrieNode<H> {
    if let Self::Small(xs) = self
      && xs.len() >= SMALL_STATIC_CHILDREN_CAP
      && !xs.iter().any(|(k, _)| &**k == seg)
    {
      let Self::Small(prev) = core::mem::take(self) else { unreachable!() };
      let map: HeapTable<Box<str>, TrieNode<H>> = prev.into_iter().collect();
      *self = Self::Map(map);
      let Self::Map(m) = self else { unreachable!() };
      return m.get_or_insert_with_key(seg, || Box::from(seg), TrieNode::default);
    }
    match self {
      Self::Empty => {
        *self = Self::One(Box::from(seg), Box::default());
        let Self::One(_, v) = self else { unreachable!() };
        v
      }
      Self::One(k, _) => {
        if &**k == seg {
          let Self::One(_, v) = self else { unreachable!() };
          return v;
        }
        let Self::One(k0, v0) = core::mem::take(self) else { unreachable!() };
        let mut xs = Vec::with_capacity(4);
        xs.push((k0, *v0));
        xs.push((Box::from(seg), TrieNode::default()));
        *self = Self::Small(xs);
        let Self::Small(xs) = self else { unreachable!() };
        &mut xs[1].1
      }
      Self::Small(xs) => {
        if let Some(pos) = xs.iter().position(|(k, _)| &**k == seg) {
          return &mut xs[pos].1;
        }
        xs.push((Box::from(seg), TrieNode::default()));
        &mut xs.last_mut().expect("pushed").1
      }
      Self::Map(m) => m.get_or_insert_with_key(seg, || Box::from(seg), TrieNode::default),
    }
  }
  fn map_handlers_with<H2>(self, wrap: &impl Fn(H) -> H2, wrap_fb: &impl Fn(H) -> H2) -> StaticChildren<H2> {
    match self {
      Self::Empty => StaticChildren::Empty,
      Self::One(k, v) => StaticChildren::One(k, Box::new(v.map_handlers_with(wrap, wrap_fb))),
      Self::Small(xs) => StaticChildren::Small(xs.into_iter().map(|(k, v)| (k, v.map_handlers_with(wrap, wrap_fb))).collect()),
      Self::Map(m) => StaticChildren::Map(m.map_values(|v| v.map_handlers_with(wrap, wrap_fb))),
    }
  }
  fn drain_into(self, mut f: impl FnMut(Box<str>, TrieNode<H>)) {
    match self {
      Self::Empty => {}
      Self::One(k, v) => f(k, *v),
      Self::Small(xs) => xs.into_iter().for_each(|(k, v)| f(k, v)),
      Self::Map(m) => m.into_iter().for_each(|(k, v)| f(k, v)),
    }
  }
}

pub(super) struct TrieNode<H> {
  static_children: StaticChildren<H>,
  param_child: Option<Box<TrieNode<H>>>,
  wildcard_child: Option<Box<TrieNode<H>>>,
  exact_handlers: Vec<(Method, RouteEntry<H>)>,
  any_handler: Option<RouteEntry<H>>,
  pub(super) fallback: Option<Box<RouteEntry<H>>>,
}

impl<H> Default for TrieNode<H> {
  fn default() -> Self {
    Self { static_children: StaticChildren::Empty, param_child: None, wildcard_child: None, exact_handlers: Vec::new(), any_handler: None, fallback: None }
  }
}

impl<H> TrieNode<H> {
  fn upsert_exact(&mut self, method: Method, entry: RouteEntry<H>) {
    if let Some((_, e)) = self.exact_handlers.iter_mut().find(|(m, _)| *m == method) { *e = entry } else { self.exact_handlers.push((method, entry)) }
  }
  #[inline(always)]
  fn find_static(&self, seg: &str) -> Option<&Self> {
    self.static_children.get(seg)
  }
  pub(super) fn insert(&mut self, path: &str, method: Option<Method>, handler: H) {
    let mut params = Vec::new();
    let leaf = self.walk_mut(path, &mut params);
    let matched_path = Some(Arc::from(normalize_route_path(path)));
    let entry = RouteEntry { handler, param_names: (!params.is_empty()).then(|| Arc::<[Box<str>]>::from(params)), matched_path };
    if let Some(m) = method { leaf.upsert_exact(m, entry) } else { leaf.any_handler = Some(entry) }
  }
  pub(super) fn walk_mut(&mut self, mut path: &str, params: &mut Vec<Box<str>>) -> &mut Self {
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
        cur = cur.static_children.get_or_insert(seg);
      }
      path = rest;
    }
    cur
  }
  fn map_handlers_with<H2>(self, wrap: &impl Fn(H) -> H2, wrap_fb: &impl Fn(H) -> H2) -> TrieNode<H2> {
    let map_e = |e: RouteEntry<H>| RouteEntry { handler: wrap(e.handler), param_names: e.param_names, matched_path: e.matched_path };
    TrieNode {
      static_children: self.static_children.map_handlers_with(wrap, wrap_fb),
      param_child: self.param_child.map(|c| Box::new(c.map_handlers_with(wrap, wrap_fb))),
      wildcard_child: self.wildcard_child.map(|c| Box::new(c.map_handlers_with(wrap, wrap_fb))),
      exact_handlers: self.exact_handlers.into_iter().map(|(m, e)| (m, map_e(e))).collect(),
      any_handler: self.any_handler.map(map_e),
      fallback: self.fallback.map(|e| Box::new(RouteEntry { handler: wrap_fb(e.handler), param_names: e.param_names, matched_path: e.matched_path })),
    }
  }
  pub(super) fn map_handlers<H2>(self, wrap: &impl Fn(H) -> H2) -> TrieNode<H2> {
    self.map_handlers_with(wrap, wrap)
  }
  pub(super) fn map_route_handlers(self, wrap: &impl Fn(H) -> H) -> Self {
    self.map_handlers_with(wrap, &|h| h)
  }
  pub(super) fn merge_from(&mut self, other: Self, prefix: &[Box<str>], path_prefix: &str) {
    let prepend = |mut e: RouteEntry<H>| {
      if !prefix.is_empty() {
        e.param_names = Some(Arc::from(prefix.iter().chain(e.param_names.iter().flat_map(|x| x.iter())).cloned().collect::<Vec<_>>()));
      }
      if path_prefix != "/" {
        e.matched_path = e.matched_path.map(|child| {
          if &*child == "/" {
            Arc::from(path_prefix)
          } else {
            let mut joined = String::with_capacity(path_prefix.len() + child.len());
            joined.push_str(path_prefix);
            joined.push_str(&child);
            Arc::from(joined)
          }
        });
      }
      e
    };
    other.exact_handlers.into_iter().for_each(|(m, e)| self.upsert_exact(m, prepend(e)));
    self.any_handler = other.any_handler.map(prepend).or_else(|| self.any_handler.take());
    self.fallback = other.fallback.map(|e| Box::new(prepend(*e))).or_else(|| self.fallback.take());
    other.static_children.drain_into(|seg, child| self.static_children.get_or_insert(&seg).merge_from(child, prefix, path_prefix));
    for (dst, src) in [(&mut self.param_child, other.param_child), (&mut self.wildcard_child, other.wildcard_child)] {
      if let Some(c) = src {
        dst.get_or_insert_with(Default::default).merge_from(*c, prefix, path_prefix);
      }
    }
  }
  #[inline(always)]
  fn match_leaf<'a>(&'a self, ctx: &mut MatchCtx<'a, '_, '_, H>) -> Option<&'a RouteEntry<H>> {
    if let [(m, e)] = self.exact_handlers.as_slice() {
      if m == ctx.method || (*ctx.method == Method::Head && *m == Method::Get) {
        return Some(e);
      }
    } else if let Some((_, e)) = self.exact_handlers.iter().find(|(m, _)| m == ctx.method) {
      return Some(e);
    } else if *ctx.method == Method::Head
      && let Some((_, e)) = self.exact_handlers.iter().find(|(m, _)| *m == Method::Get)
    {
      return Some(e);
    }
    self.any_handler.as_ref().or_else(|| {
      self.exact_handlers.iter().for_each(|(m, _)| ctx.allowed.add(m));
      None
    })
  }
  #[inline(always)]
  fn match_wildcard_leaf<'a, 'p>(&'a self, tail: &'p str, ctx: &mut MatchCtx<'a, 'p, '_, H>) -> Option<&'a RouteEntry<H>> {
    if let Some(hit) = self.match_leaf(ctx) {
      ctx.values.push(tail, true);
      return Some(hit);
    }
    if let Some(fb) = ctx.fallback.is_none().then_some(self.fallback.as_ref()).flatten() {
      let mark = ctx.values.len();
      ctx.values.push(tail, true);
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
      ctx.values.push(seg, false);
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
      ctx.values.push(&rem[..consumed], true);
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
  pub(super) fn resolve<'a, 'p>(&'a self, mut rem: &'p str, ctx: &mut MatchCtx<'a, 'p, '_, H>) -> Option<&'a RouteEntry<H>> {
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
            ctx.values.push(head, false);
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

#[inline]
pub(super) fn build_route_params(names: &Option<Arc<[Box<str>]>>, matched_path: &Option<Arc<str>>, values: MatchValues<'_>) -> Result<RouteParams, &'static str> {
  let matched_path = matched_path.as_ref().map(Arc::clone);
  match names.as_ref() {
    Some(n) => Ok(RouteParams { names: Some(Arc::clone(n)), values: values.into_param_values(n.len())?, matched_path }),
    None => Ok(RouteParams { names: None, values: ParamValues::Empty, matched_path }),
  }
}

#[cold]
pub(super) fn method_not_allowed_response(allowed: &AllowedMethods<'_>) -> Response {
  let mut names: Vec<&str> = (0..STANDARD_METHOD_NAMES.len()).filter(|&i| (allowed.mask & (1 << i)) != 0).map(|i| STANDARD_METHOD_NAMES[i]).collect();
  if !allowed.custom.is_empty() {
    names.extend_from_slice(&allowed.custom);
    names.sort_unstable();
    names.dedup();
  }
  Response::method_not_allowed("Method Not Allowed").header("allow", names.join(", "))
}
