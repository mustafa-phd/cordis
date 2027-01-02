use super::super::Method;
use super::normalize::{canonical_segment, canonical_static_path, percent_decode};
use super::{BoxedHandler, BoxedStreamingHandler, Params};
use alloc::{boxed::Box, collections::BTreeSet, string::String, vec::Vec};
use cordis_integrity::{HeapTable, fxhash::fx_hash_str};

#[derive(Clone, PartialEq, Eq)]
pub(super) enum PrefixSeg {
  Static(Box<str>),
  Param,
  Wildcard,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum PathPrefix {
  Static(Box<str>),
  Dynamic(Box<[PrefixSeg]>),
}

pub(super) enum HandlerKind<S> {
  Buffered(BoxedHandler<S>),
  Streaming(BoxedStreamingHandler<S>),
}

pub(super) struct RouteHandler<S> {
  pub(super) method: Option<Method>,
  pub(super) param_names: Box<[Box<str>]>,
  pub(super) handler: HandlerKind<S>,
}

pub(super) struct RouteNode<S> {
  pub(super) id: usize,
  pub(super) static_children: HeapTable<Box<str>, RouteNode<S>>,
  pub(super) param_child: Option<Box<RouteNode<S>>>,
  pub(super) wildcard_child: Option<Box<RouteNode<S>>>,
  pub(super) handlers: Vec<RouteHandler<S>>,
}

impl<S> RouteNode<S> {
  pub(super) fn new(id: usize) -> Self {
    Self { id, static_children: HeapTable::with_seed(0), param_child: None, wildcard_child: None, handlers: Vec::new() }
  }

  #[inline]
  pub(super) fn has_children(&self) -> bool {
    !self.static_children.is_empty() || self.param_child.is_some() || self.wildcard_child.is_some()
  }
}

#[derive(Clone, Copy)]
pub(super) enum Capture<'a> {
  Segment(&'a str),
  Wildcard(&'a [&'a str]),
}

pub(super) struct CaptureBuf<'a> {
  inline: [Capture<'a>; 8],
  inline_len: usize,
  heap: Option<Vec<Capture<'a>>>,
}

impl<'a> CaptureBuf<'a> {
  #[inline]
  pub(super) const fn new() -> Self {
    Self { inline: [Capture::Segment(""); 8], inline_len: 0, heap: None }
  }

  #[inline]
  pub(super) fn len(&self) -> usize {
    self.heap.as_ref().map_or(self.inline_len, Vec::len)
  }

  #[inline]
  pub(super) fn push(&mut self, cap: Capture<'a>) {
    if let Some(vec) = &mut self.heap {
      vec.push(cap);
    } else if self.inline_len < self.inline.len() {
      self.inline[self.inline_len] = cap;
      self.inline_len += 1;
    } else {
      let mut vec = Vec::with_capacity(self.inline.len() * 2);
      vec.extend_from_slice(&self.inline);
      vec.push(cap);
      self.heap = Some(vec);
    }
  }

  #[inline]
  pub(super) fn truncate(&mut self, len: usize) {
    if let Some(vec) = &mut self.heap {
      vec.truncate(len);
    } else {
      self.inline_len = self.inline_len.min(len);
    }
  }

  #[inline]
  pub(super) fn as_slice(&self) -> &[Capture<'a>] {
    self.heap.as_deref().unwrap_or(&self.inline[..self.inline_len])
  }
}

pub(super) struct MatchCache {
  stride: usize,
  node_failed: Vec<u64>,
  wild_min_failed: Vec<usize>,
}

impl MatchCache {
  pub(super) fn new(node_count: usize, seg_len: usize) -> Self {
    let stride = seg_len + 1;
    let words = node_count.saturating_mul(stride).div_ceil(64);
    Self { stride, node_failed: alloc::vec![0u64; words], wild_min_failed: alloc::vec![seg_len; node_count] }
  }

  #[inline]
  fn is_node_failed(&self, node_id: usize, offset: usize) -> bool {
    let bit = node_id * self.stride + offset;
    (self.node_failed[bit >> 6] & (1u64 << (bit & 63))) != 0
  }

  #[inline]
  fn mark_node_failed(&mut self, node_id: usize, offset: usize) {
    let bit = node_id * self.stride + offset;
    self.node_failed[bit >> 6] |= 1u64 << (bit & 63);
  }

  #[inline]
  fn wild_min_failed(&self, node_id: usize) -> usize {
    self.wild_min_failed[node_id]
  }

  #[inline]
  fn set_wild_min_failed(&mut self, node_id: usize, min_k: usize) {
    if min_k < self.wild_min_failed[node_id] {
      self.wild_min_failed[node_id] = min_k;
    }
  }
}

pub(super) fn insert_handler<S>(handlers: &mut Vec<RouteHandler<S>>, method: Option<Method>, param_names: Box<[Box<str>]>, handler: HandlerKind<S>) {
  if let Some(existing) = handlers.iter_mut().find(|h| h.method == method) {
    existing.param_names = param_names;
    existing.handler = handler;
  } else {
    handlers.push(RouteHandler { method, param_names, handler });
  }
}

#[inline]
pub(super) fn find_handler<'a, S>(handlers: &'a [RouteHandler<S>], method: &Method) -> Option<&'a RouteHandler<S>> {
  if let Some(h) = handlers.iter().find(|h| h.method.as_ref() == Some(method)) {
    return Some(h);
  }
  if *method == Method::Head
    && let Some(h) = handlers.iter().find(|h| h.method == Some(Method::Get))
  {
    return Some(h);
  }
  handlers.iter().find(|h| h.method.is_none())
}

pub(super) fn record_allowed<'a, S>(handlers: &'a [RouteHandler<S>], allowed: &mut Option<BTreeSet<&'a str>>) {
  if handlers.is_empty() {
    return;
  }
  let set = allowed.get_or_insert_with(BTreeSet::new);
  for h in handlers {
    if let Some(method) = &h.method {
      set.insert(method.as_str());
      if *method == Method::Get {
        set.insert(Method::Head.as_str());
      }
    }
  }
}

pub(super) fn format_allow_header(methods: BTreeSet<&str>) -> String {
  let mut out = String::new();
  for (idx, m) in methods.into_iter().enumerate() {
    if idx > 0 {
      out.push_str(", ");
    }
    out.push_str(m);
  }
  out
}

pub(super) fn build_params(param_names: &[Box<str>], captures: &[Capture<'_>]) -> Params {
  if param_names.is_empty() {
    return Params::default();
  }
  let mut entries = Vec::with_capacity(param_names.len());
  for (name, cap) in param_names.iter().zip(captures.iter()) {
    if name.is_empty() {
      continue;
    }
    let val = match *cap {
      Capture::Segment(s) => percent_decode(s, false),
      Capture::Wildcard([]) => String::new(),
      Capture::Wildcard([only]) => percent_decode(only, false),
      Capture::Wildcard(parts) => {
        let joined = parts.join("/");
        if joined.as_bytes().contains(&b'%') { percent_decode(&joined, false) } else { joined }
      }
    };
    entries.push((String::from(&**name), val));
  }
  Params::from_entries(entries)
}

pub(super) struct MatchState<'a, 'p> {
  pub(super) segs: &'p [&'p str],
  pub(super) method: &'p Method,
  pub(super) node_count: usize,
  pub(super) captures: CaptureBuf<'p>,
  pub(super) allowed: &'p mut Option<BTreeSet<&'a str>>,
  pub(super) cache: Option<MatchCache>,
}

pub(super) fn match_dynamic<'a, 'p, S>(node: &'a RouteNode<S>, offset: usize, st: &mut MatchState<'a, 'p>) -> Option<&'a RouteHandler<S>> {
  if let Some(c) = st.cache.as_ref()
    && c.is_node_failed(node.id, offset)
  {
    return None;
  }
  if let Some(&head) = st.segs.get(offset) {
    if let Some(child) = node.static_children.get_by_hash(fx_hash_str(head), |k| &**k == head)
      && let Some(hit) = match_dynamic(child, offset + 1, st)
    {
      return Some(hit);
    }
    if let Some(child) = &node.param_child {
      let cp = st.captures.len();
      st.captures.push(Capture::Segment(head));
      if let Some(hit) = match_dynamic(child, offset + 1, st) {
        return Some(hit);
      }
      st.captures.truncate(cp);
    }
    if let Some(child) = &node.wildcard_child {
      let cp = st.captures.len();
      if child.has_children() {
        let limit = st.cache.get_or_insert_with(|| MatchCache::new(st.node_count, st.segs.len())).wild_min_failed(child.id);
        for k in (offset..limit).rev() {
          st.captures.push(Capture::Wildcard(&st.segs[offset..k]));
          if let Some(hit) = match_dynamic(child, k, st) {
            return Some(hit);
          }
          st.captures.truncate(cp);
          if let Some(c) = st.cache.as_mut() {
            c.set_wild_min_failed(child.id, k);
          }
        }
      }
      if !child.handlers.is_empty() || child.wildcard_child.is_some() {
        st.captures.push(Capture::Wildcard(&st.segs[offset..]));
        if let Some(hit) = match_dynamic(child, st.segs.len(), st) {
          return Some(hit);
        }
        st.captures.truncate(cp);
      }
    }
  } else {
    if !node.handlers.is_empty() {
      if let Some(hit) = find_handler(&node.handlers, st.method) {
        return Some(hit);
      }
      record_allowed(&node.handlers, st.allowed);
    }
    if let Some(child) = &node.wildcard_child {
      let cp = st.captures.len();
      st.captures.push(Capture::Wildcard(&[]));
      if let Some(hit) = match_dynamic(child, offset, st) {
        return Some(hit);
      }
      st.captures.truncate(cp);
    }
  }
  if let Some(c) = st.cache.as_mut() {
    c.mark_node_failed(node.id, offset);
  }
  None
}

impl PathPrefix {
  pub(super) fn parse_segs(segs: &[&str]) -> Option<Self> {
    if segs.is_empty() {
      return None;
    }
    if segs.iter().any(|s| s.starts_with(':') || s.starts_with('*')) {
      let parsed: Vec<PrefixSeg> = segs
        .iter()
        .map(|s| {
          if s.starts_with('*') {
            PrefixSeg::Wildcard
          } else if s.starts_with(':') {
            PrefixSeg::Param
          } else {
            PrefixSeg::Static(Box::from(canonical_segment(s).as_ref()))
          }
        })
        .collect();
      Some(Self::Dynamic(parsed.into_boxed_slice()))
    } else {
      Some(Self::Static(canonical_static_path(segs)))
    }
  }

  pub(super) fn parse(prefix: &str) -> Option<Self> {
    let segs: Vec<&str> = prefix.split('/').filter(|s| !s.is_empty()).collect();
    Self::parse_segs(&segs)
  }

  #[inline]
  pub(super) fn matches(&self, path: &str) -> bool {
    match self {
      Self::Static(p) => path.strip_prefix(&**p).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
      Self::Dynamic(segs) => match_dynamic_prefix(segs, path),
    }
  }

  fn into_segs(self, out: &mut Vec<PrefixSeg>) {
    match self {
      Self::Static(s) => out.extend(s.split('/').filter(|seg| !seg.is_empty()).map(|seg| PrefixSeg::Static(Box::from(seg)))),
      Self::Dynamic(segs) => out.extend(segs.into_vec()),
    }
  }

  fn push_segs(&self, out: &mut Vec<PrefixSeg>) {
    match self {
      Self::Static(s) => out.extend(s.split('/').filter(|seg| !seg.is_empty()).map(|seg| PrefixSeg::Static(Box::from(seg)))),
      Self::Dynamic(segs) => out.extend(segs.iter().cloned()),
    }
  }

  pub(super) fn join(outer: Option<&Self>, inner: Option<Self>) -> Option<Self> {
    match (outer, inner) {
      (None, p) => p,
      (Some(o), None) => Some(o.clone()),
      (Some(Self::Static(o)), Some(Self::Static(i))) => {
        let mut out = String::with_capacity(o.len() + i.len());
        out.push_str(o);
        out.push_str(&i);
        Some(Self::Static(out.into_boxed_str()))
      }
      (Some(o), Some(i)) => {
        let mut combined = Vec::new();
        o.push_segs(&mut combined);
        i.into_segs(&mut combined);
        Some(Self::Dynamic(combined.into_boxed_slice()))
      }
    }
  }

  pub(super) fn specificity(&self) -> (usize, usize, usize) {
    match self {
      Self::Static(s) => {
        let n = s.bytes().filter(|&b| b == b'/').count();
        (n, n, n)
      }
      Self::Dynamic(segs) => {
        let non_wild = segs.iter().filter(|s| !matches!(s, PrefixSeg::Wildcard)).count();
        let statics = segs.iter().filter(|s| matches!(s, PrefixSeg::Static(_))).count();
        (non_wild, statics, segs.len())
      }
    }
  }
}

fn match_dynamic_prefix(segs: &[PrefixSeg], path: &str) -> bool {
  if !segs.iter().any(|s| matches!(s, PrefixSeg::Wildcard)) {
    let mut path_segs = path.split('/').filter(|s| !s.is_empty());
    for seg in segs {
      let Some(actual) = path_segs.next() else {
        return false;
      };
      if let PrefixSeg::Static(expected) = seg
        && actual != &**expected
      {
        return false;
      }
    }
    return true;
  }

  let path_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
  let n = path_segs.len();
  let mut dp = alloc::vec![false; n + 1];
  let mut next = alloc::vec![false; n + 1];
  dp[0] = true;
  for seg in segs {
    next.fill(false);
    match seg {
      PrefixSeg::Wildcard => {
        let mut seen = false;
        for j in 0..=n {
          seen |= dp[j];
          next[j] = seen;
        }
      }
      PrefixSeg::Param => {
        for j in 0..n {
          if dp[j] {
            next[j + 1] = true;
          }
        }
      }
      PrefixSeg::Static(expected) => {
        for j in 0..n {
          if dp[j] && path_segs[j] == &**expected {
            next[j + 1] = true;
          }
        }
      }
    }
    core::mem::swap(&mut dp, &mut next);
    if !dp.iter().any(|&b| b) {
      return false;
    }
  }
  dp.iter().any(|&b| b)
}

#[inline]
fn next_node<S>(next_id: &mut usize) -> RouteNode<S> {
  let id = *next_id;
  *next_id += 1;
  RouteNode::new(id)
}

#[inline]
pub(super) fn insert_static_child<'a, S>(node: &'a mut RouteNode<S>, canonical_seg: &str, next_id: &mut usize) -> &'a mut RouteNode<S> {
  let hash = fx_hash_str(canonical_seg);
  node.static_children.get_or_insert_by_hash(hash, |k| &**k == canonical_seg, || Box::from(canonical_seg), || next_node(next_id))
}

pub(super) fn combine_param_names(prefix_params: &[Box<str>], inner: Box<[Box<str>]>) -> Box<[Box<str>]> {
  if prefix_params.is_empty() {
    return inner;
  }
  let mut combined = Vec::with_capacity(prefix_params.len() + inner.len());
  combined.extend(prefix_params.iter().cloned());
  combined.extend(inner.into_vec());
  combined.into_boxed_slice()
}

pub(super) fn walk_or_insert_trie<'a, S>(root: &'a mut RouteNode<S>, segs: &[&str], node_count: &mut usize) -> (&'a mut RouteNode<S>, Vec<Box<str>>) {
  let mut node = root;
  let mut param_names = Vec::new();
  for seg in segs {
    if let Some(wild) = seg.strip_prefix('*') {
      param_names.push(Box::from(wild));
      node = node.wildcard_child.get_or_insert_with(|| Box::new(next_node(node_count)));
    } else if let Some(param) = seg.strip_prefix(':') {
      param_names.push(Box::from(param));
      node = node.param_child.get_or_insert_with(|| Box::new(next_node(node_count)));
    } else {
      let canonical = canonical_segment(seg);
      node = insert_static_child(node, canonical.as_ref(), node_count);
    }
  }
  (node, param_names)
}

pub(super) fn merge_route_node<S>(dst: &mut RouteNode<S>, src: RouteNode<S>, next_id: &mut usize, prefix_params: &[Box<str>]) {
  for h in src.handlers {
    let param_names = combine_param_names(prefix_params, h.param_names);
    insert_handler(&mut dst.handlers, h.method, param_names, h.handler);
  }
  for (seg, child) in src.static_children {
    let target = insert_static_child(dst, &seg, next_id);
    merge_route_node(target, child, next_id, prefix_params);
  }
  if let Some(child) = src.param_child {
    let target = dst.param_child.get_or_insert_with(|| Box::new(next_node(next_id)));
    merge_route_node(target, *child, next_id, prefix_params);
  }
  if let Some(child) = src.wildcard_child {
    let target = dst.wildcard_child.get_or_insert_with(|| Box::new(next_node(next_id)));
    merge_route_node(target, *child, next_id, prefix_params);
  }
}
