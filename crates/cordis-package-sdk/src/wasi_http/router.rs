use super::{Handler, IntoResponse, Method, Request, Response};
use alloc::{boxed::Box, collections::BTreeSet, string::String, vec::Vec};
use cordis_integrity::{HeapTable, fxhash::fx_hash_str};
use core::cell::Cell;

type BoxedHandler<S> = Box<dyn Fn(Request, Params, &S) -> Response>;
type BoxedMiddleware<S> = Box<dyn Fn(Request, Next<'_, S>) -> Response>;
type BoxedFallback<S> = Box<dyn Fn(Request, &S) -> Response>;

#[derive(Clone, PartialEq, Eq)]
enum PrefixSeg {
  Static(Box<str>),
  Param,
  Wildcard,
}

#[derive(Clone, PartialEq, Eq)]
enum PathPrefix {
  Static(Box<str>),
  Dynamic(Box<[PrefixSeg]>),
}

struct MiddlewareEntry<S> {
  prefix: Option<PathPrefix>,
  handler: BoxedMiddleware<S>,
}

/// Named path parameters captured by [`Router`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params {
  entries: Vec<(String, String)>,
}

impl Params {
  /// Returns the captured value for `name`, if present.
  #[inline]
  pub fn get(&self, name: &str) -> Option<&str> {
    self.entries.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
  }
  /// Iterates over captured `(name, value)` pairs.
  #[inline]
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.entries.len()
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }
}

/// Continuation passed to [`Router`] middleware to invoke the next middleware or matched handler.
pub struct Next<'a, S = ()> {
  router: &'a Router<S>,
  index: usize,
  prev_path: &'a str,
  is_head: &'a Cell<bool>,
}

impl<S> Next<'_, S> {
  /// Runs the next middleware in the chain, or dispatches to the matched route handler.
  #[inline]
  pub fn run(self, req: Request) -> Response {
    self.router.run_middleware(self.index, req, self.prev_path, self.is_head)
  }

  /// Returns a shared reference to the [`Router`]'s state.
  #[inline]
  pub fn state(&self) -> &S {
    &self.router.state
  }
}

struct RouteHandler<S> {
  method: Option<Method>,
  param_names: Box<[Box<str>]>,
  handler: BoxedHandler<S>,
}

struct RouteNode<S> {
  id: usize,
  static_children: HeapTable<Box<str>, RouteNode<S>>,
  param_child: Option<Box<RouteNode<S>>>,
  wildcard_child: Option<Box<RouteNode<S>>>,
  handlers: Vec<RouteHandler<S>>,
}

impl<S> RouteNode<S> {
  fn new(id: usize) -> Self {
    Self { id, static_children: HeapTable::with_seed(0), param_child: None, wildcard_child: None, handlers: Vec::new() }
  }

  #[inline]
  fn has_children(&self) -> bool {
    !self.static_children.is_empty() || self.param_child.is_some() || self.wildcard_child.is_some()
  }
}

/// Zero-dependency, `#![no_std]` + `alloc` HTTP router with O(1) static dispatch,
/// per-route parameter names, method backtracking, linear-time wildcard matching,
/// typed shared state, and middleware.
pub struct Router<S = ()> {
  state: S,
  static_routes: HeapTable<Box<str>, Vec<RouteHandler<S>>>,
  root: RouteNode<S>,
  node_count: usize,
  has_dynamic: bool,
  has_wildcard_children: bool,
  middlewares: Vec<MiddlewareEntry<S>>,
  fallbacks: Vec<(Option<PathPrefix>, BoxedFallback<S>)>,
}

impl<S: Default> Default for Router<S> {
  fn default() -> Self {
    Self::with_state(S::default())
  }
}

#[derive(Clone, Copy)]
enum Capture<'a> {
  Segment(&'a str),
  Wildcard(&'a [&'a str]),
}

struct MatchCache {
  stride: usize,
  node_failed: Vec<u64>,
  wild_min_failed: Vec<usize>,
}

impl MatchCache {
  fn new(node_count: usize, seg_len: usize) -> Self {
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

pub(super) fn percent_decode(input: &str, plus_as_space: bool) -> String {
  let bytes = input.as_bytes();
  if !bytes.iter().any(|&b| b == b'%' || (plus_as_space && b == b'+')) {
    return String::from(input);
  }
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      b'+' if plus_as_space => {
        out.push(b' ');
        i += 1;
      }
      b'%' if i + 2 < bytes.len() => {
        if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
          out.push((hi << 4) | lo);
          i += 3;
        } else {
          out.push(b'%');
          i += 1;
        }
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

fn push_canonical_segment(out: &mut String, seg: &str) {
  if !seg.as_bytes().iter().any(|&b| matches!(b, b'%' | b'?' | b'#')) {
    out.push_str(seg);
    return;
  }
  for ch in seg.chars() {
    match ch {
      '%' => out.push_str("%25"),
      '?' => out.push_str("%3F"),
      '#' => out.push_str("%23"),
      _ => out.push(ch),
    }
  }
}

fn canonical_segment(seg: &str) -> alloc::borrow::Cow<'_, str> {
  if !seg.as_bytes().iter().any(|&b| matches!(b, b'%' | b'?' | b'#')) {
    return alloc::borrow::Cow::Borrowed(seg);
  }
  let mut out = String::with_capacity(seg.len() + 2);
  push_canonical_segment(&mut out, seg);
  alloc::borrow::Cow::Owned(out)
}

fn canonical_static_path(segs: &[&str]) -> Box<str> {
  if segs.is_empty() {
    return Box::from("/");
  }
  let cap: usize = segs.iter().map(|s| s.len() + 1).sum();
  let mut out = String::with_capacity(cap);
  for seg in segs {
    out.push('/');
    push_canonical_segment(&mut out, seg);
  }
  out.into_boxed_str()
}

#[inline]
fn is_clean_path(path: &str) -> bool {
  let bytes = path.as_bytes();
  if bytes.is_empty() || bytes[0] != b'/' {
    return false;
  }
  if bytes.len() == 1 {
    return true;
  }
  if bytes[bytes.len() - 1] == b'/' {
    return false;
  }
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      b'%' | 0 | b'\\' => return false,
      b'/' => {
        let next = i + 1;
        if next < bytes.len() {
          if bytes[next] == b'/' {
            return false;
          }
          if bytes[next] == b'.' {
            let after_dot = next + 1;
            if after_dot == bytes.len() || bytes[after_dot] == b'/' {
              return false;
            }
            if bytes[after_dot] == b'.' && (after_dot + 1 == bytes.len() || bytes[after_dot + 1] == b'/') {
              return false;
            }
          }
        }
      }
      _ => {}
    }
    i += 1;
  }
  true
}

fn decode_path_segment(raw: &str) -> Result<alloc::borrow::Cow<'_, str>, ()> {
  let bytes = raw.as_bytes();
  if !bytes.contains(&b'%') {
    if bytes.iter().any(|&b| b == 0 || b == b'\\') {
      return Err(());
    }
    return Ok(alloc::borrow::Cow::Borrowed(raw));
  }
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      0 | b'\\' => return Err(()),
      b'%' => {
        if i + 2 >= bytes.len() {
          return Err(());
        }
        let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
          return Err(());
        };
        let decoded = (hi << 4) | lo;
        match decoded {
          0 | b'/' | b'\\' => return Err(()),
          b'?' => out.extend_from_slice(b"%3F"),
          b'#' => out.extend_from_slice(b"%23"),
          b'%' => out.extend_from_slice(b"%25"),
          _ => out.push(decoded),
        }
        i += 3;
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  String::from_utf8(out).map(alloc::borrow::Cow::Owned).map_err(|_| ())
}

#[cold]
fn normalize_path_slow(path: &str) -> Result<String, ()> {
  let mut segs: Vec<alloc::borrow::Cow<'_, str>> = Vec::new();
  for raw in path.split('/').filter(|s| !s.is_empty()) {
    let decoded = decode_path_segment(raw)?;
    match decoded.as_ref() {
      "." => {}
      ".." => {
        if segs.pop().is_none() {
          return Err(());
        }
      }
      _ => segs.push(decoded),
    }
  }
  if segs.is_empty() {
    return Ok(String::from("/"));
  }
  let cap: usize = segs.iter().map(|s| s.len() + 1).sum();
  let mut out = String::with_capacity(cap);
  for seg in &segs {
    out.push('/');
    out.push_str(seg);
  }
  Ok(out)
}

#[inline]
fn normalize_request_in_place(req: &mut Request) -> Result<(), ()> {
  let raw_path = req.path();
  if is_clean_path(raw_path) {
    return Ok(());
  }
  let raw_len = raw_path.len();
  let mut normalized = normalize_path_slow(raw_path)?;
  if raw_len < req.path_with_query.len() {
    normalized.push_str(&req.path_with_query[raw_len..]);
  }
  req.path_with_query = normalized;
  Ok(())
}

fn insert_handler<S>(handlers: &mut Vec<RouteHandler<S>>, method: Option<Method>, param_names: Box<[Box<str>]>, handler: BoxedHandler<S>) {
  if let Some(existing) = handlers.iter_mut().find(|h| h.method == method) {
    existing.param_names = param_names;
    existing.handler = handler;
  } else {
    handlers.push(RouteHandler { method, param_names, handler });
  }
}

#[inline]
fn find_handler<'a, S>(handlers: &'a [RouteHandler<S>], method: &Method) -> Option<&'a RouteHandler<S>> {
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

fn record_allowed<'a, S>(handlers: &'a [RouteHandler<S>], allowed: &mut Option<BTreeSet<&'a str>>) {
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

fn format_allow_header(methods: BTreeSet<&str>) -> String {
  let mut out = String::new();
  for (idx, m) in methods.into_iter().enumerate() {
    if idx > 0 {
      out.push_str(", ");
    }
    out.push_str(m);
  }
  out
}

fn build_params(param_names: &[Box<str>], captures: &[Capture<'_>]) -> Params {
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
  Params { entries }
}

fn match_dynamic<'a, 'p, S>(
  node: &'a RouteNode<S>, segs: &'p [&'p str], offset: usize, method: &Method, captures: &mut Vec<Capture<'p>>, allowed: &mut Option<BTreeSet<&'a str>>, cache: &mut Option<MatchCache>,
) -> Option<&'a RouteHandler<S>> {
  if let Some(c) = cache.as_ref()
    && c.is_node_failed(node.id, offset)
  {
    return None;
  }
  if let Some(&head) = segs.get(offset) {
    if let Some(child) = node.static_children.get_by_hash(fx_hash_str(head), |k| &**k == head)
      && let Some(hit) = match_dynamic(child, segs, offset + 1, method, captures, allowed, cache)
    {
      return Some(hit);
    }
    if let Some(child) = &node.param_child {
      let cp = captures.len();
      captures.push(Capture::Segment(head));
      if let Some(hit) = match_dynamic(child, segs, offset + 1, method, captures, allowed, cache) {
        return Some(hit);
      }
      captures.truncate(cp);
    }
    if let Some(child) = &node.wildcard_child {
      let cp = captures.len();
      if child.has_children() {
        let limit = cache.as_ref().map_or(segs.len(), |c| c.wild_min_failed(child.id));
        for k in (offset..limit).rev() {
          captures.push(Capture::Wildcard(&segs[offset..k]));
          if let Some(hit) = match_dynamic(child, segs, k, method, captures, allowed, cache) {
            return Some(hit);
          }
          captures.truncate(cp);
          if let Some(c) = cache.as_mut() {
            c.set_wild_min_failed(child.id, k);
          }
        }
      }
      if !child.handlers.is_empty() || child.wildcard_child.is_some() {
        captures.push(Capture::Wildcard(&segs[offset..]));
        if let Some(hit) = match_dynamic(child, segs, segs.len(), method, captures, allowed, cache) {
          return Some(hit);
        }
        captures.truncate(cp);
      }
    }
  } else {
    if !node.handlers.is_empty() {
      if let Some(hit) = find_handler(&node.handlers, method) {
        return Some(hit);
      }
      record_allowed(&node.handlers, allowed);
    }
    if let Some(child) = &node.wildcard_child {
      let cp = captures.len();
      captures.push(Capture::Wildcard(&[]));
      if let Some(hit) = match_dynamic(child, segs, offset, method, captures, allowed, cache) {
        return Some(hit);
      }
      captures.truncate(cp);
    }
  }
  if let Some(c) = cache.as_mut() {
    c.mark_node_failed(node.id, offset);
  }
  None
}

impl PathPrefix {
  fn parse_segs(segs: &[&str]) -> Option<Self> {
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

  fn parse(prefix: &str) -> Option<Self> {
    let segs: Vec<&str> = prefix.split('/').filter(|s| !s.is_empty()).collect();
    Self::parse_segs(&segs)
  }

  #[inline]
  fn matches(&self, path: &str) -> bool {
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

  fn join(outer: Option<&Self>, inner: Option<Self>) -> Option<Self> {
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

  fn specificity(&self) -> (usize, usize, usize) {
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
fn insert_static_child<'a, S>(node: &'a mut RouteNode<S>, canonical_seg: &str, next_id: &mut usize) -> &'a mut RouteNode<S> {
  let hash = fx_hash_str(canonical_seg);
  node.static_children.get_or_insert_by_hash(hash, |k| &**k == canonical_seg, || Box::from(canonical_seg), || next_node(next_id))
}

fn combine_param_names(prefix_params: &[Box<str>], inner: Box<[Box<str>]>) -> Box<[Box<str>]> {
  if prefix_params.is_empty() {
    return inner;
  }
  let mut combined = Vec::with_capacity(prefix_params.len() + inner.len());
  combined.extend(prefix_params.iter().cloned());
  combined.extend(inner.into_vec());
  combined.into_boxed_slice()
}

fn walk_or_insert_trie<'a, S>(root: &'a mut RouteNode<S>, segs: &[&str], node_count: &mut usize, has_wildcard_children: &mut bool) -> (&'a mut RouteNode<S>, Vec<Box<str>>, bool) {
  let mut node = root;
  let mut param_names = Vec::new();
  let mut seen_wildcard = false;
  for seg in segs {
    if seen_wildcard {
      *has_wildcard_children = true;
    }
    if let Some(wild) = seg.strip_prefix('*') {
      seen_wildcard = true;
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
  (node, param_names, seen_wildcard)
}

fn merge_route_node<S>(dst: &mut RouteNode<S>, src: RouteNode<S>, next_id: &mut usize, prefix_params: &[Box<str>]) {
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

impl Router<()> {
  pub fn new() -> Self {
    Self::with_state(())
  }
}

impl<S> Router<S> {
  /// Creates a new [`Router`] carrying shared application `state`.
  pub fn with_state(state: S) -> Self {
    Self { state, static_routes: HeapTable::with_seed(0), root: RouteNode::new(0), node_count: 1, has_dynamic: false, has_wildcard_children: false, middlewares: Vec::new(), fallbacks: Vec::new() }
  }

  /// Returns a shared reference to the router's state.
  #[inline]
  pub fn state(&self) -> &S {
    &self.state
  }

  #[inline]
  fn lookup_static_canonical(&self, canonical_path: &str) -> Option<&[RouteHandler<S>]> {
    self.static_routes.get_by_hash(fx_hash_str(canonical_path), |k| &**k == canonical_path).map(Vec::as_slice)
  }

  fn register_boxed(&mut self, method: Option<Method>, pattern: &str, boxed: BoxedHandler<S>) -> &mut Self {
    let segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let is_dynamic = segs.iter().any(|s| s.starts_with(':') || s.starts_with('*'));
    if !is_dynamic {
      let key = canonical_static_path(&segs);
      let hash = fx_hash_str(&key);
      let handlers = self.static_routes.get_or_insert_by_hash(hash, |k| *k == key, || key.clone(), Vec::new);
      insert_handler(handlers, method, Box::new([]), boxed);
      return self;
    }

    self.has_dynamic = true;
    let (node, param_names, _) = walk_or_insert_trie(&mut self.root, &segs, &mut self.node_count, &mut self.has_wildcard_children);
    insert_handler(node.handlers.as_mut(), method, param_names.into_boxed_slice(), boxed);
    self
  }

  fn register<F, R>(&mut self, method: Option<Method>, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    self.register_boxed(method, pattern, Box::new(move |req, params, _state| handler(req, params).into_response()))
  }

  /// Registers a handler for a specific HTTP [`Method`] and path pattern.
  pub fn route<F, R>(&mut self, method: Method, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    self.register(Some(method), pattern, handler)
  }

  /// Registers a typed handler implementing [`Handler`] (zero or more [`FromRequest`](super::FromRequest) extractors).
  pub fn route_typed<T, H>(&mut self, method: Method, pattern: &str, handler: H) -> &mut Self
  where
    H: Handler<T, S>,
  {
    self.register_boxed(Some(method), pattern, Box::new(move |req, params, state| handler.call(req, params, state)))
  }

  /// Registers a fallback handler matching any HTTP method for `pattern`.
  pub fn any<F, R>(&mut self, pattern: &str, handler: F) -> &mut Self
  where
    F: Fn(Request, Params) -> R + 'static,
    R: IntoResponse,
  {
    self.register(None, pattern, handler)
  }

  /// Registers a typed fallback handler matching any HTTP method for `pattern`.
  pub fn any_typed<T, H>(&mut self, pattern: &str, handler: H) -> &mut Self
  where
    H: Handler<T, S>,
  {
    self.register_boxed(None, pattern, Box::new(move |req, params, state| handler.call(req, params, state)))
  }

  /// Appends a middleware to the router's execution chain (first registered is outermost).
  pub fn middleware<F, R>(&mut self, mw: F) -> &mut Self
  where
    F: Fn(Request, Next<'_, S>) -> R + 'static,
    R: IntoResponse,
  {
    self.middlewares.push(MiddlewareEntry { prefix: None, handler: Box::new(move |req, next| mw(req, next).into_response()) });
    self
  }

  /// Appends a middleware that runs only when the normalized request path matches `prefix` on a segment boundary.
  pub fn middleware_for<F, R>(&mut self, prefix: &str, mw: F) -> &mut Self
  where
    F: Fn(Request, Next<'_, S>) -> R + 'static,
    R: IntoResponse,
  {
    self.middlewares.push(MiddlewareEntry { prefix: PathPrefix::parse(prefix), handler: Box::new(move |req, next| mw(req, next).into_response()) });
    self
  }

  /// Registers a custom 404 fallback handler invoked when no route matches (never invoked for 405).
  pub fn fallback<F, R>(&mut self, handler: F) -> &mut Self
  where
    F: Fn(Request) -> R + 'static,
    R: IntoResponse,
  {
    self.fallback_with_state(move |req, _state| handler(req))
  }

  /// Registers a custom 404 fallback handler with access to router state.
  pub fn fallback_with_state<F, R>(&mut self, handler: F) -> &mut Self
  where
    F: Fn(Request, &S) -> R + 'static,
    R: IntoResponse,
  {
    self.insert_fallback(None, Box::new(move |req, state| handler(req, state).into_response()));
    self
  }

  fn insert_fallback(&mut self, prefix: Option<PathPrefix>, handler: BoxedFallback<S>) {
    if let Some(existing) = self.fallbacks.iter_mut().find(|(p, _)| *p == prefix) {
      existing.1 = handler;
    } else {
      self.fallbacks.push((prefix, handler));
    }
  }

  /// Mounts a sub-router under `prefix`, scoping its routes, middlewares, and fallbacks.
  pub fn nest(&mut self, prefix: &str, sub: Router<S>) -> &mut Self {
    let prefix_segs: Vec<&str> = prefix.split('/').filter(|s| !s.is_empty()).collect();
    let prefix_scope = PathPrefix::parse_segs(&prefix_segs);
    let prefix_is_dynamic = matches!(prefix_scope, Some(PathPrefix::Dynamic(_)));

    if prefix_is_dynamic {
      if !sub.static_routes.is_empty() || sub.has_dynamic {
        self.has_dynamic = true;
        self.has_wildcard_children |= sub.has_wildcard_children;
        let (node, prefix_params, seen_wildcard) = walk_or_insert_trie(&mut self.root, &prefix_segs, &mut self.node_count, &mut self.has_wildcard_children);
        let prefix_params_slice = prefix_params.as_slice();
        for (sub_path, handlers) in sub.static_routes {
          let mut target = &mut *node;
          for seg in sub_path.split('/').filter(|s| !s.is_empty()) {
            if seen_wildcard {
              self.has_wildcard_children = true;
            }
            target = insert_static_child(target, seg, &mut self.node_count);
          }
          for h in handlers {
            let param_names = combine_param_names(prefix_params_slice, h.param_names);
            insert_handler(&mut target.handlers, h.method, param_names, h.handler);
          }
        }
        if sub.has_dynamic {
          if seen_wildcard && sub.root.has_children() {
            self.has_wildcard_children = true;
          }
          merge_route_node(node, sub.root, &mut self.node_count, prefix_params_slice);
        }
      }
    } else {
      let prefix_static = match &prefix_scope {
        Some(PathPrefix::Static(pre)) => Some(pre),
        _ => None,
      };
      for (sub_path, handlers) in sub.static_routes {
        let key = match prefix_static {
          None => sub_path,
          Some(pre) if &*sub_path == "/" => pre.clone(),
          Some(pre) => {
            let mut full = String::with_capacity(pre.len() + sub_path.len());
            full.push_str(pre);
            full.push_str(&sub_path);
            full.into_boxed_str()
          }
        };
        let hash = fx_hash_str(&key);
        let dst = self.static_routes.get_or_insert_by_hash(hash, |k| *k == key, || key.clone(), Vec::new);
        for h in handlers {
          insert_handler(dst, h.method, h.param_names, h.handler);
        }
      }
      if sub.has_dynamic {
        self.has_dynamic = true;
        self.has_wildcard_children |= sub.has_wildcard_children;
        let (node, prefix_params, seen_wildcard) = walk_or_insert_trie(&mut self.root, &prefix_segs, &mut self.node_count, &mut self.has_wildcard_children);
        if seen_wildcard && sub.root.has_children() {
          self.has_wildcard_children = true;
        }
        merge_route_node(node, sub.root, &mut self.node_count, &prefix_params);
      }
    }

    for entry in sub.middlewares {
      let scoped = PathPrefix::join(prefix_scope.as_ref(), entry.prefix);
      self.middlewares.push(MiddlewareEntry { prefix: scoped, handler: entry.handler });
    }

    for (fb_prefix, fb_handler) in sub.fallbacks {
      let scoped = PathPrefix::join(prefix_scope.as_ref(), fb_prefix);
      self.insert_fallback(scoped, fb_handler);
    }

    self
  }

  /// Merges all routes, middlewares, and fallbacks from `other` into `self` at the root.
  pub fn merge(&mut self, other: Router<S>) -> &mut Self {
    self.nest("/", other)
  }

  fn run_middleware(&self, index: usize, mut req: Request, prev_path: &str, is_head: &Cell<bool>) -> Response {
    if req.path() != prev_path {
      if normalize_request_in_place(&mut req).is_err() {
        return Response::bad_request("Bad Request");
      }
      let next_path = String::from(req.path());
      return self.run_middleware(index, req, &next_path, is_head);
    }
    let mut idx = index;
    while let Some(entry) = self.middlewares.get(idx) {
      if entry.prefix.as_ref().is_none_or(|p| p.matches(prev_path)) {
        return (entry.handler)(req, Next { router: self, index: idx + 1, prev_path, is_head });
      }
      idx += 1;
    }
    self.dispatch_normalized(req, is_head)
  }

  fn dispatch_normalized(&self, req: Request, is_head: &Cell<bool>) -> Response {
    if req.method == Method::Head {
      is_head.set(true);
    }
    let normalized = req.path();
    let mut allowed: Option<BTreeSet<&str>> = None;
    if let Some(static_handlers) = self.lookup_static_canonical(normalized) {
      if let Some(handler) = find_handler(static_handlers, &req.method) {
        return (handler.handler)(req, Params::default(), &self.state);
      }
      record_allowed(static_handlers, &mut allowed);
    }

    if self.has_dynamic {
      let mut stack_segs = [""; 16];
      let mut heap_segs: Option<Vec<&str>> = None;
      let mut seg_len = 0usize;
      for seg in normalized.split('/').filter(|s| !s.is_empty()) {
        if let Some(vec) = &mut heap_segs {
          vec.push(seg);
        } else if seg_len < stack_segs.len() {
          stack_segs[seg_len] = seg;
          seg_len += 1;
        } else {
          let mut vec = Vec::with_capacity(stack_segs.len() * 2);
          vec.extend_from_slice(&stack_segs);
          vec.push(seg);
          heap_segs = Some(vec);
        }
      }
      let segs: &[&str] = heap_segs.as_deref().unwrap_or(&stack_segs[..seg_len]);
      let mut captures = Vec::new();
      let mut cache = self.has_wildcard_children.then(|| MatchCache::new(self.node_count, segs.len()));
      if let Some(handler) = match_dynamic(&self.root, segs, 0, &req.method, &mut captures, &mut allowed, &mut cache) {
        let params = build_params(&handler.param_names, &captures);
        return (handler.handler)(req, params, &self.state);
      }
    }

    if let Some(methods) = allowed {
      let allow = format_allow_header(methods);
      return Response::method_not_allowed("Method Not Allowed").header("allow", allow);
    }
    if let Some((_, fb)) = self.fallbacks.iter().filter(|(p, _)| p.as_ref().is_none_or(|pre| pre.matches(normalized))).max_by_key(|(p, _)| p.as_ref().map_or((0, 0, 0), PathPrefix::specificity)) {
      return fb(req, &self.state);
    }
    Response::not_found("Not Found")
  }

  /// Dispatches an incoming [`Request`], normalizing the request path before running
  /// registered middlewares and returning automatic `404` or `405` (`Allow`) responses.
  pub fn handle(&self, mut req: Request) -> Response {
    let is_head = Cell::new(req.method == Method::Head);
    let mut resp = if normalize_request_in_place(&mut req).is_err() {
      Response::bad_request("Bad Request")
    } else if self.middlewares.is_empty() {
      self.dispatch_normalized(req, &is_head)
    } else {
      let normalized_path = String::from(req.path());
      self.run_middleware(0, req, &normalized_path, &is_head)
    };
    if is_head.get() {
      resp.body.clear();
      resp.trailers = None;
    }
    resp
  }
}

macro_rules! impl_router_methods {
  ($($fn:ident / $typed_fn:ident => $variant:ident),+ $(,)?) => {
    impl<S> Router<S> {
      $(
        pub fn $fn<F, R>(&mut self, pattern: &str, handler: F) -> &mut Self
        where
          F: Fn(Request, Params) -> R + 'static,
          R: IntoResponse,
        {
          self.route(Method::$variant, pattern, handler)
        }
        pub fn $typed_fn<T, H>(&mut self, pattern: &str, handler: H) -> &mut Self
        where
          H: Handler<T, S>,
        {
          self.route_typed(Method::$variant, pattern, handler)
        }
      )+
    }
  };
}

impl_router_methods!(
  get / get_typed => Get,
  post / post_typed => Post,
  put / put_typed => Put,
  patch / patch_typed => Patch,
  delete / delete_typed => Delete,
  head / head_typed => Head,
  options / options_typed => Options
);
