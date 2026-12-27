//! Compact `#![no_std]` + `alloc` segment-trie HTTP router for WASI HTTP (`wasi:http@0.2.0`).
use crate::wasi_http::{HttpError, IntoResponse, Method, Request, Response, ResponseWriter, StreamingRequest};
use alloc::{borrow::Cow, boxed::Box, format, string::String, sync::Arc, vec::Vec};
use core::{fmt, str::FromStr};

const INLINE_PARAM_SLOTS: usize = 4;
const INLINE_PARAM_BYTES: usize = 64;

#[derive(Clone, Default)]
enum ParamValues {
  #[default]
  Empty,
  Inline {
    buf: [u8; INLINE_PARAM_BYTES],
    ranges: [(u16, u16); INLINE_PARAM_SLOTS],
    len: u8,
  },
  Heap(Vec<String>),
}
impl ParamValues {
  #[inline]
  fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::Inline { len, .. } => usize::from(*len),
      Self::Heap(v) => v.len(),
    }
  }

  #[inline]
  fn get(&self, idx: usize) -> Option<&str> {
    match self {
      Self::Empty => None,
      Self::Inline { buf, ranges, len } => (idx < usize::from(*len))
        .then(|| {
          let (s, e) = ranges[idx];
          core::str::from_utf8(&buf[usize::from(s)..usize::from(e)]).ok()
        })
        .flatten(),
      Self::Heap(v) => v.get(idx).map(String::as_str),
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
  #[inline]
  pub fn new() -> Self {
    Self::default()
  }

  #[inline]
  pub fn get(&self, name: &str) -> Option<&str> {
    self.values.get(self.names.as_deref()?.iter().position(|k| &**k == name)?)
  }

  #[inline]
  pub fn len(&self) -> usize {
    self.names.as_deref().map_or(0, |n| n.len()).min(self.values.len())
  }

  #[inline]
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
  pub fn parse<T: FromStr>(&self, name: &str) -> Result<T, String>
  where
    T::Err: fmt::Display,
  {
    let raw = self.get(name).ok_or_else(|| format!("missing route parameter `{name}`"))?;
    raw.parse::<T>().map_err(|e| format!("invalid route parameter `{name}` ({raw:?}): {e}"))
  }
  pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
    let names = self.names.as_deref().unwrap_or(&[]);
    (0..self.len()).filter_map(move |i| Some((&*names[i], self.values.get(i)?)))
  }
}

enum RouteMethod {
  Any,
  Exact(Method),
}
enum SegmentKind<'a> {
  Static(&'a str),
  Param(&'a str),
  Wildcard(&'a str),
}
fn parse_segment(seg: &str) -> SegmentKind<'_> {
  if let Some(name) = seg.strip_prefix(':')
    && !name.is_empty()
  {
    return SegmentKind::Param(name);
  }
  if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
    && !inner.is_empty()
  {
    return inner.strip_prefix('*').map_or(SegmentKind::Param(inner), |r| SegmentKind::Wildcard(if r.is_empty() { "*" } else { r }));
  }
  if let Some(rest) = seg.strip_prefix('*') {
    return SegmentKind::Wildcard(if rest.is_empty() { "*" } else { rest });
  }
  SegmentKind::Static(seg)
}
#[inline]
fn strip_query(path: &str) -> &str {
  path.split_once('?').map_or(path, |(p, _)| p)
}

#[inline]
fn trim_slashes(s: &str) -> &str {
  let (b, mut i) = (s.as_bytes(), 0);
  while i < b.len() && b[i] == b'/' {
    i += 1;
  }
  &s[i..]
}

#[inline]
fn split_seg(rem: &str) -> Option<(&str, &str)> {
  if rem.is_empty() {
    return None;
  }
  let (b, mut i) = (rem.as_bytes(), 0);
  while i < b.len() && b[i] != b'/' {
    i += 1;
  }
  Some(if i < b.len() { (&rem[..i], &rem[i + 1..]) } else { (rem, "") })
}

#[inline]
fn normalize_wildcard(rem: &str) -> Cow<'_, str> {
  let t = rem.trim_matches('/');
  if !t.contains("//") {
    return Cow::Borrowed(t);
  }
  let mut out = String::with_capacity(t.len());
  for s in t.split('/').filter(|s| !s.is_empty()) {
    if !out.is_empty() {
      out.push('/');
    }
    out.push_str(s);
  }
  Cow::Owned(out)
}

struct MatchValues<'p> {
  inline: [&'p str; INLINE_PARAM_SLOTS],
  len: usize,
  spill: Option<Vec<Cow<'p, str>>>,
}
impl<'p> MatchValues<'p> {
  #[inline]
  const fn new() -> Self {
    Self { inline: [""; INLINE_PARAM_SLOTS], len: 0, spill: None }
  }

  #[inline]
  fn len(&self) -> usize {
    self.spill.as_ref().map_or(self.len, Vec::len)
  }

  #[cold]
  fn spill_push(&mut self, val: Cow<'p, str>) {
    self.spill.get_or_insert_with(|| self.inline[..self.len].iter().map(|&s| Cow::Borrowed(s)).collect()).push(val);
  }

  #[inline]
  fn push_str(&mut self, val: &'p str) {
    if self.spill.is_none() && self.len < INLINE_PARAM_SLOTS {
      self.inline[self.len] = val;
      self.len += 1;
    } else {
      self.spill_push(Cow::Borrowed(val));
    }
  }

  #[inline]
  fn push_cow(&mut self, val: Cow<'p, str>) {
    match val {
      Cow::Borrowed(s) => self.push_str(s),
      owned => self.spill_push(owned),
    }
  }

  #[inline]
  fn truncate(&mut self, mark: usize) {
    if let Some(v) = self.spill.as_mut() {
      v.truncate(mark);
    } else {
      self.len = self.len.min(mark);
    }
  }
  #[cold]
  fn clone_prefix(&self, count: usize) -> Self {
    if count == 0 {
      return Self::new();
    }
    if let Some(v) = &self.spill {
      let n = count.min(v.len());
      return Self { inline: [""; INLINE_PARAM_SLOTS], len: 0, spill: Some(v[..n].to_vec()) };
    }
    let n = count.min(self.len);
    Self { inline: self.inline, len: n, spill: None }
  }

  #[inline]
  fn into_param_values(self, count: usize) -> ParamValues {
    if let Some(v) = self.spill {
      let n = count.min(v.len());
      return if n == 0 { ParamValues::Empty } else { ParamValues::Heap(v.into_iter().take(n).map(Cow::into_owned).collect()) };
    }
    let n = count.min(self.len);
    if n == 0 {
      return ParamValues::Empty;
    }
    let total = self.inline[..n].iter().fold(0usize, |a, s| a.saturating_add(s.len()));
    if total <= INLINE_PARAM_BYTES {
      let (mut buf, mut ranges, mut pos) = ([0u8; INLINE_PARAM_BYTES], [(0u16, 0u16); INLINE_PARAM_SLOTS], 0usize);
      for i in 0..n {
        let bytes = self.inline[i].as_bytes();
        let end = pos + bytes.len();
        buf[pos..end].copy_from_slice(bytes);
        ranges[i] = (pos as u16, end as u16);
        pos = end;
      }
      return ParamValues::Inline { buf, ranges, len: n as u8 };
    }
    ParamValues::Heap(self.inline[..n].iter().map(|&s| String::from(s)).collect())
  }
}

const STANDARD_METHOD_NAMES: [&str; 9] = ["CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"];
#[derive(Default)]
struct AllowedMethods<'a> {
  standard_mask: u16,
  custom: Vec<&'a str>,
}
impl<'a> AllowedMethods<'a> {
  #[inline]
  fn is_empty(&self) -> bool {
    self.standard_mask == 0 && self.custom.is_empty()
  }
  #[inline]
  fn add(&mut self, method: &'a Method) {
    let bits = match method {
      Method::Connect => 1 << 0,
      Method::Delete => 1 << 1,
      Method::Get => (1 << 2) | (1 << 3),
      Method::Head => 1 << 3,
      Method::Options => 1 << 4,
      Method::Patch => 1 << 5,
      Method::Post => 1 << 6,
      Method::Put => 1 << 7,
      Method::Trace => 1 << 8,
      Method::Other(s) => return self.custom.push(s.as_str()),
    };
    self.standard_mask |= bits;
  }
  #[cold]
  fn to_allow_header(&self) -> String {
    let mut names = Vec::with_capacity(self.standard_mask.count_ones() as usize + self.custom.len());
    let mut mask = self.standard_mask;
    while mask != 0 {
      names.push(STANDARD_METHOD_NAMES[mask.trailing_zeros() as usize]);
      mask &= mask - 1;
    }
    if !self.custom.is_empty() {
      names.extend_from_slice(&self.custom);
      names.sort_unstable();
      names.dedup();
    }
    names.join(", ")
  }
}

struct RouteEntry<H> {
  handler: H,
  param_names: Option<Arc<[Box<str>]>>,
}
struct FallbackMatch<'a, 'p, H> {
  entry: &'a RouteEntry<H>,
  values: MatchValues<'p>,
}
impl<'a, 'p, H> FallbackMatch<'a, 'p, H> {
  #[cold]
  fn capture(entry: &'a RouteEntry<H>, values: &MatchValues<'p>) -> Box<Self> {
    let count = entry.param_names.as_deref().map_or(0, |n| n.len());
    Box::new(Self { entry, values: values.clone_prefix(count) })
  }
}
struct TrieNode<H> {
  static_children: Vec<(Box<str>, TrieNode<H>)>,
  param_child: Option<Box<TrieNode<H>>>,
  wildcard_child: Option<Box<TrieNode<H>>>,
  exact_handlers: Vec<(Method, RouteEntry<H>)>,
  any_handler: Option<RouteEntry<H>>,
  fallback: Option<Box<RouteEntry<H>>>,
}
impl<H> Default for TrieNode<H> {
  fn default() -> Self {
    Self { static_children: Vec::new(), param_child: None, wildcard_child: None, exact_handlers: Vec::new(), any_handler: None, fallback: None }
  }
}

fn combine_param_names(prefix: &[Box<str>], existing: Option<Arc<[Box<str>]>>) -> Option<Arc<[Box<str>]>> {
  if prefix.is_empty() {
    return existing;
  }
  let mut names = Vec::with_capacity(prefix.len() + existing.as_deref().map_or(0, |e| e.len()));
  names.extend(prefix.iter().cloned());
  if let Some(ex) = existing {
    names.extend(ex.iter().cloned());
  }
  Some(Arc::from(names))
}

impl<H> TrieNode<H> {
  fn upsert_exact(&mut self, method: Method, entry: RouteEntry<H>) {
    if let Some((_, e)) = self.exact_handlers.iter_mut().find(|(m, _)| *m == method) {
      *e = entry;
    } else {
      self.exact_handlers.push((method, entry));
    }
  }

  fn get_or_insert_static(&mut self, seg: &str) -> &mut Self {
    if let Some(i) = self.static_children.iter().position(|(k, _)| &**k == seg) {
      return &mut self.static_children[i].1;
    }
    self.static_children.push((Box::from(seg), Self::default()));
    let last = self.static_children.len() - 1;
    &mut self.static_children[last].1
  }

  #[inline]
  fn find_static(&self, seg: &str) -> Option<&Self> {
    let sb = seg.as_bytes();
    self.static_children.iter().find(|(k, _)| k.as_bytes() == sb).map(|(_, c)| c)
  }

  fn insert(&mut self, path: &str, method: RouteMethod, handler: H) {
    let mut params = Vec::new();
    let leaf = self.walk_mut(path, &mut params);
    let entry = RouteEntry { handler, param_names: (!params.is_empty()).then(|| Arc::<[Box<str>]>::from(params)) };
    match method {
      RouteMethod::Any => leaf.any_handler = Some(entry),
      RouteMethod::Exact(m) => leaf.upsert_exact(m, entry),
    }
  }
  fn walk_mut(&mut self, mut path: &str, params: &mut Vec<Box<str>>) -> &mut Self {
    let mut cur = self;
    while let Some((first, rest)) = split_seg(trim_slashes(path)) {
      match parse_segment(first) {
        SegmentKind::Static(lit) => {
          cur = cur.get_or_insert_static(lit);
          path = rest;
        }
        SegmentKind::Param(name) => {
          params.push(Box::from(name));
          cur = cur.param_child.get_or_insert_with(Default::default);
          path = rest;
        }
        SegmentKind::Wildcard(name) => {
          params.push(Box::from(name));
          return cur.wildcard_child.get_or_insert_with(Default::default);
        }
      }
    }
    cur
  }
  fn map_handlers(self, wrap: &impl Fn(H) -> H) -> Self {
    Self {
      static_children: self.static_children.into_iter().map(|(k, v)| (k, v.map_handlers(wrap))).collect(),
      param_child: self.param_child.map(|c| Box::new(c.map_handlers(wrap))),
      wildcard_child: self.wildcard_child.map(|c| Box::new(c.map_handlers(wrap))),
      exact_handlers: self.exact_handlers.into_iter().map(|(m, e)| (m, RouteEntry { handler: wrap(e.handler), param_names: e.param_names })).collect(),
      any_handler: self.any_handler.map(|e| RouteEntry { handler: wrap(e.handler), param_names: e.param_names }),
      fallback: self.fallback.map(|e| Box::new(RouteEntry { handler: wrap(e.handler), param_names: e.param_names })),
    }
  }
  fn merge_from(&mut self, other: Self, prefix: &[Box<str>]) {
    for (m, mut entry) in other.exact_handlers {
      entry.param_names = combine_param_names(prefix, entry.param_names);
      self.upsert_exact(m, entry);
    }
    if let Some(mut entry) = other.any_handler {
      entry.param_names = combine_param_names(prefix, entry.param_names);
      self.any_handler = Some(entry);
    }
    if let Some(mut entry) = other.fallback {
      entry.param_names = combine_param_names(prefix, entry.param_names);
      self.fallback = Some(entry);
    }
    for (seg, child) in other.static_children {
      self.get_or_insert_static(&seg).merge_from(child, prefix);
    }
    if let Some(child) = other.param_child {
      self.param_child.get_or_insert_with(Default::default).merge_from(*child, prefix);
    }
    if let Some(child) = other.wildcard_child {
      self.wildcard_child.get_or_insert_with(Default::default).merge_from(*child, prefix);
    }
  }
  #[inline]
  fn match_leaf<'a>(&'a self, method: &Method, allowed: &mut AllowedMethods<'a>) -> Option<(&'a RouteEntry<H>, bool)> {
    if let Some((_, e)) = self.exact_handlers.iter().find(|(m, _)| m == method) {
      return Some((e, false));
    }
    if *method == Method::Head
      && let Some((_, e)) = self.exact_handlers.iter().find(|(m, _)| *m == Method::Get)
    {
      return Some((e, true));
    }
    if let Some(e) = self.any_handler.as_ref() {
      return Some((e, false));
    }
    for (m, _) in &self.exact_handlers {
      allowed.add(m);
    }
    None
  }
  #[inline]
  fn has_children(&self) -> bool {
    !self.static_children.is_empty() || self.param_child.is_some() || self.wildcard_child.is_some()
  }

  #[cold]
  fn resolve_wildcard_nested<'a, 'p>(
    &'a self, rem: &'p str, method: &Method, values: &mut MatchValues<'p>, allowed: &mut AllowedMethods<'a>, fallback: &mut Option<Box<FallbackMatch<'a, 'p, H>>>,
  ) -> Option<(&'a RouteEntry<H>, bool)> {
    let mark = values.len();
    let mut scan = rem;
    while let Some((seg, next_tail)) = split_seg(scan) {
      let consumed = rem.len() - scan.len();
      values.push_cow(if consumed == 0 { Cow::Borrowed("") } else { normalize_wildcard(&rem[..consumed]) });
      let child_mark = values.len();
      if let Some(child) = self.find_static(seg) {
        if let Some(hit) = child.resolve(next_tail, method, values, allowed, fallback) {
          return Some(hit);
        }
        values.truncate(child_mark);
      }
      if let Some(child) = &self.param_child {
        values.push_str(seg);
        if let Some(hit) = child.resolve(next_tail, method, values, allowed, fallback) {
          return Some(hit);
        }
        values.truncate(child_mark);
      }
      if let Some(child) = &self.wildcard_child {
        if child.has_children() {
          if let Some(hit) = child.resolve_wildcard_nested(scan, method, values, allowed, fallback) {
            return Some(hit);
          }
        } else if let Some(hit) = child.match_leaf(method, allowed) {
          values.push_cow(normalize_wildcard(scan));
          return Some(hit);
        } else if fallback.is_none()
          && let Some(fb) = child.fallback.as_ref()
        {
          values.push_cow(normalize_wildcard(scan));
          *fallback = Some(FallbackMatch::capture(fb, values));
        }
      }
      values.truncate(mark);
      scan = trim_slashes(next_tail);
    }
    if let Some(hit) = self.match_leaf(method, allowed) {
      values.push_cow(normalize_wildcard(rem));
      return Some(hit);
    }
    if fallback.is_none()
      && let Some(fb) = self.fallback.as_ref()
    {
      values.push_cow(normalize_wildcard(rem));
      *fallback = Some(FallbackMatch::capture(fb, values));
      values.truncate(mark);
    }
    None
  }

  fn resolve<'a, 'p>(
    &'a self, mut rem: &'p str, method: &Method, values: &mut MatchValues<'p>, allowed: &mut AllowedMethods<'a>, fallback: &mut Option<Box<FallbackMatch<'a, 'p, H>>>,
  ) -> Option<(&'a RouteEntry<H>, bool)> {
    let mut node = self;
    loop {
      rem = trim_slashes(rem);
      let Some((head, tail)) = split_seg(rem) else {
        if let Some(hit) = node.match_leaf(method, allowed) {
          return Some(hit);
        }
        if let Some(child) = &node.wildcard_child {
          if let Some(hit) = child.match_leaf(method, allowed) {
            values.push_str("");
            return Some(hit);
          }
          if fallback.is_none()
            && let Some(fb) = child.fallback.as_ref()
          {
            let mark = values.len();
            values.push_str("");
            *fallback = Some(FallbackMatch::capture(fb, values));
            values.truncate(mark);
          }
        }
        if fallback.is_none()
          && let Some(fb) = node.fallback.as_ref()
        {
          *fallback = Some(FallbackMatch::capture(fb, values));
        }
        return None;
      };
      // Iterative fast path when only static children exist (no backtracking needed).
      if node.param_child.is_none() && node.wildcard_child.is_none() && node.fallback.is_none() {
        node = node.find_static(head)?;
        rem = tail;
        continue;
      }
      let mark = values.len();
      if let Some(child) = node.find_static(head) {
        if let Some(hit) = child.resolve(tail, method, values, allowed, fallback) {
          return Some(hit);
        }
        values.truncate(mark);
      }
      if let Some(child) = &node.param_child {
        values.push_str(head);
        if let Some(hit) = child.resolve(tail, method, values, allowed, fallback) {
          return Some(hit);
        }
        values.truncate(mark);
      }
      if let Some(child) = &node.wildcard_child {
        if child.has_children() {
          if let Some(hit) = child.resolve_wildcard_nested(rem, method, values, allowed, fallback) {
            return Some(hit);
          }
          values.truncate(mark);
        } else if let Some(hit) = child.match_leaf(method, allowed) {
          values.push_cow(normalize_wildcard(rem));
          return Some(hit);
        } else if fallback.is_none()
          && let Some(fb) = child.fallback.as_ref()
        {
          values.push_cow(normalize_wildcard(rem));
          *fallback = Some(FallbackMatch::capture(fb, values));
          values.truncate(mark);
        }
      }
      if fallback.is_none()
        && let Some(fb) = node.fallback.as_ref()
      {
        *fallback = Some(FallbackMatch::capture(fb, values));
      }
      return None;
    }
  }
}

#[inline]
fn build_route_params(names: &Option<Arc<[Box<str>]>>, values: MatchValues<'_>) -> RouteParams {
  names.as_ref().map_or_else(RouteParams::default, |n| RouteParams { names: Some(Arc::clone(n)), values: values.into_param_values(n.len()) })
}

#[cold]
fn method_not_allowed_response(allowed: &AllowedMethods<'_>) -> Response {
  Response::method_not_allowed("Method Not Allowed").header("allow", allowed.to_allow_header())
}

fn dispatch_middlewares(mws: &[RouteMiddleware], req: Request, params: RouteParams, leaf: RouteNext<'_>) -> Response {
  match mws {
    [] => leaf(req, params),
    [first, rest @ ..] => first(req, params, &|r, p| dispatch_middlewares(rest, r, p, leaf)),
  }
}

fn dispatch_streaming_middlewares(mws: &[StreamingRouteMiddleware], req: StreamingRequest, params: RouteParams, writer: ResponseWriter, leaf: StreamingRouteNext<'_>) -> Result<(), HttpError> {
  match mws {
    [] => leaf(req, params, writer),
    [first, rest @ ..] => first(req, params, writer, &|r, p, w| dispatch_streaming_middlewares(rest, r, p, w, leaf)),
  }
}

#[inline]
fn run_middlewares(mws: &[RouteMiddleware], req: Request, params: RouteParams, leaf: impl Fn(Request, RouteParams) -> Response) -> Response {
  if mws.is_empty() { leaf(req, params) } else { dispatch_middlewares(mws, req, params, &leaf) }
}

#[inline]
fn run_streaming_middlewares(
  mws: &[StreamingRouteMiddleware], req: StreamingRequest, params: RouteParams, writer: ResponseWriter, leaf: impl Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>,
) -> Result<(), HttpError> {
  if mws.is_empty() { leaf(req, params, writer) } else { dispatch_streaming_middlewares(mws, req, params, writer, &leaf) }
}

pub type RouteHandler = Box<dyn Fn(Request, RouteParams) -> Response>;
pub type RouteNext<'a> = &'a dyn Fn(Request, RouteParams) -> Response;
pub type RouteMiddleware = Arc<dyn Fn(Request, RouteParams, RouteNext<'_>) -> Response>;
pub type StreamingRouteHandler = Box<dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>>;
pub type StreamingRouteNext<'a> = &'a dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>;
pub type StreamingRouteMiddleware = Arc<dyn Fn(StreamingRequest, RouteParams, ResponseWriter, StreamingRouteNext<'_>) -> Result<(), HttpError>>;

macro_rules! define_router {
  (
    $name:ident, $handler_ty:ty, $mw_ty:ty, $fn_ty:tt, $mw_fn_ty:tt, [$($r_gen:ident : $r_bound:path),*], $ret_ty:ty;
    box_handler($bh:ident) => $box_expr:expr;
    arc_mw($amw:ident) => $arc_expr:expr;
    wrap_handler($mws:ident, $h:ident) => $wrap_expr:expr;
    handle($self:ident, $req:ident: $req_ty:ty $(, $w:ident: $w_ty:ty)?) -> $h_ret:ty {
      found($e:ident, $p:ident, $strip:ident) => $found:expr,
      fallback($fb:ident, $fb_p:ident) => $fb_expr:expr,
      err($r:ident) => $err:expr
    }
  ) => {
    #[derive(Default)]
    pub struct $name {
      root: TrieNode<$handler_ty>,
      middlewares: Vec<$mw_ty>,
    }
    impl $name {
      pub fn new() -> Self {
        Self::default()
      }

      pub fn merge(&mut self, other: Self) -> &mut Self {
        self.nest("", other)
      }

      pub fn route<$($r_gen: $r_bound + 'static,)* F: Fn$fn_ty -> $ret_ty + 'static>(&mut self, method: Method, path: &str, $bh: F) -> &mut Self {
        self.root.insert(strip_query(path), RouteMethod::Exact(method), $box_expr);
        self
      }

      pub fn any<$($r_gen: $r_bound + 'static,)* F: Fn$fn_ty -> $ret_ty + 'static>(&mut self, path: &str, $bh: F) -> &mut Self {
        self.root.insert(strip_query(path), RouteMethod::Any, $box_expr);
        self
      }

      pub fn fallback<$($r_gen: $r_bound + 'static,)* F: Fn$fn_ty -> $ret_ty + 'static>(&mut self, $bh: F) -> &mut Self {
        self.root.fallback = Some(Box::new(RouteEntry { handler: $box_expr, param_names: None }));
        self
      }

      pub fn middleware<$($r_gen: $r_bound + 'static,)* M: Fn$mw_fn_ty -> $ret_ty + 'static>(&mut self, $amw: M) -> &mut Self {
        self.middlewares.push($arc_expr);
        self
      }

      pub fn layer<$($r_gen: $r_bound + 'static,)* M: Fn$mw_fn_ty -> $ret_ty + 'static>(&mut self, mw: M) -> &mut Self {
        self.middleware(mw)
      }

      pub fn nest(&mut self, prefix: &str, sub: Self) -> &mut Self {
        let sub_root = if sub.middlewares.is_empty() {
          sub.root
        } else {
          let $mws: Arc<[$mw_ty]> = Arc::from(sub.middlewares);
          sub.root.map_handlers(&|$h| $wrap_expr)
        };
        let mut params = Vec::new();
        self.root.walk_mut(strip_query(prefix), &mut params).merge_from(sub_root, &params);
        self
      }

      define_router!(@verbs $fn_ty, [$($r_gen : $r_bound),*], $ret_ty; get => Get, post => Post, put => Put, patch => Patch, delete => Delete, head => Head, options => Options);

      pub fn handle(&$self, $req: $req_ty $(, $w: $w_ty)?) -> $h_ret {
        let (mut values, mut allowed, mut fb) = (MatchValues::new(), AllowedMethods::default(), None);
        if let Some(($e, $strip)) = $self.root.resolve($req.path(), &$req.method, &mut values, &mut allowed, &mut fb) {
          let $p = build_route_params(&$e.param_names, values);
          $found
        } else if !allowed.is_empty() {
          let $r = method_not_allowed_response(&allowed);
          $err
        } else if let Some(fb_match) = fb {
          let $fb = &fb_match.entry.handler;
          let $fb_p = build_route_params(&fb_match.entry.param_names, fb_match.values);
          $fb_expr
        } else {
          let $r = Response::not_found("Not Found");
          $err
        }
      }
    }
  };
  (@verbs $fn_ty:tt, [$r_gen:ident : $r_bound:path], $ret_ty:ty; $($verb_fn:ident => $verb_var:ident),+) => {
    $(
      pub fn $verb_fn<$r_gen: $r_bound + 'static, F: Fn$fn_ty -> $ret_ty + 'static>(&mut self, path: &str, handler: F) -> &mut Self {
        self.route(Method::$verb_var, path, handler)
      }
    )+
  };
  (@verbs $fn_ty:tt, [], $ret_ty:ty; $($verb_fn:ident => $verb_var:ident),+) => {
    $(
      pub fn $verb_fn<F: Fn$fn_ty -> $ret_ty + 'static>(&mut self, path: &str, handler: F) -> &mut Self {
        self.route(Method::$verb_var, path, handler)
      }
    )+
  };
}

define_router!(
  Router, RouteHandler, RouteMiddleware, (Request, RouteParams), (Request, RouteParams, RouteNext<'_>), [R: IntoResponse], R;
  box_handler(handler) => Box::new(move |req, params| handler(req, params).into_response());
  arc_mw(mw) => Arc::new(move |req, params, next| mw(req, params, next).into_response());
  wrap_handler(mws, h) => {
    let mws = Arc::clone(&mws);
    Box::new(move |req, params| dispatch_middlewares(&mws, req, params, &*h))
  };
  handle(self, request: Request) -> Response {
    found(e, params, strip) => run_middlewares(&self.middlewares, request, params, |req, p| {
      let mut resp = (e.handler)(req, p);
      if strip {
        resp.body.clear();
        resp.trailers = None;
      }
      resp
    }),
    fallback(fb, params) => run_middlewares(&self.middlewares, request, params, fb),
    err(resp) => run_middlewares(&self.middlewares, request, RouteParams::default(), |_, _| resp.clone())
  }
);
define_router!(
  StreamingRouter, StreamingRouteHandler, StreamingRouteMiddleware, (StreamingRequest, RouteParams, ResponseWriter), (StreamingRequest, RouteParams, ResponseWriter, StreamingRouteNext<'_>), [], Result<(), HttpError>;
  box_handler(handler) => Box::new(handler);
  arc_mw(mw) => Arc::new(mw);
  wrap_handler(mws, h) => {
    let mws = Arc::clone(&mws);
    Box::new(move |req, params, writer| dispatch_streaming_middlewares(&mws, req, params, writer, &*h))
  };
  handle(self, request: StreamingRequest, writer: ResponseWriter) -> Result<(), HttpError> {
    found(e, params, strip) => {
      let writer = if strip { writer.suppress_body() } else { writer };
      run_streaming_middlewares(&self.middlewares, request, params, writer, |r, p, w| (e.handler)(r, p, w))
    },
    fallback(fb, params) => run_streaming_middlewares(&self.middlewares, request, params, writer, fb),
    err(resp) => run_streaming_middlewares(&self.middlewares, request, RouteParams::default(), writer, |_, _, w| w.send(resp.clone()))
  }
);

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
impl StreamingRouter {
  pub fn handle_buffered(&self, request: Request) -> Result<Response, HttpError> {
    let (req, writer, slot) = crate::wasi_http::into_in_memory_streaming(request);
    self.handle(req, writer)?;
    slot.borrow_mut().take().ok_or_else(|| HttpError::Transport(String::from("streaming HTTP handler returned without starting a response")))
  }
}
