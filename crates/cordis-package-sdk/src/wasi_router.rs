//! Compact `#![no_std]` + `alloc` segment-trie HTTP router for WASI HTTP (`wasi:http@0.2.0`).
use crate::wasi_http::{HttpError, IntoResponse, Method, Request, Response, ResponseWriter, StreamingRequest};
use alloc::{borrow::Cow, boxed::Box, format, string::String, sync::Arc, vec::Vec};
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
  fn len(&self) -> usize {
    match self {
      Self::Empty => 0,
      Self::Inline(_, _, len) => usize::from(*len),
      Self::Heap(v) => v.len(),
    }
  }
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

#[inline]
fn strip_query(path: &str) -> &str {
  path.split_once('?').map_or(path, |(p, _)| p)
}
#[inline(always)]
fn split_seg(rem: &str) -> Option<(&str, &str)> {
  (!rem.is_empty()).then(|| rem.split_once('/').unwrap_or((rem, "")))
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

enum MatchValues<'p> {
  Inline([&'p str; INLINE_PARAM_SLOTS], usize),
  Heap(Vec<Cow<'p, str>>),
}
impl<'p> MatchValues<'p> {
  #[inline(always)]
  const fn new() -> Self {
    Self::Inline([""; INLINE_PARAM_SLOTS], 0)
  }
  #[inline(always)]
  fn len(&self) -> usize {
    match self {
      Self::Inline(_, n) => *n,
      Self::Heap(v) => v.len(),
    }
  }
  #[cold]
  fn spill_push(&mut self, val: Cow<'p, str>) {
    if let Self::Inline(buf, n) = self {
      *self = Self::Heap(buf[..*n].iter().map(|&s| Cow::Borrowed(s)).chain(core::iter::once(val)).collect());
    } else if let Self::Heap(v) = self {
      v.push(val);
    }
  }
  #[inline(always)]
  fn push_borrowed(&mut self, s: &'p str) {
    if let Self::Inline(buf, n) = self
      && *n < INLINE_PARAM_SLOTS
    {
      buf[*n] = s;
      *n += 1;
      return;
    }
    self.spill_push(Cow::Borrowed(s));
  }
  #[inline(always)]
  fn push(&mut self, val: Cow<'p, str>) {
    match val {
      Cow::Borrowed(s) => self.push_borrowed(s),
      Cow::Owned(_) => self.spill_push(val),
    }
  }
  #[inline(always)]
  fn truncate(&mut self, mark: usize) {
    match self {
      Self::Inline(_, n) => *n = (*n).min(mark),
      Self::Heap(v) => v.truncate(mark),
    }
  }
  #[cold]
  fn clone_prefix(&self, c: usize) -> Self {
    match self {
      _ if c == 0 => Self::new(),
      Self::Inline(b, n) => Self::Inline(*b, c.min(*n)),
      Self::Heap(v) => Self::Heap(v[..c.min(v.len())].to_vec()),
    }
  }
  #[inline]
  fn into_param_values(self, count: usize) -> ParamValues {
    let n = count.min(self.len());
    if n == 0 {
      return ParamValues::Empty;
    }
    match self {
      Self::Heap(v) => ParamValues::Heap(v.into_iter().take(n).map(Cow::into_owned).collect()),
      Self::Inline(inline, _) => {
        if inline[..n].iter().fold(0usize, |a, s| a.saturating_add(s.len())) > INLINE_PARAM_BYTES {
          return ParamValues::Heap(inline[..n].iter().map(|&s| String::from(s)).collect());
        }
        let (mut buf, mut ends, mut pos) = ([0u8; INLINE_PARAM_BYTES], [0u8; INLINE_PARAM_SLOTS], 0usize);
        for (i, s) in inline[..n].iter().enumerate() {
          buf[pos..pos + s.len()].copy_from_slice(s.as_bytes());
          pos += s.len();
          ends[i] = pos as u8;
        }
        ParamValues::Inline(buf, ends, n as u8)
      }
    }
  }
}

const STANDARD_METHOD_NAMES: [&str; 9] = ["CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"];
#[derive(Default)]
struct AllowedMethods<'a> {
  mask: u16,
  custom: Vec<&'a str>,
}
impl<'a> AllowedMethods<'a> {
  #[inline]
  fn is_empty(&self) -> bool {
    self.mask == 0 && self.custom.is_empty()
  }
  #[cold]
  fn add(&mut self, method: &'a Method) {
    if let Ok(i) = STANDARD_METHOD_NAMES.binary_search(&method.as_str()) {
      self.mask |= (1 << i) | if i == 2 { 1 << 3 } else { 0 };
    } else {
      self.custom.push(method.as_str());
    }
  }
  #[cold]
  fn to_allow_header(&self) -> String {
    let mut names: Vec<&str> = (0..STANDARD_METHOD_NAMES.len()).filter(|&i| (self.mask & (1 << i)) != 0).map(|i| STANDARD_METHOD_NAMES[i]).collect();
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
type FallbackMatch<'a, 'p, H> = (&'a RouteEntry<H>, MatchValues<'p>);
struct MatchCtx<'a, 'p, 'm, H> {
  method: &'m Method,
  values: MatchValues<'p>,
  allowed: AllowedMethods<'a>,
  fallback: Option<Box<FallbackMatch<'a, 'p, H>>>,
}
impl<'a, 'p, H> MatchCtx<'a, 'p, '_, H> {
  #[cold]
  fn record_fb(&mut self, fb: &'a RouteEntry<H>) {
    self.fallback = Some(Box::new((fb, self.values.clone_prefix(fb.param_names.as_deref().map_or(0, |n| n.len())))));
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
  #[inline(always)]
  fn find_static(&self, seg: &str) -> Option<&Self> {
    let sb = seg.as_bytes();
    self.static_children.iter().find(|(k, _)| k.as_bytes() == sb).map(|(_, c)| c)
  }
  fn insert(&mut self, path: &str, method: Option<Method>, handler: H) {
    let mut params = Vec::new();
    let leaf = self.walk_mut(path, &mut params);
    let entry = RouteEntry { handler, param_names: (!params.is_empty()).then(|| Arc::<[Box<str>]>::from(params)) };
    if let Some(m) = method {
      leaf.upsert_exact(m, entry);
    } else {
      leaf.any_handler = Some(entry);
    }
  }
  fn walk_mut(&mut self, mut path: &str, params: &mut Vec<Box<str>>) -> &mut Self {
    let mut cur = self;
    while let Some((seg, rest)) = split_seg(path.trim_start_matches('/')) {
      let brace = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')).filter(|s| !s.is_empty());
      if let Some(r) = brace.and_then(|s| s.strip_prefix('*')).or_else(|| seg.strip_prefix('*')) {
        params.push(Box::from(if r.is_empty() { "*" } else { r }));
        return cur.wildcard_child.get_or_insert_with(Default::default);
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
  fn map_handlers(self, wrap: &impl Fn(H) -> H) -> Self {
    let map_e = |e: RouteEntry<H>| RouteEntry { handler: wrap(e.handler), param_names: e.param_names };
    Self {
      static_children: self.static_children.into_iter().map(|(k, v)| (k, v.map_handlers(wrap))).collect(),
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
    if let Some(e) = other.any_handler {
      self.any_handler = Some(prepend(e));
    }
    if let Some(e) = other.fallback {
      self.fallback = Some(Box::new(prepend(*e)));
    }
    other.static_children.into_iter().for_each(|(seg, child)| self.get_or_insert_static(&seg).merge_from(child, prefix));
    for (dst, src) in [(&mut self.param_child, other.param_child), (&mut self.wildcard_child, other.wildcard_child)] {
      if let Some(c) = src {
        dst.get_or_insert_with(Default::default).merge_from(*c, prefix);
      }
    }
  }
  #[inline(always)]
  fn match_leaf<'a>(&'a self, ctx: &mut MatchCtx<'a, '_, '_, H>) -> Option<(&'a RouteEntry<H>, bool)> {
    if let Some((_, e)) = self.exact_handlers.iter().find(|(m, _)| m == ctx.method) {
      return Some((e, false));
    }
    if *ctx.method == Method::Head
      && let Some((_, e)) = self.exact_handlers.iter().find(|(m, _)| *m == Method::Get)
    {
      return Some((e, true));
    }
    if let Some(e) = self.any_handler.as_ref() {
      return Some((e, false));
    }
    self.exact_handlers.iter().for_each(|(m, _)| ctx.allowed.add(m));
    None
  }
  #[inline(always)]
  fn match_wildcard_leaf<'a, 'p>(&'a self, tail: Cow<'p, str>, ctx: &mut MatchCtx<'a, 'p, '_, H>) -> Option<(&'a RouteEntry<H>, bool)> {
    if let Some(hit) = self.match_leaf(ctx) {
      ctx.values.push(tail);
      return Some(hit);
    }
    if ctx.fallback.is_none()
      && let Some(fb) = self.fallback.as_ref()
    {
      let mark = ctx.values.len();
      ctx.values.push(tail);
      ctx.record_fb(fb);
      ctx.values.truncate(mark);
    }
    None
  }
  #[inline(always)]
  fn probe_children<'a, 'p>(&'a self, seg: &'p str, next_tail: &'p str, full_rem: &'p str, ctx: &mut MatchCtx<'a, 'p, '_, H>) -> Option<(&'a RouteEntry<H>, bool)> {
    let mark = ctx.values.len();
    if let Some(hit) = self.find_static(seg).and_then(|c| c.resolve(next_tail, ctx)) {
      return Some(hit);
    }
    ctx.values.truncate(mark);
    if let Some(child) = &self.param_child {
      ctx.values.push_borrowed(seg);
      if let Some(hit) = child.resolve(next_tail, ctx) {
        return Some(hit);
      }
      ctx.values.truncate(mark);
    }
    if let Some(child) = &self.wildcard_child {
      let has_kids = !child.static_children.is_empty() || child.param_child.is_some() || child.wildcard_child.is_some();
      return if has_kids { child.resolve_wildcard_nested(full_rem, ctx) } else { child.match_wildcard_leaf(normalize_wildcard(full_rem), ctx) };
    }
    None
  }
  #[cold]
  fn resolve_wildcard_nested<'a, 'p>(&'a self, rem: &'p str, ctx: &mut MatchCtx<'a, 'p, '_, H>) -> Option<(&'a RouteEntry<H>, bool)> {
    let mark = ctx.values.len();
    let mut scan = rem;
    while let Some((seg, next_tail)) = split_seg(scan) {
      let consumed = rem.len() - scan.len();
      ctx.values.push(if consumed == 0 { Cow::Borrowed("") } else { normalize_wildcard(&rem[..consumed]) });
      if let Some(hit) = self.probe_children(seg, next_tail, scan, ctx) {
        return Some(hit);
      }
      ctx.values.truncate(mark);
      scan = next_tail.trim_start_matches('/');
    }
    self.match_wildcard_leaf(normalize_wildcard(rem), ctx)
  }
  #[inline]
  fn resolve<'a, 'p>(&'a self, mut rem: &'p str, ctx: &mut MatchCtx<'a, 'p, '_, H>) -> Option<(&'a RouteEntry<H>, bool)> {
    let mut node = self;
    loop {
      while let Some(r) = rem.strip_prefix('/') {
        rem = r;
      }
      if let Some((head, tail)) = split_seg(rem) {
        if node.fallback.is_none() && node.wildcard_child.is_none() {
          if node.param_child.is_none()
            && let Some(c) = node.find_static(head)
          {
            (node, rem) = (c, tail);
            continue;
          }
          if node.static_children.is_empty()
            && let Some(c) = node.param_child.as_deref()
          {
            ctx.values.push_borrowed(head);
            (node, rem) = (c, tail);
            continue;
          }
        }
        if let Some(hit) = node.probe_children(head, tail, rem, ctx) {
          return Some(hit);
        }
      } else if let Some(hit) = node.match_leaf(ctx).or_else(|| node.wildcard_child.as_ref()?.match_wildcard_leaf(Cow::Borrowed(""), ctx)) {
        return Some(hit);
      }
      if ctx.fallback.is_none()
        && let Some(fb) = node.fallback.as_ref()
      {
        ctx.record_fb(fb);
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

pub type RouteHandler = Box<dyn Fn(Request, RouteParams) -> Response>;
pub type RouteNext<'a> = &'a dyn Fn(Request, RouteParams) -> Response;
pub type RouteMiddleware = Arc<dyn Fn(Request, RouteParams, RouteNext<'_>) -> Response>;
pub type StreamingRouteHandler = Box<dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>>;
pub type StreamingRouteNext<'a> = &'a dyn Fn(StreamingRequest, RouteParams, ResponseWriter) -> Result<(), HttpError>;
pub type StreamingRouteMiddleware = Arc<dyn Fn(StreamingRequest, RouteParams, ResponseWriter, StreamingRouteNext<'_>) -> Result<(), HttpError>>;

macro_rules! define_router {
  (
    $name:ident, $handler_ty:ty, $mw_ty:ty, $next_ty:ty, ($($arg:ident : $aty:ty),+), [$($r_gen:ident : $r_bound:path),*], $ret_ty:ty, $h_ret:ty;
    box_handler($bh:ident) => $box_expr:expr;
    arc_mw($amw:ident) => $arc_expr:expr;
    handle($self:ident, $req:ident: $req_ty:ty $(, $w:ident: $w_ty:ty)?) {
      found($e:ident, $p:ident, $strip:ident) => $found:expr,
      fallback($fb:ident, $fb_p:ident) => $fb_expr:expr,
      err($r:ident) => $err:expr
    }
  ) => {
    #[derive(Default)]
    pub struct $name { root: TrieNode<$handler_ty>, middlewares: Vec<$mw_ty> }
    impl $name {
      fn dispatch_mw(mws: &[$mw_ty], $($arg: $aty),+, leaf: $next_ty) -> $h_ret {
        match mws { [] => leaf($($arg),+), [first, rest @ ..] => first($($arg),+, &|$($arg),+| Self::dispatch_mw(rest, $($arg),+, leaf)) }
      }
      #[inline]
      fn run_mw(&self, $($arg: $aty),+, leaf: impl Fn($($aty),+) -> $h_ret) -> $h_ret {
        if self.middlewares.is_empty() { leaf($($arg),+) } else { Self::dispatch_mw(&self.middlewares, $($arg),+, &leaf) }
      }
      pub fn new() -> Self { Self::default() }
      pub fn merge(&mut self, other: Self) -> &mut Self { self.nest("", other) }
      pub fn route<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, method: Method, path: &str, $bh: F) -> &mut Self {
        self.root.insert(strip_query(path), Some(method), $box_expr); self
      }
      pub fn any<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, path: &str, $bh: F) -> &mut Self {
        self.root.insert(strip_query(path), None, $box_expr); self
      }
      pub fn fallback<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, $bh: F) -> &mut Self {
        self.root.fallback = Some(Box::new(RouteEntry { handler: $box_expr, param_names: None })); self
      }
      pub fn middleware<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, $next_ty) -> $ret_ty + 'static>(&mut self, $amw: M) -> &mut Self {
        self.middlewares.push($arc_expr); self
      }
      pub fn layer<$($r_gen: $r_bound + 'static,)* M: Fn($($aty),+, $next_ty) -> $ret_ty + 'static>(&mut self, mw: M) -> &mut Self { self.middleware(mw) }
      pub fn nest(&mut self, prefix: &str, sub: Self) -> &mut Self {
        let sub_root = if sub.middlewares.is_empty() { sub.root } else {
          let mws: Arc<[$mw_ty]> = Arc::from(sub.middlewares);
          sub.root.map_handlers(&|h| { let mws = Arc::clone(&mws); Box::new(move |$($arg),+| Self::dispatch_mw(&mws, $($arg),+, &*h)) })
        };
        let mut params = Vec::new();
        self.root.walk_mut(strip_query(prefix), &mut params).merge_from(sub_root, &params);
        self
      }
      define_router!(@verbs ($($aty),+), [$($r_gen : $r_bound),*], $ret_ty; get => Get, post => Post, put => Put, patch => Patch, delete => Delete, head => Head, options => Options);
      #[inline]
      pub fn handle(&$self, $req: $req_ty $(, $w: $w_ty)?) -> $h_ret {
        let mut ctx = MatchCtx { method: &$req.method, values: MatchValues::new(), allowed: AllowedMethods::default(), fallback: None };
        if let Some(($e, $strip)) = $self.root.resolve($req.path(), &mut ctx) {
          let $p = build_route_params(&$e.param_names, ctx.values);
          $found
        } else if !ctx.allowed.is_empty() {
          let $r = method_not_allowed_response(&ctx.allowed);
          $err
        } else if let Some(fb_match) = ctx.fallback {
          let ($fb, $fb_p) = (&fb_match.0.handler, build_route_params(&fb_match.0.param_names, fb_match.1));
          $fb_expr
        } else {
          let $r = Response::not_found("Not Found");
          $err
        }
      }
    }
  };
  (@verbs ($($aty:ty),+), [$($r_gen:ident : $r_bound:path),*], $ret_ty:ty;) => {};
  (@verbs ($($aty:ty),+), [$($r_gen:ident : $r_bound:path),*], $ret_ty:ty; $verb_fn:ident => $verb_var:ident $(, $rest_fn:ident => $rest_var:ident)*) => {
    pub fn $verb_fn<$($r_gen: $r_bound + 'static,)* F: Fn($($aty),+) -> $ret_ty + 'static>(&mut self, path: &str, handler: F) -> &mut Self { self.route(Method::$verb_var, path, handler) }
    define_router!(@verbs ($($aty),+), [$($r_gen : $r_bound),*], $ret_ty; $($rest_fn => $rest_var),*);
  };
}

define_router!(
  Router, RouteHandler, RouteMiddleware, RouteNext<'_>, (req: Request, params: RouteParams), [R: IntoResponse], R, Response;
  box_handler(handler) => Box::new(move |req, params| handler(req, params).into_response());
  arc_mw(mw) => Arc::new(move |req, params, next| mw(req, params, next).into_response());
  handle(self, request: Request) {
    found(e, params, strip) => self.run_mw(request, params, |req, p| {
      let mut resp = (e.handler)(req, p);
      if strip { resp.body.clear(); resp.trailers = None; }
      resp
    }),
    fallback(fb, params) => self.run_mw(request, params, fb),
    err(resp) => self.run_mw(request, RouteParams::default(), |_, _| resp.clone())
  }
);
define_router!(
  StreamingRouter, StreamingRouteHandler, StreamingRouteMiddleware, StreamingRouteNext<'_>, (req: StreamingRequest, params: RouteParams, writer: ResponseWriter), [], Result<(), HttpError>, Result<(), HttpError>;
  box_handler(handler) => Box::new(handler);
  arc_mw(mw) => Arc::new(mw);
  handle(self, request: StreamingRequest, writer: ResponseWriter) {
    found(e, params, strip) => self.run_mw(request, params, if strip { writer.suppress_body() } else { writer }, |r, p, w| (e.handler)(r, p, w)),
    fallback(fb, params) => self.run_mw(request, params, writer, fb),
    err(resp) => self.run_mw(request, RouteParams::default(), writer, |_, _, w| w.send(resp.clone()))
  }
);

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
impl StreamingRouter {
  pub fn handle_buffered(&self, request: Request) -> Result<Response, HttpError> {
    crate::wasi_http::run_in_memory_streaming(request, |req, writer| self.handle(req, writer))
  }
}
