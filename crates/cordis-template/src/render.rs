use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};

use cordis_core::lock;
use cordis_integrity::Blake3Hash;
use cordis_ssr::{
  ErrorMode, FALLBACK, Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError, TemplateValue, find_byte, fragment, h, is_blocked_fragment_id, is_dom_id_attr, is_event_handler_attr,
  is_reserved_cordis_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr, raw, render_stream_with_options, render_to_string_with_options, try_suspense_with_fallback, visit_sanitized_srcset_attr,
  visit_sanitized_url_attr, write_escaped_attr, write_escaped_text,
};
use futures_util::{future::BoxFuture, stream::Stream};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::eval::{EvalEnv, FastVal, MappedProps, Props, SlotTable, SlotVal, VmBudget, eval_expr_prog, push_i64_str, run_frontmatter};
use crate::ir::{
  AsyncSlotProducer, CompiledTemplate, ComponentLibrary, ComponentSlot, DEFAULT_MAX_COMPONENT_DEPTH, EscapeContext, ExecOp, ExecProgram, FastPropArg, GuardedTarget, HostRegistry, SanitizedAttrKind,
  VmLimits, WriteCtx,
};

#[derive(Clone)]
pub(crate) struct ResolvedCall {
  pub(crate) node_idx: u32,
  pub(crate) prop_map: Option<Box<[u16]>>,
}

pub(crate) struct ResolvedNodePlan {
  pub(crate) tpl: Arc<CompiledTemplate>,
  pub(crate) path: Option<Arc<Path>>,
  pub(crate) children: Vec<Option<ResolvedCall>>,
}

#[derive(Default)]
pub(crate) struct ResolvedPlan {
  pub(crate) nodes: Vec<ResolvedNodePlan>,
}

pub(crate) fn build_prop_map(caller_prog: &ExecProgram, comp_props: &[(u32, u32, FastPropArg)], callee_prog: &ExecProgram, has_dup_props: bool, has_props_key: bool) -> Option<Box<[u16]>> {
  if has_dup_props || has_props_key || comp_props.len() <= 1 || comp_props.len() > u16::MAX as usize {
    return None;
  }
  let callee_names = callee_prog.prop_names();
  let mut map = vec![u16::MAX; callee_names.len()];
  for (cid, &(no, nl)) in callee_names.iter().enumerate() {
    let cname = callee_prog.pool_str(no, nl);
    if let Some(src_idx) = comp_props.iter().position(|&(ko, kl, _)| kl == nl && caller_prog.pool_str(ko, kl) == cname) {
      map[cid] = src_idx as u16;
    }
  }
  Some(map.into_boxed_slice())
}

type ScopeMap = HashMap<Arc<str>, (Arc<Path>, Arc<CompiledTemplate>)>;
type ScopedByPath = HashMap<Arc<Path>, ScopeMap>;
type FlatPaths = HashMap<Arc<str>, (Blake3Hash, Arc<Path>)>;
type HashPathTable = HashMap<Blake3Hash, Option<Arc<Path>>>;
type HashPathDelta = HashMap<Blake3Hash, Option<Option<Arc<Path>>>>;

const HASH_PATH_DELTA_LIMIT: usize = 64;

#[derive(Clone, Default)]
struct HashPathMap {
  base: Arc<HashPathTable>,
  delta: Option<Arc<HashPathDelta>>,
}
impl HashPathMap {
  fn from_map(map: HashPathTable) -> Self {
    Self { base: Arc::new(map), delta: None }
  }
  #[inline]
  fn get_path(&self, hash: &Blake3Hash) -> Option<&Path> {
    if let Some(delta) = &self.delta
      && let Some(entry) = delta.get(hash)
    {
      return entry.as_ref().and_then(Option::as_deref);
    }
    self.base.get(hash).and_then(Option::as_deref)
  }
  #[inline]
  fn get_arc_path(&self, hash: &Blake3Hash) -> Option<Arc<Path>> {
    if let Some(delta) = &self.delta
      && let Some(entry) = delta.get(hash)
    {
      return entry.as_ref().and_then(Clone::clone);
    }
    self.base.get(hash).and_then(Clone::clone)
  }
  fn with_patched(&self, updates: impl IntoIterator<Item = (Blake3Hash, Option<Option<Arc<Path>>>)>) -> Self {
    let mut delta = self.delta.as_deref().cloned().unwrap_or_default();
    for (hash, val) in updates {
      if val.is_none() && !self.base.contains_key(&hash) {
        delta.remove(&hash);
      } else {
        delta.insert(hash, val);
      }
    }
    if delta.len() > HASH_PATH_DELTA_LIMIT {
      let mut base = (*self.base).clone();
      for (hash, val) in delta {
        match val {
          Some(path) => {
            base.insert(hash, path);
          }
          None => {
            base.remove(&hash);
          }
        }
      }
      return Self { base: Arc::new(base), delta: None };
    }
    Self { base: Arc::clone(&self.base), delta: (!delta.is_empty()).then(|| Arc::new(delta)) }
  }
}

static EMPTY_BY_PATH: LazyLock<Arc<ScopedByPath>> = LazyLock::new(|| Arc::new(HashMap::new()));
static EMPTY_HASH_PATH: LazyLock<Arc<HashPathTable>> = LazyLock::new(|| Arc::new(HashMap::new()));
static EMPTY_FLAT_PATHS: LazyLock<Arc<FlatPaths>> = LazyLock::new(|| Arc::new(HashMap::new()));

#[derive(Clone, Default)]
pub(crate) struct ScopedComponents {
  root: Option<Arc<Path>>,
  by_path: Arc<ScopedByPath>,
  hash_to_path: HashPathMap,
  flat_paths: Arc<FlatPaths>,
}
impl ScopedComponents {
  pub(crate) fn with_root(root: Option<Arc<Path>>) -> Self {
    Self { root, by_path: Arc::clone(&EMPTY_BY_PATH), hash_to_path: HashPathMap { base: Arc::clone(&EMPTY_HASH_PATH), delta: None }, flat_paths: Arc::clone(&EMPTY_FLAT_PATHS) }
  }
  pub(crate) fn from_parts(root: Option<Arc<Path>>, by_path: ScopedByPath, hash_to_path: HashPathTable, flat_paths: FlatPaths) -> Self {
    Self {
      root,
      by_path: if by_path.is_empty() { Arc::clone(&EMPTY_BY_PATH) } else { Arc::new(by_path) },
      hash_to_path: HashPathMap::from_map(hash_to_path),
      flat_paths: if flat_paths.is_empty() { Arc::clone(&EMPTY_FLAT_PATHS) } else { Arc::new(flat_paths) },
    }
  }
  pub(crate) fn with_patched_hash_paths(&self, updates: impl IntoIterator<Item = (Blake3Hash, Option<Option<Arc<Path>>>)>) -> Self {
    Self { root: None, by_path: Arc::clone(&self.by_path), hash_to_path: self.hash_to_path.with_patched(updates), flat_paths: Arc::clone(&self.flat_paths) }
  }
  #[inline]
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) fn root(&self) -> Option<&Path> {
    self.root.as_deref()
  }
  #[inline]
  pub(crate) fn scope_map(&self, path: &Path) -> Option<&ScopeMap> {
    self.by_path.get(path)
  }
  #[inline]
  pub(crate) fn contains_scope(&self, path: &Path) -> bool {
    self.by_path.contains_key(path)
  }
  #[inline]
  pub(crate) fn resolve_fallback_path(&self, name: &str, hash: &Blake3Hash) -> Option<&Path> {
    self.flat_paths.get(name).filter(|(h, _)| h == hash).map(|(_, p)| p.as_ref()).or_else(|| self.hash_to_path.get_path(hash))
  }
  #[inline]
  pub(crate) fn resolve_fallback_arc_path(&self, name: &str, hash: &Blake3Hash) -> Option<Arc<Path>> {
    self.flat_paths.get(name).filter(|(h, _)| h == hash).map(|(_, p)| Arc::clone(p)).or_else(|| self.hash_to_path.get_arc_path(hash))
  }
  pub(crate) fn any_scoped_component(&self, mut f: impl FnMut(&CompiledTemplate) -> bool) -> bool {
    self.by_path.values().any(|m| m.values().any(|(_, c)| f(c)))
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) fn all_scoped_components(&self, mut f: impl FnMut(&CompiledTemplate) -> bool) -> bool {
    self.by_path.values().flat_map(|m| m.values().map(|(_, c)| c)).all(|c| f(c))
  }
}

#[derive(Clone)]
pub struct RenderContext {
  pub components: Arc<ComponentLibrary>,
  pub hosts: Arc<HostRegistry>,
  pub limits: VmLimits,
  pub options: RenderOptions,
  pub max_component_depth: usize,
  pub async_slots: HashMap<String, AsyncSlotProducer>,
  scoped_components: Option<Arc<ScopedComponents>>,
  cancel: Option<Arc<AtomicBool>>,
}
impl Default for RenderContext {
  fn default() -> Self {
    Self::new()
  }
}
impl RenderContext {
  pub fn new() -> Self {
    Self::from_parts(Arc::new(ComponentLibrary::new()), Arc::new(HostRegistry::new()), VmLimits::default(), RenderOptions::default(), None)
  }
  pub fn with_options(mut self, o: RenderOptions) -> Self {
    self.options = o;
    self
  }
  pub fn with_cancel_flag(mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Self {
    self.cancel = cancel.into();
    self
  }
  pub fn set_cancel_flag(&mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) {
    self.cancel = cancel.into();
  }
  pub fn with_async_slot<F, Fut>(mut self, name: impl Into<String>, producer: F) -> Self
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
  {
    self.async_slots.insert(name.into(), Arc::new(move || Box::pin(producer())));
    self
  }
  pub(crate) fn from_parts(components: Arc<ComponentLibrary>, hosts: Arc<HostRegistry>, limits: VmLimits, options: RenderOptions, scoped_components: Option<Arc<ScopedComponents>>) -> Self {
    Self { components, hosts, limits, options, max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH, async_slots: HashMap::new(), scoped_components, cancel: None }
  }
}

enum Seg {
  Ready(String),
  Shared(Arc<str>),
  Pending(Option<Arc<str>>, AsyncSlotProducer),
}

struct SegBuf {
  buf: String,
  segs: Vec<Seg>,
}
impl SegBuf {
  fn with_capacity(cap: usize) -> Self {
    Self { buf: String::with_capacity(cap), segs: Vec::new() }
  }
  fn new() -> Self {
    Self { buf: String::new(), segs: Vec::new() }
  }
  #[inline]
  fn pos(&self) -> SegPos {
    (self.segs.len(), self.buf.len())
  }
  fn push_seg(&mut self, seg: Seg) {
    if !self.buf.is_empty() {
      self.segs.push(Seg::Ready(std::mem::take(&mut self.buf)));
    }
    self.segs.push(seg);
  }
  fn clear(&mut self) {
    self.buf.clear();
    self.segs.clear();
  }
  fn into_string(mut self) -> String {
    if self.segs.is_empty() {
      return self.buf;
    }
    if !self.buf.is_empty() {
      self.segs.push(Seg::Ready(std::mem::take(&mut self.buf)));
    }
    segs_to_string(self.segs)
  }
  fn into_segs(mut self) -> Vec<Seg> {
    if !self.buf.is_empty() {
      self.segs.push(Seg::Ready(std::mem::take(&mut self.buf)));
    }
    self.segs
  }
}

fn push_pending(out: &mut SegBuf, budget: &mut VmBudget, allow_async: bool, fb: Option<Arc<str>>, producer: AsyncSlotProducer) -> Result<(), TemplateError> {
  if !allow_async {
    return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
  }
  budget.charge_alloc(1usize.saturating_add(fb.as_deref().map_or(0, str::len)), SourceSpan::default())?;
  out.push_seg(Seg::Pending(fb, producer));
  Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
  Raw,
  Escaped(EscapeContext),
}

#[inline]
fn write_charged(min_len: usize, precharged: usize, quote: bool, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, write_fn: impl FnOnce(&mut String)) -> Result<(), TemplateError> {
  if min_len == 0 {
    return Ok(());
  }
  if min_len > precharged && min_len - precharged > budget.remaining_alloc() {
    return budget.charge_alloc(min_len - precharged, sp);
  }
  let buf = &mut out.buf;
  let before = buf.len();
  if quote {
    buf.push('"');
  }
  write_fn(buf);
  if quote {
    buf.push('"');
  }
  if let Err(e) = budget.charge_extra(buf.len() - before, precharged, sp) {
    buf.truncate(before);
    return Err(e);
  }
  Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttrPolicy {
  Strip,
  DomId,
  Sanitize(SanitizedAttrKind),
  Normal,
}

#[inline]
pub(crate) fn classify_html_attr(name: &str) -> AttrPolicy {
  let Some(&first) = name.as_bytes().first() else {
    return AttrPolicy::Normal;
  };
  match first.to_ascii_lowercase() {
    b'd' => {
      if is_reserved_cordis_attr(name) {
        AttrPolicy::Strip
      } else if is_url_attr(name) {
        AttrPolicy::Sanitize(SanitizedAttrKind::Url)
      } else {
        AttrPolicy::Normal
      }
    }
    b'o' => {
      if is_event_handler_attr(name) {
        AttrPolicy::Strip
      } else {
        AttrPolicy::Normal
      }
    }
    b's' => {
      if is_srcdoc_attr(name) {
        AttrPolicy::Strip
      } else if name.eq_ignore_ascii_case("style") {
        AttrPolicy::Sanitize(SanitizedAttrKind::Style)
      } else if is_url_attr(name) {
        AttrPolicy::Sanitize(SanitizedAttrKind::Url)
      } else if is_srcset_attr(name) {
        AttrPolicy::Sanitize(SanitizedAttrKind::Srcset)
      } else {
        AttrPolicy::Normal
      }
    }
    b'i' => {
      if is_dom_id_attr(name) {
        AttrPolicy::DomId
      } else if is_srcset_attr(name) {
        AttrPolicy::Sanitize(SanitizedAttrKind::Srcset)
      } else {
        AttrPolicy::Normal
      }
    }
    b'n' => {
      if is_dom_id_attr(name) {
        AttrPolicy::DomId
      } else {
        AttrPolicy::Normal
      }
    }
    b'a' | b'b' | b'c' | b'f' | b'h' | b'p' | b'x' => {
      if is_url_attr(name) {
        AttrPolicy::Sanitize(SanitizedAttrKind::Url)
      } else {
        AttrPolicy::Normal
      }
    }
    _ => AttrPolicy::Normal,
  }
}

#[derive(Clone, Copy)]
struct CssTokenMatcher {
  at: bool,
  ident_len: u8,
  wait: u8,
  ident: [u8; 17],
}
impl PartialEq for CssTokenMatcher {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.at == other.at
      && self.ident_len == other.ident_len
      && self.wait == other.wait
      && (self.ident_len == 0 || self.ident_len == u8::MAX || self.ident[..self.ident_len as usize] == other.ident[..other.ident_len as usize])
  }
}
impl Eq for CssTokenMatcher {}

#[inline]
const fn is_css_ident(c: u8) -> bool {
  c.is_ascii_alphanumeric() || c == b'-'
}

impl CssTokenMatcher {
  const fn new() -> Self {
    Self { at: false, ident_len: 0, wait: 0, ident: [0; 17] }
  }
  #[inline]
  fn feed(&mut self, c: u8) -> bool {
    if c == b'@' {
      (self.at, self.ident_len, self.wait) = (true, 0, 0);
      return false;
    }
    if is_css_ident(c) {
      self.wait = 0;
      let n = self.ident_len as usize;
      if n == 0 && !matches!(c, b'-' | b'b' | b'c' | b'd' | b'e' | b'i' | b'j' | b'u' | b'v') {
        self.ident_len = u8::MAX;
        return false;
      }
      if n < self.ident.len() {
        self.ident[n] = c;
        let new_len = n + 1;
        self.ident_len = new_len as u8;
        return match new_len {
          6 => self.at && &self.ident[..6] == b"import",
          7 => self.at && &self.ident[..7] == b"charset",
          12 => &self.ident[..12] == b"-moz-binding",
          _ => false,
        };
      }
      self.ident_len = u8::MAX;
      return false;
    }
    self.at = false;
    if self.wait != 0 {
      if c == self.wait {
        return true;
      }
      if !c.is_ascii_whitespace() {
        self.wait = 0;
      }
    } else if self.ident_len >= 3 && self.ident_len <= self.ident.len() as u8 {
      let expected = match self.ident_len {
        3 if &self.ident[..3] == b"url" => b'(',
        4 if &self.ident[..4] == b"data" => b':',
        8 if matches!(&self.ident[..8], b"vbscript" | b"behavior") => b':',
        9 if &self.ident[..9] == b"image-set" => b'(',
        10 if &self.ident[..10] == b"javascript" => b':',
        10 if &self.ident[..10] == b"expression" => b'(',
        17 if &self.ident[..17] == b"-webkit-image-set" => b'(',
        _ => 0,
      };
      if expected != 0 {
        if c == expected {
          return true;
        }
        if c.is_ascii_whitespace() {
          self.wait = expected;
        }
      }
    }
    self.ident_len = 0;
    false
  }
}

#[inline]
fn find_css_comment_end(bytes: &[u8]) -> Option<usize> {
  let mut pos = 0;
  while let Some(off) = find_byte(b'*', &bytes[pos..]) {
    let star = pos + off;
    if bytes.get(star + 1) == Some(&b'/') {
      return Some(star);
    }
    pos = star + 1;
  }
  None
}

fn decode_css_escape(b: &[u8], i: &mut usize) -> Result<Option<u8>, ()> {
  if matches!(b[*i], b'\n' | b'\r' | b'\x0C') {
    *i += 1 + usize::from(b[*i] == b'\r' && b.get(*i + 1) == Some(&b'\n'));
    return Ok(None);
  }
  if b[*i] == 0 {
    return Err(());
  }
  if b[*i].is_ascii_hexdigit() {
    let end = (*i + 6).min(b.len());
    let mut val = 0u32;
    while *i < end && b[*i].is_ascii_hexdigit() {
      let c = b[*i];
      val = (val << 4) | u32::from(if c.is_ascii_digit() { c - b'0' } else { c.to_ascii_lowercase() - b'a' + 10 });
      *i += 1;
    }
    if b.get(*i).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')) {
      *i += 1 + usize::from(b[*i] == b'\r' && b.get(*i + 1) == Some(&b'\n'));
    }
    return (val != 0).then(|| Some(if val < 0x80 { (val as u8).to_ascii_lowercase() } else { 0xFF })).ok_or(());
  }
  let out = b[*i].to_ascii_lowercase();
  *i += 1;
  Ok(Some(out))
}

fn is_safe_inline_style(css: &str) -> bool {
  let b = css.as_bytes();
  let (mut spaced, mut stripped, mut has_comment, mut quote, mut i) = (CssTokenMatcher::new(), CssTokenMatcher::new(), false, 0u8, 0usize);
  while i < b.len() {
    let c = b[i];
    if c == 0 || c == b'<' {
      return false;
    }
    if quote == 0 && c == b'/' && b.get(i + 1) == Some(&b'*') {
      if !has_comment {
        (stripped, has_comment) = (spaced, true);
      }
      if spaced.feed(b' ') {
        return false;
      }
      if spaced == stripped {
        has_comment = false;
      }
      let Some(end) = find_css_comment_end(&b[i + 2..]) else { return false };
      if find_byte(0, &b[i + 2..i + 2 + end]).is_some() {
        return false;
      }
      i += end + 4;
      continue;
    }
    if quote != 0 && matches!(c, b'\n' | b'\r' | b'\x0C') {
      return false;
    }
    let ch = if c == b'\\' {
      i += 1;
      if i >= b.len() {
        return quote == 0;
      }
      match decode_css_escape(b, &mut i) {
        Ok(Some(d)) => d,
        Ok(None) => continue,
        Err(()) => return false,
      }
    } else {
      if quote == 0 && matches!(c, b'"' | b'\'') {
        quote = c;
      } else if quote == c {
        quote = 0;
      }
      i += 1;
      c.to_ascii_lowercase()
    };
    if spaced.feed(ch) {
      return false;
    }
    if has_comment {
      if stripped.feed(ch) {
        return false;
      }
      if spaced == stripped {
        has_comment = false;
      }
    }
  }
  quote == 0
}

fn visit_sanitized<E>(kind: SanitizedAttrKind, val: &str, emit: &mut impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  match kind {
    SanitizedAttrKind::Url => visit_sanitized_url_attr(val, emit),
    SanitizedAttrKind::Srcset => visit_sanitized_srcset_attr(val, emit),
    SanitizedAttrKind::Style => {
      if !val.is_empty() && is_safe_inline_style(val) {
        emit(val)?;
      }
      Ok(())
    }
  }
}

pub(crate) fn write_sanitized_attr_value(val: &str, kind: SanitizedAttrKind, out: &mut String) {
  let _ = visit_sanitized::<std::convert::Infallible>(kind, val, &mut |seg| {
    write_escaped_attr(seg, out);
    Ok(())
  });
}

#[inline]
fn try_write_fast_http_srcset(s: &str, buf: &mut String) -> bool {
  let b = s.as_bytes();
  let mut i = 0usize;
  let mut needs_escape = false;
  while i < b.len() {
    while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b',') {
      i += 1;
    }
    if i >= b.len() {
      break;
    }
    let tail = &b[i..];
    if tail.starts_with(b"https://") {
      i += 8;
    } else if tail.starts_with(b"http://") {
      i += 7;
    } else {
      return false;
    }
    while i < b.len() && !b[i].is_ascii_whitespace() {
      let c = b[i];
      if c == b',' || c <= 0x20 || c == 0x7f {
        return false;
      }
      needs_escape |= matches!(c, b'&' | b'<' | b'>' | b'"' | b'\'');
      i += 1;
    }
    while i < b.len() && b[i] != b',' {
      let c = b[i];
      if c == b'(' || c < 0x20 || c == 0x7f {
        return false;
      }
      needs_escape |= matches!(c, b'&' | b'<' | b'>' | b'"' | b'\'');
      i += 1;
    }
    if i < b.len() && b[i] == b',' {
      i += 1;
    }
  }
  if needs_escape {
    write_escaped_attr(s, buf);
  } else {
    buf.push_str(s);
  }
  true
}

fn write_sanitized_charged(s: &str, kind: SanitizedAttrKind, precharged: usize, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  if s.is_empty() {
    return Ok(());
  }
  budget.charge_str_fuel(s.len(), sp)?;
  if kind == SanitizedAttrKind::Url {
    let b = s.as_bytes();
    if (b.starts_with(b"https://") || b.starts_with(b"http://")) && !b.last().is_some_and(u8::is_ascii_whitespace) {
      return write_charged(s.len(), precharged, false, budget, sp, out, |buf| write_escaped_attr(s, buf));
    }
  } else if kind == SanitizedAttrKind::Srcset {
    let b = s.as_bytes();
    if b.starts_with(b"https://") || b.starts_with(b"http://") {
      if s.len() > precharged && s.len() - precharged > budget.remaining_alloc() {
        return budget.charge_alloc(s.len() - precharged, sp);
      }
      let buf = &mut out.buf;
      let before = buf.len();
      if try_write_fast_http_srcset(s, buf) {
        if let Err(e) = budget.charge_extra(buf.len() - before, precharged, sp) {
          buf.truncate(before);
          return Err(e);
        }
        return Ok(());
      }
    }
  }
  let buf = &mut out.buf;
  let (before, mut credit) = (buf.len(), precharged);
  let res = visit_sanitized(kind, s, &mut |seg| {
    if seg.len() > credit && seg.len() - credit > budget.remaining_alloc() {
      return budget.charge_alloc(seg.len() - credit, sp);
    }
    let seg_start = buf.len();
    write_escaped_attr(seg, buf);
    let written = buf.len() - seg_start;
    if written > credit {
      budget.charge_alloc(written - credit, sp)?;
      credit = 0;
    } else {
      credit -= written;
    }
    Ok(())
  });
  if res.is_err() {
    buf.truncate(before);
  }
  res
}

#[inline]
fn write_str_mode(s: &str, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, mode: WriteMode, precharged: usize) -> Result<(), TemplateError> {
  match mode {
    WriteMode::Escaped(EscapeContext::Text) => write_charged(s.len(), precharged, false, budget, sp, out, |buf| write_escaped_text(s, buf)),
    WriteMode::Escaped(EscapeContext::AttrQuoted) => write_charged(s.len(), precharged, false, budget, sp, out, |buf| write_escaped_attr(s, buf)),
    WriteMode::Escaped(EscapeContext::AttrUnquoted) => write_charged(s.len().saturating_add(2), precharged, true, budget, sp, out, |buf| write_escaped_attr(s, buf)),
    WriteMode::Escaped(EscapeContext::UrlAttr) => write_sanitized_charged(s, SanitizedAttrKind::Url, precharged, budget, sp, out),
    WriteMode::Escaped(EscapeContext::SrcsetAttr) => write_sanitized_charged(s, SanitizedAttrKind::Srcset, precharged, budget, sp, out),
    WriteMode::Escaped(EscapeContext::StyleAttr) => write_sanitized_charged(s, SanitizedAttrKind::Style, precharged, budget, sp, out),
    WriteMode::Raw if !s.is_empty() => {
      budget.charge_extra(s.len(), precharged, sp)?;
      out.buf.push_str(s);
      Ok(())
    }
    WriteMode::Raw => Ok(()),
  }
}

#[inline]
fn write_null(budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, mode: WriteMode) -> Result<(), TemplateError> {
  if mode == WriteMode::Escaped(EscapeContext::AttrUnquoted) {
    budget.charge_alloc(2, sp)?;
    out.buf.push_str("\"\"");
  }
  Ok(())
}

#[inline]
fn write_i64(n: i64, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, mode: WriteMode) -> Result<(), TemplateError> {
  if mode != WriteMode::Escaped(EscapeContext::AttrUnquoted) && budget.remaining_alloc() >= 20 {
    let before = out.buf.len();
    push_i64_str(&mut out.buf, n);
    return budget.charge_alloc(out.buf.len() - before, sp);
  }
  let quote = mode == WriteMode::Escaped(EscapeContext::AttrUnquoted);
  write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, out, |buf| {
    push_i64_str(buf, n);
  })
}

fn format_compound_value(root: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<String, TemplateError> {
  enum Frame<'a> {
    Val(&'a TemplateValue, usize),
    Sep(&'static str),
    Key(&'a str),
  }
  let mut out = String::new();
  let mut stack = vec![Frame::Val(root, 0)];
  while let Some(item) = stack.pop() {
    budget.charge_fuel(1, sp)?;
    let before = out.len();
    match item {
      Frame::Sep(s) => out.push_str(s),
      Frame::Key(k) => {
        out.push_str(k);
        out.push_str(": ");
      }
      Frame::Val(v, depth) => match v {
        TemplateValue::Null => out.push_str("null"),
        TemplateValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        TemplateValue::Int(n) => push_i64_str(&mut out, *n),
        TemplateValue::Float(f) if f.is_finite() => {
          let _ = write!(out, "{f}");
        }
        TemplateValue::Float(_) => out.push_str("null"),
        TemplateValue::String(s) => out.push_str(s),
        TemplateValue::List(xs) => {
          budget.check_depth(depth + 1, sp)?;
          out.push('[');
          stack.push(Frame::Sep("]"));
          for (i, x) in xs.iter().enumerate().rev() {
            stack.push(Frame::Val(x, depth + 1));
            if i > 0 {
              stack.push(Frame::Sep(", "));
            }
          }
        }
        TemplateValue::Map(m) => {
          budget.check_depth(depth + 1, sp)?;
          out.push('{');
          stack.push(Frame::Sep("}"));
          for (i, (k, val)) in m.iter().enumerate().rev() {
            stack.push(Frame::Val(val, depth + 1));
            stack.push(Frame::Key(k));
            if i > 0 {
              stack.push(Frame::Sep(", "));
            }
          }
        }
      },
    }
    let delta = out.len() - before;
    if delta > 0 {
      budget.charge_alloc(delta, sp)?;
    }
  }
  Ok(out)
}

#[inline]
fn write_guarded_i64(prefix_quote: &str, quote: char, n: i64, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  budget.charge_fuel(1, sp)?;
  let mut num_buf = [0u8; 21];
  let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(n, &mut num_buf)) else {
    return Ok(());
  };
  let total = prefix_quote.len().saturating_add(s.len()).saturating_add(quote.len_utf8());
  budget.charge_alloc(total, sp)?;
  out.buf.push_str(prefix_quote);
  out.buf.push_str(s);
  out.buf.push(quote);
  Ok(())
}

#[inline]
fn write_guarded_str(prefix_quote: &str, quote: char, s: &str, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  budget.charge_str_fuel(s.len(), sp)?;
  let b = s.as_bytes();
  if let (Some(&first), Some(&last)) = (b.first(), b.last())
    && (0x21..=0x7E).contains(&first)
    && (0x21..=0x7E).contains(&last)
    && !matches!(first, b'c' | b'C' | b'$')
  {
    let mut has_non_alpha_us = false;
    let mut needs_escape = false;
    for &c in b {
      has_non_alpha_us |= !c.is_ascii_alphabetic() && c != b'_';
      needs_escape |= matches!(c, b'&' | b'<' | b'>' | b'"' | b'\'');
    }
    if has_non_alpha_us && !needs_escape {
      let total = prefix_quote.len().saturating_add(s.len()).saturating_add(quote.len_utf8());
      budget.charge_alloc(total, sp)?;
      out.buf.push_str(prefix_quote);
      out.buf.push_str(s);
      out.buf.push(quote);
      return Ok(());
    }
  }
  if !is_blocked_fragment_id(s) {
    let min_len = prefix_quote.len().saturating_add(s.len()).saturating_add(quote.len_utf8());
    write_charged(min_len, 0, false, budget, sp, out, |buf| {
      buf.push_str(prefix_quote);
      write_escaped_attr(s, buf);
      buf.push(quote);
    })?;
  }
  Ok(())
}

#[inline]
fn write_guarded_val(prefix_quote: &str, quote: char, v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  match v {
    TemplateValue::Null => Ok(()),
    TemplateValue::String(s) => write_guarded_str(prefix_quote, quote, s, budget, sp, out),
    TemplateValue::Int(n) => write_guarded_i64(prefix_quote, quote, *n, budget, sp, out),
    TemplateValue::Bool(b) => {
      budget.charge_fuel(1, sp)?;
      let s = if *b { "true" } else { "false" };
      let total = prefix_quote.len().saturating_add(s.len()).saturating_add(quote.len_utf8());
      budget.charge_alloc(total, sp)?;
      out.buf.push_str(prefix_quote);
      out.buf.push_str(s);
      out.buf.push(quote);
      Ok(())
    }
    TemplateValue::Float(_) => {
      let mut s = String::new();
      let _ = write!(s, "{v}");
      write_guarded_str(prefix_quote, quote, &s, budget, sp, out)
    }
    other => {
      let formatted = format_compound_value(other, budget, sp)?;
      budget.charge_str_fuel(formatted.len(), sp)?;
      if !is_blocked_fragment_id(&formatted) {
        let min_len = prefix_quote.len().saturating_add(formatted.len()).saturating_add(quote.len_utf8());
        write_charged(min_len, formatted.len(), false, budget, sp, out, |buf| {
          buf.push_str(prefix_quote);
          write_escaped_attr(&formatted, buf);
          buf.push(quote);
        })?;
      }
      Ok(())
    }
  }
}

#[inline]
fn write_guarded_fast_val(prefix_quote: &str, quote: char, v: &FastVal<'_, '_>, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  match v {
    FastVal::Null => Ok(()),
    FastVal::Int(n) => write_guarded_i64(prefix_quote, quote, *n, budget, sp, out),
    FastVal::Bool(b) => {
      budget.charge_fuel(1, sp)?;
      let s = if *b { "true" } else { "false" };
      let total = prefix_quote.len().saturating_add(s.len()).saturating_add(quote.len_utf8());
      budget.charge_alloc(total, sp)?;
      out.buf.push_str(prefix_quote);
      out.buf.push_str(s);
      out.buf.push(quote);
      Ok(())
    }
    FastVal::Float(f) => write_guarded_val(prefix_quote, quote, &TemplateValue::Float(*f), budget, sp, out),
    FastVal::Str(s) => write_guarded_str(prefix_quote, quote, s, budget, sp, out),
    FastVal::Borrowed(tv) => write_guarded_val(prefix_quote, quote, tv, budget, sp, out),
    FastVal::Local(tv) => write_guarded_val(prefix_quote, quote, tv, budget, sp, out),
    FastVal::Owned(tv) => write_guarded_val(prefix_quote, quote, tv, budget, sp, out),
  }
}

#[inline]
fn write_fast_val(v: &FastVal<'_, '_>, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, mode: WriteMode) -> Result<(), TemplateError> {
  match v {
    FastVal::Null => write_null(budget, sp, out, mode),
    FastVal::Bool(b) => write_str_mode(if *b { "true" } else { "false" }, budget, sp, out, mode, 0),
    FastVal::Int(n) => write_i64(*n, budget, sp, out, mode),
    FastVal::Float(f) => {
      let quote = mode == WriteMode::Escaped(EscapeContext::AttrUnquoted);
      write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, out, |buf| {
        let _ = write!(buf, "{}", TemplateValue::Float(*f));
      })
    }
    FastVal::Str(s) => write_str_mode(s, budget, sp, out, mode, 0),
    FastVal::Borrowed(tv) => write_val(tv, budget, sp, out, mode),
    FastVal::Local(tv) => write_val(tv, budget, sp, out, mode),
    FastVal::Owned(tv) => write_val(tv, budget, sp, out, mode),
  }
}

#[inline]
fn write_val(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, mode: WriteMode) -> Result<(), TemplateError> {
  let quote = mode == WriteMode::Escaped(EscapeContext::AttrUnquoted);
  match v {
    TemplateValue::Null => write_null(budget, sp, out, mode),
    TemplateValue::Bool(b) => write_str_mode(if *b { "true" } else { "false" }, budget, sp, out, mode, 0),
    TemplateValue::Int(n) => write_i64(*n, budget, sp, out, mode),
    TemplateValue::Float(_) => write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, out, |buf| {
      let _ = write!(buf, "{v}");
    }),
    TemplateValue::String(s) => write_str_mode(s, budget, sp, out, mode, 0),
    other => {
      let formatted = format_compound_value(other, budget, sp)?;
      let pre = formatted.len();
      write_str_mode(&formatted, budget, sp, out, mode, pre)
    }
  }
}

type SegPos = (usize, usize);

struct OutputBuf<'a> {
  out: &'a mut SegBuf,
  main_ref: Option<&'a SegBuf>,
}

enum SegItem<'a> {
  Str(&'a str),
  Shared(&'a Arc<str>),
  Pending(&'a Option<Arc<str>>, &'a AsyncSlotProducer),
}

#[inline]
fn seg_buf_item(sb: &SegBuf, idx: usize) -> SegItem<'_> {
  match sb.segs.get(idx) {
    Some(Seg::Ready(s)) => SegItem::Str(s),
    Some(Seg::Shared(a)) => SegItem::Shared(a),
    Some(Seg::Pending(fb, p)) => SegItem::Pending(fb, p),
    None => SegItem::Str(&sb.buf),
  }
}

#[inline]
fn seg_range_bounds(start: SegPos, end: SegPos) -> Option<(usize, usize)> {
  (start != end).then(|| (start.0, if end.1 > 0 { end.0 } else { end.0.saturating_sub(1) }))
}

fn clone_shared_or_pending(seg: &Seg) -> Seg {
  match seg {
    Seg::Shared(a) => Seg::Shared(Arc::clone(a)),
    Seg::Pending(fb, prod) => Seg::Pending(fb.as_ref().map(Arc::clone), Arc::clone(prod)),
    Seg::Ready(_) => unreachable!(),
  }
}

fn take_seg_item(sb: &SegBuf, idx: usize, start: SegPos, end: SegPos, budget: &mut VmBudget, allow_async: bool) -> Result<Option<Seg>, TemplateError> {
  match seg_buf_item(sb, idx) {
    SegItem::Str(s) => {
      let (lo, hi) = (if idx == start.0 { start.1 } else { 0 }, if idx == end.0 { end.1 } else { s.len() });
      if hi <= lo {
        return Ok(None);
      }
      budget.charge_alloc(hi - lo, SourceSpan::default())?;
      Ok(Some(Seg::Shared(Arc::from(&s[lo..hi]))))
    }
    SegItem::Shared(a) => {
      budget.charge_alloc(a.len(), SourceSpan::default())?;
      Ok(Some(Seg::Shared(Arc::clone(a))))
    }
    SegItem::Pending(fb, prod) => {
      if !allow_async {
        return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
      }
      budget.charge_alloc(1usize.saturating_add(fb.as_deref().map_or(0, str::len)), SourceSpan::default())?;
      Ok(Some(Seg::Pending(fb.as_ref().map(Arc::clone), Arc::clone(prod))))
    }
  }
}

fn copy_seg_range(src: Option<&SegBuf>, start: SegPos, end: SegPos, dst: &mut SegBuf, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
  let Some((first, last)) = seg_range_bounds(start, end) else {
    return Ok(());
  };
  for idx in first..=last {
    if let Some(sb) = src
      && let SegItem::Str(s) = seg_buf_item(sb, idx)
    {
      let (lo, hi) = (if idx == start.0 { start.1 } else { 0 }, if idx == end.0 { end.1 } else { s.len() });
      if hi > lo {
        budget.charge_alloc(hi - lo, SourceSpan::default())?;
        dst.buf.push_str(&s[lo..hi]);
      }
      continue;
    }
    if let Some(seg) = take_seg_item(src.unwrap_or(dst), idx, start, end, budget, allow_async)? {
      dst.push_seg(seg);
    }
  }
  Ok(())
}

fn promote_in_main(src: Option<&SegBuf>, start: SegPos, end: SegPos, dst: &mut SegBuf, budget: &mut VmBudget, allow_async: bool) -> Result<SlotState, TemplateError> {
  let Some((first, last)) = seg_range_bounds(start, end) else {
    return Ok(SlotState::Empty);
  };
  if first == last {
    return match take_seg_item(src.unwrap_or(dst), first, start, end, budget, allow_async)? {
      None => Ok(SlotState::Empty),
      Some(Seg::Shared(shared)) => {
        dst.push_seg(Seg::Shared(Arc::clone(&shared)));
        Ok(SlotState::Shared(shared))
      }
      Some(seg) => {
        dst.push_seg(clone_shared_or_pending(&seg));
        Ok(SlotState::Buffered(Box::new(SegBuf { buf: String::new(), segs: vec![seg] })))
      }
    };
  }
  let count = last - first + 1;
  budget.charge_alloc(count.saturating_mul(std::mem::size_of::<Seg>()), SourceSpan::default())?;
  let mut buf = Vec::with_capacity(count);
  for idx in first..=last {
    if let Some(seg) = take_seg_item(src.unwrap_or(dst), idx, start, end, budget, allow_async)? {
      buf.push(seg);
    }
  }
  for seg in &buf {
    dst.push_seg(clone_shared_or_pending(seg));
  }
  Ok(SlotState::Buffered(Box::new(SegBuf { buf: String::new(), segs: buf })))
}

fn segs_to_string(mut segs: Vec<Seg>) -> String {
  match segs.len() {
    0 => String::new(),
    1 => match segs.pop() {
      Some(Seg::Ready(s)) => s,
      Some(Seg::Shared(s)) => s.to_string(),
      _ => String::new(),
    },
    _ => {
      let total: usize = segs
        .iter()
        .map(|seg| match seg {
          Seg::Ready(s) => s.len(),
          Seg::Shared(s) => s.len(),
          Seg::Pending(..) => 0,
        })
        .fold(0, usize::saturating_add);
      let mut out = String::with_capacity(total);
      for seg in segs {
        match seg {
          Seg::Ready(s) => out.push_str(&s),
          Seg::Shared(s) => out.push_str(&s),
          Seg::Pending(..) => {}
        }
      }
      out
    }
  }
}

enum SlotState {
  Unrendered,
  Empty,
  InMain(SegPos, SegPos),
  Shared(Arc<str>),
  Buffered(Box<SegBuf>),
}

#[derive(Clone, Copy)]
struct FrameScope<'a> {
  path: Option<&'a Path>,
  map: Option<&'a ScopeMap>,
}

#[derive(Clone, Copy)]
struct EvalFrame<'a> {
  prog: &'a ExecProgram,
  scope: FrameScope<'a>,
  plan_node: Option<u32>,
  env: &'a EvalEnv<'a, 'a>,
  slots: Option<&'a SlotScope<'a>>,
}

struct SlotScope<'a> {
  prog: &'a ExecProgram,
  slots: &'a [ComponentSlot],
  states: &'a [RefCell<SlotState>],
  parent: EvalFrame<'a>,
}
impl<'a> SlotScope<'a> {
  #[inline]
  fn get(&self, key: &str) -> Option<(&'a ComponentSlot, &RefCell<SlotState>)> {
    if self.slots.len() == 1 {
      let s = &self.slots[0];
      return (s.name_len as usize == key.len() && self.prog.pool_str(s.name_off, s.name_len) == key).then_some((s, &self.states[0]));
    }
    let idx = self.slots.iter().position(|s| s.name_len as usize == key.len() && self.prog.pool_str(s.name_off, s.name_len) == key)?;
    Some((&self.slots[idx], &self.states[idx]))
  }
}

#[inline(never)]
fn append_self_range(buf: &mut String, start: usize, end: usize) {
  let len = end - start;
  buf.reserve(len);
  let mut pos = start;
  let mut chunk_buf = [0u8; 4096];
  while pos < end {
    let avail = (end - pos).min(chunk_buf.len());
    let cut = if pos + avail < end { buf.floor_char_boundary(pos + avail) - pos } else { avail };
    let cut = if cut == 0 { buf[pos..].chars().next().map_or(0, char::len_utf8) } else { cut };
    chunk_buf[..cut].copy_from_slice(&buf.as_bytes()[pos..pos + cut]);
    if let Ok(s) = std::str::from_utf8(&chunk_buf[..cut]) {
      buf.push_str(s);
    }
    pos += cut;
  }
}

#[derive(Clone, Copy)]
pub(crate) struct EvalScope<'a> {
  pub(crate) scoped_components: Option<&'a ScopedComponents>,
  pub(crate) resolved_plan: Option<&'a ResolvedPlan>,
  pub(crate) cancel: Option<&'a Arc<AtomicBool>>,
}

#[derive(Clone, Copy)]
pub(crate) struct EvalCtx<'a> {
  components: &'a ComponentLibrary,
  hosts: &'a HostRegistry,
  limits: VmLimits,
  max_component_depth: usize,
  max_output_bytes: Option<usize>,
  async_slots: Option<&'a HashMap<String, AsyncSlotProducer>>,
  scoped_components: Option<&'a ScopedComponents>,
  resolved_plan: Option<&'a ResolvedPlan>,
  cancel: Option<&'a Arc<AtomicBool>>,
}
impl<'a> EvalCtx<'a> {
  pub(crate) fn new(components: &'a ComponentLibrary, hosts: &'a HostRegistry, limits: VmLimits, max_component_depth: usize, max_output_bytes: Option<usize>, scope: EvalScope<'a>) -> Self {
    Self { components, hosts, limits, max_component_depth, max_output_bytes, async_slots: None, scoped_components: scope.scoped_components, resolved_plan: scope.resolved_plan, cancel: scope.cancel }
  }
  fn from_render_context(ctx: &'a RenderContext) -> Self {
    Self {
      components: &ctx.components,
      hosts: &ctx.hosts,
      limits: ctx.limits,
      max_component_depth: ctx.max_component_depth,
      max_output_bytes: ctx.options.max_output_bytes,
      async_slots: Some(&ctx.async_slots),
      scoped_components: ctx.scoped_components.as_deref(),
      resolved_plan: None,
      cancel: ctx.cancel.as_ref(),
    }
  }
}

#[derive(Clone, Copy)]
struct CachedCall<'a> {
  prog_ptr: *const ExecProgram,
  scope_map_ptr: *const ScopeMap,
  allow_flat: bool,
  call_idx: u32,
  child: &'a CompiledTemplate,
  child_path: Option<&'a Path>,
  prop_map: [u16; 8],
  prop_map_len: u8,
}

struct Eval<'a> {
  budget: &'a mut VmBudget,
  ctx: EvalCtx<'a>,
  root_path: Option<&'a Path>,
  depth: usize,
  op_depth: usize,
  allow_async: bool,
  raw_attr_mode: bool,
  scratch: SegBuf,
  comp_cache: [Option<CachedCall<'a>>; 4],
}
impl<'a> Eval<'a> {
  fn with_op_depth<T>(&mut self, sp: SourceSpan, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    if self.op_depth >= self.ctx.limits.max_depth {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.ctx.limits.max_depth }, sp));
    }
    self.op_depth += 1;
    let r = f(self);
    self.op_depth -= 1;
    r
  }
  #[inline]
  fn write_mode(&self, ctx: WriteCtx) -> WriteMode {
    if self.raw_attr_mode {
      return WriteMode::Raw;
    }
    match ctx {
      WriteCtx::Raw => WriteMode::Raw,
      WriteCtx::Text => WriteMode::Escaped(EscapeContext::Text),
      WriteCtx::AttrQuoted => WriteMode::Escaped(EscapeContext::AttrQuoted),
      WriteCtx::AttrUnquoted => WriteMode::Escaped(EscapeContext::AttrUnquoted),
      WriteCtx::UrlAttr => WriteMode::Escaped(EscapeContext::UrlAttr),
      WriteCtx::SrcsetAttr => WriteMode::Escaped(EscapeContext::SrcsetAttr),
      WriteCtx::StyleAttr => WriteMode::Escaped(EscapeContext::StyleAttr),
    }
  }
  fn eval_buffered(&mut self, range: (u32, u32), frame: EvalFrame<'_>, out: &OutputBuf<'_>, sp: SourceSpan, raw_attr: bool, bump_depth: bool) -> Result<SegBuf, TemplateError> {
    let mut tmp = std::mem::replace(&mut self.scratch, SegBuf::new());
    tmp.clear();
    let mut tmp_out = OutputBuf { out: &mut tmp, main_ref: out.main_ref.or(Some(out.out)) };
    let (prev_async, prev_raw) = (std::mem::replace(&mut self.allow_async, false), std::mem::replace(&mut self.raw_attr_mode, raw_attr));
    self.depth += usize::from(bump_depth);
    let r = self.with_op_depth(sp, |e| e.exec_range::<false>(range.0, range.1, frame, &mut tmp_out));
    self.depth -= usize::from(bump_depth);
    (self.allow_async, self.raw_attr_mode) = (prev_async, prev_raw);
    r?;
    Ok(tmp)
  }
  fn with_buffered_str<T>(
    &mut self, start: u32, end: u32, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>, sp: SourceSpan, f: impl FnOnce(&mut Self, &str, &mut SegBuf) -> Result<T, TemplateError>,
  ) -> Result<T, TemplateError> {
    let tmp = self.eval_buffered((start, end), frame, out, sp, true, false)?;
    if tmp.segs.is_empty() {
      let res = f(self, &tmp.buf, out.out);
      if self.scratch.buf.capacity() < tmp.buf.capacity() {
        self.scratch = tmp;
      }
      res
    } else {
      let combined = tmp.into_string();
      f(self, &combined, out.out)
    }
  }
  fn eval_child(&mut self, target: ChildTarget<'_>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.depth += 1;
    let res = self.eval_tpl(target.tpl, target.path, target.plan_node, props, slots, out);
    self.depth -= 1;
    res
  }
  fn eval_tpl(
    &mut self, tpl: &CompiledTemplate, cur_path: Option<&Path>, plan_node: Option<u32>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    self.budget.check_cancelled(SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let scope = FrameScope {
      path: cur_path,
      map: (plan_node.is_none() && !tpl.imports.is_empty()).then(|| self.ctx.scoped_components.filter(|sc| !sc.by_path.is_empty()).zip(cur_path).and_then(|(sc, p)| sc.by_path.get(p))).flatten(),
    };
    let prop_schema = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    let prog = tpl.exec_program()?;
    if prog.max_slots() == 0 && prog.fm_bindings().is_empty() {
      let (root_start, root_end) = prog.root_range();
      let (rs_fuel, rs_bytes, rs_depth, rs_straight) = prog.root_batch_info();
      let env = EvalEnv::with_table(props, prop_schema, &[]);
      let frame = EvalFrame { prog, scope, plan_node, env: &env, slots };
      let total_fuel = 1 + u64::from(rs_fuel);
      if rs_straight && !self.raw_attr_mode && self.budget.has_batch_headroom(total_fuel, rs_bytes as usize, usize::from(rs_depth)) {
        self.budget.commit_batch_unchecked(total_fuel, rs_bytes as usize);
        return self.exec_range::<true>(root_start, root_end, frame, out);
      }
      self.budget.charge_fuel(1, SourceSpan::default())?;
      return self.exec_range::<false>(root_start, root_end, frame, out);
    }
    self.budget.charge_fuel(1, SourceSpan::default())?;
    self.eval_tpl_with_slots(tpl, prog, scope, plan_node, props, slots, out)
  }
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn eval_tpl_with_slots(
    &mut self, tpl: &CompiledTemplate, prog: &ExecProgram, scope: FrameScope<'_>, plan_node: Option<u32>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    let prop_schema = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    let locals = (!prog.fm_bindings().is_empty()).then(|| run_frontmatter(prog, tpl.fm_slots, props, prop_schema, self.ctx.hosts, self.budget)).transpose()?;
    let (root_start, root_end) = prog.root_range();
    let (rs_fuel, rs_bytes, rs_depth, rs_straight) = prog.root_batch_info();
    let mut slot_table = SlotTable::new_budgeted(prog.max_slots() as usize, self.budget, SourceSpan::default())?;
    if let Some(ref fm) = locals {
      for (dst, src) in slot_table.as_mut_slice().iter_mut().zip(fm.iter()) {
        if let Some(v) = src {
          *dst = SlotVal::Ref(v.as_ref());
        }
      }
    }
    let env = EvalEnv::with_table(props, prop_schema, slot_table.as_slice());
    let frame = EvalFrame { prog, scope, plan_node, env: &env, slots };
    if rs_straight && !self.raw_attr_mode && self.budget.has_batch_headroom(u64::from(rs_fuel), rs_bytes as usize, usize::from(rs_depth)) {
      self.budget.commit_batch_unchecked(u64::from(rs_fuel), rs_bytes as usize);
      return self.exec_range::<true>(root_start, root_end, frame, out);
    }
    self.exec_range::<false>(root_start, root_end, frame, out)
  }
  fn run_loop_slice<'b>(&mut self, lp_idx: u32, sp: SourceSpan, slice: &'b [TemplateValue], frame: EvalFrame<'b>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let (_, item_slot, index_slot, _, body_start, body_end, _, _, est_body_bytes, body_static_fuel, body_static_bytes, body_max_depth, body_straight_line) = frame.prog.loop_info(lp_idx);
    if est_body_bytes > 0 {
      let est = slice.len().saturating_mul(est_body_bytes as usize).min(self.budget.remaining_alloc());
      out.out.buf.reserve(est);
    }
    let mut table = SlotTable::from_slice_budgeted(frame.env.slot_table_slice(), self.budget, sp)?;
    let item_idx = item_slot as usize;
    let can_batch = body_straight_line && !self.raw_attr_mode;
    let batch_fuel = u64::from(body_static_fuel);
    let batch_bytes = body_static_bytes as usize;
    let batch_depth = usize::from(body_max_depth);
    self.with_op_depth(sp, |e| {
      let mut i = 0usize;
      while i < slice.len() {
        if can_batch {
          let chunk = e.budget.charge_loop_batch((slice.len() - i).min(64), batch_fuel, batch_bytes, batch_depth, sp)?;
          if chunk > 0 {
            for elem in &slice[i..i + chunk] {
              let s = table.as_mut_slice();
              if let Some(idx_slot) = index_slot
                && let Some(c) = s.get_mut(idx_slot as usize)
              {
                *c = SlotVal::Int(i as i64);
              }
              if let Some(c) = s.get_mut(item_idx) {
                *c = SlotVal::Ref(elem);
              }
              let iter_env = frame.env.rebind_table(table.as_slice());
              e.exec_range::<true>(body_start, body_end, EvalFrame { env: &iter_env, ..frame }, out)?;
              i += 1;
            }
            continue;
          }
        }
        e.budget.charge_loop_iteration(sp)?;
        let s = table.as_mut_slice();
        if let Some(idx_slot) = index_slot
          && let Some(c) = s.get_mut(idx_slot as usize)
        {
          *c = SlotVal::Int(i as i64);
        }
        if let Some(c) = s.get_mut(item_idx) {
          *c = SlotVal::Ref(&slice[i]);
        }
        let iter_env = frame.env.rebind_table(table.as_slice());
        e.exec_range::<false>(body_start, body_end, EvalFrame { env: &iter_env, ..frame }, out)?;
        i += 1;
      }
      Ok(())
    })
  }
  fn exec_range<const BATCHED: bool>(&mut self, start: u32, end: u32, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let EvalFrame { prog, env, slots, .. } = frame;
    let slot_slice = env.slot_table_slice();
    let ops = prog.ops_slice(start, end);
    for &op in ops {
      match op {
        ExecOp::StaticHtml { off, len } => {
          if !BATCHED {
            self.budget.charge_fuel(1, SourceSpan::default())?;
            if len > 0 {
              self.budget.charge_alloc(len as usize, SourceSpan::default())?;
            }
          }
          if len > 0 {
            out.out.buf.push_str(prog.pool_str(off, len));
          }
        }
        ExecOp::WriteLocal { slot, ctx, span } => {
          let sp = prog.span(span);
          if !BATCHED {
            self.budget.check_depth(1, sp)?;
            self.budget.charge_fuel(2, sp)?;
          }
          let mode = self.write_mode(ctx);
          match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Ref(v) => write_val(v, self.budget, sp, out.out, mode)?,
            SlotVal::Int(n) => write_i64(n, self.budget, sp, out.out, mode)?,
            SlotVal::Empty => write_null(self.budget, sp, out.out, mode)?,
          }
        }
        ExecOp::WriteLocalField { slot, field_off, field_len, ctx, span } => {
          let sp = prog.span(span);
          if !BATCHED {
            self.budget.check_depth(2, sp)?;
            self.budget.charge_fuel(3, sp)?;
          }
          let field = prog.pool_str(field_off, field_len);
          let mode = self.write_mode(ctx);
          match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Ref(TemplateValue::Map(m)) => match m.get(field) {
              Some(v) => write_val(v, self.budget, sp, out.out, mode)?,
              None => write_null(self.budget, sp, out.out, mode)?,
            },
            SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => write_null(self.budget, sp, out.out, mode)?,
            SlotVal::Ref(v) => {
              let res = FastVal::from_local(v).field(field, sp)?;
              write_fast_val(&res, self.budget, sp, out.out, mode)?;
            }
            SlotVal::Int(n) => {
              let res = FastVal::Int(n).field(field, sp)?;
              write_fast_val(&res, self.budget, sp, out.out, mode)?;
            }
          }
        }
        ExecOp::WritePropField { prop_id, ctx, span, check_props_key } => {
          let sp = prog.span(span);
          if !BATCHED {
            self.budget.check_depth(1, sp)?;
            self.budget.charge_fuel(2, sp)?;
          }
          let mode = self.write_mode(ctx);
          match env.get_prop_field(prop_id, prog, check_props_key) {
            (Some(pv), true) => {
              if !BATCHED {
                self.budget.check_depth(1, sp)?;
                self.budget.charge_fuel(1, sp)?;
              }
              let res = FastVal::from_borrowed(pv).field(prog.prop_name(prop_id), sp)?;
              write_fast_val(&res, self.budget, sp, out.out, mode)?;
            }
            (Some(v), false) => write_val(v, self.budget, sp, out.out, mode)?,
            (None, _) => write_null(self.budget, sp, out.out, mode)?,
          }
        }
        ExecOp::WriteLocalAddInt { slot, imm, fallback_prog, ctx, span } => {
          let sp = prog.span(span);
          let mode = self.write_mode(ctx);
          let fast_int = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Int(n) => Some(n),
            SlotVal::Ref(TemplateValue::Int(n)) => Some(*n),
            _ => None,
          };
          if let Some(sum) = fast_int.and_then(|n| n.checked_add(i64::from(imm))) {
            if !BATCHED {
              self.budget.check_depth(2, sp)?;
              self.budget.charge_fuel(4, sp)?;
            }
            write_i64(sum, self.budget, sp, out.out, mode)?;
          } else {
            if !BATCHED {
              self.budget.charge_fuel(1, SourceSpan::default())?;
            }
            let val = eval_expr_prog(prog, fallback_prog, env, self.ctx.hosts, self.budget, sp, BATCHED)?;
            write_fast_val(&val, self.budget, sp, out.out, mode)?;
          }
        }
        ExecOp::WriteLocalFieldTernary(idx) => {
          let (slot, field, then_prog, else_prog, pre, ctx, sp) = prog.ternary(idx);
          if !BATCHED {
            self.budget.check_depth(2, sp)?;
            self.budget.charge_fuel(5, sp)?;
          }
          let truthy = match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Ref(TemplateValue::Map(m)) => m.get(field).is_some_and(TemplateValue::is_truthy),
            SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => false,
            SlotVal::Ref(v) => FastVal::from_local(v).field(field, sp)?.is_truthy(),
            SlotVal::Int(n) => FastVal::Int(n).field(field, sp)?.is_truthy(),
          };
          if let Some((then_s, else_s)) = pre
            && (BATCHED || !self.raw_attr_mode)
          {
            let chosen = if truthy { then_s } else { else_s };
            if !chosen.is_empty() {
              self.budget.charge_alloc(chosen.len(), sp)?;
              out.out.buf.push_str(chosen);
            }
          } else {
            let chosen = if truthy { then_prog } else { else_prog };
            let val = eval_expr_prog(prog, chosen, env, self.ctx.hosts, self.budget, sp, true)?;
            write_fast_val(&val, self.budget, sp, out.out, self.write_mode(ctx))?;
          }
        }
        ExecOp::WriteExpr { prog_idx, ctx, span } => {
          if !BATCHED {
            self.budget.charge_fuel(1, SourceSpan::default())?;
          }
          let sp = prog.span(span);
          let mode = self.write_mode(ctx);
          let val = eval_expr_prog(prog, prog_idx, env, self.ctx.hosts, self.budget, sp, BATCHED)?;
          write_fast_val(&val, self.budget, sp, out.out, mode)?;
        }
        ExecOp::GuardedAttrExpr(idx) => {
          let (prefix_quote, quote, target, sp) = prog.guarded_expr(idx);
          match target {
            GuardedTarget::Local(slot) => {
              if !BATCHED {
                self.budget.check_depth(1, sp)?;
                self.budget.charge_fuel(2, sp)?;
              }
              match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
                SlotVal::Ref(v) => write_guarded_val(prefix_quote, quote, v, self.budget, sp, out.out)?,
                SlotVal::Int(n) => write_guarded_i64(prefix_quote, quote, n, self.budget, sp, out.out)?,
                SlotVal::Empty => {}
              }
            }
            GuardedTarget::LocalField { slot, field_off, field_len } => {
              if !BATCHED {
                self.budget.check_depth(2, sp)?;
                self.budget.charge_fuel(3, sp)?;
              }
              let field = prog.pool_str(field_off, field_len);
              match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
                SlotVal::Ref(TemplateValue::Map(m)) => {
                  if let Some(v) = m.get(field) {
                    write_guarded_val(prefix_quote, quote, v, self.budget, sp, out.out)?;
                  }
                }
                SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => {}
                SlotVal::Ref(v) => {
                  let res = FastVal::from_local(v).field(field, sp)?;
                  write_guarded_fast_val(prefix_quote, quote, &res, self.budget, sp, out.out)?;
                }
                SlotVal::Int(n) => {
                  let res = FastVal::Int(n).field(field, sp)?;
                  write_guarded_fast_val(prefix_quote, quote, &res, self.budget, sp, out.out)?;
                }
              }
            }
            GuardedTarget::PropField { prop_id, check_props_key } => {
              if !BATCHED {
                self.budget.check_depth(1, sp)?;
                self.budget.charge_fuel(2, sp)?;
              }
              match env.get_prop_field(prop_id, prog, check_props_key) {
                (Some(pv), true) => {
                  if !BATCHED {
                    self.budget.check_depth(1, sp)?;
                    self.budget.charge_fuel(1, sp)?;
                  }
                  let res = FastVal::from_borrowed(pv).field(prog.prop_name(prop_id), sp)?;
                  write_guarded_fast_val(prefix_quote, quote, &res, self.budget, sp, out.out)?;
                }
                (Some(v), false) => write_guarded_val(prefix_quote, quote, v, self.budget, sp, out.out)?,
                (None, _) => {}
              }
            }
            GuardedTarget::Expr(prog_idx) => {
              if BATCHED {
                unreachable!();
              }
              self.budget.charge_fuel(1, SourceSpan::default())?;
              let val = eval_expr_prog(prog, prog_idx, env, self.ctx.hosts, self.budget, sp, false)?;
              write_guarded_fast_val(prefix_quote, quote, &val, self.budget, sp, out.out)?;
            }
          }
        }
        ExecOp::SanitizedAttr(idx) => {
          if BATCHED {
            unreachable!();
          }
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (kind, parts_start, parts_end, sp) = prog.sanitized(idx);
          let ctx = match kind {
            SanitizedAttrKind::Url => EscapeContext::UrlAttr,
            SanitizedAttrKind::Srcset => EscapeContext::SrcsetAttr,
            SanitizedAttrKind::Style => EscapeContext::StyleAttr,
          };
          self.with_buffered_str(parts_start, parts_end, frame, out, sp, |e, combined, dst| write_str_mode(combined, e.budget, sp, dst, WriteMode::Escaped(ctx), combined.len()))?;
        }
        ExecOp::GuardedAttr(idx) => {
          if BATCHED {
            unreachable!();
          }
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (prefix, quote, parts_start, parts_end, sp) = prog.guarded(idx);
          self.with_buffered_str(parts_start, parts_end, frame, out, sp, |e, combined, dst| {
            e.budget.charge_str_fuel(combined.len(), sp)?;
            if !is_blocked_fragment_id(combined) {
              let min_len = prefix.len().saturating_add(combined.len()).saturating_add(2);
              write_charged(min_len, combined.len(), false, e.budget, sp, dst, |buf| {
                buf.push_str(prefix);
                buf.push(quote);
                write_escaped_attr(combined, buf);
                buf.push(quote);
              })?;
            }
            Ok(())
          })?;
        }
        ExecOp::Cond(idx) => {
          if BATCHED {
            unreachable!();
          }
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (branches, else_start, else_end, default_span) = prog.cond(idx);
          let mut target = (default_span, else_start, else_end);
          for &(cprog, sp_idx, bs, be) in branches {
            let sp = prog.span(sp_idx);
            if eval_expr_prog(prog, cprog, env, self.ctx.hosts, self.budget, sp, false)?.is_truthy() {
              target = (sp, bs, be);
              break;
            }
          }
          self.with_op_depth(target.0, |e| e.exec_range::<false>(target.1, target.2, frame, out))?;
        }
        ExecOp::Loop(idx) => {
          if BATCHED {
            unreachable!();
          }
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (iterable_prog, _, _, sp, _, _, else_start, else_end, ..) = prog.loop_info(idx);
          let val = eval_expr_prog(prog, iterable_prog, env, self.ctx.hosts, self.budget, sp, false)?;
          let slice: &[TemplateValue] = match &val {
            FastVal::Borrowed(TemplateValue::List(xs)) | FastVal::Local(TemplateValue::List(xs)) | FastVal::Owned(TemplateValue::List(xs)) => xs,
            FastVal::Null => &[],
            o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), sp)),
          };
          if slice.is_empty() {
            self.with_op_depth(sp, |e| e.exec_range::<false>(else_start, else_end, frame, out))?;
          } else {
            self.run_loop_slice(idx, sp, slice, frame, out)?;
          }
        }
        ExecOp::SlotOutlet(idx) => {
          if !BATCHED {
            self.budget.charge_fuel(1, SourceSpan::default())?;
          }
          let (key, fb_start, fb_end) = prog.slot(idx);
          let mut handled = false;
          if let Some(slot_scope) = slots
            && let Some((slot_info, state_cell)) = slot_scope.get(key)
          {
            let slot_parent = slot_scope.parent;
            let state = state_cell.borrow();
            match &*state {
              SlotState::Unrendered => {
                drop(state);
                let start = out.out.pos();
                self.with_op_depth(SourceSpan::default(), |e| {
                  if slot_info.straight_line && !e.raw_attr_mode && e.budget.has_batch_headroom(u64::from(slot_info.static_fuel), slot_info.static_bytes as usize, usize::from(slot_info.max_depth)) {
                    e.budget.commit_batch_unchecked(u64::from(slot_info.static_fuel), slot_info.static_bytes as usize);
                    e.exec_range::<true>(slot_info.start, slot_info.end, slot_parent, out)
                  } else {
                    e.exec_range::<false>(slot_info.start, slot_info.end, slot_parent, out)
                  }
                })?;
                let end = out.out.pos();
                let next = if start == end {
                  SlotState::Empty
                } else {
                  handled = true;
                  if out.main_ref.is_none() {
                    SlotState::InMain(start, end)
                  } else {
                    let mut buf = SegBuf::new();
                    copy_seg_range(Some(out.out), start, end, &mut buf, self.budget, true)?;
                    SlotState::Buffered(Box::new(buf))
                  }
                };
                *state_cell.borrow_mut() = next;
              }
              SlotState::Empty => {}
              SlotState::InMain(start, end) => {
                let (start, end) = (*start, *end);
                drop(state);
                handled = true;
                if out.main_ref.is_none() && start.0 == end.0 && start.0 == out.out.segs.len() {
                  let len = end.1 - start.1;
                  if len > 0 {
                    self.budget.charge_alloc(len, SourceSpan::default())?;
                    append_self_range(&mut out.out.buf, start.1, end.1);
                  }
                } else {
                  let next = promote_in_main(out.main_ref, start, end, out.out, self.budget, self.allow_async)?;
                  *state_cell.borrow_mut() = next;
                }
              }
              SlotState::Shared(arc) => {
                let arc = Arc::clone(arc);
                drop(state);
                handled = true;
                self.budget.charge_alloc(arc.len(), SourceSpan::default())?;
                out.out.push_seg(Seg::Shared(arc));
              }
              SlotState::Buffered(buf) => {
                handled = true;
                copy_seg_range(Some(buf), (0, 0), buf.pos(), out.out, self.budget, self.allow_async)?;
              }
            }
          }
          if !handled {
            if let Some(prod) = self.ctx.async_slots.and_then(|m| m.get(key)) {
              let fb = if fb_start < fb_end && self.allow_async && self.depth < self.ctx.max_component_depth {
                let tmp = self.eval_buffered((fb_start, fb_end), frame, out, SourceSpan::default(), false, true)?;
                let combined = tmp.into_string();
                (!combined.is_empty()).then(|| Arc::from(combined))
              } else {
                None
              };
              push_pending(out.out, self.budget, self.allow_async, fb, Arc::clone(prod))?;
            } else if fb_start < fb_end {
              self.depth += 1;
              let r = self.with_op_depth(SourceSpan::default(), |e| e.exec_range::<false>(fb_start, fb_end, frame, out));
              self.depth -= 1;
              r?;
            }
          }
        }
        ExecOp::ComponentCall(idx) => {
          if !BATCHED {
            self.budget.charge_fuel(1, SourceSpan::default())?;
          }
          self.exec_component_call(idx, frame, out)?;
        }
      }
    }
    Ok(())
  }
  fn exec_component_call(&mut self, idx: u32, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let EvalFrame { prog, scope, plan_node, env, .. } = frame;
    let slot_slice = env.slot_table_slice();
    let (name, comp_props, comp_slots, has_dup_props, has_props_key) = prog.component(idx);
    let mut inline_map_buf = [u16::MAX; 8];
    let (target, prop_map): (ChildTarget<'_>, Option<&[u16]>) = if let Some(plan) = self.ctx.resolved_plan
      && let Some(node_idx) = plan_node
    {
      let call = plan.nodes[node_idx as usize].children.get(idx as usize).and_then(Option::as_ref).ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
      let child_node = &plan.nodes[call.node_idx as usize];
      (ChildTarget { tpl: child_node.tpl.as_ref(), path: child_node.path.as_deref(), plan_node: Some(call.node_idx) }, call.prop_map.as_deref())
    } else {
      let prog_ptr = std::ptr::from_ref(prog);
      let scope_map_ptr = scope.map.map_or(std::ptr::null(), std::ptr::from_ref);
      let allow_flat = !(self.ctx.scoped_components.is_some() && scope.path.is_some() && self.root_path != scope.path);
      let hit = match self.comp_cache[0].as_ref() {
        Some(c) if c.prog_ptr == prog_ptr && c.call_idx == idx && c.scope_map_ptr == scope_map_ptr && c.allow_flat == allow_flat => Some(c),
        _ => self.comp_cache[1..].iter().flatten().find(|c| c.prog_ptr == prog_ptr && c.call_idx == idx && c.scope_map_ptr == scope_map_ptr && c.allow_flat == allow_flat),
      };
      if let Some(hit) = hit {
        let pm = if comp_props.len() > 1 && hit.prop_map_len > 0 {
          inline_map_buf = hit.prop_map;
          Some(&inline_map_buf[..hit.prop_map_len as usize])
        } else {
          None
        };
        (ChildTarget { tpl: hit.child, path: hit.child_path, plan_node: None }, pm)
      } else {
        let (target, len) = self.resolve_component_miss(prog, idx, scope, allow_flat, name, comp_props, has_dup_props, has_props_key, &mut inline_map_buf)?;
        (target, (len > 0).then_some(&inline_map_buf[..len as usize]))
      }
    };
    let eval_ctx = PropEvalCtx { prog, env, slot_slice };
    match comp_slots.len() {
      0 => self.dispatch_component_props(eval_ctx, comp_props, target, prop_map, has_dup_props, None, out),
      1 => {
        let states = [RefCell::new(SlotState::Unrendered)];
        let ss = SlotScope { prog, slots: comp_slots, states: &states, parent: frame };
        self.dispatch_component_props(eval_ctx, comp_props, target, prop_map, has_dup_props, Some(&ss), out)
      }
      2..=4 => {
        let states = [const { RefCell::new(SlotState::Unrendered) }; 4];
        let ss = SlotScope { prog, slots: comp_slots, states: &states[..comp_slots.len()], parent: frame };
        self.dispatch_component_props(eval_ctx, comp_props, target, prop_map, has_dup_props, Some(&ss), out)
      }
      n => {
        self.budget.charge_alloc(n.saturating_mul(std::mem::size_of::<RefCell<SlotState>>()), SourceSpan::default())?;
        let states: Vec<RefCell<SlotState>> = (0..n).map(|_| RefCell::new(SlotState::Unrendered)).collect();
        let ss = SlotScope { prog, slots: comp_slots, states: &states, parent: frame };
        self.dispatch_component_props(eval_ctx, comp_props, target, prop_map, has_dup_props, Some(&ss), out)
      }
    }
  }
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn resolve_component_miss(
    &mut self, prog: &ExecProgram, idx: u32, scope: FrameScope<'_>, allow_flat: bool, name: &str, comp_props: &[(u32, u32, FastPropArg)], has_dup_props: bool, has_props_key: bool,
    inline_map_buf: &mut [u16; 8],
  ) -> Result<(ChildTarget<'a>, u8), TemplateError> {
    let (child_path, child) = if scope.map.is_none() && self.ctx.scoped_components.is_none() {
      let dt = self.ctx.components.get(name).ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
      (None, dt.as_ref())
    } else {
      let scoped_hit = self.ctx.scoped_components.zip(scope.path).and_then(|(sc, p)| sc.by_path.get(p)).and_then(|m| m.get(name)).map(|(dp, dt)| (Some(dp.as_ref()), dt.as_ref()));
      scoped_hit
        .or_else(|| allow_flat.then(|| self.ctx.components.get(name).map(|dt| (self.ctx.scoped_components.and_then(|s| s.resolve_fallback_path(name, &dt.hash)), dt.as_ref()))).flatten())
        .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?
    };
    let mut prop_map_len = 0u8;
    if !has_dup_props
      && !has_props_key
      && comp_props.len() > 1
      && comp_props.len() <= u16::MAX as usize
      && let Ok(cprog) = child.exec_program()
      && !cprog.prop_names().is_empty()
      && cprog.prop_names().len() <= 8
    {
      let callee_names = cprog.prop_names();
      for (cid, &(no, nl)) in callee_names.iter().enumerate() {
        let cname = cprog.pool_str(no, nl);
        if let Some(src_idx) = comp_props.iter().position(|&(ko, kl, _)| kl == nl && prog.pool_str(ko, kl) == cname) {
          inline_map_buf[cid] = src_idx as u16;
        }
      }
      prop_map_len = callee_names.len() as u8;
    }
    let prog_ptr = std::ptr::from_ref(prog);
    let scope_map_ptr = scope.map.map_or(std::ptr::null(), std::ptr::from_ref);
    self.comp_cache.rotate_right(1);
    self.comp_cache[0] = Some(CachedCall { prog_ptr, scope_map_ptr, allow_flat, call_idx: idx, child, child_path, prop_map: *inline_map_buf, prop_map_len });
    Ok((ChildTarget { tpl: child, path: child_path, plan_node: None }, prop_map_len))
  }
  #[inline]
  #[allow(clippy::too_many_arguments)]
  fn dispatch_component_props(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, comp_props: &[(u32, u32, FastPropArg)], target: ChildTarget<'_>, prop_map: Option<&[u16]>, has_dup_props: bool, slot_scope: Option<&SlotScope<'_>>,
    out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    if comp_props.is_empty() {
      self.eval_child(target, Props::Empty, slot_scope, out)
    } else if let [(ko, kl, v)] = comp_props {
      let k = eval_ctx.prog.pool_str(*ko, *kl);
      let val = self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?;
      self.eval_child(target, Props::Single(k, val.as_ref()), slot_scope, out)
    } else {
      self.exec_component_multi_props(eval_ctx, comp_props, target, prop_map, has_dup_props, slot_scope, out)
    }
  }
  #[inline]
  fn resolve_fast_prop_arg<'p, 'e>(&mut self, prog: &'p ExecProgram, arg: &'p FastPropArg, env: &'e EvalEnv<'p, 'e>, slot_slice: &'e [SlotVal<'e>]) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'p: 'e,
  {
    match arg {
      FastPropArg::Static(s) => Ok(Cow::Borrowed(s)),
      FastPropArg::Local { slot, span } => {
        let sp = prog.span(*span);
        self.budget.check_depth(1, sp)?;
        self.budget.charge_fuel(1, sp)?;
        Ok(match slot_slice.get(*slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Ref(tv) => Cow::Borrowed(tv),
          SlotVal::Int(n) => Cow::Owned(TemplateValue::Int(n)),
          SlotVal::Empty => Cow::Borrowed(&TemplateValue::Null),
        })
      }
      FastPropArg::LocalField { slot, field_off, field_len, span } => {
        let sp = prog.span(*span);
        self.budget.check_depth(2, sp)?;
        self.budget.charge_fuel(2, sp)?;
        let field = prog.pool_str(*field_off, *field_len);
        match slot_slice.get(*slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Ref(TemplateValue::Map(m)) => Ok(Cow::Borrowed(m.get(field).unwrap_or(&TemplateValue::Null))),
          SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => Ok(Cow::Borrowed(&TemplateValue::Null)),
          SlotVal::Ref(tv) => FastVal::from_local(tv).field(field, sp)?.into_cow_budgeted(self.budget, sp),
          SlotVal::Int(n) => FastVal::Int(n).field(field, sp)?.into_cow_budgeted(self.budget, sp),
        }
      }
      FastPropArg::PropField { prop_id, check_props_key, span } => {
        let sp = prog.span(*span);
        self.budget.check_depth(1, sp)?;
        self.budget.charge_fuel(1, sp)?;
        match env.get_prop_field(*prop_id, prog, *check_props_key) {
          (Some(pv), true) => {
            self.budget.check_depth(1, sp)?;
            self.budget.charge_fuel(1, sp)?;
            FastVal::from_borrowed(pv).field(prog.prop_name(*prop_id), sp)?.into_cow_budgeted(self.budget, sp)
          }
          (Some(v), false) => Ok(Cow::Borrowed(v)),
          (None, _) => Ok(Cow::Borrowed(&TemplateValue::Null)),
        }
      }
      FastPropArg::Expr { prog_idx, span } => {
        let sp = prog.span(*span);
        eval_expr_prog(prog, *prog_idx, env, self.ctx.hosts, self.budget, sp, false)?.into_cow_budgeted(self.budget, sp)
      }
    }
  }
  #[allow(clippy::too_many_arguments)]
  fn exec_component_multi_props(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, props: &[(u32, u32, FastPropArg)], target: ChildTarget<'_>, prop_map: Option<&[u16]>, has_dup_props: bool, slot_scope: Option<&SlotScope<'_>>,
    out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    if let Some(map) = prop_map {
      match props {
        [(_, _, v0), (_, _, v1)] => {
          let vals = [self.resolve_fast_prop_arg(eval_ctx.prog, v0, eval_ctx.env, eval_ctx.slot_slice)?, self.resolve_fast_prop_arg(eval_ctx.prog, v1, eval_ctx.env, eval_ctx.slot_slice)?];
          let mp = MappedProps { prog: eval_ctx.prog, prop_keys: props, vals: &vals, map };
          return self.eval_child(target, Props::Mapped(&mp), slot_scope, out);
        }
        [(_, _, v0), (_, _, v1), (_, _, v2)] => {
          let vals = [
            self.resolve_fast_prop_arg(eval_ctx.prog, v0, eval_ctx.env, eval_ctx.slot_slice)?,
            self.resolve_fast_prop_arg(eval_ctx.prog, v1, eval_ctx.env, eval_ctx.slot_slice)?,
            self.resolve_fast_prop_arg(eval_ctx.prog, v2, eval_ctx.env, eval_ctx.slot_slice)?,
          ];
          let mp = MappedProps { prog: eval_ctx.prog, prop_keys: props, vals: &vals, map };
          return self.eval_child(target, Props::Mapped(&mp), slot_scope, out);
        }
        _ if props.len() <= 8 => {
          let mut vals: [Cow<'_, TemplateValue>; 8] = [const { Cow::Borrowed(&TemplateValue::Null) }; 8];
          for (dst, (_, _, v)) in vals.iter_mut().zip(props) {
            *dst = self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?;
          }
          let mp = MappedProps { prog: eval_ctx.prog, prop_keys: props, vals: &vals[..props.len()], map };
          return self.eval_child(target, Props::Mapped(&mp), slot_scope, out);
        }
        _ => {
          self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<Cow<'_, TemplateValue>>()), SourceSpan::default())?;
          let mut vals = Vec::with_capacity(props.len());
          for (_, _, v) in props {
            vals.push(self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?);
          }
          let mp = MappedProps { prog: eval_ctx.prog, prop_keys: props, vals: &vals, map };
          return self.eval_child(target, Props::Mapped(&mp), slot_scope, out);
        }
      }
    }
    if !has_dup_props {
      match props {
        [(k0o, k0l, v0), (k1o, k1l, v1)] => {
          let entries = [
            (eval_ctx.prog.pool_str(*k0o, *k0l), self.resolve_fast_prop_arg(eval_ctx.prog, v0, eval_ctx.env, eval_ctx.slot_slice)?),
            (eval_ctx.prog.pool_str(*k1o, *k1l), self.resolve_fast_prop_arg(eval_ctx.prog, v1, eval_ctx.env, eval_ctx.slot_slice)?),
          ];
          return self.eval_child(target, Props::Slice(&entries), slot_scope, out);
        }
        [(k0o, k0l, v0), (k1o, k1l, v1), (k2o, k2l, v2)] => {
          let entries = [
            (eval_ctx.prog.pool_str(*k0o, *k0l), self.resolve_fast_prop_arg(eval_ctx.prog, v0, eval_ctx.env, eval_ctx.slot_slice)?),
            (eval_ctx.prog.pool_str(*k1o, *k1l), self.resolve_fast_prop_arg(eval_ctx.prog, v1, eval_ctx.env, eval_ctx.slot_slice)?),
            (eval_ctx.prog.pool_str(*k2o, *k2l), self.resolve_fast_prop_arg(eval_ctx.prog, v2, eval_ctx.env, eval_ctx.slot_slice)?),
          ];
          return self.eval_child(target, Props::Slice(&entries), slot_scope, out);
        }
        _ if props.len() <= 8 => {
          let mut entries: [(&str, Cow<'_, TemplateValue>); 8] = [const { ("", Cow::Borrowed(&TemplateValue::Null)) }; 8];
          for (dst, (ko, kl, v)) in entries.iter_mut().zip(props) {
            let k = eval_ctx.prog.pool_str(*ko, *kl);
            let val = self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?;
            *dst = (k, val);
          }
          return self.eval_child(target, Props::Slice(&entries[..props.len()]), slot_scope, out);
        }
        _ => {
          self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<(&str, Cow<'_, TemplateValue>)>()), SourceSpan::default())?;
          let mut entries = Vec::with_capacity(props.len());
          for (ko, kl, v) in props {
            let k = eval_ctx.prog.pool_str(*ko, *kl);
            let val = self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?;
            entries.push((k, val));
          }
          return self.eval_child(target, Props::Slice(&entries), slot_scope, out);
        }
      }
    }
    if props.len() <= 8 {
      let mut pairs: [(&str, Cow<'_, TemplateValue>); 8] = [const { ("", Cow::Borrowed(&TemplateValue::Null)) }; 8];
      let mut len = 0usize;
      for (ko, kl, v) in props {
        let k = eval_ctx.prog.pool_str(*ko, *kl);
        let val = self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?;
        if let Some((_, slot)) = pairs[..len].iter_mut().find(|(ek, _)| *ek == k) {
          *slot = val;
        } else {
          pairs[len] = (k, val);
          len += 1;
        }
      }
      self.eval_child(target, Props::Slice(&pairs[..len]), slot_scope, out)
    } else {
      self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<(&str, Cow<'_, TemplateValue>)>()), SourceSpan::default())?;
      let mut pairs: Vec<(&str, Cow<'_, TemplateValue>)> = Vec::with_capacity(props.len());
      for (ko, kl, v) in props {
        let k = eval_ctx.prog.pool_str(*ko, *kl);
        let val = self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?;
        if let Some((_, slot)) = pairs.iter_mut().find(|(ek, _)| *ek == k) {
          *slot = val;
        } else {
          pairs.push((k, val));
        }
      }
      self.eval_child(target, Props::Slice(&pairs), slot_scope, out)
    }
  }
}

#[derive(Clone, Copy)]
struct PropEvalCtx<'a, 'e> {
  prog: &'a ExecProgram,
  env: &'e EvalEnv<'a, 'e>,
  slot_slice: &'e [SlotVal<'e>],
}

#[derive(Clone, Copy)]
struct ChildTarget<'a> {
  tpl: &'a CompiledTemplate,
  path: Option<&'a Path>,
  plan_node: Option<u32>,
}

#[inline]
fn is_cancelled(cancel: Option<&Arc<AtomicBool>>) -> bool {
  cancel.is_some_and(|f| f.load(AtomicOrdering::Acquire))
}

const MAX_RECORDED_SLOT_ERRORS: usize = 64;

#[derive(Clone, Default)]
pub(crate) struct SlotErrorStore {
  errors: Arc<Mutex<Vec<TemplateError>>>,
  cancelled: Arc<AtomicBool>,
}
impl SlotErrorStore {
  fn record(&self, err: TemplateError) {
    let is_cancel = matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. });
    if is_cancel {
      self.cancelled.store(true, AtomicOrdering::Release);
    }
    let mut g = lock::lock(&self.errors);
    if is_cancel || g.len() < MAX_RECORDED_SLOT_ERRORS {
      g.push(err);
    }
  }
  fn take_first(&self, pred: impl Fn(&TemplateError) -> bool) -> Option<TemplateError> {
    let mut g = lock::lock(&self.errors);
    g.iter().position(pred).map(|i| g.remove(i))
  }
  fn take_matching(&self, msg: &str) -> Option<TemplateError> {
    self.take_first(|e| e.to_string() == msg)
  }
  fn take_cancelled(&self) -> Option<TemplateError> {
    self
      .cancelled
      .load(AtomicOrdering::Acquire)
      .then(|| self.take_first(|e| matches!(e, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })).unwrap_or_else(|| TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())))
  }
}

fn take_cancel_error(cancel: Option<&Arc<AtomicBool>>, slot_errors: Option<&SlotErrorStore>) -> Option<TemplateError> {
  slot_errors.and_then(SlotErrorStore::take_cancelled).or_else(|| is_cancelled(cancel).then(|| TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())))
}

fn poll_cancellable<T>(cancel: Option<&Arc<AtomicBool>>, slot_errors: Option<&SlotErrorStore>, poll_inner: impl FnOnce() -> Poll<T>) -> Result<Poll<T>, TemplateError> {
  take_cancel_error(cancel, slot_errors).map_or(Ok(()), Err)?;
  let poll = poll_inner();
  take_cancel_error(cancel, slot_errors).map_or(Ok(poll), Err)
}

enum StreamInner {
  Ready(Option<String>),
  Ssr(HtmlStream),
}

pub struct TemplateStream {
  inner: Option<StreamInner>,
  cancel: Option<Arc<AtomicBool>>,
  slot_errors: Option<SlotErrorStore>,
  #[cfg(not(target_arch = "wasm32"))]
  permit: Option<tokio::sync::OwnedSemaphorePermit>,
}
impl TemplateStream {
  pub(crate) fn new(inner: HtmlStream, cancel: Option<Arc<AtomicBool>>, slot_errors: SlotErrorStore) -> Self {
    Self {
      inner: Some(StreamInner::Ssr(inner)),
      cancel,
      slot_errors: Some(slot_errors),
      #[cfg(not(target_arch = "wasm32"))]
      permit: None,
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn with_permit(mut self, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
    self.permit = Some(permit);
    self
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) fn map_ssr_err(e: SsrError, slot_errors: Option<&SlotErrorStore>) -> TemplateError {
    map_ssr_err_with_slot(e, slot_errors)
  }
  fn ready(html: String, cancel: Option<Arc<AtomicBool>>) -> Self {
    Self {
      inner: if html.is_empty() { None } else { Some(StreamInner::Ready(Some(html))) },
      cancel,
      slot_errors: None,
      #[cfg(not(target_arch = "wasm32"))]
      permit: None,
    }
  }
  fn finish(&mut self) {
    self.inner = None;
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.permit = None;
    }
  }
}
impl Stream for TemplateStream {
  type Item = Result<String, TemplateError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    let Some(inner) = this.inner.as_mut() else {
      this.finish();
      return Poll::Ready(None);
    };
    match inner {
      StreamInner::Ready(slot) => {
        if let Some(err) = take_cancel_error(this.cancel.as_ref(), None) {
          this.finish();
          return Poll::Ready(Some(Err(err)));
        }
        match slot.take() {
          Some(s) => Poll::Ready(Some(Ok(s))),
          None => {
            this.finish();
            Poll::Ready(None)
          }
        }
      }
      StreamInner::Ssr(ssr) => match poll_cancellable(this.cancel.as_ref(), this.slot_errors.as_ref(), || Pin::new(ssr).poll_next(cx)) {
        Err(err) => {
          this.finish();
          Poll::Ready(Some(Err(err)))
        }
        Ok(Poll::Ready(Some(Ok(chunk)))) => Poll::Ready(Some(Ok(chunk))),
        Ok(Poll::Ready(Some(Err(e)))) => {
          let err = map_ssr_err_with_slot(e, this.slot_errors.as_ref());
          this.finish();
          Poll::Ready(Some(Err(err)))
        }
        Ok(Poll::Ready(None)) => {
          this.finish();
          Poll::Ready(None)
        }
        Ok(Poll::Pending) => Poll::Pending,
      },
    }
  }
}

fn map_ssr_err_with_slot(e: SsrError, slot_errors: Option<&SlotErrorStore>) -> TemplateError {
  match e {
    SsrError::Deferred(m) => slot_errors.and_then(|s| s.take_matching(&m)).unwrap_or(TemplateError::Render(m)),
    SsrError::Timeout(m) => TemplateError::Render(m),
    o => TemplateError::Render(o.to_string()),
  }
}

fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>, allow_async: bool) -> Result<SegBuf, TemplateError> {
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations).min(ctx.max_output_bytes.unwrap_or(usize::MAX));
  let (mut seg_buf, mut budget) = (SegBuf::with_capacity(cap), VmBudget::new(ctx.limits).with_cancel_flag(ctx.cancel.map(Arc::clone)));
  let root_path = ctx.scoped_components.and_then(|sc| sc.root.as_deref().or_else(|| sc.hash_to_path.get_path(&tpl.hash)));
  let root_plan = ctx.resolved_plan.filter(|p| !p.nodes.is_empty()).map(|_| 0u32);
  let mut out = OutputBuf { out: &mut seg_buf, main_ref: None };
  Eval { budget: &mut budget, ctx, root_path, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false, scratch: SegBuf::new(), comp_cache: [None; 4] }.eval_tpl(
    tpl,
    root_path,
    root_plan,
    Props::Root(props),
    None,
    &mut out,
  )?;
  Ok(seg_buf)
}

pub(crate) fn eval_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>) -> Result<String, TemplateError> {
  let html = eval_root(tpl, props, ctx, false)?.into_string();
  if let Some(max) = ctx.max_output_bytes
    && html.len() > max
  {
    return Err(TemplateError::Render(SsrError::Limit(format!("output exceeded max_output_bytes ({max})")).to_string()));
  }
  Ok(html)
}

pub fn render_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  eval_to_string(tpl, props, EvalCtx::from_render_context(ctx))
}

pub fn render_stream(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<TemplateStream, TemplateError> {
  let seg_buf = eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?;
  if seg_buf.segs.is_empty() && ctx.options.max_output_bytes.is_none_or(|max| seg_buf.buf.len() <= max) {
    if is_cancelled(ctx.cancel.as_ref()) {
      return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
    }
    return Ok(TemplateStream::ready(seg_buf.buf, ctx.cancel.clone()));
  }
  let slot_errors = SlotErrorStore::default();
  let html = seg_buf_to_ssr_html(seg_buf, ctx, true, Some(&slot_errors));
  Ok(TemplateStream::new(render_stream_with_options(html, ctx.options.clone()), ctx.cancel.clone(), slot_errors))
}

async fn await_cancellable<T>(fut: impl std::future::Future<Output = Result<T, SsrError>>, cancel: Option<&Arc<AtomicBool>>, slot_errors: &SlotErrorStore) -> Result<T, TemplateError> {
  let mut fut = std::pin::pin!(fut);
  std::future::poll_fn(|cx| match poll_cancellable(cancel, Some(slot_errors), || fut.as_mut().poll(cx)) {
    Err(err) => Poll::Ready(Err(err)),
    Ok(Poll::Ready(res)) => Poll::Ready(res.map_err(|e| map_ssr_err_with_slot(e, Some(slot_errors)))),
    Ok(Poll::Pending) => Poll::Pending,
  })
  .await
}

async fn poll_single_async_slot(prod: AsyncSlotProducer, cancel: Option<&Arc<AtomicBool>>, opts: &RenderOptions) -> Result<String, TemplateError> {
  if is_cancelled(cancel) {
    return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
  }
  if opts.render_timeout.is_some_and(|d| d.is_zero()) {
    return Err(TemplateError::Render("suspense boundary timed out".into()));
  }
  let mut fut = prod();
  let first = std::future::poll_fn(|cx| match poll_cancellable(cancel, None, || fut.as_mut().poll(cx)) {
    Err(err) => Poll::Ready(Some(Err(err))),
    Ok(Poll::Ready(res)) => Poll::Ready(Some(res)),
    Ok(Poll::Pending) => Poll::Ready(None),
  })
  .await;
  if let Some(res) = first {
    return res;
  }
  #[cfg(not(target_arch = "wasm32"))]
  {
    let timeout = match (opts.boundary_timeout, opts.render_timeout) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (a, b) => a.or(b),
    };
    if let Some(dur) = timeout
      && tokio::runtime::Handle::try_current().is_ok()
    {
      let mut sleep = std::pin::pin!(tokio::time::sleep(dur));
      return std::future::poll_fn(|cx| match poll_cancellable(cancel, None, || fut.as_mut().poll(cx)) {
        Err(err) => Poll::Ready(Err(err)),
        Ok(Poll::Ready(res)) => Poll::Ready(res),
        Ok(Poll::Pending) if sleep.as_mut().poll(cx).is_ready() => Poll::Ready(Err(TemplateError::Render("suspense boundary timed out".into()))),
        Ok(Poll::Pending) => Poll::Pending,
      })
      .await;
    }
  }
  #[cfg(target_arch = "wasm32")]
  let _ = opts;
  std::future::poll_fn(|cx| match poll_cancellable(cancel, None, || fut.as_mut().poll(cx)) {
    Err(err) => Poll::Ready(Err(err)),
    Ok(Poll::Ready(res)) => Poll::Ready(res),
    Ok(Poll::Pending) => Poll::Pending,
  })
  .await
}

pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let seg_buf = eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?;
  if seg_buf.segs.is_empty() && ctx.options.max_output_bytes.is_none_or(|max| seg_buf.buf.len() <= max) {
    if is_cancelled(ctx.cancel.as_ref()) {
      return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
    }
    return Ok(seg_buf.buf);
  }
  let pending_count = seg_buf.segs.iter().filter(|s| matches!(s, Seg::Pending(..))).count();
  if pending_count == 1 && ctx.options.error_fallback.is_none() && ctx.options.max_suspense_boundaries.is_none_or(|m| m >= 1) {
    let segs = seg_buf.into_segs();
    let mut resolved = String::new();
    let mut total_static = 0usize;
    let mut pending_idx = 0usize;
    for (i, seg) in segs.iter().enumerate() {
      match seg {
        Seg::Ready(s) => total_static = total_static.saturating_add(s.len()),
        Seg::Shared(s) => total_static = total_static.saturating_add(s.len()),
        Seg::Pending(..) => pending_idx = i,
      }
    }
    if let Some(max) = ctx.options.max_output_bytes
      && total_static > max
    {
      return Err(TemplateError::Render(SsrError::Limit(format!("output exceeded max_output_bytes ({max})")).to_string()));
    }
    let mut segs = segs;
    let slot_html = if let Seg::Pending(fb, prod) = std::mem::replace(&mut segs[pending_idx], Seg::Ready(String::new())) {
      match poll_single_async_slot(prod, ctx.cancel.as_ref(), &ctx.options).await {
        Ok(s) => s,
        Err(err) if matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }) => return Err(err),
        Err(err) => match ctx.options.error_mode {
          ErrorMode::Strict => return Err(err),
          ErrorMode::Fallback => fb.filter(|f| !f.is_empty()).map_or_else(|| FALLBACK.to_owned(), |s| s.to_string()),
        },
      }
    } else {
      String::new()
    };
    let total = total_static.saturating_add(slot_html.len());
    if let Some(max) = ctx.options.max_output_bytes
      && total > max
    {
      return Err(TemplateError::Render(SsrError::Limit(format!("output exceeded max_output_bytes ({max})")).to_string()));
    }
    resolved.reserve(total);
    for (i, seg) in segs.into_iter().enumerate() {
      if i == pending_idx {
        resolved.push_str(&slot_html);
      } else {
        match seg {
          Seg::Ready(s) => resolved.push_str(&s),
          Seg::Shared(s) => resolved.push_str(&s),
          Seg::Pending(..) => {}
        }
      }
    }
    return Ok(resolved);
  }
  let slot_errors = SlotErrorStore::default();
  let html = seg_buf_to_ssr_html(seg_buf, ctx, false, Some(&slot_errors));
  await_cancellable(render_to_string_with_options(html, &ctx.options), ctx.cancel.as_ref(), &slot_errors).await
}

pub(crate) fn render_to_ssr_html_inner(
  tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext, include_loading: bool, slot_errors: Option<&SlotErrorStore>,
) -> Result<Html, TemplateError> {
  let seg_buf = eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?;
  Ok(seg_buf_to_ssr_html(seg_buf, ctx, include_loading, slot_errors))
}

fn seg_buf_to_ssr_html(seg_buf: SegBuf, ctx: &RenderContext, include_loading: bool, slot_errors: Option<&SlotErrorStore>) -> Html {
  if seg_buf.segs.is_empty() {
    return if seg_buf.buf.is_empty() { Html::Empty } else { raw(seg_buf.buf) };
  }
  let segs = seg_buf.into_segs();
  let mut nodes: Vec<Html> = Vec::with_capacity(segs.len());
  let mut pending_raw: Option<String> = None;
  let flush_raw = |pending_raw: &mut Option<String>, nodes: &mut Vec<Html>| {
    if let Some(s) = pending_raw.take()
      && !s.is_empty()
    {
      nodes.push(raw(s));
    }
  };
  for seg in segs {
    match seg {
      Seg::Ready(s) if s.is_empty() => {}
      Seg::Ready(s) => match &mut pending_raw {
        Some(buf) => buf.push_str(&s),
        None => pending_raw = Some(s),
      },
      Seg::Shared(s) if s.is_empty() => {}
      Seg::Shared(s) => match &mut pending_raw {
        Some(buf) => buf.push_str(&s),
        None => pending_raw = Some(s.to_string()),
      },
      Seg::Pending(fb, prod) => {
        flush_raw(&mut pending_raw, &mut nodes);
        let cancel = ctx.cancel.clone();
        let slot_errors = slot_errors.cloned();
        let mapped: BoxFuture<'static, Result<Html, SsrError>> = Box::pin(async move {
          let record_err = |err: TemplateError| {
            let msg = err.to_string();
            if let Some(store) = &slot_errors {
              store.record(err);
            }
            SsrError::Deferred(msg)
          };
          let check_cancel = || (!is_cancelled(cancel.as_ref())).then_some(()).ok_or_else(|| record_err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())));
          check_cancel()?;
          let res = prod().await;
          check_cancel()?;
          res.map(raw).map_err(record_err)
        });
        let (loading, err_fb) = fb.filter(|f| !f.is_empty()).map_or((Html::Empty, None), |s| (if include_loading { raw(s.to_string()) } else { Html::Empty }, Some(raw(s.to_string()))));
        nodes.push(try_suspense_with_fallback(loading, err_fb, mapped));
      }
    }
  }
  flush_raw(&mut pending_raw, &mut nodes);
  match nodes.len() {
    0 => Html::Empty,
    1 => nodes.pop().unwrap_or(Html::Empty),
    _ => fragment(nodes),
  }
}

pub async fn render_via_ssr_document_stream_async(
  t: &CompiledTemplate, p: &HashMap<String, TemplateValue>, c: &RenderContext, lang: &'static str, page: &PageInfo, head: &RenderHead,
) -> Result<TemplateStream, TemplateError> {
  if is_cancelled(c.cancel.as_ref()) {
    return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
  }
  let slot_errors = SlotErrorStore::default();
  let body = render_to_ssr_html_inner(t, p, c, true, Some(&slot_errors))?;
  let doc = await_cancellable(head.document_async_with_options(lang, page, h("body").child(body), &c.options), c.cancel.as_ref(), &slot_errors).await?;
  Ok(TemplateStream::new(render_stream_with_options(doc, c.options.clone()), c.cancel.clone(), slot_errors))
}
