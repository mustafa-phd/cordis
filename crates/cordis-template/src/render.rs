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
  AsyncSlotProducer, BlockBatch, CompiledTemplate, ComponentLibrary, ComponentSlot, DEFAULT_MAX_COMPONENT_DEPTH, DEFAULT_SLOT, ExecOp, ExecProgram, FastPropArg, GuardedTarget, HostRegistry, OpRange,
  SanitizedAttrKind, SimpleRef, StrSpan, VmLimits, WriteCtx,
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

fn fill_prop_map(caller: &ExecProgram, comp_props: &[(StrSpan, FastPropArg)], callee: &ExecProgram, dst: &mut [u16]) {
  for (cid, &n) in callee.prop_names.iter().enumerate() {
    let cname = callee.pool_str(n);
    if let Some(src_idx) = comp_props.iter().position(|&(k, _)| k.1 == n.1 && caller.pool_str(k) == cname) {
      dst[cid] = src_idx as u16;
    }
  }
}

pub(crate) fn build_prop_map(caller: &ExecProgram, comp_props: &[(StrSpan, FastPropArg)], callee: &ExecProgram, has_dup_props: bool, has_props_key: bool) -> Option<Box<[u16]>> {
  if has_dup_props || has_props_key || comp_props.len() <= 1 || comp_props.len() > u16::MAX as usize {
    return None;
  }
  let mut map = vec![u16::MAX; callee.prop_names.len()];
  fill_prop_map(caller, comp_props, callee, &mut map);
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
  #[inline]
  fn get_entry(&self, hash: &Blake3Hash) -> Option<&Arc<Path>> {
    if let Some(entry) = self.delta.as_ref().and_then(|d| d.get(hash)) {
      return entry.as_ref().and_then(Option::as_ref);
    }
    self.base.get(hash).and_then(Option::as_ref)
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
        if let Some(path) = val {
          base.insert(hash, path);
        } else {
          base.remove(&hash);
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
      hash_to_path: HashPathMap { base: Arc::new(hash_to_path), delta: None },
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
  pub(crate) fn resolve_fallback(&self, name: &str, hash: &Blake3Hash) -> Option<&Arc<Path>> {
    self.flat_paths.get(name).filter(|(h, _)| h == hash).map(|(_, p)| p).or_else(|| self.hash_to_path.get_entry(hash))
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
impl Seg {
  #[inline]
  fn as_str(&self) -> Option<&str> {
    match self {
      Self::Ready(s) => Some(s),
      Self::Shared(s) => Some(s),
      Self::Pending(..) => None,
    }
  }
  fn clone_non_ready(&self) -> Self {
    match self {
      Self::Shared(a) => Self::Shared(Arc::clone(a)),
      Self::Pending(fb, prod) => Self::Pending(fb.as_ref().map(Arc::clone), Arc::clone(prod)),
      Self::Ready(s) => Self::Ready(s.clone()),
    }
  }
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
  fn into_segs(mut self) -> Vec<Seg> {
    if !self.buf.is_empty() {
      self.segs.push(Seg::Ready(std::mem::take(&mut self.buf)));
    }
    self.segs
  }
  fn into_string(self) -> String {
    if self.segs.is_empty() {
      return self.buf;
    }
    let mut segs = self.into_segs();
    if segs.len() == 1 {
      return match segs.pop() {
        Some(Seg::Ready(s)) => s,
        Some(Seg::Shared(s)) => s.to_string(),
        _ => String::new(),
      };
    }
    let mut out = String::with_capacity(segs.iter().filter_map(Seg::as_str).map(str::len).fold(0usize, usize::saturating_add));
    segs.iter().filter_map(Seg::as_str).for_each(|s| out.push_str(s));
    out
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

#[inline]
fn write_charged(min_len: usize, precharged: usize, quote: bool, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, write_fn: impl FnOnce(&mut String)) -> Result<(), TemplateError> {
  if min_len == 0 {
    return Ok(());
  }
  if min_len > precharged && min_len - precharged > budget.remaining_alloc() {
    return budget.charge_alloc(min_len - precharged, sp);
  }
  let before = out.buf.len();
  if quote {
    out.buf.push('"');
  }
  write_fn(&mut out.buf);
  if quote {
    out.buf.push('"');
  }
  if let Err(e) = budget.charge_extra(out.buf.len() - before, precharged, sp) {
    out.buf.truncate(before);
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
  let Some(&first) = name.as_bytes().first() else { return AttrPolicy::Normal };
  match first.to_ascii_lowercase() {
    b'd' if is_reserved_cordis_attr(name) => AttrPolicy::Strip,
    b'o' if is_event_handler_attr(name) => AttrPolicy::Strip,
    b's' if is_srcdoc_attr(name) => AttrPolicy::Strip,
    b's' if name.eq_ignore_ascii_case("style") => AttrPolicy::Sanitize(SanitizedAttrKind::Style),
    b'i' | b'n' if is_dom_id_attr(name) => AttrPolicy::DomId,
    b'i' | b's' if is_srcset_attr(name) => AttrPolicy::Sanitize(SanitizedAttrKind::Srcset),
    b'a' | b'b' | b'c' | b'd' | b'f' | b'h' | b'p' | b's' | b'x' if is_url_attr(name) => AttrPolicy::Sanitize(SanitizedAttrKind::Url),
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
  fn eq(&self, o: &Self) -> bool {
    self.at == o.at && self.ident_len == o.ident_len && self.wait == o.wait && (matches!(self.ident_len, 0 | u8::MAX) || self.ident[..self.ident_len as usize] == o.ident[..o.ident_len as usize])
  }
}
impl Eq for CssTokenMatcher {}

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
    if c.is_ascii_alphanumeric() || c == b'-' {
      self.wait = 0;
      let n = self.ident_len as usize;
      if (n == 0 && !matches!(c, b'-' | b'b' | b'c' | b'd' | b'e' | b'i' | b'j' | b'u' | b'v')) || n >= self.ident.len() {
        self.ident_len = u8::MAX;
        return false;
      }
      self.ident[n] = c;
      self.ident_len = (n + 1) as u8;
      return match n + 1 {
        6 => self.at && &self.ident[..6] == b"import",
        7 => self.at && &self.ident[..7] == b"charset",
        12 => &self.ident[..12] == b"-moz-binding",
        _ => false,
      };
    }
    self.at = false;
    if self.wait != 0 {
      if c == self.wait {
        return true;
      }
      if !c.is_ascii_whitespace() {
        self.wait = 0;
      }
    } else if (3..=17).contains(&self.ident_len) {
      let exp = match &self.ident[..self.ident_len as usize] {
        b"url" | b"image-set" | b"expression" | b"-webkit-image-set" => b'(',
        b"data" | b"vbscript" | b"behavior" | b"javascript" => b':',
        _ => 0,
      };
      if exp != 0 {
        if c == exp {
          return true;
        }
        if c.is_ascii_whitespace() {
          self.wait = exp;
        }
      }
    }
    self.ident_len = 0;
    false
  }
}

fn decode_css_escape(b: &[u8], i: &mut usize) -> Result<Option<u8>, ()> {
  let c = b[*i];
  if matches!(c, b'\n' | b'\r' | b'\x0C') {
    *i += 1 + usize::from(c == b'\r' && b.get(*i + 1) == Some(&b'\n'));
    return Ok(None);
  }
  if c == 0 {
    return Err(());
  }
  if c.is_ascii_hexdigit() {
    let (end, mut val) = ((*i + 6).min(b.len()), 0u32);
    while *i < end && b[*i].is_ascii_hexdigit() {
      let d = b[*i];
      val = (val << 4) | u32::from(if d.is_ascii_digit() { d - b'0' } else { d.to_ascii_lowercase() - b'a' + 10 });
      *i += 1;
    }
    if b.get(*i).is_some_and(|x| matches!(x, b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')) {
      *i += 1 + usize::from(b[*i] == b'\r' && b.get(*i + 1) == Some(&b'\n'));
    }
    return (val != 0).then(|| Some(if val < 0x80 { (val as u8).to_ascii_lowercase() } else { 0xFF })).ok_or(());
  }
  *i += 1;
  Ok(Some(c.to_ascii_lowercase()))
}

fn is_safe_inline_style(css: &str) -> bool {
  let b = css.as_bytes();
  let (mut spaced, mut stripped, mut has_comment, mut quote, mut i) = (CssTokenMatcher::new(), CssTokenMatcher::new(), false, 0u8, 0usize);
  while i < b.len() {
    let c = b[i];
    if c == 0 || c == b'<' || (quote != 0 && matches!(c, b'\n' | b'\r' | b'\x0C')) {
      return false;
    }
    if quote == 0 && c == b'/' && b.get(i + 1) == Some(&b'*') {
      if !has_comment {
        (stripped, has_comment) = (spaced, true);
      }
      if spaced.feed(b' ') {
        return false;
      }
      has_comment &= spaced != stripped;
      let mut pos = i + 2;
      let end = loop {
        let Some(off) = find_byte(b'*', &b[pos..]) else { return false };
        let star = pos + off;
        if b.get(star + 1) == Some(&b'/') {
          break star;
        }
        pos = star + 1;
      };
      if find_byte(0, &b[i + 2..end]).is_some() {
        return false;
      }
      i = end + 2;
      continue;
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
    if spaced.feed(ch) || (has_comment && stripped.feed(ch)) {
      return false;
    }
    has_comment &= spaced != stripped;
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
  let (b, mut i, mut needs_escape) = (s.as_bytes(), 0usize, false);
  while i < b.len() {
    while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b',') {
      i += 1;
    }
    if i >= b.len() {
      break;
    }
    if b[i..].starts_with(b"https://") {
      i += 8;
    } else if b[i..].starts_with(b"http://") {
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
    i += usize::from(i < b.len() && b[i] == b',');
  }
  if needs_escape {
    write_escaped_attr(s, buf)
  } else {
    buf.push_str(s)
  }
  true
}

fn write_sanitized_charged(s: &str, kind: SanitizedAttrKind, precharged: usize, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  if s.is_empty() {
    return Ok(());
  }
  budget.charge_str_fuel(s.len(), sp)?;
  let b = s.as_bytes();
  let is_http = b.starts_with(b"https://") || b.starts_with(b"http://");
  if kind == SanitizedAttrKind::Url && is_http && !b.last().is_some_and(u8::is_ascii_whitespace) {
    return write_charged(s.len(), precharged, false, budget, sp, out, |buf| write_escaped_attr(s, buf));
  }
  if kind == SanitizedAttrKind::Srcset && is_http {
    if s.len() > precharged && s.len() - precharged > budget.remaining_alloc() {
      return budget.charge_alloc(s.len() - precharged, sp);
    }
    let before = out.buf.len();
    if try_write_fast_http_srcset(s, &mut out.buf) {
      if let Err(e) = budget.charge_extra(out.buf.len() - before, precharged, sp) {
        out.buf.truncate(before);
        return Err(e);
      }
      return Ok(());
    }
  }
  let (buf, mut credit) = (&mut out.buf, precharged);
  let before = buf.len();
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
fn write_str_ctx(s: &str, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, ctx: WriteCtx, precharged: usize) -> Result<(), TemplateError> {
  match ctx {
    WriteCtx::Text => write_charged(s.len(), precharged, false, budget, sp, out, |buf| write_escaped_text(s, buf)),
    WriteCtx::AttrQuoted => write_charged(s.len(), precharged, false, budget, sp, out, |buf| write_escaped_attr(s, buf)),
    WriteCtx::AttrUnquoted => write_charged(s.len().saturating_add(2), precharged, true, budget, sp, out, |buf| write_escaped_attr(s, buf)),
    WriteCtx::UrlAttr => write_sanitized_charged(s, SanitizedAttrKind::Url, precharged, budget, sp, out),
    WriteCtx::SrcsetAttr => write_sanitized_charged(s, SanitizedAttrKind::Srcset, precharged, budget, sp, out),
    WriteCtx::StyleAttr => write_sanitized_charged(s, SanitizedAttrKind::Style, precharged, budget, sp, out),
    WriteCtx::Raw if !s.is_empty() => {
      budget.charge_extra(s.len(), precharged, sp)?;
      out.buf.push_str(s);
      Ok(())
    }
    WriteCtx::Raw => Ok(()),
  }
}

#[inline]
fn write_null(budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, ctx: WriteCtx) -> Result<(), TemplateError> {
  if ctx == WriteCtx::AttrUnquoted {
    budget.charge_alloc(2, sp)?;
    out.buf.push_str("\"\"");
  }
  Ok(())
}

#[inline]
fn write_i64(n: i64, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, ctx: WriteCtx) -> Result<(), TemplateError> {
  if ctx != WriteCtx::AttrUnquoted && budget.remaining_alloc() >= 20 {
    let before = out.buf.len();
    push_i64_str(&mut out.buf, n);
    return budget.charge_alloc(out.buf.len() - before, sp);
  }
  let quote = ctx == WriteCtx::AttrUnquoted;
  write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, out, |buf| push_i64_str(buf, n))
}

fn format_compound_value(root: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<String, TemplateError> {
  enum Frame<'a> {
    Val(&'a TemplateValue, usize),
    Sep(&'static str),
    Key(&'a str),
  }
  let (mut out, mut stack) = (String::new(), vec![Frame::Val(root, 0)]);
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
        TemplateValue::Float(f) if f.is_finite() => {
          let _ = write!(out, "{f}");
        }
        TemplateValue::Null | TemplateValue::Float(_) => out.push_str("null"),
        TemplateValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        TemplateValue::Int(n) => push_i64_str(&mut out, *n),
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
            stack.extend([Frame::Val(val, depth + 1), Frame::Key(k)]);
            if i > 0 {
              stack.push(Frame::Sep(", "));
            }
          }
        }
      },
    }
    if out.len() > before {
      budget.charge_alloc(out.len() - before, sp)?;
    }
  }
  Ok(out)
}

#[inline]
fn push_guarded_raw(pq: &str, quote: char, s: &str, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  budget.charge_alloc(pq.len().saturating_add(s.len()).saturating_add(quote.len_utf8()), sp)?;
  out.buf.push_str(pq);
  out.buf.push_str(s);
  out.buf.push(quote);
  Ok(())
}

#[inline]
fn write_guarded_i64(pq: &str, quote: char, n: i64, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  budget.charge_fuel(1, sp)?;
  let mut num_buf = [0u8; 21];
  let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(n, &mut num_buf)) else { return Ok(()) };
  push_guarded_raw(pq, quote, s, budget, sp, out)
}

#[inline]
fn write_guarded_str(pq: &str, quote: char, s: &str, precharged: usize, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  budget.charge_str_fuel(s.len(), sp)?;
  let b = s.as_bytes();
  if precharged == 0
    && let (Some(&first), Some(&last)) = (b.first(), b.last())
    && (0x21..=0x7E).contains(&first)
    && (0x21..=0x7E).contains(&last)
    && !matches!(first, b'c' | b'C' | b'$')
  {
    let (mut has_non_alpha_us, mut needs_escape) = (false, false);
    for &c in b {
      has_non_alpha_us |= !c.is_ascii_alphabetic() && c != b'_';
      needs_escape |= matches!(c, b'&' | b'<' | b'>' | b'"' | b'\'');
    }
    if has_non_alpha_us && !needs_escape {
      return push_guarded_raw(pq, quote, s, budget, sp, out);
    }
  }
  if !is_blocked_fragment_id(s) {
    let min_len = pq.len().saturating_add(s.len()).saturating_add(quote.len_utf8());
    write_charged(min_len, precharged, false, budget, sp, out, |buf| {
      buf.push_str(pq);
      write_escaped_attr(s, buf);
      buf.push(quote);
    })?;
  }
  Ok(())
}

#[inline]
fn write_guarded_val(pq: &str, quote: char, v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  match v {
    TemplateValue::Null => Ok(()),
    TemplateValue::String(s) => write_guarded_str(pq, quote, s, 0, budget, sp, out),
    TemplateValue::Int(n) => write_guarded_i64(pq, quote, *n, budget, sp, out),
    TemplateValue::Bool(b) => {
      budget.charge_fuel(1, sp)?;
      push_guarded_raw(pq, quote, if *b { "true" } else { "false" }, budget, sp, out)
    }
    TemplateValue::Float(_) => {
      let mut s = String::new();
      let _ = write!(s, "{v}");
      write_guarded_str(pq, quote, &s, 0, budget, sp, out)
    }
    other => {
      let formatted = format_compound_value(other, budget, sp)?;
      write_guarded_str(pq, quote, &formatted, formatted.len(), budget, sp, out)
    }
  }
}

#[inline]
fn write_guarded_fast_val(pq: &str, quote: char, v: &FastVal<'_, '_>, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  match v {
    FastVal::Null => Ok(()),
    FastVal::Int(n) => write_guarded_i64(pq, quote, *n, budget, sp, out),
    FastVal::Bool(b) => {
      budget.charge_fuel(1, sp)?;
      push_guarded_raw(pq, quote, if *b { "true" } else { "false" }, budget, sp, out)
    }
    FastVal::Float(f) => write_guarded_val(pq, quote, &TemplateValue::Float(*f), budget, sp, out),
    FastVal::Str(s) => write_guarded_str(pq, quote, s, 0, budget, sp, out),
    FastVal::Borrowed(tv) | FastVal::Local(tv) => write_guarded_val(pq, quote, tv, budget, sp, out),
    FastVal::Owned(tv) => write_guarded_val(pq, quote, tv, budget, sp, out),
  }
}

#[inline]
fn write_val(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, ctx: WriteCtx) -> Result<(), TemplateError> {
  let quote = ctx == WriteCtx::AttrUnquoted;
  match v {
    TemplateValue::Null => write_null(budget, sp, out, ctx),
    TemplateValue::Bool(b) => write_str_ctx(if *b { "true" } else { "false" }, budget, sp, out, ctx, 0),
    TemplateValue::Int(n) => write_i64(*n, budget, sp, out, ctx),
    TemplateValue::Float(_) => write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, out, |buf| {
      let _ = write!(buf, "{v}");
    }),
    TemplateValue::String(s) => write_str_ctx(s, budget, sp, out, ctx, 0),
    other => {
      let formatted = format_compound_value(other, budget, sp)?;
      write_str_ctx(&formatted, budget, sp, out, ctx, formatted.len())
    }
  }
}

#[inline]
fn write_fast_val(v: &FastVal<'_, '_>, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf, ctx: WriteCtx) -> Result<(), TemplateError> {
  match v {
    FastVal::Null => write_null(budget, sp, out, ctx),
    FastVal::Bool(b) => write_str_ctx(if *b { "true" } else { "false" }, budget, sp, out, ctx, 0),
    FastVal::Int(n) => write_i64(*n, budget, sp, out, ctx),
    FastVal::Float(f) => write_val(&TemplateValue::Float(*f), budget, sp, out, ctx),
    FastVal::Str(s) => write_str_ctx(s, budget, sp, out, ctx, 0),
    FastVal::Borrowed(tv) | FastVal::Local(tv) => write_val(tv, budget, sp, out, ctx),
    FastVal::Owned(tv) => write_val(tv, budget, sp, out, ctx),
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
  let Some((first, last)) = seg_range_bounds(start, end) else { return Ok(()) };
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
  let Some((first, last)) = seg_range_bounds(start, end) else { return Ok(SlotState::Empty) };
  if first == last {
    return Ok(match take_seg_item(src.unwrap_or(dst), first, start, end, budget, allow_async)? {
      None => SlotState::Empty,
      Some(Seg::Shared(shared)) => {
        dst.push_seg(Seg::Shared(Arc::clone(&shared)));
        SlotState::Shared(shared)
      }
      Some(seg) => {
        dst.push_seg(seg.clone_non_ready());
        SlotState::Buffered(Box::new(SegBuf { buf: String::new(), segs: vec![seg] }))
      }
    });
  }
  let count = last - first + 1;
  budget.charge_alloc(count.saturating_mul(std::mem::size_of::<Seg>()), SourceSpan::default())?;
  let mut buf = Vec::with_capacity(count);
  for idx in first..=last {
    if let Some(seg) = take_seg_item(src.unwrap_or(dst), idx, start, end, budget, allow_async)? {
      buf.push(seg);
    }
  }
  buf.iter().for_each(|seg| dst.push_seg(seg.clone_non_ready()));
  Ok(SlotState::Buffered(Box::new(SegBuf { buf: String::new(), segs: buf })))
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
    let idx = self.slots.iter().position(|s| s.name.1 as usize == key.len() && self.prog.pool_str(s.name) == key)?;
    Some((&self.slots[idx], &self.states[idx]))
  }
}

#[inline(never)]
fn append_self_range(buf: &mut String, start: usize, end: usize) {
  buf.reserve(end - start);
  let (mut pos, mut chunk_buf) = (start, [0u8; 4096]);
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
      async_slots: Some(&ctx.async_slots),
      ..Self::new(
        &ctx.components,
        &ctx.hosts,
        ctx.limits,
        ctx.max_component_depth,
        ctx.options.max_output_bytes,
        EvalScope { scoped_components: ctx.scoped_components.as_deref(), resolved_plan: None, cancel: ctx.cancel.as_ref() },
      )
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

enum RefVal<'a> {
  Null,
  Int(i64),
  Val(&'a TemplateValue),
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
  fn write_ctx(&self, ctx: WriteCtx) -> WriteCtx {
    if self.raw_attr_mode { WriteCtx::Raw } else { ctx }
  }
  #[inline(always)]
  fn exec_maybe_batched(&mut self, range: OpRange, extra_fuel: u64, batch: BlockBatch, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let total_fuel = extra_fuel + u64::from(batch.static_fuel);
    if batch.straight_line && !self.raw_attr_mode && self.budget.has_batch_headroom(total_fuel, batch.static_bytes as usize, usize::from(batch.max_depth)) {
      self.budget.commit_batch_unchecked(total_fuel, batch.static_bytes as usize);
      return self.exec_range::<true>(range, frame, out);
    }
    if extra_fuel > 0 {
      self.budget.charge_fuel(extra_fuel, SourceSpan::default())?;
    }
    self.exec_range::<false>(range, frame, out)
  }
  fn eval_buffered(&mut self, range: OpRange, frame: EvalFrame<'_>, out: &OutputBuf<'_>, sp: SourceSpan, raw_attr: bool, bump_depth: bool) -> Result<SegBuf, TemplateError> {
    let mut tmp = std::mem::replace(&mut self.scratch, SegBuf::new());
    tmp.clear();
    let mut tmp_out = OutputBuf { out: &mut tmp, main_ref: out.main_ref.or(Some(out.out)) };
    let (prev_async, prev_raw) = (std::mem::replace(&mut self.allow_async, false), std::mem::replace(&mut self.raw_attr_mode, raw_attr));
    self.depth += usize::from(bump_depth);
    let r = self.with_op_depth(sp, |e| e.exec_range::<false>(range, frame, &mut tmp_out));
    self.depth -= usize::from(bump_depth);
    (self.allow_async, self.raw_attr_mode) = (prev_async, prev_raw);
    r?;
    Ok(tmp)
  }
  fn with_buffered_str<T>(
    &mut self, range: OpRange, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>, sp: SourceSpan, f: impl FnOnce(&mut Self, &str, &mut SegBuf) -> Result<T, TemplateError>,
  ) -> Result<T, TemplateError> {
    let tmp = self.eval_buffered(range, frame, out, sp, true, false)?;
    if tmp.segs.is_empty() {
      let res = f(self, &tmp.buf, out.out);
      if self.scratch.buf.capacity() < tmp.buf.capacity() {
        self.scratch = tmp;
      }
      res
    } else {
      f(self, &tmp.into_string(), out.out)
    }
  }
  #[inline(always)]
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
    if prog.max_slots == 0 && prog.fm_bindings.is_empty() {
      let env = EvalEnv::with_table(props, prop_schema, &[]);
      return self.exec_maybe_batched(prog.root_range, 1, prog.root_batch, EvalFrame { prog, scope, plan_node, env: &env, slots }, out);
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
    let locals = (!prog.fm_bindings.is_empty()).then(|| run_frontmatter(prog, tpl.fm_slots, props, prop_schema, self.ctx.hosts, self.budget)).transpose()?;
    let mut slot_table = SlotTable::new_budgeted(prog.max_slots as usize, self.budget, SourceSpan::default())?;
    if let Some(ref fm) = locals {
      for (dst, src) in slot_table.as_mut_slice().iter_mut().zip(fm.as_slice().iter()) {
        if let Some(v) = src {
          *dst = SlotVal::Ref(v.as_ref());
        }
      }
    }
    let env = EvalEnv::with_table(props, prop_schema, slot_table.as_slice());
    self.exec_maybe_batched(prog.root_range, 0, prog.root_batch, EvalFrame { prog, scope, plan_node, env: &env, slots }, out)
  }
  #[inline(always)]
  fn eval_simple_ref<'p, 'e, const EXTRA_FUEL: u64, const BATCHED: bool>(
    &mut self, target: SimpleRef, prog: &'p ExecProgram, env: &'e EvalEnv<'p, 'e>, slot_slice: &'e [SlotVal<'e>], sp: SourceSpan,
  ) -> Result<RefVal<'e>, TemplateError>
  where
    'p: 'e,
  {
    #[cold]
    #[inline(never)]
    fn field_err(field: &str, ty: &str, sp: SourceSpan) -> TemplateError {
      TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {ty}")), sp)
    }
    #[inline(always)]
    fn tv_field<'a>(v: &'a TemplateValue, field: &str, sp: SourceSpan) -> Result<RefVal<'a>, TemplateError> {
      match v {
        TemplateValue::Map(m) => Ok(m.get(field).map_or(RefVal::Null, RefVal::Val)),
        TemplateValue::Null => Ok(RefVal::Null),
        TemplateValue::List(xs) if field == "length" => Ok(RefVal::Int(xs.len() as i64)),
        TemplateValue::String(s) if field == "length" => Ok(RefVal::Int(s.len() as i64)),
        _ => Err(field_err(field, v.type_name(), sp)),
      }
    }
    match target {
      SimpleRef::Local(slot) => {
        if !BATCHED {
          self.budget.check_depth(1, sp)?;
          self.budget.charge_fuel(1 + EXTRA_FUEL, sp)?;
        }
        Ok(match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Ref(v) => RefVal::Val(v),
          SlotVal::Int(n) => RefVal::Int(n),
          SlotVal::Empty => RefVal::Null,
        })
      }
      SimpleRef::LocalField(slot, field_span) => {
        if !BATCHED {
          self.budget.check_depth(2, sp)?;
          self.budget.charge_fuel(2 + EXTRA_FUEL, sp)?;
        }
        let field = prog.pool_str(field_span);
        match slot_slice.get(slot as usize).copied().unwrap_or(SlotVal::Empty) {
          SlotVal::Ref(v) => tv_field(v, field, sp),
          SlotVal::Empty => Ok(RefVal::Null),
          SlotVal::Int(_) => Err(field_err(field, "int", sp)),
        }
      }
      SimpleRef::PropField(prop_id, check_props_key) => {
        if !BATCHED {
          self.budget.check_depth(1, sp)?;
          self.budget.charge_fuel(1 + EXTRA_FUEL, sp)?;
        }
        match env.get_prop_field(prop_id, prog, check_props_key) {
          (Some(pv), true) => {
            if !BATCHED {
              self.budget.check_depth(1, sp)?;
              self.budget.charge_fuel(1, sp)?;
            }
            tv_field(pv, prog.prop_name(prop_id), sp)
          }
          (Some(v), false) => Ok(RefVal::Val(v)),
          (None, _) => Ok(RefVal::Null),
        }
      }
    }
  }
  fn run_loop_slice<'b>(&mut self, lp_idx: u32, sp: SourceSpan, slice: &'b [TemplateValue], frame: EvalFrame<'b>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let lp = frame.prog.loops[lp_idx as usize];
    if lp.est_body_bytes > 0 {
      out.out.buf.reserve(slice.len().saturating_mul(lp.est_body_bytes as usize).min(self.budget.remaining_alloc()));
    }
    let mut table = SlotTable::from_slice_budgeted(frame.env.slot_table_slice(), self.budget, sp)?;
    let (item_idx, index_slot, can_batch) = (lp.item_slot as usize, lp.has_index.then_some(lp.index_slot as usize), lp.batch.straight_line && !self.raw_attr_mode);
    let bind_step = |table: &mut SlotTable<'b>, i: usize, elem: &'b TemplateValue| {
      let s = table.as_mut_slice();
      if let Some(idx_slot) = index_slot
        && let Some(c) = s.get_mut(idx_slot)
      {
        *c = SlotVal::Int(i as i64);
      }
      if let Some(c) = s.get_mut(item_idx) {
        *c = SlotVal::Ref(elem);
      }
    };
    self.with_op_depth(sp, |e| {
      let mut i = 0usize;
      while i < slice.len() {
        if can_batch {
          let chunk = e.budget.charge_loop_batch((slice.len() - i).min(64), u64::from(lp.batch.static_fuel), lp.batch.static_bytes as usize, usize::from(lp.batch.max_depth), sp)?;
          if chunk > 0 {
            for elem in &slice[i..i + chunk] {
              bind_step(&mut table, i, elem);
              let iter_env = frame.env.rebind_table(table.as_slice());
              e.exec_range::<true>(lp.body, EvalFrame { env: &iter_env, ..frame }, out)?;
              i += 1;
            }
            continue;
          }
        }
        e.budget.charge_loop_iteration(sp)?;
        bind_step(&mut table, i, &slice[i]);
        let iter_env = frame.env.rebind_table(table.as_slice());
        e.exec_range::<false>(lp.body, EvalFrame { env: &iter_env, ..frame }, out)?;
        i += 1;
      }
      Ok(())
    })
  }
  fn exec_range<const BATCHED: bool>(&mut self, range: OpRange, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let EvalFrame { prog, env, slots, .. } = frame;
    let slot_slice = env.slot_table_slice();
    for &op in prog.ops_slice(range) {
      match op {
        ExecOp::StaticHtml(span) => {
          if !BATCHED {
            self.budget.charge_fuel(1, SourceSpan::default())?;
            if span.1 > 0 {
              self.budget.charge_alloc(span.1 as usize, SourceSpan::default())?;
            }
          }
          if span.1 > 0 {
            out.out.buf.push_str(prog.pool_str(span));
          }
        }
        ExecOp::WriteRef { target, ctx, span } => {
          let (sp, wctx) = (prog.span(span), self.write_ctx(ctx));
          match self.eval_simple_ref::<1, BATCHED>(target, prog, env, slot_slice, sp)? {
            RefVal::Val(v) => write_val(v, self.budget, sp, out.out, wctx)?,
            RefVal::Int(n) => write_i64(n, self.budget, sp, out.out, wctx)?,
            RefVal::Null => write_null(self.budget, sp, out.out, wctx)?,
          }
        }
        ExecOp::WriteLocalAddInt { slot, imm, fallback_prog, ctx, span } => {
          let (sp, wctx) = (prog.span(span), self.write_ctx(ctx));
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
            write_i64(sum, self.budget, sp, out.out, wctx)?;
          } else {
            if !BATCHED {
              self.budget.charge_fuel(1, SourceSpan::default())?;
            }
            let val = eval_expr_prog(prog, fallback_prog, env, self.ctx.hosts, self.budget, sp, BATCHED)?;
            write_fast_val(&val, self.budget, sp, out.out, wctx)?;
          }
        }
        ExecOp::WriteLocalFieldTernary(idx) => {
          let t = prog.ternaries[idx as usize];
          let sp = prog.span(t.span);
          if !BATCHED {
            self.budget.check_depth(2, sp)?;
            self.budget.charge_fuel(5, sp)?;
          }
          let field = prog.pool_str(t.field);
          let truthy = match slot_slice.get(t.slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Ref(TemplateValue::Map(m)) => m.get(field).is_some_and(TemplateValue::is_truthy),
            SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => false,
            SlotVal::Ref(v) => FastVal::from_local(v).field(field, sp)?.is_truthy(),
            SlotVal::Int(n) => FastVal::Int(n).field(field, sp)?.is_truthy(),
          };
          if t.has_pre_rendered && (BATCHED || !self.raw_attr_mode) {
            let chosen = prog.pool_str(if truthy { t.then_str } else { t.else_str });
            if !chosen.is_empty() {
              self.budget.charge_alloc(chosen.len(), sp)?;
              out.out.buf.push_str(chosen);
            }
          } else {
            let val = eval_expr_prog(prog, if truthy { t.then_prog } else { t.else_prog }, env, self.ctx.hosts, self.budget, sp, true)?;
            write_fast_val(&val, self.budget, sp, out.out, self.write_ctx(t.ctx))?;
          }
        }
        ExecOp::WriteExpr { prog_idx, ctx, span } => {
          if !BATCHED {
            self.budget.charge_fuel(1, SourceSpan::default())?;
          }
          let sp = prog.span(span);
          let val = eval_expr_prog(prog, prog_idx, env, self.ctx.hosts, self.budget, sp, BATCHED)?;
          write_fast_val(&val, self.budget, sp, out.out, self.write_ctx(ctx))?;
        }
        ExecOp::GuardedAttrExpr(idx) => {
          let g = prog.guarded_exprs[idx as usize];
          let (pq, sp) = (prog.pool_str(g.prefix_quote), prog.span(g.span));
          match g.target {
            GuardedTarget::Ref(r) => match self.eval_simple_ref::<1, BATCHED>(r, prog, env, slot_slice, sp)? {
              RefVal::Val(v) => write_guarded_val(pq, g.quote, v, self.budget, sp, out.out)?,
              RefVal::Int(n) => write_guarded_i64(pq, g.quote, n, self.budget, sp, out.out)?,
              RefVal::Null => {}
            },
            GuardedTarget::Expr(prog_idx) => {
              if BATCHED {
                unreachable!();
              }
              self.budget.charge_fuel(1, SourceSpan::default())?;
              let val = eval_expr_prog(prog, prog_idx, env, self.ctx.hosts, self.budget, sp, false)?;
              write_guarded_fast_val(pq, g.quote, &val, self.budget, sp, out.out)?;
            }
          }
        }
        ExecOp::SanitizedAttr(idx) => {
          if BATCHED {
            unreachable!();
          }
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let s = prog.sanitized[idx as usize];
          let sp = prog.span(s.span);
          let ctx = match s.kind {
            SanitizedAttrKind::Url => WriteCtx::UrlAttr,
            SanitizedAttrKind::Srcset => WriteCtx::SrcsetAttr,
            SanitizedAttrKind::Style => WriteCtx::StyleAttr,
          };
          self.with_buffered_str(s.parts, frame, out, sp, |e, combined, dst| write_str_ctx(combined, e.budget, sp, dst, ctx, combined.len()))?;
        }
        ExecOp::GuardedAttr(idx) => {
          if BATCHED {
            unreachable!();
          }
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let g = prog.guarded[idx as usize];
          let (prefix, sp) = (prog.pool_str(g.prefix), prog.span(g.span));
          self.with_buffered_str(g.parts, frame, out, sp, |e, combined, dst| {
            e.budget.charge_str_fuel(combined.len(), sp)?;
            if !is_blocked_fragment_id(combined) {
              write_charged(prefix.len().saturating_add(combined.len()).saturating_add(2), combined.len(), false, e.budget, sp, dst, |buf| {
                buf.push_str(prefix);
                buf.push(g.quote);
                write_escaped_attr(combined, buf);
                buf.push(g.quote);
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
          let c = &prog.conds[idx as usize];
          let mut target = (prog.span(c.default_span), c.else_range);
          for &(cprog, sp_idx, brange) in &c.branches {
            let sp = prog.span(sp_idx);
            if eval_expr_prog(prog, cprog, env, self.ctx.hosts, self.budget, sp, false)?.is_truthy() {
              target = (sp, brange);
              break;
            }
          }
          self.with_op_depth(target.0, |e| e.exec_range::<false>(target.1, frame, out))?;
        }
        ExecOp::Loop(idx) => {
          if BATCHED {
            unreachable!();
          }
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let lp = prog.loops[idx as usize];
          let sp = prog.span(lp.span);
          let val = eval_expr_prog(prog, lp.iterable_prog, env, self.ctx.hosts, self.budget, sp, false)?;
          let slice: &[TemplateValue] = match &val {
            FastVal::Borrowed(TemplateValue::List(xs)) | FastVal::Local(TemplateValue::List(xs)) | FastVal::Owned(TemplateValue::List(xs)) => xs,
            FastVal::Null => &[],
            o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), sp)),
          };
          if slice.is_empty() {
            self.with_op_depth(sp, |e| e.exec_range::<false>(lp.else_range, frame, out))?;
          } else {
            self.run_loop_slice(idx, sp, slice, frame, out)?;
          }
        }
        ExecOp::SlotOutlet(idx) => {
          if !BATCHED {
            self.budget.charge_fuel(1, SourceSpan::default())?;
          }
          self.exec_slot_outlet(idx, frame, slots, out)?;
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
  fn exec_slot_outlet(&mut self, idx: u32, frame: EvalFrame<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let s = frame.prog.slots[idx as usize];
    let key = if s.has_name { frame.prog.pool_str(s.name) } else { DEFAULT_SLOT };
    let mut handled = false;
    if let Some(slot_scope) = slots
      && let Some((slot_info, state_cell)) = slot_scope.get(key)
    {
      let state = state_cell.borrow();
      match &*state {
        SlotState::Unrendered => {
          drop(state);
          let start = out.out.pos();
          self.with_op_depth(SourceSpan::default(), |e| e.exec_maybe_batched(slot_info.range, 0, slot_info.batch, slot_scope.parent, out))?;
          let end = out.out.pos();
          *state_cell.borrow_mut() = if start == end {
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
        }
        SlotState::Empty => {}
        SlotState::InMain(start, end) => {
          let (start, end) = (*start, *end);
          drop(state);
          handled = true;
          if out.main_ref.is_none() && start.0 == end.0 && start.0 == out.out.segs.len() {
            if end.1 > start.1 {
              self.budget.charge_alloc(end.1 - start.1, SourceSpan::default())?;
              append_self_range(&mut out.out.buf, start.1, end.1);
            }
          } else {
            *state_cell.borrow_mut() = promote_in_main(out.main_ref, start, end, out.out, self.budget, self.allow_async)?;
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
        let fb = if s.fallback.0 < s.fallback.1 && self.allow_async && self.depth < self.ctx.max_component_depth {
          let combined = self.eval_buffered(s.fallback, frame, out, SourceSpan::default(), false, true)?.into_string();
          (!combined.is_empty()).then(|| Arc::from(combined))
        } else {
          None
        };
        push_pending(out.out, self.budget, self.allow_async, fb, Arc::clone(prod))?;
      } else if s.fallback.0 < s.fallback.1 {
        self.depth += 1;
        let r = self.with_op_depth(SourceSpan::default(), |e| e.exec_range::<false>(s.fallback, frame, out));
        self.depth -= 1;
        r?;
      }
    }
    Ok(())
  }
  fn exec_component_call(&mut self, idx: u32, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let EvalFrame { prog, scope, plan_node, env, .. } = frame;
    let slot_slice = env.slot_table_slice();
    let comp = &prog.components[idx as usize];
    let name = prog.pool_str(comp.name);
    let mut inline_map_buf = [u16::MAX; 8];
    let (target, prop_map): (ChildTarget<'_>, Option<&[u16]>) = if let Some(plan) = self.ctx.resolved_plan
      && let Some(node_idx) = plan_node
    {
      let call = plan.nodes[node_idx as usize].children.get(idx as usize).and_then(Option::as_ref).ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
      let child_node = &plan.nodes[call.node_idx as usize];
      (ChildTarget { tpl: child_node.tpl.as_ref(), path: child_node.path.as_deref(), plan_node: Some(call.node_idx) }, call.prop_map.as_deref())
    } else {
      let (prog_ptr, scope_map_ptr) = (std::ptr::from_ref(prog), scope.map.map_or(std::ptr::null(), std::ptr::from_ref));
      let allow_flat = !(self.ctx.scoped_components.is_some() && scope.path.is_some() && self.root_path != scope.path);
      if let Some(hit) = self.comp_cache.iter().flatten().find(|c| c.prog_ptr == prog_ptr && c.call_idx == idx && c.scope_map_ptr == scope_map_ptr && c.allow_flat == allow_flat) {
        let pm = if comp.props.len() > 1 && hit.prop_map_len > 0 {
          inline_map_buf = hit.prop_map;
          Some(&inline_map_buf[..hit.prop_map_len as usize])
        } else {
          None
        };
        (ChildTarget { tpl: hit.child, path: hit.child_path, plan_node: None }, pm)
      } else {
        let (target, len) = self.resolve_component_miss(prog, idx, scope, allow_flat, name, &comp.props, comp.has_dup_props, comp.has_props_key, &mut inline_map_buf)?;
        (target, (len > 0).then_some(&inline_map_buf[..len as usize]))
      }
    };
    let eval_ctx = PropEvalCtx { prog, env, slot_slice };
    match comp.slots.len() {
      0 => self.dispatch_component_props(eval_ctx, &comp.props, target, prop_map, comp.has_dup_props, None, out),
      1 => {
        let states = [RefCell::new(SlotState::Unrendered)];
        self.dispatch_component_props(eval_ctx, &comp.props, target, prop_map, comp.has_dup_props, Some(&SlotScope { prog, slots: &comp.slots, states: &states, parent: frame }), out)
      }
      2..=4 => {
        let states = [const { RefCell::new(SlotState::Unrendered) }; 4];
        self.dispatch_component_props(
          eval_ctx,
          &comp.props,
          target,
          prop_map,
          comp.has_dup_props,
          Some(&SlotScope { prog, slots: &comp.slots, states: &states[..comp.slots.len()], parent: frame }),
          out,
        )
      }
      n => {
        self.budget.charge_alloc(n.saturating_mul(std::mem::size_of::<RefCell<SlotState>>()), SourceSpan::default())?;
        let states: Vec<_> = (0..n).map(|_| RefCell::new(SlotState::Unrendered)).collect();
        self.dispatch_component_props(eval_ctx, &comp.props, target, prop_map, comp.has_dup_props, Some(&SlotScope { prog, slots: &comp.slots, states: &states, parent: frame }), out)
      }
    }
  }
  #[cold]
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  fn resolve_component_miss(
    &mut self, prog: &ExecProgram, idx: u32, scope: FrameScope<'_>, allow_flat: bool, name: &str, comp_props: &[(StrSpan, FastPropArg)], has_dup_props: bool, has_props_key: bool,
    inline_map_buf: &mut [u16; 8],
  ) -> Result<(ChildTarget<'a>, u8), TemplateError> {
    let (child_path, child) = self
      .ctx
      .scoped_components
      .zip(scope.path)
      .and_then(|(sc, p)| sc.by_path.get(p))
      .and_then(|m| m.get(name))
      .map(|(dp, dt)| (Some(dp.as_ref()), dt.as_ref()))
      .or_else(|| allow_flat.then(|| self.ctx.components.get(name).map(|dt| (self.ctx.scoped_components.and_then(|s| s.resolve_fallback(name, &dt.hash).map(Arc::as_ref)), dt.as_ref()))).flatten())
      .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
    let mut prop_map_len = 0u8;
    if !has_dup_props
      && !has_props_key
      && comp_props.len() > 1
      && comp_props.len() <= u16::MAX as usize
      && let Ok(cprog) = child.exec_program()
      && (1..=8).contains(&cprog.prop_names.len())
    {
      fill_prop_map(prog, comp_props, cprog, inline_map_buf);
      prop_map_len = cprog.prop_names.len() as u8;
    }
    let (prog_ptr, scope_map_ptr) = (std::ptr::from_ref(prog), scope.map.map_or(std::ptr::null(), std::ptr::from_ref));
    self.comp_cache.rotate_right(1);
    self.comp_cache[0] = Some(CachedCall { prog_ptr, scope_map_ptr, allow_flat, call_idx: idx, child, child_path, prop_map: *inline_map_buf, prop_map_len });
    Ok((ChildTarget { tpl: child, path: child_path, plan_node: None }, prop_map_len))
  }
  #[inline]
  #[allow(clippy::too_many_arguments)]
  fn dispatch_component_props(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, comp_props: &[(StrSpan, FastPropArg)], target: ChildTarget<'_>, prop_map: Option<&[u16]>, has_dup_props: bool, slot_scope: Option<&SlotScope<'_>>,
    out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    match comp_props {
      [] => self.eval_child(target, Props::Empty, slot_scope, out),
      [(k, v)] => {
        let val = self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?;
        self.eval_child(target, Props::Single(eval_ctx.prog.pool_str(*k), val.as_ref()), slot_scope, out)
      }
      _ => self.exec_component_multi_props(eval_ctx, comp_props, target, prop_map, has_dup_props, slot_scope, out),
    }
  }
  #[inline(always)]
  fn resolve_fast_prop_arg<'p, 'e>(&mut self, prog: &'p ExecProgram, arg: &'p FastPropArg, env: &'e EvalEnv<'p, 'e>, slot_slice: &'e [SlotVal<'e>]) -> Result<Cow<'e, TemplateValue>, TemplateError>
  where
    'p: 'e,
  {
    match arg {
      FastPropArg::Static(s) => Ok(Cow::Borrowed(s)),
      FastPropArg::Ref { target, span } => Ok(match self.eval_simple_ref::<0, false>(*target, prog, env, slot_slice, prog.span(*span))? {
        RefVal::Val(v) => Cow::Borrowed(v),
        RefVal::Int(n) => Cow::Owned(TemplateValue::Int(n)),
        RefVal::Null => Cow::Borrowed(&TemplateValue::Null),
      }),
      FastPropArg::Expr { prog_idx, span } => {
        let sp = prog.span(*span);
        eval_expr_prog(prog, *prog_idx, env, self.ctx.hosts, self.budget, sp, false)?.into_cow_budgeted(self.budget, sp)
      }
    }
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  fn exec_mapped_stack<const N: usize>(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, props: &[(StrSpan, FastPropArg)], target: ChildTarget<'_>, map: &[u16], slot_scope: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    let mut vals: [Cow<'_, TemplateValue>; N] = [const { Cow::Borrowed(&TemplateValue::Null) }; N];
    for (dst, (_, v)) in vals.iter_mut().zip(props) {
      *dst = self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?;
    }
    self.eval_child(target, Props::Mapped(&MappedProps { prog: eval_ctx.prog, prop_keys: props, vals: &vals[..props.len()], map }), slot_scope, out)
  }
  #[inline(always)]
  #[allow(clippy::too_many_arguments)]
  fn exec_slice_stack<const N: usize>(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, props: &[(StrSpan, FastPropArg)], target: ChildTarget<'_>, has_dup_props: bool, slot_scope: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    let mut pairs: [(&str, Cow<'_, TemplateValue>); N] = [const { ("", Cow::Borrowed(&TemplateValue::Null)) }; N];
    let mut len = 0usize;
    for &(kspan, ref v) in props {
      let (k, val) = (eval_ctx.prog.pool_str(kspan), self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?);
      if has_dup_props && let Some((_, slot)) = pairs[..len].iter_mut().find(|(ek, _)| *ek == k) {
        *slot = val;
      } else {
        pairs[len] = (k, val);
        len += 1;
      }
    }
    self.eval_child(target, Props::Slice(&pairs[..len]), slot_scope, out)
  }
  #[allow(clippy::too_many_arguments)]
  fn exec_component_multi_props(
    &mut self, eval_ctx: PropEvalCtx<'_, '_>, props: &[(StrSpan, FastPropArg)], target: ChildTarget<'_>, prop_map: Option<&[u16]>, has_dup_props: bool, slot_scope: Option<&SlotScope<'_>>,
    out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    if let Some(map) = prop_map {
      return match props.len() {
        0..=2 => self.exec_mapped_stack::<2>(eval_ctx, props, target, map, slot_scope, out),
        3..=4 => self.exec_mapped_stack::<4>(eval_ctx, props, target, map, slot_scope, out),
        5..=8 => self.exec_mapped_stack::<8>(eval_ctx, props, target, map, slot_scope, out),
        _ => {
          self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<Cow<'_, TemplateValue>>()), SourceSpan::default())?;
          let mut vals = Vec::with_capacity(props.len());
          for (_, v) in props {
            vals.push(self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?);
          }
          self.eval_child(target, Props::Mapped(&MappedProps { prog: eval_ctx.prog, prop_keys: props, vals: &vals, map }), slot_scope, out)
        }
      };
    }
    match props.len() {
      0..=2 => self.exec_slice_stack::<2>(eval_ctx, props, target, has_dup_props, slot_scope, out),
      3..=4 => self.exec_slice_stack::<4>(eval_ctx, props, target, has_dup_props, slot_scope, out),
      5..=8 => self.exec_slice_stack::<8>(eval_ctx, props, target, has_dup_props, slot_scope, out),
      _ => {
        self.budget.charge_alloc(props.len().saturating_mul(std::mem::size_of::<(&str, Cow<'_, TemplateValue>)>()), SourceSpan::default())?;
        let mut pairs: Vec<(&str, Cow<'_, TemplateValue>)> = Vec::with_capacity(props.len());
        for &(kspan, ref v) in props {
          let (k, val) = (eval_ctx.prog.pool_str(kspan), self.resolve_fast_prop_arg(eval_ctx.prog, v, eval_ctx.env, eval_ctx.slot_slice)?);
          if has_dup_props && let Some((_, slot)) = pairs.iter_mut().find(|(ek, _)| *ek == k) {
            *slot = val;
          } else {
            pairs.push((k, val));
          }
        }
        self.eval_child(target, Props::Slice(&pairs), slot_scope, out)
      }
    }
  }
}

#[inline]
fn is_cancelled(cancel: Option<&Arc<AtomicBool>>) -> bool {
  cancel.is_some_and(|f| f.load(AtomicOrdering::Acquire))
}

#[inline]
fn check_not_cancelled(cancel: Option<&Arc<AtomicBool>>) -> Result<(), TemplateError> {
  if is_cancelled(cancel) { Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())) } else { Ok(()) }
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
  fn from_parts(inner: Option<StreamInner>, cancel: Option<Arc<AtomicBool>>, slot_errors: Option<SlotErrorStore>) -> Self {
    Self {
      inner,
      cancel,
      slot_errors,
      #[cfg(not(target_arch = "wasm32"))]
      permit: None,
    }
  }
  pub(crate) fn new(inner: HtmlStream, cancel: Option<Arc<AtomicBool>>, slot_errors: SlotErrorStore) -> Self {
    Self::from_parts(Some(StreamInner::Ssr(inner)), cancel, Some(slot_errors))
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
    Self::from_parts((!html.is_empty()).then_some(StreamInner::Ready(Some(html))), cancel, None)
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
    let done = |this: &mut Self, item: Option<Self::Item>| {
      this.finish();
      Poll::Ready(item)
    };
    let Some(inner) = this.inner.as_mut() else { return done(this, None) };
    match inner {
      StreamInner::Ready(slot) => {
        if let Some(err) = take_cancel_error(this.cancel.as_ref(), None) {
          return done(this, Some(Err(err)));
        }
        slot.take().map_or_else(|| done(this, None), |s| Poll::Ready(Some(Ok(s))))
      }
      StreamInner::Ssr(ssr) => match poll_cancellable(this.cancel.as_ref(), this.slot_errors.as_ref(), || Pin::new(ssr).poll_next(cx)) {
        Err(err) => done(this, Some(Err(err))),
        Ok(Poll::Ready(Some(Ok(chunk)))) => Poll::Ready(Some(Ok(chunk))),
        Ok(Poll::Ready(Some(Err(e)))) => {
          let err = map_ssr_err_with_slot(e, this.slot_errors.as_ref());
          done(this, Some(Err(err)))
        }
        Ok(Poll::Ready(None)) => done(this, None),
        Ok(Poll::Pending) => Poll::Pending,
      },
    }
  }
}

fn map_ssr_err_with_slot(e: SsrError, slot_errors: Option<&SlotErrorStore>) -> TemplateError {
  match e {
    SsrError::Deferred(m) => slot_errors.and_then(|s| s.take_first(|err| err.to_string() == m)).unwrap_or(TemplateError::Render(m)),
    SsrError::Timeout(m) => TemplateError::Render(m),
    o => TemplateError::Render(o.to_string()),
  }
}

fn check_max_output(len: usize, max_output_bytes: Option<usize>) -> Result<(), TemplateError> {
  if let Some(max) = max_output_bytes
    && len > max
  {
    return Err(TemplateError::Render(SsrError::Limit(format!("output exceeded max_output_bytes ({max})")).to_string()));
  }
  Ok(())
}

fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>, allow_async: bool) -> Result<SegBuf, TemplateError> {
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations).min(ctx.max_output_bytes.unwrap_or(usize::MAX));
  let (mut seg_buf, mut budget) = (SegBuf::with_capacity(cap), VmBudget::new(ctx.limits).with_cancel_flag(ctx.cancel.map(Arc::clone)));
  let root_path = ctx.scoped_components.and_then(|sc| sc.root.as_deref().or_else(|| sc.hash_to_path.get_entry(&tpl.hash).map(Arc::as_ref)));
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
  check_max_output(html.len(), ctx.max_output_bytes)?;
  Ok(html)
}

pub fn render_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  eval_to_string(tpl, props, EvalCtx::from_render_context(ctx))
}

pub fn render_stream(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<TemplateStream, TemplateError> {
  let seg_buf = eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?;
  if seg_buf.segs.is_empty() && ctx.options.max_output_bytes.is_none_or(|max| seg_buf.buf.len() <= max) {
    check_not_cancelled(ctx.cancel.as_ref())?;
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
  check_not_cancelled(cancel)?;
  if opts.render_timeout.is_some_and(|d| d.is_zero()) {
    return Err(TemplateError::Render("suspense boundary timed out".into()));
  }
  let mut fut = prod();
  if let Some(res) = std::future::poll_fn(|cx| match poll_cancellable(cancel, None, || fut.as_mut().poll(cx)) {
    Err(err) => Poll::Ready(Some(Err(err))),
    Ok(Poll::Ready(res)) => Poll::Ready(Some(res)),
    Ok(Poll::Pending) => Poll::Ready(None),
  })
  .await
  {
    return res;
  }
  #[cfg(not(target_arch = "wasm32"))]
  let mut sleep = {
    let dur = match (opts.boundary_timeout, opts.render_timeout) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (a, b) => a.or(b),
    };
    dur.filter(|_| tokio::runtime::Handle::try_current().is_ok()).map(|d| Box::pin(tokio::time::sleep(d)))
  };
  #[cfg(target_arch = "wasm32")]
  let _ = opts;
  std::future::poll_fn(|cx| match poll_cancellable(cancel, None, || fut.as_mut().poll(cx)) {
    Err(err) => Poll::Ready(Err(err)),
    Ok(Poll::Ready(res)) => Poll::Ready(res),
    #[cfg(not(target_arch = "wasm32"))]
    Ok(Poll::Pending) if sleep.as_mut().is_some_and(|s| s.as_mut().poll(cx).is_ready()) => Poll::Ready(Err(TemplateError::Render("suspense boundary timed out".into()))),
    Ok(Poll::Pending) => Poll::Pending,
  })
  .await
}

pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let seg_buf = eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?;
  if seg_buf.segs.is_empty() && ctx.options.max_output_bytes.is_none_or(|max| seg_buf.buf.len() <= max) {
    check_not_cancelled(ctx.cancel.as_ref())?;
    return Ok(seg_buf.buf);
  }
  if seg_buf.segs.iter().filter(|s| matches!(s, Seg::Pending(..))).count() == 1 && ctx.options.error_fallback.is_none() && ctx.options.max_suspense_boundaries.is_none_or(|m| m >= 1) {
    let mut segs = seg_buf.into_segs();
    let total_static = segs.iter().filter_map(Seg::as_str).fold(0usize, |a, s| a.saturating_add(s.len()));
    let pending_idx = segs.iter().position(|s| s.as_str().is_none()).unwrap_or(0);
    check_max_output(total_static, ctx.options.max_output_bytes)?;
    let slot_html = match std::mem::replace(&mut segs[pending_idx], Seg::Ready(String::new())) {
      Seg::Pending(fb, prod) => match poll_single_async_slot(prod, ctx.cancel.as_ref(), &ctx.options).await {
        Ok(s) => s,
        Err(err) if matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }) || ctx.options.error_mode == ErrorMode::Strict => return Err(err),
        Err(_) => fb.filter(|f| !f.is_empty()).map_or_else(|| FALLBACK.to_owned(), |s| s.to_string()),
      },
      _ => String::new(),
    };
    let total = total_static.saturating_add(slot_html.len());
    check_max_output(total, ctx.options.max_output_bytes)?;
    let mut resolved = String::with_capacity(total);
    for (i, seg) in segs.into_iter().enumerate() {
      resolved.push_str(if i == pending_idx { &slot_html } else { seg.as_str().unwrap_or("") });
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
  Ok(seg_buf_to_ssr_html(eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?, ctx, include_loading, slot_errors))
}

fn seg_buf_to_ssr_html(seg_buf: SegBuf, ctx: &RenderContext, include_loading: bool, slot_errors: Option<&SlotErrorStore>) -> Html {
  if seg_buf.segs.is_empty() {
    return if seg_buf.buf.is_empty() { Html::Empty } else { raw(seg_buf.buf) };
  }
  let segs = seg_buf.into_segs();
  let (mut nodes, mut pending_raw): (Vec<Html>, Option<String>) = (Vec::with_capacity(segs.len()), None);
  for seg in segs {
    match seg {
      Seg::Ready(s) if !s.is_empty() => match &mut pending_raw {
        Some(buf) => buf.push_str(&s),
        None => pending_raw = Some(s),
      },
      Seg::Shared(s) if !s.is_empty() => pending_raw.get_or_insert_with(String::new).push_str(&s),
      Seg::Ready(_) | Seg::Shared(_) => {}
      Seg::Pending(fb, prod) => {
        if let Some(s) = pending_raw.take().filter(|s| !s.is_empty()) {
          nodes.push(raw(s));
        }
        let (cancel, slot_errors) = (ctx.cancel.clone(), slot_errors.cloned());
        let mapped: BoxFuture<'static, Result<Html, SsrError>> = Box::pin(async move {
          let record_err = |err: TemplateError| {
            let msg = err.to_string();
            if let Some(s) = slot_errors.as_ref() {
              s.record(err);
            }
            SsrError::Deferred(msg)
          };
          check_not_cancelled(cancel.as_ref()).map_err(record_err)?;
          let res = prod().await;
          check_not_cancelled(cancel.as_ref()).map_err(record_err)?;
          res.map(raw).map_err(record_err)
        });
        let (loading, err_fb) = fb.filter(|f| !f.is_empty()).map_or((Html::Empty, None), |s| (if include_loading { raw(s.to_string()) } else { Html::Empty }, Some(raw(s.to_string()))));
        nodes.push(try_suspense_with_fallback(loading, err_fb, mapped));
      }
    }
  }
  if let Some(s) = pending_raw.take().filter(|s| !s.is_empty()) {
    nodes.push(raw(s));
  }
  match nodes.len() {
    0 => Html::Empty,
    1 => nodes.pop().unwrap_or(Html::Empty),
    _ => fragment(nodes),
  }
}

pub async fn render_via_ssr_document_stream_async(
  t: &CompiledTemplate, p: &HashMap<String, TemplateValue>, c: &RenderContext, lang: &'static str, page: &PageInfo, head: &RenderHead,
) -> Result<TemplateStream, TemplateError> {
  check_not_cancelled(c.cancel.as_ref())?;
  let slot_errors = SlotErrorStore::default();
  let body = render_to_ssr_html_inner(t, p, c, true, Some(&slot_errors))?;
  let doc = await_cancellable(head.document_async_with_options(lang, page, h("body").child(body), &c.options), c.cancel.as_ref(), &slot_errors).await?;
  Ok(TemplateStream::new(render_stream_with_options(doc, c.options.clone()), c.cancel.clone(), slot_errors))
}
