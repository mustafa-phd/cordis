use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use cordis_core::lock;
use cordis_integrity::Blake3Hash;
use cordis_ssr::{
  ErrorMode, Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError, TemplateValue, fragment, h, is_blocked_fragment_id, is_dom_id_attr, is_event_handler_attr, is_reserved_cordis_attr,
  is_srcdoc_attr, is_srcset_attr, is_url_attr, raw, render_stream_with_options, render_to_string_with_options, try_suspense_with_fallback, visit_sanitized_srcset_attr, visit_sanitized_url_attr,
  write_escaped_attr, write_escaped_text,
};
use futures_util::{future::BoxFuture, stream::Stream};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::eval::{EvalEnv, EvalEnvOps, FastVal, FastValOps, Props, SlotTable, SlotTableOps, SlotVal, VmBudget, VmBudgetOps, eval_expr_prog, push_i64_str, run_frontmatter};
use crate::ir::{
  AsyncSlotProducer, CompiledTemplate, CompiledTemplateOps, ComponentLibrary, DEFAULT_MAX_COMPONENT_DEPTH, EscapeContext, ExecOp, ExecProgAccess, ExecProgram, FastPropArg, GuardedTarget,
  HostRegistry, SanitizedAttrKind, VmLimits, WriteCtx,
};

#[allow(clippy::large_enum_variant)]
enum InlineMap<'a, V, const N: usize> {
  Inline { entries: [Option<(&'a str, V)>; N], len: usize },
  Heap(HashMap<&'a str, V>),
}
impl<'a, V, const N: usize> InlineMap<'a, V, N> {
  const fn new() -> Self {
    Self::Inline { entries: [const { None }; N], len: 0 }
  }
  fn get(&self, key: &str) -> Option<&V> {
    match self {
      Self::Inline { entries, len } => entries[..*len].iter().flatten().find_map(|(k, v)| (*k == key).then_some(v)),
      Self::Heap(m) => m.get(key),
    }
  }
  fn insert(&mut self, key: &'a str, val: V) {
    match self {
      Self::Inline { entries, len } => {
        for (k, v) in entries[..*len].iter_mut().flatten() {
          if *k == key {
            *v = val;
            return;
          }
        }
        if *len < N {
          entries[*len] = Some((key, val));
          *len += 1;
          return;
        }
        let mut map = HashMap::with_capacity(N * 2);
        for slot in entries.iter_mut() {
          if let Some((k, v)) = slot.take() {
            map.insert(k, v);
          }
        }
        map.insert(key, val);
        *self = Self::Heap(map);
      }
      Self::Heap(m) => {
        m.insert(key, val);
      }
    }
  }
}
impl<'a> InlineMap<'a, Cow<'a, TemplateValue>, 8> {
  fn as_props(&self) -> Props<'_> {
    match self {
      Self::Inline { entries, len } => Props::Inline(&entries[..*len]),
      Self::Heap(m) => Props::Map(m),
    }
  }
}

pub(crate) type ResolvedChildSlot = Option<(Option<Arc<Path>>, Arc<CompiledTemplate>)>;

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

#[derive(Clone, Default)]
pub(crate) struct ScopedComponents {
  root: Option<Arc<Path>>,
  by_path: Arc<ScopedByPath>,
  hash_to_path: HashPathMap,
  flat_paths: Arc<FlatPaths>,
}
pub(crate) trait ScopedComponentsOps: Sized {
  fn with_root(root: Option<Arc<Path>>) -> Self;
  fn from_parts(root: Option<Arc<Path>>, by_path: ScopedByPath, hash_to_path: HashPathTable, flat_paths: FlatPaths) -> Self;
  fn with_patched_hash_paths(&self, updates: impl IntoIterator<Item = (Blake3Hash, Option<Option<Arc<Path>>>)>) -> Self;
  fn root(&self) -> Option<&Path>;
  fn scope_map(&self, path: &Path) -> Option<&ScopeMap>;
  fn contains_scope(&self, path: &Path) -> bool;
  fn resolve_fallback_path(&self, name: &str, hash: &Blake3Hash) -> Option<&Path>;
  fn resolve_fallback_arc_path(&self, name: &str, hash: &Blake3Hash) -> Option<Arc<Path>>;
  fn any_scoped_component(&self, f: impl FnMut(&CompiledTemplate) -> bool) -> bool;
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn all_scoped_components(&self, f: impl FnMut(&CompiledTemplate) -> bool) -> bool;
}
impl ScopedComponentsOps for ScopedComponents {
  fn with_root(root: Option<Arc<Path>>) -> Self {
    Self { root, ..Default::default() }
  }
  fn from_parts(root: Option<Arc<Path>>, by_path: ScopedByPath, hash_to_path: HashPathTable, flat_paths: FlatPaths) -> Self {
    Self { root, by_path: Arc::new(by_path), hash_to_path: HashPathMap::from_map(hash_to_path), flat_paths: Arc::new(flat_paths) }
  }
  fn with_patched_hash_paths(&self, updates: impl IntoIterator<Item = (Blake3Hash, Option<Option<Arc<Path>>>)>) -> Self {
    Self { root: None, by_path: Arc::clone(&self.by_path), hash_to_path: self.hash_to_path.with_patched(updates), flat_paths: Arc::clone(&self.flat_paths) }
  }
  #[inline]
  fn root(&self) -> Option<&Path> {
    self.root.as_deref()
  }
  #[inline]
  fn scope_map(&self, path: &Path) -> Option<&ScopeMap> {
    self.by_path.get(path)
  }
  #[inline]
  fn contains_scope(&self, path: &Path) -> bool {
    self.by_path.contains_key(path)
  }
  #[inline]
  fn resolve_fallback_path(&self, name: &str, hash: &Blake3Hash) -> Option<&Path> {
    self.flat_paths.get(name).filter(|(h, _)| h == hash).map(|(_, p)| p.as_ref()).or_else(|| self.hash_to_path.get_path(hash))
  }
  #[inline]
  fn resolve_fallback_arc_path(&self, name: &str, hash: &Blake3Hash) -> Option<Arc<Path>> {
    self.flat_paths.get(name).filter(|(h, _)| h == hash).map(|(_, p)| Arc::clone(p)).or_else(|| self.hash_to_path.get_arc_path(hash))
  }
  fn any_scoped_component(&self, mut f: impl FnMut(&CompiledTemplate) -> bool) -> bool {
    self.by_path.values().any(|m| m.values().any(|(_, c)| f(c)))
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn all_scoped_components(&self, mut f: impl FnMut(&CompiledTemplate) -> bool) -> bool {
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

fn visit_sanitized<E>(kind: SanitizedAttrKind, val: &str, emit: &mut impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
  match kind {
    SanitizedAttrKind::Url => visit_sanitized_url_attr(val, emit),
    SanitizedAttrKind::Srcset => visit_sanitized_srcset_attr(val, emit),
  }
}

pub(crate) fn write_sanitized_attr_value(val: &str, kind: SanitizedAttrKind, out: &mut String) {
  let _ = visit_sanitized::<std::convert::Infallible>(kind, val, &mut |seg| {
    write_escaped_attr(seg, out);
    Ok(())
  });
}

fn write_sanitized_charged(s: &str, kind: SanitizedAttrKind, precharged: usize, budget: &mut VmBudget, sp: SourceSpan, out: &mut SegBuf) -> Result<(), TemplateError> {
  if s.is_empty() {
    return Ok(());
  }
  budget.charge_str_fuel(s.len(), sp)?;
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
  let mut buf = Vec::with_capacity(last - first + 1);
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
  env: &'a EvalEnv<'a, 'a>,
  slots: Option<&'a SlotScope<'a>>,
}

enum SlotEntries<'a> {
  Single(&'a str, u32, u32, RefCell<SlotState>),
  Many(Box<InlineMap<'a, (u32, u32, RefCell<SlotState>), 4>>),
}

struct SlotScope<'a> {
  entries: SlotEntries<'a>,
  parent: EvalFrame<'a>,
}
impl<'a> SlotScope<'a> {
  fn new(prog: &'a ExecProgram, slots: &'a [(u32, u32, u32, u32)], parent: EvalFrame<'a>) -> Self {
    let entries = if let &[(no, nl, start, end)] = slots {
      SlotEntries::Single(prog.pool_str(no, nl), start, end, RefCell::new(SlotState::Unrendered))
    } else {
      let mut states = InlineMap::new();
      for &(no, nl, start, end) in slots {
        states.insert(prog.pool_str(no, nl), (start, end, RefCell::new(SlotState::Unrendered)));
      }
      SlotEntries::Many(Box::new(states))
    };
    Self { entries, parent }
  }
  fn get(&self, key: &str) -> Option<(u32, u32, &RefCell<SlotState>)> {
    match &self.entries {
      SlotEntries::Single(k, start, end, cell) => (*k == key).then_some((*start, *end, cell)),
      SlotEntries::Many(states) => states.get(key).map(|(start, end, cell)| (*start, *end, cell)),
    }
  }
}

#[derive(Clone, Copy)]
pub(crate) struct EvalCtx<'a> {
  components: &'a ComponentLibrary,
  hosts: &'a HostRegistry,
  limits: VmLimits,
  max_component_depth: usize,
  async_slots: Option<&'a HashMap<String, AsyncSlotProducer>>,
  scoped_components: Option<&'a ScopedComponents>,
  root_children: Option<&'a [ResolvedChildSlot]>,
  cancel: Option<&'a Arc<AtomicBool>>,
}
impl<'a> EvalCtx<'a> {
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn new(
    components: &'a ComponentLibrary, hosts: &'a HostRegistry, limits: VmLimits, max_component_depth: usize, scoped_components: Option<&'a ScopedComponents>,
    root_children: Option<&'a [ResolvedChildSlot]>, cancel: Option<&'a Arc<AtomicBool>>,
  ) -> Self {
    Self { components, hosts, limits, max_component_depth, async_slots: None, scoped_components, root_children, cancel }
  }
  fn from_render_context(ctx: &'a RenderContext) -> Self {
    Self {
      components: &ctx.components,
      hosts: &ctx.hosts,
      limits: ctx.limits,
      max_component_depth: ctx.max_component_depth,
      async_slots: Some(&ctx.async_slots),
      scoped_components: ctx.scoped_components.as_deref(),
      root_children: None,
      cancel: ctx.cancel.as_ref(),
    }
  }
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
  comp_cache: [Option<(&'a str, &'a CompiledTemplate)>; 2],
}
impl Eval<'_> {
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
  fn eval_child(&mut self, child: &CompiledTemplate, child_path: Option<&Path>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.depth += 1;
    let res = self.eval_tpl(child, child_path, props, slots, out);
    self.depth -= 1;
    res
  }
  fn eval_tpl(&mut self, tpl: &CompiledTemplate, cur_path: Option<&Path>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.budget.check_cancelled(SourceSpan::default())?;
    self.budget.charge_fuel(1, SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let scope = FrameScope {
      path: cur_path,
      map: (!tpl.imports.is_empty()).then(|| self.ctx.scoped_components.filter(|sc| !sc.by_path.is_empty()).zip(cur_path).and_then(|(sc, p)| sc.by_path.get(p))).flatten(),
    };
    let prop_schema = (!tpl.prop_schema.is_empty()).then_some(&tpl.prop_schema);
    let prog = tpl.exec_program();
    let locals = (!prog.fm_bindings().is_empty()).then(|| run_frontmatter(prog, tpl.fm_slots, props, prop_schema, self.ctx.hosts, self.budget)).transpose()?;
    let (root_start, root_end) = prog.root_range();
    if prog.max_slots() == 0 && locals.is_none() {
      let env = EvalEnv::with_table(props, prop_schema, &[]);
      return self.exec_range::<false>(root_start, root_end, EvalFrame { prog, scope, env: &env, slots }, out);
    }
    let mut slot_table = SlotTable::new_budgeted(prog.max_slots() as usize, self.budget, SourceSpan::default())?;
    if let Some(ref fm) = locals {
      for (dst, src) in slot_table.as_mut_slice().iter_mut().zip(fm.iter()) {
        if let Some(v) = src {
          *dst = SlotVal::Ref(v.as_ref());
        }
      }
    }
    let env = EvalEnv::with_table(props, prop_schema, slot_table.as_slice());
    self.exec_range::<false>(root_start, root_end, EvalFrame { prog, scope, env: &env, slots }, out)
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
      for (i, elem) in slice.iter().enumerate() {
        e.budget.charge_loop_iteration(sp)?;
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
        if can_batch && e.budget.has_batch_headroom(batch_fuel, batch_bytes, batch_depth) {
          e.budget.commit_batch_unchecked(batch_fuel, batch_bytes);
          e.exec_range::<true>(body_start, body_end, EvalFrame { env: &iter_env, ..frame }, out)?;
        } else {
          e.exec_range::<false>(body_start, body_end, EvalFrame { env: &iter_env, ..frame }, out)?;
        }
      }
      Ok(())
    })
  }
  fn exec_range<const BATCHED: bool>(&mut self, start: u32, end: u32, frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let EvalFrame { prog, scope, env, slots } = frame;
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
        ExecOp::WritePropField { field_off, field_len, ctx, span, check_props_key } => {
          let sp = prog.span(span);
          if !BATCHED {
            self.budget.check_depth(1, sp)?;
            self.budget.charge_fuel(2, sp)?;
          }
          let field = prog.pool_str(field_off, field_len);
          let mode = self.write_mode(ctx);
          if !BATCHED && let Some((k, v)) = env.single_unschematized_prop() {
            if check_props_key && k == "props" {
              self.budget.check_depth(1, sp)?;
              self.budget.charge_fuel(1, sp)?;
              let res = FastVal::from_borrowed(v).field(field, sp)?;
              write_fast_val(&res, self.budget, sp, out.out, mode)?;
            } else if k == field {
              write_val(v, self.budget, sp, out.out, mode)?;
            } else {
              write_null(self.budget, sp, out.out, mode)?;
            }
          } else if check_props_key && let Some(pv) = env.get_prop("props") {
            if !BATCHED {
              self.budget.check_depth(1, sp)?;
              self.budget.charge_fuel(1, sp)?;
            }
            let res = FastVal::from_borrowed(pv).field(field, sp)?;
            write_fast_val(&res, self.budget, sp, out.out, mode)?;
          } else {
            match env.get_prop(field) {
              Some(v) => write_val(v, self.budget, sp, out.out, mode)?,
              None => write_null(self.budget, sp, out.out, mode)?,
            }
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
            GuardedTarget::PropField { field_off, field_len, check_props_key } => {
              if !BATCHED {
                self.budget.check_depth(1, sp)?;
                self.budget.charge_fuel(2, sp)?;
              }
              let field = prog.pool_str(field_off, field_len);
              if check_props_key && let Some(pv) = env.get_prop("props") {
                if !BATCHED {
                  self.budget.check_depth(1, sp)?;
                  self.budget.charge_fuel(1, sp)?;
                }
                let res = FastVal::from_borrowed(pv).field(field, sp)?;
                write_guarded_fast_val(prefix_quote, quote, &res, self.budget, sp, out.out)?;
              } else if let Some(v) = env.get_prop(field) {
                write_guarded_val(prefix_quote, quote, v, self.budget, sp, out.out)?;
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
          let ctx = if kind == SanitizedAttrKind::Url { EscapeContext::UrlAttr } else { EscapeContext::SrcsetAttr };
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
          if BATCHED {
            unreachable!();
          }
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (key, fb_start, fb_end) = prog.slot(idx);
          let mut handled = false;
          if let Some(slot_scope) = slots
            && let Some((s_start, s_end, state_cell)) = slot_scope.get(key)
          {
            let slot_parent = slot_scope.parent;
            let state = state_cell.borrow();
            match &*state {
              SlotState::Unrendered => {
                drop(state);
                let start = out.out.pos();
                self.with_op_depth(SourceSpan::default(), |e| e.exec_range::<false>(s_start, s_end, slot_parent, out))?;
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
                    self.scratch.buf.clear();
                    self.scratch.buf.push_str(&out.out.buf[start.1..end.1]);
                    out.out.buf.push_str(&self.scratch.buf);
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
          if BATCHED {
            unreachable!();
          }
          self.budget.charge_fuel(1, SourceSpan::default())?;
          let (name, comp_props, comp_slots) = prog.component(idx);
          let (child_path, child) = if self.depth == 0
            && let Some(Some((cp, ct))) = self.ctx.root_children.and_then(|v| v.get(idx as usize))
          {
            (cp.as_deref(), ct.as_ref())
          } else if scope.map.is_none() && self.ctx.scoped_components.is_none() {
            if let Some((cn, ct)) = self.comp_cache[0]
              && cn == name
            {
              (None, ct)
            } else if let Some((cn, ct)) = self.comp_cache[1]
              && cn == name
            {
              (None, ct)
            } else {
              let (k, dt) = self.ctx.components.get_key_value(name).ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
              let hit = (k.as_str(), dt.as_ref());
              self.comp_cache[1] = self.comp_cache[0];
              self.comp_cache[0] = Some(hit);
              (None, hit.1)
            }
          } else {
            let scoped_hit = scope.map.and_then(|m| m.get(name)).map(|(dp, dt)| (Some(dp.as_ref()), dt.as_ref()));
            let allow_flat = !(self.ctx.scoped_components.is_some() && scope.path.is_some() && self.root_path != scope.path);
            scoped_hit
              .or_else(|| allow_flat.then(|| self.ctx.components.get(name).map(|dt| (self.ctx.scoped_components.and_then(|s| s.resolve_fallback_path(name, &dt.hash)), dt.as_ref()))).flatten())
              .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?
          };
          let slot_scope = (!comp_slots.is_empty()).then(|| SlotScope::new(prog, comp_slots, frame));
          if comp_props.is_empty() {
            self.eval_child(child, child_path, Props::Empty, slot_scope.as_ref(), out)?;
          } else if let [(ko, kl, v)] = comp_props {
            let k = prog.pool_str(*ko, *kl);
            match v {
              FastPropArg::Static(s) => self.eval_child(child, child_path, Props::Single(k, s), slot_scope.as_ref(), out)?,
              FastPropArg::Local { slot, span } => {
                let sp = prog.span(*span);
                self.budget.check_depth(1, sp)?;
                self.budget.charge_fuel(1, sp)?;
                match slot_slice.get(*slot as usize).copied().unwrap_or(SlotVal::Empty) {
                  SlotVal::Ref(tv) => self.eval_child(child, child_path, Props::Single(k, tv), slot_scope.as_ref(), out)?,
                  SlotVal::Int(n) => {
                    let tv = TemplateValue::Int(n);
                    self.eval_child(child, child_path, Props::Single(k, &tv), slot_scope.as_ref(), out)?;
                  }
                  SlotVal::Empty => self.eval_child(child, child_path, Props::Single(k, &TemplateValue::Null), slot_scope.as_ref(), out)?,
                }
              }
              FastPropArg::LocalField { slot, field_off, field_len, span } => {
                let sp = prog.span(*span);
                self.budget.check_depth(2, sp)?;
                self.budget.charge_fuel(2, sp)?;
                let field = prog.pool_str(*field_off, *field_len);
                match slot_slice.get(*slot as usize).copied().unwrap_or(SlotVal::Empty) {
                  SlotVal::Ref(TemplateValue::Map(m)) => {
                    let tv = m.get(field).unwrap_or(&TemplateValue::Null);
                    self.eval_child(child, child_path, Props::Single(k, tv), slot_scope.as_ref(), out)?;
                  }
                  SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => {
                    self.eval_child(child, child_path, Props::Single(k, &TemplateValue::Null), slot_scope.as_ref(), out)?;
                  }
                  SlotVal::Ref(tv) => {
                    let res = FastVal::from_local(tv).field(field, sp)?.into_cow();
                    self.eval_child(child, child_path, Props::Single(k, res.as_ref()), slot_scope.as_ref(), out)?;
                  }
                  SlotVal::Int(n) => {
                    let res = FastVal::Int(n).field(field, sp)?.into_cow();
                    self.eval_child(child, child_path, Props::Single(k, res.as_ref()), slot_scope.as_ref(), out)?;
                  }
                }
              }
              FastPropArg::PropField { field_off, field_len, check_props_key, span } => {
                let sp = prog.span(*span);
                self.budget.check_depth(1, sp)?;
                self.budget.charge_fuel(1, sp)?;
                let field = prog.pool_str(*field_off, *field_len);
                if *check_props_key && let Some(pv) = env.get_prop("props") {
                  self.budget.check_depth(1, sp)?;
                  self.budget.charge_fuel(1, sp)?;
                  let res = FastVal::from_borrowed(pv).field(field, sp)?.into_cow();
                  self.eval_child(child, child_path, Props::Single(k, res.as_ref()), slot_scope.as_ref(), out)?;
                } else {
                  let tv = env.get_prop(field).unwrap_or(&TemplateValue::Null);
                  self.eval_child(child, child_path, Props::Single(k, tv), slot_scope.as_ref(), out)?;
                }
              }
              FastPropArg::Expr { prog_idx, span } => {
                let val = eval_expr_prog(prog, *prog_idx, env, self.ctx.hosts, self.budget, prog.span(*span), false)?.into_cow();
                self.eval_child(child, child_path, Props::Single(k, val.as_ref()), slot_scope.as_ref(), out)?;
              }
            }
          } else {
            self.exec_component_multi_props(prog, comp_props, env, slot_slice, child, child_path, slot_scope.as_ref(), out)?;
          }
        }
      }
    }
    Ok(())
  }
  #[allow(clippy::too_many_arguments)]
  fn exec_component_multi_props(
    &mut self, prog: &ExecProgram, props: &[(u32, u32, FastPropArg)], env: &EvalEnv<'_, '_>, slot_slice: &[SlotVal<'_>], child: &CompiledTemplate, child_path: Option<&Path>,
    slot_scope: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>,
  ) -> Result<(), TemplateError> {
    let mut cp = InlineMap::new();
    for (ko, kl, v) in props {
      let k = prog.pool_str(*ko, *kl);
      let val = match v {
        FastPropArg::Static(s) => Cow::Borrowed(s),
        FastPropArg::Local { slot, span } => {
          let sp = prog.span(*span);
          self.budget.check_depth(1, sp)?;
          self.budget.charge_fuel(1, sp)?;
          match slot_slice.get(*slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Ref(tv) => Cow::Borrowed(tv),
            SlotVal::Int(n) => Cow::Owned(TemplateValue::Int(n)),
            SlotVal::Empty => Cow::Borrowed(&TemplateValue::Null),
          }
        }
        FastPropArg::LocalField { slot, field_off, field_len, span } => {
          let sp = prog.span(*span);
          self.budget.check_depth(2, sp)?;
          self.budget.charge_fuel(2, sp)?;
          let field = prog.pool_str(*field_off, *field_len);
          match slot_slice.get(*slot as usize).copied().unwrap_or(SlotVal::Empty) {
            SlotVal::Ref(TemplateValue::Map(m)) => Cow::Borrowed(m.get(field).unwrap_or(&TemplateValue::Null)),
            SlotVal::Empty | SlotVal::Ref(TemplateValue::Null) => Cow::Borrowed(&TemplateValue::Null),
            SlotVal::Ref(tv) => FastVal::from_local(tv).field(field, sp)?.into_cow(),
            SlotVal::Int(n) => FastVal::Int(n).field(field, sp)?.into_cow(),
          }
        }
        FastPropArg::PropField { field_off, field_len, check_props_key, span } => {
          let sp = prog.span(*span);
          self.budget.check_depth(1, sp)?;
          self.budget.charge_fuel(1, sp)?;
          let field = prog.pool_str(*field_off, *field_len);
          if *check_props_key && let Some(pv) = env.get_prop("props") {
            self.budget.check_depth(1, sp)?;
            self.budget.charge_fuel(1, sp)?;
            FastVal::from_borrowed(pv).field(field, sp)?.into_cow()
          } else {
            Cow::Borrowed(env.get_prop(field).unwrap_or(&TemplateValue::Null))
          }
        }
        FastPropArg::Expr { prog_idx, span } => eval_expr_prog(prog, *prog_idx, env, self.ctx.hosts, self.budget, prog.span(*span), false)?.into_cow(),
      };
      cp.insert(k, val);
    }
    self.eval_child(child, child_path, cp.as_props(), slot_scope, out)
  }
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
pub(crate) trait TemplateStreamOps: Sized {
  fn new(inner: HtmlStream, cancel: Option<Arc<AtomicBool>>, slot_errors: SlotErrorStore) -> Self;
  #[cfg(not(target_arch = "wasm32"))]
  fn with_permit(self, permit: tokio::sync::OwnedSemaphorePermit) -> Self;
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn map_ssr_err(e: SsrError, slot_errors: Option<&SlotErrorStore>) -> TemplateError;
}
impl TemplateStreamOps for TemplateStream {
  fn new(inner: HtmlStream, cancel: Option<Arc<AtomicBool>>, slot_errors: SlotErrorStore) -> Self {
    Self {
      inner: Some(StreamInner::Ssr(inner)),
      cancel,
      slot_errors: Some(slot_errors),
      #[cfg(not(target_arch = "wasm32"))]
      permit: None,
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn with_permit(mut self, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
    self.permit = Some(permit);
    self
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn map_ssr_err(e: SsrError, slot_errors: Option<&SlotErrorStore>) -> TemplateError {
    map_ssr_err_with_slot(e, slot_errors)
  }
}
impl TemplateStream {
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
        Ok(Poll::Ready(Some(r))) => Poll::Ready(Some(r.map_err(|e| map_ssr_err_with_slot(e, this.slot_errors.as_ref())))),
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
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations);
  let (mut seg_buf, mut budget) = (SegBuf::with_capacity(cap), VmBudget::new(ctx.limits).with_cancel_flag(ctx.cancel.map(Arc::clone)));
  let root_path = ctx.scoped_components.and_then(|sc| sc.root.as_deref().or_else(|| sc.hash_to_path.get_path(&tpl.hash)));
  let mut out = OutputBuf { out: &mut seg_buf, main_ref: None };
  Eval { budget: &mut budget, ctx, root_path, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false, scratch: SegBuf::new(), comp_cache: [None, None] }.eval_tpl(
    tpl,
    root_path,
    Props::Root(props),
    None,
    &mut out,
  )?;
  Ok(seg_buf)
}

pub(crate) fn eval_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>) -> Result<String, TemplateError> {
  Ok(eval_root(tpl, props, ctx, false)?.into_string())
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
  let mut fut = prod();
  let first = std::future::poll_fn(|cx| {
    if is_cancelled(cancel) {
      return Poll::Ready(Some(Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()))));
    }
    match fut.as_mut().poll(cx) {
      Poll::Ready(res) => {
        if is_cancelled(cancel) {
          Poll::Ready(Some(Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()))))
        } else {
          Poll::Ready(Some(res))
        }
      }
      Poll::Pending => Poll::Ready(None),
    }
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
    if let Some(dur) = timeout {
      let mut sleep = std::pin::pin!(tokio::time::sleep(dur));
      std::future::poll_fn(|cx| {
        if is_cancelled(cancel) {
          return Poll::Ready(Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())));
        }
        if let Poll::Ready(r) = fut.as_mut().poll(cx) {
          return Poll::Ready(if is_cancelled(cancel) { Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())) } else { r });
        }
        if sleep.as_mut().poll(cx).is_ready() {
          return Poll::Ready(Err(TemplateError::Render("suspense boundary timed out".into())));
        }
        Poll::Pending
      })
      .await
    } else {
      std::future::poll_fn(|cx| {
        if is_cancelled(cancel) {
          return Poll::Ready(Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())));
        }
        match fut.as_mut().poll(cx) {
          Poll::Ready(r) => Poll::Ready(if is_cancelled(cancel) { Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())) } else { r }),
          Poll::Pending => Poll::Pending,
        }
      })
      .await
    }
  }
  #[cfg(target_arch = "wasm32")]
  {
    let _ = opts;
    std::future::poll_fn(|cx| {
      if is_cancelled(cancel) {
        return Poll::Ready(Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())));
      }
      match fut.as_mut().poll(cx) {
        Poll::Ready(r) => Poll::Ready(if is_cancelled(cancel) { Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default())) } else { r }),
        Poll::Pending => Poll::Pending,
      }
    })
    .await
  }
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
    let mut segs = segs;
    let slot_html = if let Seg::Pending(fb, prod) = std::mem::replace(&mut segs[pending_idx], Seg::Ready(String::new())) {
      match poll_single_async_slot(prod, ctx.cancel.as_ref(), &ctx.options).await {
        Ok(s) => s,
        Err(err) if matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. }) => return Err(err),
        Err(err) => match ctx.options.error_mode {
          ErrorMode::Strict => return Err(err),
          ErrorMode::Fallback => fb.map_or_else(String::new, |s| s.to_string()),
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
