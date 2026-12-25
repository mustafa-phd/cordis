use crate::request::{MatchedParams, ParamVal, ParamVals, RoutePath};
use crate::{http, protocol};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

const M_GET: u16 = 1 << 0;
const M_HEAD: u16 = 1 << 1;
const M_ALL: u16 = 1 << 9;
const M_CUSTOM: u16 = 1 << 10;

impl_delegators! {
  fn next_seg(s: &str) -> Option<(&str, &str)> => { let s = s.trim_start_matches('/'); (!s.is_empty()).then(|| s.split_once('/').map_or((s, ""), |(h, r)| (h, r.trim_start_matches('/')))) };
  fn path_segs(raw: &str) -> Vec<&str> => raw.trim().trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
  fn normalize_trimmed(t: &str) -> Cow<'_, str> => if t.contains("//") { Cow::Owned(path_segs(t).join("/")) } else { Cow::Borrowed(t) };
  fn normalize_rel_path(path: &str) -> Cow<'_, str> => normalize_trimmed(path.trim().trim_matches('/'));
  fn decode_wildcard(remaining: &str) -> Cow<'_, str> => match normalize_rel_path(remaining) { Cow::Borrowed(s) => http::decode_percent_lenient(s), Cow::Owned(s) => Cow::Owned(http::decode_percent_lenient(&s).into_owned()) };
  fn method_bit(m: &str) -> u16 => match m {
    "get" => M_GET,
    "head" => M_HEAD,
    "post" => 1 << 2,
    "put" => 1 << 3,
    "patch" => 1 << 4,
    "delete" => 1 << 5,
    "options" => 1 << 6,
    "trace" => 1 << 7,
    "connect" => 1 << 8,
    "all" | "*" => M_ALL,
    _ => M_CUSTOM,
  };
  fn request_match_mask(m: &str) -> u16 => if m == "head" { M_HEAD | M_GET | M_ALL } else if m == "all" { M_ALL } else { method_bit(m) | M_ALL };
  fn method_matches(em: u16, entry_m: &str, rm: u16, req_m: &str) -> bool => (em & rm) != 0 && (em != M_CUSTOM || entry_m == req_m);
  fn format_allow_header_from_mask(mut mask: u16) -> String => { const ALLOW_METHODS: [(&str, u16); 9] = [("CONNECT", 1 << 8), ("DELETE", 1 << 5), ("GET", 1 << 0), ("HEAD", 1 << 1), ("OPTIONS", 1 << 6), ("PATCH", 1 << 4), ("POST", 1 << 2), ("PUT", 1 << 3), ("TRACE", 1 << 7)]; if (mask & M_GET) != 0 { mask |= M_HEAD; } ALLOW_METHODS.into_iter().filter_map(|(name, bit)| ((mask & bit) != 0).then_some(name)).collect::<Vec<_>>().join(", ") };
}
fn cow_to_param_val(full_path: &str, s: Cow<'_, str>) -> ParamVal {
  match s {
    Cow::Borrowed("") => ParamVal::Empty,
    Cow::Borrowed(sub) => {
      let base = full_path.as_ptr() as usize;
      let ptr = sub.as_ptr() as usize;
      let end = ptr.saturating_add(sub.len());
      if ptr >= base
        && end <= base.saturating_add(full_path.len())
        && let (Ok(st), Ok(en)) = (u32::try_from(ptr - base), u32::try_from(end - base))
      {
        return ParamVal::Slice(st, en);
      }
      ParamVal::Owned(sub.to_owned())
    }
    Cow::Owned(owned) => ParamVal::Owned(owned),
  }
}
fn build_route_params(full_path: &str, pnames: &Arc<[Arc<str>]>, wname: Option<&Arc<str>>, vals: &[&str], wc: Option<Cow<'_, str>>) -> Option<Arc<MatchedParams>> {
  let wildcard = wc.map(|w| cow_to_param_val(full_path, w));
  if pnames.is_empty() && wname.is_none() && wildcard.is_none() {
    return None;
  }
  let count = vals.len().min(pnames.len());
  let vals = if count <= 4 {
    let mut buf = [ParamVal::Empty, ParamVal::Empty, ParamVal::Empty, ParamVal::Empty];
    for (slot, &v) in buf.iter_mut().zip(vals.iter().take(count)) {
      *slot = cow_to_param_val(full_path, http::decode_percent_lenient(v));
    }
    ParamVals::Inline { buf, len: count as u8 }
  } else {
    let mut vec = Vec::with_capacity(count);
    for &v in vals.iter().take(count) {
      vec.push(cow_to_param_val(full_path, http::decode_percent_lenient(v)));
    }
    ParamVals::Heap(vec)
  };
  Some(Arc::new(MatchedParams { names: Arc::clone(pnames), wildcard_name: wname.cloned(), vals, wildcard, materialized: OnceLock::new() }))
}

#[derive(Clone)]
struct CompiledRoute<E> {
  id: u64,
  method_mask: u16,
  method: String,
  params: Arc<[Arc<str>]>,
  wildcard: Option<Arc<str>>,
  entry: E,
}
#[derive(Clone, Default)]
struct MaskCounts {
  mask: u16,
  counts: [u32; 11],
}
impl MaskCounts {
  fn update(&mut self, bit: u16, add: bool) {
    if let Some(c) = self.counts.get_mut(bit.trailing_zeros() as usize) {
      *c = if add { *c + 1 } else { c.saturating_sub(1) };
      if *c == 0 { self.mask &= !bit } else { self.mask |= bit }
    }
  }
}
#[derive(Clone)]
struct ExactPathEntry<E> {
  bits: MaskCounts,
  routes: BTreeMap<u64, CompiledRoute<E>>,
}
#[derive(Clone)]
struct DynamicRadixNode<E> {
  bits: MaskCounts,
  stat: HashMap<String, DynamicRadixNode<E>>,
  param: Option<Box<DynamicRadixNode<E>>>,
  wc: BTreeMap<u64, CompiledRoute<E>>,
  ids: BTreeMap<u64, CompiledRoute<E>>,
}
impl<E> Default for DynamicRadixNode<E> {
  fn default() -> Self {
    Self { bits: MaskCounts::default(), stat: HashMap::new(), param: None, wc: BTreeMap::new(), ids: BTreeMap::new() }
  }
}
impl<E: Clone> DynamicRadixNode<E> {
  fn is_empty(&self) -> bool {
    self.ids.is_empty() && self.wc.is_empty() && self.param.is_none() && self.stat.is_empty()
  }
  fn insert(&mut self, segs: &[&str], route: CompiledRoute<E>) {
    self.bits.update(route.method_mask, true);
    match segs.split_first() {
      None => {
        self.ids.insert(route.id, route);
      }
      Some((&h, _)) if h.starts_with('*') => {
        self.wc.insert(route.id, route);
      }
      Some((&h, rest)) if h.starts_with(':') => self.param.get_or_insert_with(Box::default).insert(rest, route),
      Some((&h, rest)) => self.stat.entry(h.to_owned()).or_default().insert(rest, route),
    }
  }
  fn remove(&mut self, segs: &[&str], id: u64) -> Option<u16> {
    let removed = match segs.split_first() {
      None => self.ids.remove(&id).map(|r| r.method_mask),
      Some((&h, _)) if h.starts_with('*') => self.wc.remove(&id).map(|r| r.method_mask),
      Some((&h, rest)) if h.starts_with(':') => {
        let r = self.param.as_mut().and_then(|p| p.remove(rest, id));
        if r.is_some() && self.param.as_ref().is_some_and(|p| p.is_empty()) {
          self.param = None;
        }
        r
      }
      Some((&h, rest)) => {
        let r = self.stat.get_mut(h).and_then(|c| c.remove(rest, id));
        if r.is_some() && self.stat.get(h).is_some_and(|c| c.is_empty()) {
          self.stat.remove(h);
        }
        r
      }
    };
    if let Some(bit) = removed {
      self.bits.update(bit, false);
    }
    removed
  }
  fn visit<'a>(&self, path: &'a str, mask: u16, cap: &mut ParamCap<'a>, on_route: &mut impl FnMut(&CompiledRoute<E>, &[&'a str], Option<&'a str>)) {
    if (self.bits.mask & mask) == 0 {
      return;
    }
    let Some((h, rest)) = next_seg(path) else {
      let slice = cap.as_slice();
      for r in self.ids.values() {
        on_route(r, slice, None);
      }
      for r in self.wc.values() {
        on_route(r, slice, Some(""));
      }
      return;
    };
    if !self.stat.is_empty()
      && let Some(c) = self.stat.get(h)
    {
      c.visit(rest, mask, cap, on_route);
    }
    if let Some(ref c) = self.param {
      cap.push(h);
      c.visit(rest, mask, cap, on_route);
      cap.pop();
    }
    if !self.wc.is_empty() {
      let slice = cap.as_slice();
      for r in self.wc.values() {
        on_route(r, slice, Some(path));
      }
    }
  }
}

enum ParamCap<'a> {
  Inline { buf: [&'a str; 8], len: usize },
  Heap(Vec<&'a str>),
}

impl<'a> ParamCap<'a> {
  #[inline]
  const fn new() -> Self {
    Self::Inline { buf: [""; 8], len: 0 }
  }
  #[inline]
  fn clear(&mut self) {
    match self {
      Self::Inline { len, .. } => *len = 0,
      Self::Heap(v) => v.clear(),
    }
  }
  #[inline]
  fn push(&mut self, seg: &'a str) {
    match self {
      Self::Inline { buf, len } if *len < buf.len() => {
        buf[*len] = seg;
        *len += 1;
      }
      Self::Inline { buf, len } => {
        let mut v = Vec::with_capacity(*len + 4);
        v.extend_from_slice(&buf[..*len]);
        v.push(seg);
        *self = Self::Heap(v);
      }
      Self::Heap(v) => v.push(seg),
    }
  }
  #[inline]
  fn pop(&mut self) {
    match self {
      Self::Inline { len, .. } => *len = len.saturating_sub(1),
      Self::Heap(v) => {
        let _ = v.pop();
      }
    }
  }
  #[inline]
  fn as_slice(&self) -> &[&'a str] {
    match self {
      Self::Inline { buf, len } => &buf[..*len],
      Self::Heap(v) => v.as_slice(),
    }
  }
}

#[derive(Clone)]
enum RouteLocation {
  Exact(String),
  Dynamic(String),
}
pub(crate) enum RouteLookup<E> {
  Single(E, Option<Arc<MatchedParams>>),
  Matched(Vec<(u64, E, Option<Arc<MatchedParams>>)>),
  MethodNotAllowed(String),
  OtherMethods(Vec<(u64, E, Option<Arc<MatchedParams>>)>),
  NotFound,
}
#[derive(Clone)]
pub(crate) struct RouteTable<E> {
  exact: HashMap<String, ExactPathEntry<E>>,
  dynamic_root: DynamicRadixNode<E>,
  dynamic_count: usize,
  index: HashMap<u64, RouteLocation>,
  descriptors: BTreeMap<u64, Arc<protocol::RouteDescriptor>>,
}
impl<E> Default for RouteTable<E> {
  fn default() -> Self {
    Self { exact: HashMap::new(), dynamic_root: DynamicRadixNode::default(), dynamic_count: 0, index: HashMap::new(), descriptors: BTreeMap::new() }
  }
}
impl<E: Clone> RouteTable<E> {
  pub(crate) fn insert(&mut self, id: u64, method: String, pattern: &str, desc: Arc<protocol::RouteDescriptor>, entry: E) {
    let norm = RoutePath::new(pattern).0;
    let segs = path_segs(&norm);
    let method_mask = method_bit(&method);
    let (mut params, mut wildcard, mut is_dynamic) = (Vec::<Arc<str>>::new(), None::<Arc<str>>, false);
    for &s in &segs {
      if let Some(w) = s.strip_prefix('*') {
        is_dynamic = true;
        wildcard = (!w.is_empty()).then(|| Arc::from(w));
        break;
      }
      if let Some(p) = s.strip_prefix(':') {
        is_dynamic = true;
        params.push(Arc::from(p));
      }
    }
    let compiled = CompiledRoute { id, method_mask, method, params: Arc::from(params), wildcard, entry };
    if is_dynamic {
      self.dynamic_root.insert(&segs, compiled);
      self.dynamic_count += 1;
      self.index.insert(id, RouteLocation::Dynamic(norm));
    } else {
      let key = segs.join("/");
      let slot = self.exact.entry(key.clone()).or_insert_with(|| ExactPathEntry { bits: MaskCounts::default(), routes: BTreeMap::new() });
      slot.bits.update(method_mask, true);
      slot.routes.insert(id, compiled);
      self.index.insert(id, RouteLocation::Exact(key));
    }
    self.descriptors.insert(id, desc);
  }
  pub(crate) fn remove(&mut self, id: u64) -> bool {
    let Some(loc) = self.index.remove(&id) else { return false };
    self.descriptors.remove(&id);
    match loc {
      RouteLocation::Exact(key) => {
        if let Some(slot) = self.exact.get_mut(&key) {
          if let Some(removed) = slot.routes.remove(&id) {
            slot.bits.update(removed.method_mask, false);
          }
          if slot.routes.is_empty() {
            self.exact.remove(&key);
          }
        }
      }
      RouteLocation::Dynamic(norm) => {
        if self.dynamic_root.remove(&path_segs(&norm), id).is_some() {
          self.dynamic_count = self.dynamic_count.saturating_sub(1);
        }
      }
    }
    true
  }
  pub(crate) fn descriptors(&self) -> Vec<protocol::RouteDescriptor> {
    self.descriptors.values().map(|d| (**d).clone()).collect()
  }
  fn visit_matching<'a>(
    &self, exact_hit: Option<&ExactPathEntry<E>>, paths: (&'a str, &'a str), mask: u16, cap: &mut ParamCap<'a>, pred: impl Fn(&CompiledRoute<E>) -> bool,
    mut on_hit: impl FnMut(u64, E, Option<Arc<MatchedParams>>),
  ) {
    let (full_path, trimmed) = paths;
    if let Some(ex) = exact_hit
      && (ex.bits.mask & mask) != 0
    {
      for r in ex.routes.values().filter(|r| pred(r)) {
        on_hit(r.id, r.entry.clone(), None);
      }
    }
    if self.dynamic_count > 0 {
      cap.clear();
      self.dynamic_root.visit(trimmed, mask, cap, &mut |r, cap, wc| {
        if pred(r) {
          on_hit(r.id, r.entry.clone(), build_route_params(full_path, &r.params, r.wildcard.as_ref(), cap, wc.map(decode_wildcard)));
        }
      });
    }
  }
  pub(crate) fn lookup(&self, method: &str, path: &str, has_route_check: bool) -> RouteLookup<E> {
    let trimmed = path.trim().trim_matches('/');
    let req_mask = request_match_mask(method);
    let exact_hit = if self.exact.is_empty() {
      None
    } else {
      let exact_key = normalize_trimmed(trimmed);
      self.exact.get(exact_key.as_ref())
    };
    let (mut cap, mut first, mut multi) = (ParamCap::new(), None, Vec::new());
    self.visit_matching(
      exact_hit,
      (path, trimmed),
      req_mask,
      &mut cap,
      |r| method_matches(r.method_mask, &r.method, req_mask, method),
      |id, e, p| {
        if !multi.is_empty() {
          multi.push((id, e, p));
        } else if let Some(prev) = first.take() {
          multi.extend([prev, (id, e, p)]);
        } else {
          first = Some((id, e, p));
        }
      },
    );
    if !multi.is_empty() {
      if !multi.is_sorted_by_key(|x| x.0) {
        multi.sort_by_key(|x| x.0);
      }
      return RouteLookup::Matched(multi);
    }
    if let Some((_, e, p)) = first {
      return RouteLookup::Single(e, p);
    }
    let mut other_mask = exact_hit.map_or(0, |ex| ex.bits.mask & !M_ALL);
    if self.dynamic_count > 0 {
      cap.clear();
      self.dynamic_root.visit(trimmed, !M_ALL, &mut cap, &mut |r, _, _| other_mask |= r.method_mask & !M_ALL);
    }
    if other_mask == 0 {
      RouteLookup::NotFound
    } else if !has_route_check && (other_mask & M_CUSTOM) == 0 {
      RouteLookup::MethodNotAllowed(format_allow_header_from_mask(other_mask))
    } else {
      let mut list = Vec::new();
      self.visit_matching(exact_hit, (path, trimmed), !M_ALL, &mut cap, |r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method), |id, e, p| list.push((id, e, p)));
      if list.is_empty() { RouteLookup::NotFound } else { RouteLookup::OtherMethods(list) }
    }
  }
}

#[derive(Clone, Default)]
pub(crate) struct PrefixIndex {
  by_prefix: HashMap<String, BTreeSet<u64>>,
  entries: HashMap<u64, String>,
}
impl PrefixIndex {
  pub(crate) fn insert(&mut self, id: u64, prefix: &str) {
    let key = path_segs(&RoutePath::new(prefix).0).join("/");
    self.by_prefix.entry(key.clone()).or_default().insert(id);
    self.entries.insert(id, key);
  }
  pub(crate) fn remove(&mut self, id: u64) {
    if let Some(key) = self.entries.remove(&id)
      && let Some(ids) = self.by_prefix.get_mut(&key)
    {
      ids.remove(&id);
      if ids.is_empty() {
        self.by_prefix.remove(&key);
      }
    }
  }
  pub(crate) fn match_longest_first(&self, path: &str) -> Vec<u64> {
    let norm = normalize_rel_path(path);
    let (mut out, mut cur) = (Vec::new(), norm.as_ref());
    loop {
      if let Some(ids) = self.by_prefix.get(cur) {
        out.extend(ids.iter().rev().copied());
      }
      if cur.is_empty() {
        break;
      }
      cur = cur.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
    out
  }
}

pub(crate) fn prefix_from_path(raw: impl AsRef<str>) -> String {
  let rp = RoutePath::new(raw);
  if rp.as_str() == "/" { String::new() } else { rp.0 }
}
