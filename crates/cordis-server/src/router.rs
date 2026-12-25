use crate::fxhash::FxHashMap;
use crate::request::{MatchedParams, ParamVal, ParamVals, RoutePath};
use crate::{http, protocol};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

const M_GET: u16 = 1 << 0;
const M_HEAD: u16 = 1 << 1;
const M_POST: u16 = 1 << 2;
const M_PUT: u16 = 1 << 3;
const M_PATCH: u16 = 1 << 4;
const M_DELETE: u16 = 1 << 5;
const M_OPTIONS: u16 = 1 << 6;
const M_TRACE: u16 = 1 << 7;
const M_CONNECT: u16 = 1 << 8;
const M_ALL: u16 = 1 << 9;
const M_CUSTOM: u16 = 1 << 10;

const SMALL_STAT_CAP: usize = 6;

impl_delegators! {
  #[inline]
  fn next_seg(s: &str) -> Option<(&str, &str)> => { let s = s.trim_start_matches('/'); (!s.is_empty()).then(|| s.split_once('/').map_or((s, ""), |(h, r)| (h, r.trim_start_matches('/')))) };
  fn path_segs(raw: &str) -> Vec<&str> => raw.trim().trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
  #[inline]
  fn normalize_trimmed(t: &str) -> Cow<'_, str> => if t.contains("//") { Cow::Owned(path_segs(t).join("/")) } else { Cow::Borrowed(t) };
  #[inline]
  fn normalize_rel_path(path: &str) -> Cow<'_, str> => normalize_trimmed(path.trim().trim_matches('/'));
  #[inline]
  fn decode_wildcard(remaining: &str, has_pct: bool) -> Cow<'_, str> => match normalize_rel_path(remaining) {
    Cow::Borrowed(s) => if has_pct { http::decode_percent_lenient(s) } else { Cow::Borrowed(s) },
    Cow::Owned(s) => if has_pct { Cow::Owned(http::decode_percent_lenient(&s).into_owned()) } else { Cow::Owned(s) },
  };
  #[inline]
  fn method_bit(m: &str) -> u16 => match m {
    "get" => M_GET,
    "head" => M_HEAD,
    "post" => M_POST,
    "put" => M_PUT,
    "patch" => M_PATCH,
    "delete" => M_DELETE,
    "options" => M_OPTIONS,
    "trace" => M_TRACE,
    "connect" => M_CONNECT,
    "all" | "*" => M_ALL,
    _ => M_CUSTOM,
  };
  #[inline]
  fn request_match_mask(m: &str) -> u16 => match m {
    "head" => M_HEAD | M_GET | M_ALL,
    "all" => M_ALL,
    _ => method_bit(m) | M_ALL,
  };
  #[inline]
  fn method_matches(em: u16, entry_m: &str, rm: u16, req_m: &str) -> bool => (em & rm) != 0 && (em != M_CUSTOM || entry_m == req_m);
  fn format_allow_header_from_mask(mut mask: u16) -> String => { const ALLOW_METHODS: [(&str, u16); 9] = [("CONNECT", M_CONNECT), ("DELETE", M_DELETE), ("GET", M_GET), ("HEAD", M_HEAD), ("OPTIONS", M_OPTIONS), ("PATCH", M_PATCH), ("POST", M_POST), ("PUT", M_PUT), ("TRACE", M_TRACE)]; if (mask & M_GET) != 0 { mask |= M_HEAD; } ALLOW_METHODS.into_iter().filter_map(|(name, bit)| ((mask & bit) != 0).then_some(name)).collect::<Vec<_>>().join(", ") };
}

#[inline]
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

#[inline]
fn build_route_params(full_path: &str, has_pct: bool, pnames: &Arc<[Arc<str>]>, wname: Option<&Arc<str>>, vals: &[&str], wc: Option<Cow<'_, str>>) -> Option<Arc<MatchedParams>> {
  let wildcard = wc.map(|w| cow_to_param_val(full_path, w));
  if pnames.is_empty() && wname.is_none() && wildcard.is_none() {
    return None;
  }
  let count = pnames.len().min(vals.len());
  let vals = if has_pct {
    ParamVals::from_iter_exact(count, vals[..count].iter().map(|&v| cow_to_param_val(full_path, http::decode_percent_lenient(v))))
  } else {
    ParamVals::from_iter_exact(count, vals[..count].iter().map(|&v| cow_to_param_val(full_path, Cow::Borrowed(v))))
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

#[inline]
fn insert_sorted<E>(vec: &mut Vec<CompiledRoute<E>>, route: CompiledRoute<E>) {
  match vec.binary_search_by_key(&route.id, |r| r.id) {
    Ok(i) => vec[i] = route,
    Err(i) => vec.insert(i, route),
  }
}

#[inline]
fn remove_sorted<E>(vec: &mut Vec<CompiledRoute<E>>, id: u64) -> Option<CompiledRoute<E>> {
  vec.binary_search_by_key(&id, |r| r.id).ok().map(|i| vec.remove(i))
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
  routes: Vec<CompiledRoute<E>>,
}

#[derive(Clone, Default)]
enum StatChildren<E> {
  #[default]
  Empty,
  Small(Vec<(Box<str>, DynamicRadixNode<E>)>),
  Map(FxHashMap<Box<str>, DynamicRadixNode<E>>),
}
impl<E: Clone> StatChildren<E> {
  #[inline]
  fn is_empty(&self) -> bool {
    match self {
      Self::Empty => true,
      Self::Small(v) => v.is_empty(),
      Self::Map(m) => m.is_empty(),
    }
  }
  #[inline]
  fn get(&self, k: &str) -> Option<&DynamicRadixNode<E>> {
    match self {
      Self::Empty => None,
      Self::Small(v) => v.iter().find_map(|(ek, node)| (ek.as_ref() == k).then_some(node)),
      Self::Map(m) => m.get(k),
    }
  }
  fn get_mut(&mut self, k: &str) -> Option<&mut DynamicRadixNode<E>> {
    match self {
      Self::Empty => None,
      Self::Small(v) => v.iter_mut().find_map(|(ek, node)| (ek.as_ref() == k).then_some(node)),
      Self::Map(m) => m.get_mut(k),
    }
  }
  fn get_or_insert(&mut self, k: &str) -> &mut DynamicRadixNode<E> {
    if let Self::Small(v) = self
      && !v.iter().any(|(ek, _)| ek.as_ref() == k)
      && v.len() >= SMALL_STAT_CAP
    {
      let mut map = FxHashMap::with_capacity_and_hasher(v.len() + 2, Default::default());
      for (ek, node) in std::mem::take(v) {
        map.insert(ek, node);
      }
      *self = Self::Map(map);
    }
    match self {
      Self::Empty => {
        *self = Self::Small(vec![(Box::from(k), DynamicRadixNode::default())]);
        let Self::Small(v) = self else { unreachable!() };
        &mut v[0].1
      }
      Self::Small(v) => {
        if let Some(pos) = v.iter().position(|(ek, _)| ek.as_ref() == k) {
          return &mut v[pos].1;
        }
        v.push((Box::from(k), DynamicRadixNode::default()));
        &mut v.last_mut().expect("pushed").1
      }
      Self::Map(m) => {
        if !m.contains_key(k) {
          m.insert(Box::from(k), DynamicRadixNode::default());
        }
        m.get_mut(k).expect("inserted")
      }
    }
  }
  fn remove(&mut self, k: &str) {
    match self {
      Self::Empty => {}
      Self::Small(v) => {
        if let Some(pos) = v.iter().position(|(ek, _)| ek.as_ref() == k) {
          v.swap_remove(pos);
          if v.is_empty() {
            *self = Self::Empty;
          }
        }
      }
      Self::Map(m) => {
        m.remove(k);
        if m.is_empty() {
          *self = Self::Empty;
        }
      }
    }
  }
}

#[derive(Clone)]
struct DynamicRadixNode<E> {
  bits: MaskCounts,
  stat: StatChildren<E>,
  param: Option<Box<DynamicRadixNode<E>>>,
  wc: Vec<CompiledRoute<E>>,
  ids: Vec<CompiledRoute<E>>,
}
impl<E> Default for DynamicRadixNode<E> {
  fn default() -> Self {
    Self { bits: MaskCounts::default(), stat: StatChildren::Empty, param: None, wc: Vec::new(), ids: Vec::new() }
  }
}
impl<E: Clone> DynamicRadixNode<E> {
  fn is_empty(&self) -> bool {
    self.ids.is_empty() && self.wc.is_empty() && self.param.is_none() && self.stat.is_empty()
  }
  fn insert(&mut self, segs: &[&str], route: CompiledRoute<E>) {
    self.bits.update(route.method_mask, true);
    match segs.split_first() {
      None => insert_sorted(&mut self.ids, route),
      Some((&h, _)) if h.starts_with('*') => insert_sorted(&mut self.wc, route),
      Some((&h, rest)) if h.starts_with(':') => self.param.get_or_insert_with(Box::default).insert(rest, route),
      Some((&h, rest)) => self.stat.get_or_insert(h).insert(rest, route),
    }
  }
  fn remove(&mut self, segs: &[&str], id: u64) -> Option<u16> {
    let removed = match segs.split_first() {
      None => remove_sorted(&mut self.ids, id).map(|r| r.method_mask),
      Some((&h, _)) if h.starts_with('*') => remove_sorted(&mut self.wc, id).map(|r| r.method_mask),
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
  fn visit<'a, 's>(&'s self, path: &'a str, mask: u16, cap: &mut ParamCap<'a>, on_route: &mut impl FnMut(&'s CompiledRoute<E>, &[&'a str], Option<&'a str>)) {
    if (self.bits.mask & mask) == 0 {
      return;
    }
    let Some((h, rest)) = next_seg(path) else {
      let slice = cap.as_slice();
      for r in &self.ids {
        on_route(r, slice, None);
      }
      for r in &self.wc {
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
      for r in &self.wc {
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
pub(crate) enum RouteLookup<'a, E> {
  Single(&'a E, Option<Arc<MatchedParams>>),
  Matched(Vec<(u64, &'a E, Option<Arc<MatchedParams>>)>),
  MethodNotAllowed(String),
  OtherMethods(Vec<(u64, &'a E, Option<Arc<MatchedParams>>)>),
  NotFound,
}
#[derive(Clone)]
pub(crate) struct RouteTable<E> {
  exact: FxHashMap<String, ExactPathEntry<E>>,
  dynamic_root: DynamicRadixNode<E>,
  dynamic_count: usize,
  index: FxHashMap<u64, RouteLocation>,
  descriptors: BTreeMap<u64, Arc<protocol::RouteDescriptor>>,
}
impl<E> Default for RouteTable<E> {
  fn default() -> Self {
    Self { exact: FxHashMap::default(), dynamic_root: DynamicRadixNode::default(), dynamic_count: 0, index: FxHashMap::default(), descriptors: BTreeMap::new() }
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
      let slot = self.exact.entry(key.clone()).or_insert_with(|| ExactPathEntry { bits: MaskCounts::default(), routes: Vec::new() });
      slot.bits.update(method_mask, true);
      insert_sorted(&mut slot.routes, compiled);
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
          if let Some(removed) = remove_sorted(&mut slot.routes, id) {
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
  fn visit_matching<'a, 's>(
    &'s self, exact_hit: Option<&'s ExactPathEntry<E>>, paths: (&'a str, &'a str, bool), mask: u16, cap: &mut ParamCap<'a>, pred: impl Fn(&CompiledRoute<E>) -> bool,
    mut on_hit: impl FnMut(u64, &'s E, Option<Arc<MatchedParams>>),
  ) {
    let (full_path, trimmed, has_pct) = paths;
    if let Some(ex) = exact_hit
      && (ex.bits.mask & mask) != 0
    {
      for r in &ex.routes {
        if pred(r) {
          on_hit(r.id, &r.entry, None);
        }
      }
    }
    if self.dynamic_count > 0 {
      cap.clear();
      self.dynamic_root.visit(trimmed, mask, cap, &mut |r, cap, wc| {
        if pred(r) {
          on_hit(r.id, &r.entry, build_route_params(full_path, has_pct, &r.params, r.wildcard.as_ref(), cap, wc.map(|w| decode_wildcard(w, has_pct))));
        }
      });
    }
  }
  pub(crate) fn lookup<'s>(&'s self, method: &str, path: &str, has_route_check: bool) -> RouteLookup<'s, E> {
    let trimmed = path.trim().trim_matches('/');
    let req_mask = request_match_mask(method);
    let exact_hit = if self.exact.is_empty() {
      None
    } else {
      let exact_key = normalize_trimmed(trimmed);
      self.exact.get(exact_key.as_ref())
    };
    let has_pct = self.dynamic_count > 0 && path.as_bytes().contains(&b'%');
    let (mut cap, mut first, mut multi) = (ParamCap::new(), None, Vec::new());
    self.visit_matching(
      exact_hit,
      (path, trimmed, has_pct),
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
      self.visit_matching(
        exact_hit,
        (path, trimmed, has_pct),
        !M_ALL,
        &mut cap,
        |r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method),
        |id, e, p| list.push((id, e, p)),
      );
      if list.is_empty() { RouteLookup::NotFound } else { RouteLookup::OtherMethods(list) }
    }
  }
}

#[derive(Clone, Default)]
pub(crate) struct PrefixIndex {
  by_prefix: FxHashMap<String, BTreeSet<u64>>,
  entries: FxHashMap<u64, String>,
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
