mod radix;
pub(in crate::runtime) use radix::NamedRouteIndex;
pub use radix::UrlParam;
pub(crate) use radix::prefix_from_path;
use radix::*;

use crate::runtime::request::{MatchedParams, ParamSchema};
use crate::{Res, RoutePath, protocol};
use cordis_core::FastBuildHasher;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Clone)]
enum RouteLocation {
  Exact(String),
  Dynamic(Vec<CompiledSeg>),
}
pub(super) enum RouteLookup<'a, E> {
  Single(&'a E, Option<MatchedParams>),
  Matched(Vec<MatchedEntry<'a, E>>),
  MethodNotAllowed(Cow<'static, str>),
  OtherMethods(Vec<MatchedEntry<'a, E>>),
  NotFound,
}
#[derive(Clone)]
pub(super) struct RouteTable<E> {
  exact: RouteMap<String, ExactPathEntry<E>>,
  dyn_root: DynamicRadixNode<E>,
  dyn_count: usize,
  methods: MaskCounts,
  index: RouteMap<u64, Vec<RouteLocation>>,
  descriptors: BTreeMap<u64, Arc<protocol::RouteDescriptor>>,
  named: RouteMap<Box<str>, Vec<(u64, NamedTemplate)>>,
}
impl<E> Default for RouteTable<E> {
  fn default() -> Self {
    Self { exact: Default::default(), dyn_root: Default::default(), dyn_count: 0, methods: Default::default(), index: Default::default(), descriptors: Default::default(), named: Default::default() }
  }
}
impl<E: Clone> RouteTable<E> {
  fn insert_variant(&mut self, id: u64, method_mask: u16, method: String, variant: &[ParsedSeg], entry: E) -> RouteLocation {
    let (mut compiled_segs, mut params, mut wildcard, mut has_wc, mut is_dynamic) = (Vec::with_capacity(variant.len()), Vec::new(), None, false, false);
    for seg in variant {
      compiled_segs.push(seg.to_compiled());
      match seg {
        ParsedSeg::Static(_) => {}
        ParsedSeg::Param(p) | ParsedSeg::OptParam(p) => (is_dynamic, _) = (true, params.push(p.clone())),
        ParsedSeg::Inline(_, names) => (is_dynamic, _) = (true, params.extend(names.iter().cloned())),
        ParsedSeg::Wildcard(w) => {
          (is_dynamic, has_wc, wildcard) = (true, true, w.clone());
          break;
        }
      }
    }
    let schema = (is_dynamic && (!params.is_empty() || has_wc)).then(|| Arc::new(ParamSchema::new(params.into_boxed_slice(), wildcard)));
    let compiled = CompiledRoute { id, method_mask, method, schema, entry };
    if is_dynamic {
      self.dyn_root.insert(&compiled_segs, compiled);
      self.dyn_count += 1;
      RouteLocation::Dynamic(compiled_segs)
    } else {
      let key = compiled_segs.iter().filter_map(|s| if let CompiledSeg::Static(st) = s { Some(st.as_ref()) } else { None }).collect::<Vec<_>>().join("/");
      let slot = self.exact.entry(key.clone()).or_insert_with(|| ExactPathEntry { bits: MaskCounts::default(), routes: Vec::new() });
      slot.bits.update(method_mask, true);
      insert_sorted(&mut slot.routes, compiled);
      RouteLocation::Exact(key)
    }
  }
  pub(super) fn insert(&mut self, id: u64, method: String, pattern: &str, desc: Arc<protocol::RouteDescriptor>, entry: E) {
    let rp = RoutePath::new(pattern);
    let (raw_segs, method_mask) = (path_segs(rp.as_str()), method_bit(&method));
    let (mut parsed, mut opt_indices) = (Vec::with_capacity(raw_segs.len()), Vec::new());
    for seg in raw_segs.into_iter().map(parse_segment) {
      let is_wc = matches!(seg, ParsedSeg::Wildcard(_));
      parsed.push(match seg {
        ParsedSeg::OptParam(name) if opt_indices.len() < MAX_OPTIONAL_PARAMS => {
          opt_indices.push(parsed.len());
          ParsedSeg::OptParam(name)
        }
        ParsedSeg::OptParam(name) => ParsedSeg::Param(name),
        other => other,
      });
      if is_wc {
        break;
      }
    }
    let locs = if opt_indices.is_empty() {
      vec![self.insert_variant(id, method_mask, method, &parsed, entry)]
    } else {
      let (mut seen_shapes, mut locs) = (Vec::new(), Vec::new());
      for bits in (0..(1usize << opt_indices.len())).rev() {
        let variant: Vec<_> =
          parsed.iter().enumerate().filter(|(idx, _)| opt_indices.iter().position(|&oi| oi == *idx).is_none_or(|p| ((bits >> (opt_indices.len() - 1 - p)) & 1) != 0)).map(|(_, s)| s.clone()).collect();
        let shape: Vec<_> = variant.iter().map(ParsedSeg::to_compiled).collect();
        if !seen_shapes.contains(&shape) {
          seen_shapes.push(shape);
          locs.push(self.insert_variant(id, method_mask, method.clone(), &variant, entry.clone()));
        }
      }
      locs
    };
    if let Some(name) = desc.options.name.as_deref().filter(|n| !n.is_empty()) {
      self.named.entry(Box::from(name)).or_default().push((id, Arc::from(parsed)));
    }
    self.methods.update(method_mask, true);
    self.index.insert(id, locs);
    self.descriptors.insert(id, desc);
  }
  pub(super) fn remove(&mut self, id: u64) -> bool {
    let Some(locs) = self.index.remove(&id) else { return false };
    if let Some(desc) = self.descriptors.remove(&id) {
      let protocol::RouteKind::Http { ref method } = desc.kind;
      self.methods.update(method_bit(method), false);
      if let Some(name) = desc.options.name.as_deref().filter(|n| !n.is_empty())
        && let Some(entries) = self.named.get_mut(name)
      {
        entries.retain(|(rid, _)| *rid != id);
        entries.is_empty().then(|| self.named.remove(name));
      }
    }
    for loc in locs {
      match loc {
        RouteLocation::Exact(key) => {
          if let Some(slot) = self.exact.get_mut(&key) {
            if let Some(r) = remove_sorted(&mut slot.routes, id) {
              slot.bits.update(r.method_mask, false);
            }
            slot.routes.is_empty().then(|| self.exact.remove(&key));
          }
        }
        RouteLocation::Dynamic(segs) => self.dyn_count -= usize::from(self.dyn_root.remove(&segs, id).is_some()),
      }
    }
    true
  }
  pub(super) fn descriptors(&self) -> Vec<protocol::RouteDescriptor> {
    self.descriptors.values().map(|d| (**d).clone()).collect()
  }
  pub(super) fn compile_snapshot(&self) -> CompiledRouteTable<E> {
    let (mut exact, mut exact_len_mask, mut cap) = (RouteMap::with_capacity_and_hasher(self.exact.len(), FastBuildHasher::default()), 0u64, CapBuf::new(""));
    for (k, slot) in &self.exact {
      let full_key: Box<str> = if k.is_empty() { Box::from("/") } else { format!("/{k}").into_boxed_str() };
      exact_len_mask |= 1u64 << full_key.len().min(63);
      cap.clear();
      let has_dynamic_overlap = self.dyn_count > 0 && self.dyn_root.visit_exact_path(k, &mut cap);
      exact.insert(full_key, CompiledExactEntry { mask: slot.bits.mask, has_dynamic_overlap, routes: slot.routes.clone().into_boxed_slice() });
    }
    let named = (!self.named.is_empty()).then(|| Arc::new(NamedRouteIndex { by_name: self.named.iter().filter_map(|(n, es)| es.last().map(|(_, t)| (n.clone(), Arc::clone(t)))).collect() }));
    let (dyn_root, descriptors) = (CompiledNode::from_dynamic(&self.dyn_root), self.descriptors.values().cloned().collect());
    CompiledRouteTable { exact, exact_len_mask, dyn_root, dyn_count: self.dyn_count, all_methods_mask: self.methods.mask, descriptors, named }
  }
}
#[derive(Clone)]
struct CompiledExactEntry<E> {
  mask: u16,
  has_dynamic_overlap: bool,
  routes: Box<[CompiledRoute<E>]>,
}
enum HitAcc<'s, E> {
  Empty,
  One(u64, &'s E, Option<MatchedParams>),
  Many(Vec<MatchedEntry<'s, E>>),
}

impl<'s, E> HitAcc<'s, E> {
  #[inline]
  fn push(&mut self, id: u64, entry: &'s E, params: Option<MatchedParams>) {
    match self {
      Self::Empty => *self = Self::One(id, entry, params),
      Self::One(..) => {
        let Self::One(first_id, first_e, first_p) = std::mem::replace(self, Self::Empty) else { return };
        *self = Self::Many(vec![(first_id, first_e, first_p), (id, entry, params)]);
      }
      Self::Many(v) => v.push((id, entry, params)),
    }
  }

  #[inline]
  fn into_lookup(self, sort_dedup: bool) -> Option<RouteLookup<'s, E>> {
    match self {
      Self::Empty => None,
      Self::One(_, e, p) => Some(RouteLookup::Single(e, p)),
      Self::Many(mut hits) => {
        if sort_dedup && hits.len() > 1 {
          hits.sort_by_key(|x| x.0);
          hits.dedup_by_key(|x| x.0);
        }
        if hits.len() == 1 {
          let (_, e, p) = hits.pop()?;
          Some(RouteLookup::Single(e, p))
        } else {
          Some(RouteLookup::Matched(hits))
        }
      }
    }
  }
}
#[derive(Clone)]
pub(super) struct CompiledRouteTable<E> {
  exact: RouteMap<Box<str>, CompiledExactEntry<E>>,
  exact_len_mask: u64,
  dyn_root: CompiledNode<E>,
  dyn_count: usize,
  all_methods_mask: u16,
  descriptors: Box<[Arc<protocol::RouteDescriptor>]>,
  named: Option<Arc<NamedRouteIndex>>,
}
impl<E> Default for CompiledRouteTable<E> {
  fn default() -> Self {
    Self { exact: RouteMap::default(), exact_len_mask: 0, dyn_root: CompiledNode::default(), dyn_count: 0, all_methods_mask: 0, descriptors: Box::new([]), named: None }
  }
}
impl<E> CompiledRouteTable<E> {
  pub(super) fn named_index(&self) -> Option<&Arc<NamedRouteIndex>> {
    self.named.as_ref()
  }
  pub(super) fn url_for<I: IntoIterator<Item = P>, P: UrlParam>(&self, name: &str, params: I) -> Res<String> {
    self.named.as_ref().map_or_else(|| Err(NamedRouteIndex::unknown_route_err(name)), |idx| idx.url_for(name, params))
  }
  pub(super) fn descriptors(&self) -> Vec<protocol::RouteDescriptor> {
    self.descriptors.iter().map(|d| (**d).clone()).collect()
  }
  pub(super) fn server_allow_header(&self) -> Cow<'static, str> {
    format_allow_header_from_mask(self.all_methods_mask | M_OPTIONS | if (self.all_methods_mask & M_ALL) != 0 { M_GET | M_HEAD | M_POST | M_PUT | M_PATCH | M_DELETE } else { 0 })
  }
  fn lookup_other_methods<'s>(other_mask: u16, has_route_check: bool, collect: impl FnOnce() -> Vec<MatchedEntry<'s, E>>) -> RouteLookup<'s, E> {
    bail_if!(other_mask == 0, RouteLookup::NotFound);
    bail_if!(!has_route_check && (other_mask & M_CUSTOM) == 0, RouteLookup::MethodNotAllowed(format_allow_header_from_mask(other_mask)));
    let list = collect();
    if list.is_empty() { RouteLookup::NotFound } else { RouteLookup::OtherMethods(list) }
  }
  fn exact_other_methods<'s>(ex: &'s CompiledExactEntry<E>, req_mask: u16, method: &str) -> Vec<MatchedEntry<'s, E>> {
    bail_if!((ex.mask & !M_ALL) == 0, Vec::new());
    ex.routes.iter().filter(|r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method)).map(|r| (r.id, &r.entry, None)).collect()
  }
  pub(super) fn other_methods_for_path<'s>(&'s self, method: &str, path: &str) -> Vec<MatchedEntry<'s, E>> {
    let (req_mask, exact_hit) = (request_match_mask(method), self.lookup_exact(path));
    match exact_hit {
      Some(ex) if !ex.has_dynamic_overlap => Self::exact_other_methods(ex, req_mask, method),
      _ => self.collect_other_methods(exact_hit, path, trim_path_slashes(path), req_mask, method, &mut CapBuf::new("")),
    }
  }
  #[inline]
  fn lookup_exact<'s>(&'s self, path: &str) -> Option<&'s CompiledExactEntry<E>> {
    (self.exact_len_mask != 0).then_some(())?;
    if let Some(hit) = ((self.exact_len_mask & (1u64 << path.len().min(63))) != 0).then(|| self.exact.get(path)).flatten() {
      return Some(hit);
    }
    let b = path.as_bytes();
    if b.len() > 1 && b[0] == b'/' && b[b.len() - 1] > b' ' && b[b.len() - 1] != b'/' {
      bail_if!(b.len() < 64 && (self.exact_len_mask & ((1u64 << b.len()) - 1)) == 0, None);
      bail_if!(!path.contains("//"), None);
    }
    let norm = normalize_trimmed(trim_path_slashes(path));
    bail_if!(norm.is_empty(), self.exact.get("/"));
    let key_len = norm.len() + 1;
    bail_if!((self.exact_len_mask & (1u64 << key_len.min(63))) == 0, None);
    if key_len <= 128 {
      let mut buf = [0u8; 128];
      buf[0] = b'/';
      buf[1..key_len].copy_from_slice(norm.as_bytes());
      return std::str::from_utf8(&buf[..key_len]).ok().and_then(|k| self.exact.get(k));
    }
    let key = format!("/{norm}");
    self.exact.get(key.as_str())
  }
  #[inline]
  fn visit_matching<'a, 's>(
    &'s self, exact_hit: Option<&'s CompiledExactEntry<E>>, paths: (&'a str, &'a str), mask: u16, cap: &mut CapBuf<'a>, pred: impl Fn(&CompiledRoute<E>) -> bool,
    mut on_hit: impl FnMut(u64, &'s E, Option<MatchedParams>),
  ) {
    if let Some(ex) = exact_hit.filter(|ex| (ex.mask & mask) != 0) {
      ex.routes.iter().filter(|r| pred(r)).for_each(|r| on_hit(r.id, &r.entry, None));
    }
    if self.dyn_count > 0 && (self.dyn_root.meta.mask & mask) != 0 {
      cap.clear();
      self.dyn_root.visit(paths.1, mask, cap, &mut |r, cap, wc| {
        if pred(r) {
          on_hit(r.id, &r.entry, r.schema.as_ref().map(|s| MatchedParams::build(paths.0, s, cap, wc.map(decode_wildcard))));
        }
      });
    }
  }
  fn collect_other_methods<'a, 's>(
    &'s self, exact_hit: Option<&'s CompiledExactEntry<E>>, path: &'a str, trimmed: &'a str, req_mask: u16, method: &str, cap: &mut CapBuf<'a>,
  ) -> Vec<MatchedEntry<'s, E>> {
    let mut list = Vec::new();
    self.visit_matching(exact_hit, (path, trimmed), !M_ALL, cap, |r| r.method_mask != M_ALL && !method_matches(r.method_mask, &r.method, req_mask, method), |id, e, p| list.push((id, e, p)));
    if list.len() > 1 {
      list.sort_by_key(|x| x.0);
      list.dedup_by_key(|x| x.0);
    }
    list
  }
  #[inline]
  pub(super) fn lookup<'s>(&'s self, method: &str, path: &str, has_route_check: bool) -> RouteLookup<'s, E> {
    let (req_mask, exact_hit) = (request_match_mask(method), self.lookup_exact(path));
    if let Some(ex) = exact_hit.filter(|ex| !ex.has_dynamic_overlap) {
      if (ex.mask & req_mask) != 0 {
        if let [r] = ex.routes.as_ref() {
          bail_if!(method_matches(r.method_mask, &r.method, req_mask, method), RouteLookup::Single(&r.entry, None));
        } else {
          let mut acc = HitAcc::Empty;
          ex.routes.iter().filter(|r| method_matches(r.method_mask, &r.method, req_mask, method)).for_each(|r| acc.push(r.id, &r.entry, None));
          if let Some(hit) = acc.into_lookup(false) {
            return hit;
          }
        }
      }
      return Self::lookup_other_methods(ex.mask & !M_ALL, has_route_check, || Self::exact_other_methods(ex, req_mask, method));
    }
    let (trimmed, mut cap, mut acc, mut other_mask, mut has_hit) = (trim_path_slashes(path), CapBuf::new(""), HitAcc::Empty, 0u16, false);
    if let Some(ex) = exact_hit {
      if (ex.mask & req_mask) != 0 {
        for r in &ex.routes {
          if method_matches(r.method_mask, &r.method, req_mask, method) {
            acc.push(r.id, &r.entry, None);
            has_hit = true;
          } else {
            other_mask |= r.method_mask & !M_ALL;
          }
        }
      } else {
        other_mask |= ex.mask & !M_ALL;
      }
    }
    if self.dyn_count > 0 {
      self.dyn_root.visit_lookup(trimmed, req_mask, &mut cap, &mut other_mask, &mut has_hit, &mut |r, cap_s, wc| {
        if method_matches(r.method_mask, &r.method, req_mask, method) {
          acc.push(r.id, &r.entry, r.schema.as_ref().map(|s| MatchedParams::build(path, s, cap_s, wc.map(decode_wildcard))));
          true
        } else {
          false
        }
      });
    }
    if let Some(hit) = acc.into_lookup(true) {
      return hit;
    }
    Self::lookup_other_methods(other_mask, has_route_check, || self.collect_other_methods(exact_hit, path, trimmed, req_mask, method, &mut cap))
  }
}
#[derive(Clone, Default)]
pub(super) struct PrefixIndex {
  by_prefix: RouteMap<String, BTreeSet<u64>>,
  entries: RouteMap<u64, String>,
}
pub(super) struct PrefixMatchIter<'a> {
  by_prefix: &'a RouteMap<String, BTreeSet<u64>>,
  norm: Cow<'a, str>,
  next_len: Option<usize>,
  ids: Option<std::iter::Rev<std::collections::btree_set::Iter<'a, u64>>>,
}
impl Iterator for PrefixMatchIter<'_> {
  type Item = u64;
  #[inline]
  fn next(&mut self) -> Option<u64> {
    loop {
      if let Some(id) = self.ids.as_mut().and_then(Iterator::next) {
        return Some(*id);
      }
      let len = self.next_len?;
      let k = &self.norm[..len];
      self.next_len = k.rfind('/').or_else(|| (!k.is_empty()).then_some(0));
      if let Some(ids) = self.by_prefix.get(k) {
        self.ids = Some(ids.iter().rev());
      }
    }
  }
}
impl PrefixIndex {
  pub(super) fn insert(&mut self, id: u64, prefix: &str) {
    let key = path_segs(RoutePath::new(prefix).as_str()).join("/");
    self.by_prefix.entry(key.clone()).or_default().insert(id);
    self.entries.insert(id, key);
  }
  pub(super) fn remove(&mut self, id: u64) {
    if let Some(key) = self.entries.remove(&id)
      && let Some(ids) = self.by_prefix.get_mut(&key)
    {
      ids.remove(&id);
      ids.is_empty().then(|| self.by_prefix.remove(&key));
    }
  }
  #[inline]
  pub(super) fn match_longest_first<'a>(&'a self, path: &'a str) -> PrefixMatchIter<'a> {
    if self.by_prefix.is_empty() {
      return PrefixMatchIter { by_prefix: &self.by_prefix, norm: Cow::Borrowed(""), next_len: None, ids: None };
    }
    let norm = normalize_trimmed(trim_path_slashes(path));
    let next_len = Some(norm.len());
    PrefixMatchIter { by_prefix: &self.by_prefix, norm, next_len, ids: None }
  }
}
