use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(not(target_arch = "wasm32"))]
use std::hash::Hash;
use std::path::{Component as PathComp, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};

use arc_swap::ArcSwapOption;
use cordis_core::lock;
use cordis_integrity::{Blake3Hash, IntegrityLedger};
use serde::{Deserialize, Serialize};

use crate::compiler::TemplateCompiler;
use crate::error::TemplateError;
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use crate::ir::DEFAULT_MAX_COMPONENT_DEPTH;
use crate::ir::{CompiledTemplate, ComponentLibrary, ComponentSlot, DEFAULT_SLOT, ExecProgram, FastPropArg, PropSchema, StrSpan, compute_template_hash};

pub const DEFAULT_MAX_ARTIFACTS: usize = 1024;
pub const DEFAULT_MAX_SCOPED_PER_SHARD: usize = 256;
const MAX_CLOCK_SECOND_CHANCES: usize = 8;
const RESOLVED_SHARDS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct TemplateId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheStatus {
  Compiled,
  Deduplicated,
  Unchanged,
}

#[derive(Debug, Clone)]
pub struct CacheUpdateOutcome {
  pub status: CacheStatus,
  pub id: TemplateId,
  pub hash: Blake3Hash,
  pub template: Arc<CompiledTemplate>,
}

static EMPTY_COMPONENTS: LazyLock<Arc<ComponentLibrary>> = LazyLock::new(|| Arc::new(ComponentLibrary::new()));
static EMPTY_BY_PATH: LazyLock<Arc<ScopedByPath>> = LazyLock::new(|| Arc::new(HashMap::new()));
static EMPTY_HASH_PATH: LazyLock<Arc<HashPathTable>> = LazyLock::new(|| Arc::new(HashMap::new()));
static EMPTY_FLAT_PATHS: LazyLock<Arc<FlatPaths>> = LazyLock::new(|| Arc::new(HashMap::new()));

pub(crate) type ScopeMap = HashMap<Arc<str>, (Arc<Path>, Arc<CompiledTemplate>)>;
type ScopedByPath = HashMap<Arc<Path>, ScopeMap>;
type FlatPaths = HashMap<Arc<str>, (Blake3Hash, Arc<Path>)>;
type HashPathTable = HashMap<Blake3Hash, Option<Arc<Path>>>;
type HashPathDelta = HashMap<Blake3Hash, Option<Option<Arc<Path>>>>;

const HASH_PATH_DELTA_LIMIT: usize = 64;

#[derive(Clone)]
struct ResolvedCall {
  node_idx: u32,
  prop_map: Option<Box<[u16]>>,
  slot_map: Option<Box<[u16]>>,
}

struct ResolvedNodePlan {
  tpl: Arc<CompiledTemplate>,
  prog: Arc<ExecProgram>,
  path: Option<Arc<Path>>,
  children: Vec<Option<ResolvedCall>>,
}

#[derive(Default)]
pub(crate) struct ResolvedPlan {
  nodes: Vec<ResolvedNodePlan>,
}
impl ResolvedPlan {
  #[inline]
  pub fn root_prog(&self, tpl: &CompiledTemplate) -> Option<(&ExecProgram, Option<&Path>)> {
    self.nodes.first().filter(|root| std::ptr::eq(Arc::as_ptr(&root.tpl), tpl)).map(|root| (root.prog.as_ref(), root.path.as_deref()))
  }
  #[inline]
  #[allow(clippy::type_complexity)]
  pub fn call(&self, node_idx: u32, call_idx: u32) -> Option<(&CompiledTemplate, &ExecProgram, Option<&Path>, u32, Option<&[u16]>, Option<&[u16]>)> {
    let call = self.nodes[node_idx as usize].children.get(call_idx as usize)?.as_ref()?;
    let child = &self.nodes[call.node_idx as usize];
    Some((child.tpl.as_ref(), child.prog.as_ref(), child.path.as_deref(), call.node_idx, call.prop_map.as_deref(), call.slot_map.as_deref()))
  }
}

pub(crate) fn fill_prop_map(caller: &ExecProgram, comp_props: &[(StrSpan, FastPropArg)], callee: &ExecProgram, dst: &mut [u16]) {
  if comp_props.len() > 8 {
    let mut caller_idx: HashMap<&str, u16> = HashMap::with_capacity(comp_props.len());
    for (src_idx, &(k, _)) in comp_props.iter().enumerate() {
      caller_idx.entry(caller.pool_str(k)).or_insert(src_idx as u16);
    }
    for (cid, &n) in callee.prop_names.iter().enumerate() {
      if let Some(&src_idx) = caller_idx.get(callee.pool_str(n)) {
        dst[cid] = src_idx;
      }
    }
    return;
  }
  for (cid, &n) in callee.prop_names.iter().enumerate() {
    let cname = callee.pool_str(n);
    if let Some(src_idx) = comp_props.iter().position(|&(k, _)| k.1 == n.1 && caller.pool_str(k) == cname) {
      dst[cid] = src_idx as u16;
    }
  }
}

fn build_prop_map(caller: &ExecProgram, comp_props: &[(StrSpan, FastPropArg)], callee: &ExecProgram, has_dup_props: bool, has_props_key: bool) -> Option<Box<[u16]>> {
  if has_dup_props || has_props_key || comp_props.len() <= 1 || comp_props.len() > u16::MAX as usize {
    return None;
  }
  let mut map = vec![u16::MAX; callee.prop_names.len()];
  fill_prop_map(caller, comp_props, callee, &mut map);
  Some(map.into_boxed_slice())
}

pub(crate) fn fill_slot_map(caller: &ExecProgram, comp_slots: &[ComponentSlot], callee: &ExecProgram, dst: &mut [u16]) {
  for (oi, slot_dst) in dst.iter_mut().enumerate().take(callee.slots.len()) {
    let key = callee.slots[oi].name_span().map_or(DEFAULT_SLOT, |n| callee.pool_str(n));
    if let Some(ci) = comp_slots.iter().position(|cs| cs.name.1 as usize == key.len() && caller.pool_str(cs.name) == key) {
      *slot_dst = ci as u16;
    }
  }
}

fn build_slot_map(caller: &ExecProgram, comp_slots: &[ComponentSlot], callee: &ExecProgram) -> Option<Box<[u16]>> {
  let slot_count = callee.slots.len();
  if comp_slots.is_empty() || slot_count == 0 || comp_slots.len() >= u16::MAX as usize {
    return None;
  }
  let mut map = vec![u16::MAX; slot_count];
  fill_slot_map(caller, comp_slots, callee, &mut map);
  Some(map.into_boxed_slice())
}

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

#[derive(Clone, Default)]
pub(crate) struct ScopedComponents {
  root: Option<Arc<Path>>,
  root_hash: Option<Blake3Hash>,
  by_path: Arc<ScopedByPath>,
  hash_to_path: HashPathMap,
  flat_paths: Arc<FlatPaths>,
}
impl ScopedComponents {
  pub fn with_root(root: Option<Arc<Path>>, root_hash: Option<Blake3Hash>) -> Self {
    Self { root, root_hash, by_path: Arc::clone(&EMPTY_BY_PATH), hash_to_path: HashPathMap { base: Arc::clone(&EMPTY_HASH_PATH), delta: None }, flat_paths: Arc::clone(&EMPTY_FLAT_PATHS) }
  }
  fn from_parts(root: Option<Arc<Path>>, root_hash: Option<Blake3Hash>, by_path: ScopedByPath, hash_to_path: HashPathTable, flat_paths: FlatPaths) -> Self {
    Self {
      root,
      root_hash,
      by_path: if by_path.is_empty() { Arc::clone(&EMPTY_BY_PATH) } else { Arc::new(by_path) },
      hash_to_path: HashPathMap { base: if hash_to_path.is_empty() { Arc::clone(&EMPTY_HASH_PATH) } else { Arc::new(hash_to_path) }, delta: None },
      flat_paths: if flat_paths.is_empty() { Arc::clone(&EMPTY_FLAT_PATHS) } else { Arc::new(flat_paths) },
    }
  }
  fn with_patched_hash_paths(&self, updates: impl IntoIterator<Item = (Blake3Hash, Option<Option<Arc<Path>>>)>) -> Self {
    Self { root: None, root_hash: None, by_path: Arc::clone(&self.by_path), hash_to_path: self.hash_to_path.with_patched(updates), flat_paths: Arc::clone(&self.flat_paths) }
  }
  #[inline]
  pub fn root_path_for(&self, tpl: &CompiledTemplate) -> Option<&Path> {
    self.root.as_deref().filter(|_| self.root_hash.is_none_or(|h| h == tpl.hash)).or_else(|| self.hash_to_path.get_entry(&tpl.hash).map(Arc::as_ref))
  }
  #[inline]
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn root(&self) -> Option<&Path> {
    self.root.as_deref()
  }
  #[inline]
  pub fn scope_map(&self, path: &Path) -> Option<&ScopeMap> {
    (!self.by_path.is_empty()).then(|| self.by_path.get(path)).flatten()
  }
  #[inline]
  fn contains_scope(&self, path: &Path) -> bool {
    self.by_path.contains_key(path)
  }
  #[inline]
  pub fn resolve_fallback(&self, name: &str, hash: &Blake3Hash) -> Option<&Arc<Path>> {
    self.flat_paths.get(name).filter(|(h, _)| h == hash).map(|(_, p)| p).or_else(|| self.hash_to_path.get_entry(hash))
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  fn all_scoped_components(&self, mut f: impl FnMut(&CompiledTemplate) -> bool) -> bool {
    self.by_path.values().flat_map(|m| m.values().map(|(_, c)| c)).all(|c| f(c))
  }
}

#[derive(Default)]
pub(crate) struct ResolvedGraph {
  components: Arc<ComponentLibrary>,
  scoped: Arc<ScopedComponents>,
}
impl ResolvedGraph {
  #[inline]
  pub fn parts(&self) -> (&Arc<ComponentLibrary>, &Arc<ScopedComponents>) {
    (&self.components, &self.scoped)
  }
}

pub(crate) struct ResolvedEntry {
  tpl: Arc<CompiledTemplate>,
  root_path: Arc<Path>,
  graph: ResolvedGraph,
  plan: OnceLock<Option<Arc<ResolvedPlan>>>,
  warm: AtomicBool,
  has_host_call: bool,
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  inline_safe: OnceLock<bool>,
}
impl ResolvedEntry {
  #[inline]
  pub fn parts(&self) -> (&Arc<CompiledTemplate>, &ResolvedGraph, bool) {
    (&self.tpl, &self.graph, self.has_host_call)
  }
  #[inline]
  pub fn plan_arc(&self) -> Option<&Arc<ResolvedPlan>> {
    if let Some(plan) = self.plan.get() {
      return plan.as_ref();
    }
    let (_, has_loop, has_comp, _) = self.tpl.summary_flags();
    if !has_comp || (!has_loop && !self.warm.swap(true, AtomicOrdering::Relaxed)) {
      return None;
    }
    self
      .plan
      .get_or_init(|| {
        let p = build_resolved_plan(&self.tpl, Some(Arc::clone(&self.root_path)), &self.graph);
        (!p.nodes.is_empty()).then(|| Arc::new(p))
      })
      .as_ref()
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  #[inline]
  pub fn is_inline_safe(&self) -> bool {
    *self.inline_safe.get_or_init(|| is_inline_safe(&self.tpl, &self.graph))
  }
}

fn push_inline_unique<T: Eq + std::hash::Hash + Clone>(item: T, out: &mut Vec<T>, seen: &mut Option<HashSet<T>>) {
  if let Some(set) = seen.as_mut() {
    if set.insert(item.clone()) {
      out.push(item);
    }
  } else if !out.contains(&item) {
    out.push(item);
    if out.len() > 8 {
      *seen = Some(out.iter().cloned().collect());
    }
  }
}

fn build_resolved_plan(tpl: &Arc<CompiledTemplate>, root_path: Option<Arc<Path>>, graph: &ResolvedGraph) -> ResolvedPlan {
  if !tpl.summary_flags().2 {
    return ResolvedPlan::default();
  }
  let Ok(root_prog) = tpl.exec_program_arc() else {
    return ResolvedPlan::default();
  };
  let mut nodes = Vec::with_capacity(4);
  type NodeKey = (*const CompiledTemplate, Option<Arc<Path>>);
  let mut node_index: Option<HashMap<NodeKey, usize>> = None;
  nodes.push(ResolvedNodePlan { tpl: Arc::clone(tpl), prog: root_prog, path: root_path.clone(), children: Vec::new() });
  let mut cur = 0usize;
  while cur < nodes.len() {
    let (cur_tpl, cur_prog, cur_path) = (Arc::clone(&nodes[cur].tpl), Arc::clone(&nodes[cur].prog), nodes[cur].path.clone());
    if cur_tpl.summary_flags().2 && !cur_prog.components.is_empty() {
      let prog = cur_prog.as_ref();
      let scope_map = (!cur_tpl.imports.is_empty()).then(|| cur_path.as_deref().and_then(|p| graph.scoped.scope_map(p))).flatten();
      let allow_flat = !(cur_path.is_some() && root_path.as_deref() != cur_path.as_deref());
      nodes[cur].children = prog
        .components
        .iter()
        .map(|comp| {
          let name = prog.pool_str(comp.name);
          let (child_path, child_tpl) = scope_map
            .and_then(|m| m.get(name))
            .map(|(dp, dt)| (Some(Arc::clone(dp)), Arc::clone(dt)))
            .or_else(|| allow_flat.then(|| graph.components.get(name).map(|dt| (graph.scoped.resolve_fallback(name, &dt.hash).cloned(), Arc::clone(dt)))).flatten())?;
          let child_prog = child_tpl.exec_program_arc().ok()?;
          let prop_map = build_prop_map(prog, &comp.props, &child_prog, comp.has_dup_props, comp.has_props_key);
          let slot_map = build_slot_map(prog, &comp.slots, &child_prog);
          let ptr = Arc::as_ptr(&child_tpl);
          let node_idx = if let Some(idx_map) = node_index.as_mut() {
            *idx_map.entry((ptr, child_path.clone())).or_insert_with(|| {
              let i = nodes.len();
              nodes.push(ResolvedNodePlan { tpl: child_tpl, prog: child_prog, path: child_path, children: Vec::new() });
              i
            })
          } else if let Some(i) = nodes.iter().position(|n| Arc::as_ptr(&n.tpl) == ptr && n.path.as_deref() == child_path.as_deref()) {
            i
          } else {
            let i = nodes.len();
            nodes.push(ResolvedNodePlan { tpl: child_tpl, prog: child_prog, path: child_path, children: Vec::new() });
            if nodes.len() > 8 {
              node_index = Some(nodes.iter().enumerate().map(|(ni, n)| ((Arc::as_ptr(&n.tpl), n.path.clone()), ni)).collect());
            }
            i
          } as u32;
          Some(ResolvedCall { node_idx, prop_map, slot_map })
        })
        .collect();
    }
    cur += 1;
  }
  ResolvedPlan { nodes }
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
fn is_inline_safe(tpl: &CompiledTemplate, g: &ResolvedGraph) -> bool {
  use crate::ir::IrOp;
  fn for_each_comp(ops: &[IrOp], f: &mut impl FnMut(&str) -> bool) -> bool {
    ops.iter().all(|op| match op {
      IrOp::ComponentCall { name, slots, .. } => f(name) && slots.values().all(|s| for_each_comp(s, f)),
      IrOp::Conditional { branches, else_ops } => branches.iter().all(|(_, _, b)| for_each_comp(b, f)) && for_each_comp(else_ops, f),
      IrOp::Loop { body, else_ops, .. } => for_each_comp(body, f) && for_each_comp(else_ops, f),
      IrOp::SlotOutlet { fallback, .. } => for_each_comp(fallback, f),
      IrOp::SanitizedAttr { parts, .. } | IrOp::GuardedAttr { parts, .. } => for_each_comp(parts, f),
      IrOp::StaticHtml(_) | IrOp::TextExpr { .. } | IrOp::RawExpr { .. } => true,
    })
  }
  fn visit<'a>(
    g: &'a ResolvedGraph, p: Option<&'a Path>, t: &'a CompiledTemplate, act: &mut Vec<*const CompiledTemplate>, seen: &mut HashSet<*const CompiledTemplate>, ops: &mut usize, bytes: &mut usize,
  ) -> bool {
    let (ptr, (has_host, has_loop, has_comp, op_count)) = (std::ptr::from_ref(t), t.summary_flags());
    (*bytes, *ops) = (bytes.saturating_add(t.estimated_size), ops.saturating_add(op_count));
    if act.len() > DEFAULT_MAX_COMPONENT_DEPTH || act.contains(&ptr) || has_host || has_loop || *bytes > 16 * 1024 || *ops > 256 {
      return false;
    }
    seen.insert(ptr);
    act.push(ptr);
    let ok = !has_comp
      || for_each_comp(&t.ops, &mut |name| {
        p.and_then(|cp| g.scoped.scope_map(cp))
          .and_then(|m| m.get(name))
          .map(|(dp, dt)| (Some(dp.as_ref()), dt.as_ref()))
          .or_else(|| (p.is_none() || g.scoped.root() == p).then(|| g.components.get(name).map(|dt| (g.scoped.resolve_fallback(name, &dt.hash).map(Arc::as_ref), dt.as_ref()))).flatten())
          .is_some_and(|(cp, ct)| visit(g, cp, ct, act, seen, ops, bytes))
      });
    act.pop();
    ok
  }
  let (mut act, mut seen, mut ops, mut bytes) = (Vec::new(), HashSet::new(), 0, 0);
  let ok_unvisited = |c: &CompiledTemplate, seen: &mut HashSet<*const CompiledTemplate>| !seen.insert(std::ptr::from_ref(c)) || matches!(c.summary_flags(), (false, false, _, _));
  visit(g, g.scoped.root(), tpl, &mut act, &mut seen, &mut ops, &mut bytes)
    && g.components.values().all(|c| ok_unvisited(c.as_ref(), &mut seen))
    && g.scoped.all_scoped_components(|c| ok_unvisited(c, &mut seen))
}

#[cfg(not(target_arch = "wasm32"))]
struct DirIndex<K: Eq + Hash + Clone> {
  dirs: HashMap<PathBuf, HashSet<K>>,
  relative: HashSet<K>,
}
#[cfg(not(target_arch = "wasm32"))]
impl<K: Eq + Hash + Clone> Default for DirIndex<K> {
  fn default() -> Self {
    Self { dirs: HashMap::new(), relative: HashSet::new() }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl<K: Eq + Hash + Clone> DirIndex<K> {
  fn insert(&mut self, path: &Path, key: K) {
    for anc in path.ancestors().skip(1).filter(|a| !a.as_os_str().is_empty()) {
      self.dirs.entry(anc.to_path_buf()).or_default().insert(key.clone());
    }
    if path.is_relative() {
      self.relative.insert(key);
    }
  }
  fn remove(&mut self, path: &Path, key: &K) {
    for anc in path.ancestors().skip(1).filter(|a| !a.as_os_str().is_empty()) {
      if self.dirs.get_mut(anc).is_some_and(|set| {
        set.remove(key);
        set.is_empty()
      }) {
        self.dirs.remove(anc);
      }
    }
    if path.is_relative() {
      self.relative.remove(key);
    }
  }
  fn has_prefix(&self, prefixes: &[Option<&Path>], has_any: bool, has_exact: impl Fn(&Path) -> bool) -> bool {
    prefixes.iter().flatten().any(|p| {
      let norm = normalize_path_cow(p);
      if norm.as_os_str().is_empty() { has_any } else { has_exact(norm.as_ref()) || self.dirs.contains_key(norm.as_ref()) }
    })
  }
  fn has_strict_prefix(&self, prefixes: &[Option<&Path>]) -> bool {
    prefixes.iter().flatten().any(|p| {
      let norm = normalize_path_cow(p);
      !norm.as_os_str().is_empty() && self.dirs.contains_key(norm.as_ref())
    })
  }
  fn collect_prefixes(&self, prefixes: &[Option<&Path>], include_relative: bool, mut extend_all: impl FnMut(&mut HashSet<K>), mut get_exact: impl FnMut(&Path) -> Option<K>) -> HashSet<K> {
    let mut out = if include_relative { self.relative.clone() } else { HashSet::new() };
    for p in prefixes.iter().flatten() {
      let norm = normalize_path_cow(p);
      if norm.as_os_str().is_empty() {
        extend_all(&mut out);
      } else {
        out.extend(get_exact(norm.as_ref()));
        out.extend(self.dirs.get(norm.as_ref()).into_iter().flat_map(|c| c.iter().cloned()));
      }
    }
    out
  }
}

#[inline]
fn path_shard_idx(path: &Path) -> usize {
  let h = path.as_os_str().as_encoded_bytes().iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3));
  ((h ^ (h >> 32)) as usize) & (RESOLVED_SHARDS - 1)
}

fn evict_fifo_to<S, T>(state: &mut S, order: &mut VecDeque<T>, count: &mut usize, cap: usize, mut try_remove: impl FnMut(&mut S, T) -> bool, mut keep: impl FnMut(&S, &T) -> bool) {
  while *count > cap {
    let Some(item) = order.pop_front() else { break };
    if try_remove(state, item) {
      *count -= 1;
    }
  }
  if *count == 0 {
    order.clear();
  } else if order.len() > cap.saturating_mul(4).max(32) {
    order.retain(|item| keep(state, item));
  }
}

type ScopedPathMap = HashMap<Arc<Path>, HashMap<Arc<Path>, (u64, Arc<ResolvedEntry>)>>;

#[derive(Default)]
struct ResolvedShard {
  unscoped: HashMap<Arc<Path>, Arc<ResolvedEntry>>,
  scoped: ScopedPathMap,
  scoped_order: VecDeque<(u64, Arc<Path>, Arc<Path>)>,
  scoped_count: usize,
  scoped_seq: u64,
}
impl ResolvedShard {
  fn evict_scoped_to(&mut self, cap: usize) {
    evict_fifo_to(
      &mut self.scoped,
      &mut self.scoped_order,
      &mut self.scoped_count,
      cap,
      |scoped, (seq, path, ns)| {
        let Some(by_ns) = scoped.get_mut(&path) else { return false };
        if !by_ns.get(&ns).is_some_and(|(s, _)| *s == seq) {
          return false;
        }
        by_ns.remove(&ns);
        if by_ns.is_empty() {
          scoped.remove(&path);
        }
        true
      },
      |scoped, (seq, p, ns)| scoped.get(p).and_then(|m| m.get(ns)).is_some_and(|(s, _)| *s == *seq),
    );
  }
  fn remove_path(&mut self, path: &Path) {
    self.unscoped.remove(path);
    if let Some(removed) = self.scoped.remove(path) {
      self.scoped_count -= removed.len();
      if self.scoped_count == 0 {
        self.scoped_order.clear();
      }
    }
  }
}

#[derive(Default)]
struct ShardSlot {
  data: RwLock<ResolvedShard>,
  resolve_lock: Mutex<()>,
}

pub(crate) struct ResolvedCache {
  last: ArcSwapOption<(u64, Arc<Path>, Arc<ResolvedEntry>)>,
  shards: Box<[ShardSlot; RESOLVED_SHARDS]>,
  all: ArcSwapOption<ResolvedGraph>,
  all_resolve_lock: Mutex<()>,
  all_write_lock: Mutex<()>,
  version: AtomicU64,
  max_scoped: AtomicUsize,
}
impl Default for ResolvedCache {
  fn default() -> Self {
    Self {
      last: ArcSwapOption::empty(),
      shards: Box::new(std::array::from_fn(|_| ShardSlot::default())),
      all: ArcSwapOption::empty(),
      all_resolve_lock: Mutex::new(()),
      all_write_lock: Mutex::new(()),
      version: AtomicU64::new(0),
      max_scoped: AtomicUsize::new(DEFAULT_MAX_SCOPED_PER_SHARD),
    }
  }
}
impl ResolvedCache {
  fn set_max_scoped(&self, cap: usize) {
    let cap = cap.max(1);
    self.max_scoped.store(cap, AtomicOrdering::Release);
    for slot in self.shards.iter() {
      let mut shard = lock::write(&slot.data);
      if shard.scoped_count > cap {
        shard.evict_scoped_to(cap);
      }
    }
  }
  #[inline]
  fn with_last_hit<R>(&self, raw_path: &Path, f: impl FnOnce(&Arc<ResolvedEntry>) -> R) -> Option<R> {
    let ver = self.version.load(AtomicOrdering::Acquire);
    let guard = self.last.load();
    guard.as_deref().filter(|l| l.0 == ver && l.1.as_os_str() == raw_path.as_os_str()).map(|l| f(&l.2))
  }
  #[inline]
  fn with_cached<R>(&self, norm_path: &Path, namespace: Option<&Path>, mut f: impl FnMut(&ResolvedEntry) -> R) -> Option<R> {
    namespace.is_none().then(|| self.with_last_hit(norm_path, |e| f(e))).flatten().or_else(|| self.get_shard(norm_path, namespace).map(|e| f(&e)))
  }
  #[inline]
  fn get_shard(&self, norm_path: &Path, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    let shard = lock::read(&self.shards[path_shard_idx(norm_path)].data);
    match namespace {
      None => shard.unscoped.get(norm_path).cloned(),
      Some(ns) => shard.scoped.get(norm_path)?.get(ns).map(|(_, e)| Arc::clone(e)),
    }
  }
  #[inline]
  pub fn get(&self, norm_path: &Path, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    namespace.is_none().then(|| self.with_last_hit(norm_path, Arc::clone)).flatten().or_else(|| self.get_shard(norm_path, namespace))
  }
  fn insert_if_version(&self, norm_path: Arc<Path>, namespace: Option<&Path>, entry: Arc<ResolvedEntry>, expected_ver: u64) {
    let mut shard = lock::write(&self.shards[path_shard_idx(&norm_path)].data);
    if self.version.load(AtomicOrdering::Acquire) != expected_ver {
      return;
    }
    match namespace {
      None => {
        self.last.store(Some(Arc::new((expected_ver, Arc::clone(&norm_path), Arc::clone(&entry)))));
        shard.unscoped.insert(norm_path, entry);
      }
      Some(ns) => {
        let (cap, seq, ns_arc) = (self.max_scoped.load(AtomicOrdering::Acquire).max(1), shard.scoped_seq, Arc::from(ns));
        shard.scoped_seq = seq.wrapping_add(1);
        if shard.scoped.entry(Arc::clone(&norm_path)).or_default().insert(Arc::clone(&ns_arc), (seq, entry)).is_none() {
          shard.scoped_count += 1;
        }
        shard.scoped_order.push_back((seq, norm_path, ns_arc));
        shard.evict_scoped_to(cap);
      }
    }
  }
  fn invalidate_paths<'a>(&self, paths: impl IntoIterator<Item = &'a Path>, clear_all: bool) -> bool {
    let mut iter = paths.into_iter().peekable();
    if iter.peek().is_none() {
      return false;
    }
    self.version.fetch_add(1, AtomicOrdering::AcqRel);
    for p in iter {
      lock::write(&self.shards[path_shard_idx(p)].data).remove_path(p);
    }
    if clear_all {
      let _g = lock::lock(&self.all_write_lock);
      self.all.store(None);
    }
    true
  }
  fn patch_all(&self, patch_fn: impl FnOnce(&ResolvedGraph) -> Option<ResolvedGraph>) {
    let _g = lock::lock(&self.all_write_lock);
    self.all.store(self.all.load_full().and_then(|prev| patch_fn(&prev)).map(Arc::new));
  }
}

#[derive(Default)]
struct WaitingDeps {
  by_path: HashMap<Arc<Path>, HashSet<TemplateId>>,
  by_parent: HashMap<TemplateId, HashMap<Arc<Path>, u64>>,
  #[cfg(not(target_arch = "wasm32"))]
  dir_index: Option<DirIndex<Arc<Path>>>,
  order: VecDeque<(u64, TemplateId, Arc<Path>)>,
  len: usize,
  next_seq: u64,
}
impl WaitingDeps {
  #[cfg(not(target_arch = "wasm32"))]
  fn ensure_dir_index(&mut self) -> &mut DirIndex<Arc<Path>> {
    self.dir_index.get_or_insert_with(|| {
      let mut di = DirIndex::default();
      for p in self.by_path.keys() {
        di.insert(p, Arc::clone(p));
      }
      di
    })
  }
  fn unlink_path(&mut self, parent: TemplateId, dep_path: &Path) {
    if self.by_path.get_mut(dep_path).is_some_and(|p| {
      p.remove(&parent);
      p.is_empty()
    }) {
      self.by_path.remove(dep_path);
      #[cfg(not(target_arch = "wasm32"))]
      if let Some(di) = &mut self.dir_index {
        di.remove(dep_path, &Arc::from(dep_path));
      }
    }
  }
  fn add(&mut self, parent: TemplateId, dep_path: Arc<Path>, cap: usize) {
    if cap == 0 {
      return;
    }
    let seq = self.next_seq;
    self.next_seq = seq.wrapping_add(1);
    if self.by_parent.entry(parent).or_default().insert(Arc::clone(&dep_path), seq).is_none() {
      self.len += 1;
      let is_new = !self.by_path.contains_key(&dep_path);
      self.by_path.entry(Arc::clone(&dep_path)).or_default().insert(parent);
      #[cfg(not(target_arch = "wasm32"))]
      if is_new && let Some(di) = &mut self.dir_index {
        di.insert(&dep_path, Arc::clone(&dep_path));
      }
      #[cfg(target_arch = "wasm32")]
      let _ = is_new;
    }
    self.order.push_back((seq, parent, dep_path));
    self.prune_to(cap);
  }
  fn prune_to(&mut self, cap: usize) {
    #[cfg(not(target_arch = "wasm32"))]
    let mut state = (&mut self.by_parent, &mut self.by_path, &mut self.dir_index);
    #[cfg(target_arch = "wasm32")]
    let mut state = (&mut self.by_parent, &mut self.by_path);
    evict_fifo_to(
      &mut state,
      &mut self.order,
      &mut self.len,
      cap,
      |st, (seq, parent, dep_path)| {
        let Some(paths) = st.0.get_mut(&parent) else { return false };
        if paths.get(&dep_path) != Some(&seq) {
          return false;
        }
        if paths.remove(&dep_path).is_some() && paths.is_empty() {
          st.0.remove(&parent);
        }
        if st.1.get_mut(&dep_path).is_some_and(|p| {
          p.remove(&parent);
          p.is_empty()
        }) {
          st.1.remove(&dep_path);
          #[cfg(not(target_arch = "wasm32"))]
          if let Some(di) = st.2 {
            di.remove(&dep_path, &dep_path);
          }
        }
        true
      },
      |st, (seq, parent, p)| st.0.get(parent).and_then(|m| m.get(p)) == Some(seq),
    );
  }
  fn take_for_path(&mut self, path: &Path) -> Vec<TemplateId> {
    let Some(parents) = self.by_path.remove(path) else { return Vec::new() };
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(di) = &mut self.dir_index {
      di.remove(path, &Arc::from(path));
    }
    let out: Vec<_> = parents
      .into_iter()
      .inspect(|&parent| {
        if let Some(paths) = self.by_parent.get_mut(&parent)
          && paths.remove(path).is_some()
        {
          self.len -= 1;
          if paths.is_empty() {
            self.by_parent.remove(&parent);
          }
        }
      })
      .collect();
    if self.len == 0 {
      self.order.clear();
    }
    out
  }
  fn remove_parent(&mut self, parent: TemplateId) {
    let Some(paths) = self.by_parent.remove(&parent) else { return };
    self.len -= paths.len();
    for (dep_path, _) in paths {
      self.unlink_path(parent, &dep_path);
    }
    if self.len == 0 {
      self.order.clear();
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn take_dir_prefixes(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Vec<TemplateId> {
    self.ensure_dir_index();
    let matched = match self.dir_index.as_ref() {
      Some(di) => di.collect_prefixes(prefixes, include_relative, |s| s.extend(self.by_path.keys().cloned()), |p| self.by_path.get_key_value(p).map(|(k, _)| Arc::clone(k))),
      None => HashSet::new(),
    };
    matched.into_iter().flat_map(|p| self.take_for_path(&p)).collect()
  }
}

struct Artifact {
  tpl: Arc<CompiledTemplate>,
  ids: HashSet<TemplateId>,
}

struct Entry {
  path: Arc<Path>,
  hash: Option<Blake3Hash>,
  referenced: AtomicBool,
  deps: HashSet<TemplateId>,
  rdeps: HashSet<TemplateId>,
}

type ResolvedNode = (TemplateId, Arc<Path>, Arc<CompiledTemplate>);

pub struct TemplateCache {
  artifacts: HashMap<Blake3Hash, Artifact>,
  entries: HashMap<TemplateId, Entry>,
  path_to_id: HashMap<Arc<Path>, TemplateId>,
  #[cfg(not(target_arch = "wasm32"))]
  dir_index: Option<DirIndex<TemplateId>>,
  evict_order: VecDeque<TemplateId>,
  unbound_order: VecDeque<TemplateId>,
  waiting_deps: WaitingDeps,
  bound_paths: usize,
  max_artifacts: usize,
  resolved: Arc<ResolvedCache>,
  ledger: IntegrityLedger,
  compiler: TemplateCompiler,
  next_seq: u64,
  compile_count: u64,
  skip_count: AtomicU64,
}
impl Default for TemplateCache {
  fn default() -> Self {
    Self::new()
  }
}
impl TemplateCache {
  pub fn new() -> Self {
    Self {
      artifacts: HashMap::new(),
      entries: HashMap::new(),
      path_to_id: HashMap::new(),
      #[cfg(not(target_arch = "wasm32"))]
      dir_index: None,
      evict_order: VecDeque::new(),
      unbound_order: VecDeque::new(),
      waiting_deps: WaitingDeps::default(),
      bound_paths: 0,
      max_artifacts: DEFAULT_MAX_ARTIFACTS,
      resolved: Arc::new(ResolvedCache::default()),
      ledger: IntegrityLedger::new(),
      compiler: TemplateCompiler::new(),
      next_seq: 1,
      compile_count: 0,
      skip_count: AtomicU64::new(0),
    }
  }
  pub fn set_max_artifacts(&mut self, cap: usize) {
    self.max_artifacts = cap.max(1);
    self.evict_paths_to(self.max_artifacts);
    let lim = self.max_artifacts.saturating_mul(2);
    self.prune_unbound_to(lim);
    self.waiting_deps.prune_to(lim);
  }
  pub fn set_max_scoped(&mut self, cap: usize) {
    self.resolved.set_max_scoped(cap);
  }
  pub fn max_artifacts(&self) -> usize {
    self.max_artifacts
  }
  pub fn scoped_resolved_max_shard_len(&self) -> usize {
    self.resolved.shards.iter().map(|s| lock::read(&s.data).scoped_count).max().unwrap_or(0)
  }
  pub fn entry_count(&self) -> usize {
    self.entries.len()
  }
  pub fn artifact_count(&self) -> usize {
    self.artifacts.len()
  }
  pub fn compile_count(&self) -> u64 {
    self.compile_count
  }
  pub fn skip_count(&self) -> u64 {
    self.skip_count.load(AtomicOrdering::Relaxed)
  }
  pub fn ledger(&self) -> &IntegrityLedger {
    &self.ledger
  }
  pub fn get_by_id(&self, id: TemplateId) -> Option<Arc<CompiledTemplate>> {
    let e = self.entries.get(&id)?;
    let a = self.artifacts.get(&e.hash?)?;
    e.referenced.store(true, AtomicOrdering::Release);
    Some(Arc::clone(&a.tpl))
  }
  pub fn get_by_path(&self, p: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
    self.get_by_id(*self.path_to_id.get(normalize_path_cow(p.as_ref()).as_ref())?)
  }
  pub fn compile_and_insert(&mut self, path: impl AsRef<Path>, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    let compiler = self.compiler;
    Self::compile_and_commit_with(self, &compiler, path.as_ref(), source, |s, n, h| s.lookup_for_compile(n, h), |s, n, h, t| s.commit_compiled(n, h, t))
  }
  fn remove_entry(&mut self, id: TemplateId) -> Option<Entry> {
    let e = self.entries.remove(&id)?;
    self.waiting_deps.remove_parent(id);
    self.path_to_id.remove(&e.path);
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(di) = &mut self.dir_index {
      di.remove(&e.path, &id);
    }
    Some(e)
  }
  fn prune_unbound_to(&mut self, target: usize) {
    let wait_cap = self.max_artifacts.saturating_mul(2);
    while self.entries.len().saturating_sub(self.bound_paths) > target {
      let Some(tid) = self.unbound_order.pop_front() else { break };
      let Some((dep_path, rdeps)) = self.entries.get_mut(&tid).filter(|e| e.hash.is_none()).map(|e| (Arc::clone(&e.path), std::mem::take(&mut e.rdeps))) else { continue };
      if !rdeps.is_empty() {
        let affected = self.reverse_dependents_many(rdeps.iter().copied());
        self.invalidate_resolved_patched(&affected, &[]);
      }
      for parent in rdeps {
        if let Some(p) = self.entries.get_mut(&parent) {
          p.deps.remove(&tid);
          if p.hash.is_some() {
            self.waiting_deps.add(parent, Arc::clone(&dep_path), wait_cap);
          }
        }
      }
      self.set_dependencies_inner(tid, HashSet::new());
      if self.entries.get(&tid).is_some_and(|e| e.rdeps.is_empty() && e.hash.is_none()) {
        self.remove_entry(tid);
      }
    }
  }
  fn finish_unbound_many(&mut self, ids: impl IntoIterator<Item = TemplateId>) {
    let mut queued = false;
    for id in ids {
      if self.entries.get(&id).is_some_and(|e| e.rdeps.is_empty() && e.hash.is_none()) {
        self.remove_entry(id);
      } else if self.entries.contains_key(&id) {
        self.unbound_order.push_back(id);
        queued = true;
      }
    }
    if queued {
      self.prune_unbound_to(self.max_artifacts.saturating_mul(2));
    }
  }
  fn evict_paths_to(&mut self, target: usize) {
    let (mut detached, mut detached_paths, mut skips) = (Vec::new(), Vec::new(), 0usize);
    while self.bound_paths > target {
      let Some(tid) = self.evict_order.pop_front() else { break };
      let Some(entry) = self.entries.get(&tid).filter(|e| e.hash.is_some()) else { continue };
      if target > 0 && skips < MAX_CLOCK_SECOND_CHANCES && entry.referenced.swap(false, AtomicOrdering::AcqRel) {
        skips += 1;
        self.evict_order.push_back(tid);
        continue;
      }
      skips = 0;
      let path = Arc::clone(&entry.path);
      if let Some(h) = self.detach_bound(tid, None, true) {
        self.release_ref(tid, h);
        self.set_dependencies_inner(tid, HashSet::new());
        detached.push(tid);
        detached_paths.push(path);
      }
    }
    if !detached.is_empty() {
      let affected = self.reverse_dependents_many(detached.iter().copied());
      self.resolved.invalidate_paths(detached_paths.iter().map(Arc::as_ref).chain(affected.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_ref()))), true);
      self.finish_unbound_many(detached);
    }
  }
  fn release_ref(&mut self, id: TemplateId, hash: Blake3Hash) {
    if self.artifacts.get_mut(&hash).is_some_and(|a| a.ids.remove(&id) && a.ids.is_empty()) {
      self.artifacts.remove(&hash);
    }
  }
  fn detach_bound(&mut self, id: TemplateId, skip_if_hash: Option<Blake3Hash>, clear_waiters: bool) -> Option<Blake3Hash> {
    let h = self.entries.get_mut(&id).and_then(|e| (e.hash != skip_if_hash).then(|| e.hash.take()).flatten())?;
    self.bound_paths -= 1;
    if clear_waiters {
      self.waiting_deps.remove_parent(id);
    }
    Some(h)
  }
  fn intern_path_inner(&mut self, pb: PathBuf, bounded: bool) -> TemplateId {
    if let Some(&id) = self.path_to_id.get(pb.as_path()) {
      return id;
    }
    if bounded {
      self.prune_unbound_to(self.max_artifacts.saturating_mul(2).saturating_sub(1));
    }
    let id = TemplateId(self.next_seq);
    self.next_seq += 1;
    let path: Arc<Path> = Arc::from(pb);
    self.path_to_id.insert(Arc::clone(&path), id);
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(di) = &mut self.dir_index {
      di.insert(&path, id);
    }
    self.entries.insert(id, Entry { path, hash: None, referenced: AtomicBool::new(false), deps: HashSet::new(), rdeps: HashSet::new() });
    if bounded {
      self.unbound_order.push_back(id);
    }
    id
  }
  pub fn intern_path(&mut self, path: impl AsRef<Path>) -> TemplateId {
    self.intern_path_inner(normalize_path(path.as_ref()), true)
  }
  pub fn add_dependency(&mut self, parent: TemplateId, dep: TemplateId) {
    if parent == dep || !self.entries.contains_key(&parent) || !self.entries.contains_key(&dep) {
      return;
    }
    if let Some(p) = self.entries.get_mut(&parent) {
      p.deps.insert(dep);
    }
    if let Some(d) = self.entries.get_mut(&dep) {
      d.rdeps.insert(parent);
    }
    let affected = self.reverse_dependents_many([parent]);
    self.invalidate_resolved_patched(&affected, &[]);
  }
  fn set_dependencies_inner(&mut self, parent: TemplateId, mut deps: HashSet<TemplateId>) {
    if !self.entries.contains_key(&parent) {
      return;
    }
    deps.retain(|&d| d != parent && self.entries.contains_key(&d));
    let old_deps = self.entries.get_mut(&parent).map(|e| std::mem::take(&mut e.deps)).unwrap_or_default();
    for &d in &deps {
      if let Some(e) = self.entries.get_mut(&d) {
        e.rdeps.insert(parent);
      }
    }
    let has_removed = !old_deps.is_empty();
    let mut stack = if has_removed { old_deps.into_iter().filter(|d| !deps.contains(d)).map(|d| (parent, d)).collect::<Vec<_>>() } else { Vec::new() };
    if let Some(e) = self.entries.get_mut(&parent) {
      e.deps = deps;
    }
    while let Some((from, child)) = stack.pop() {
      if self.entries.get_mut(&child).is_some_and(|e| e.rdeps.remove(&from) && child != parent && e.rdeps.is_empty() && e.hash.is_none())
        && let Some(e) = self.remove_entry(child)
      {
        stack.extend(e.deps.into_iter().map(|next| (child, next)));
      }
    }
  }
  pub fn set_dependencies(&mut self, parent: TemplateId, deps: HashSet<TemplateId>) {
    if self.entries.contains_key(&parent) {
      self.set_dependencies_inner(parent, deps);
      let affected = self.reverse_dependents_many([parent]);
      self.invalidate_resolved_patched(&affected, &[]);
    }
  }
  fn bind(&mut self, id: TemplateId, path: &Path, hash: Blake3Hash, tpl: &Arc<CompiledTemplate>, detached_prev_hash: Option<Blake3Hash>) {
    let mut prev = None;
    if let Some(e) = self.entries.get_mut(&id) {
      e.referenced.store(false, AtomicOrdering::Release);
      if e.hash.is_none() {
        self.bound_paths += 1;
        e.hash = Some(hash);
      } else if e.hash != Some(hash) {
        prev = e.hash.replace(hash);
      }
      self.evict_order.push_back(id);
    }
    if let Some(p) = prev {
      self.release_ref(id, p);
    }
    self.artifacts.entry(hash).or_insert_with(|| Artifact { tpl: Arc::clone(tpl), ids: HashSet::new() }).ids.insert(id);
    if self.waiting_deps.len > 0 {
      self.waiting_deps.remove_parent(id);
    }
    if tpl.imports.is_empty() {
      if self.entries.get(&id).is_some_and(|e| !e.deps.is_empty()) {
        self.set_dependencies_inner(id, HashSet::new());
      }
    } else {
      let (mut deps, mut dep_paths) = (HashSet::with_capacity(tpl.imports.len()), Vec::new());
      let mut stack = [0u8; 256];
      for imp in &tpl.imports {
        if !imp.path.starts_with("./") && !imp.path.starts_with("../") {
          continue;
        }
        let fast_id = resolve_rel_fast_str(path, &imp.path, &mut stack).filter(|s| !s.is_empty()).and_then(|s| self.path_to_id.get(Path::new(s)).copied());
        if let Some(dep_id) = fast_id {
          if dep_id != id {
            deps.insert(dep_id);
          }
        } else if let Some(p) = resolve_rel(path, &imp.path) {
          let dep_id = self.intern_path_inner(p.clone(), true);
          if dep_id != id {
            deps.insert(dep_id);
            dep_paths.push((dep_id, p));
          }
        }
      }
      if !dep_paths.is_empty() {
        let wait_cap = self.max_artifacts.saturating_mul(2);
        for (dep_id, dep_pb) in dep_paths {
          if !self.entries.contains_key(&dep_id) {
            self.waiting_deps.add(id, Arc::from(dep_pb), wait_cap);
          }
        }
      }
      self.set_dependencies_inner(id, deps);
    }
    if self.waiting_deps.len > 0 {
      for parent_id in self.waiting_deps.take_for_path(path) {
        if parent_id != id && self.entries.get(&parent_id).is_some_and(|e| e.hash.is_some()) {
          if let Some(p) = self.entries.get_mut(&parent_id) {
            p.deps.insert(id);
          }
          if let Some(d) = self.entries.get_mut(&id) {
            d.rdeps.insert(parent_id);
          }
        }
      }
    }
    let old_hashes = [detached_prev_hash, prev];
    let affected = self.reverse_dependents_many([id]);
    self.invalidate_resolved_patched(&affected, &old_hashes);
  }
  fn invalidate_resolved_patched(&self, ids: &[TemplateId], old_hashes: &[Option<Blake3Hash>]) {
    if !self.resolved.invalidate_paths(ids.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_ref())), false) || self.resolved.all.load().is_none() {
      return;
    }
    self.resolved.patch_all(|prev| {
      let ok = ids.len() <= 16
        && ids.iter().all(|id| self.entries.get(id).is_some_and(|e| !prev.scoped.contains_scope(&e.path) && e.hash.and_then(|h| self.artifacts.get(&h)).is_none_or(|a| a.tpl.imports.is_empty())));
      if !ok {
        return None;
      }
      let updates = old_hashes.iter().copied().flatten().chain(ids.iter().filter_map(|id| self.entries.get(id)?.hash)).map(|h| {
        let val = match self.artifacts.get(&h) {
          Some(a) if a.ids.len() == 1 => a.ids.iter().next().and_then(|i| self.entries.get(i)).map(|e| Some(Arc::clone(&e.path))),
          Some(a) if !a.ids.is_empty() => Some(None),
          _ => None,
        };
        (h, val)
      });
      Some(ResolvedGraph { components: Arc::clone(&prev.components), scoped: Arc::new(prev.scoped.with_patched_hash_paths(updates)) })
    });
  }
  fn reverse_dependents_many(&self, roots: impl IntoIterator<Item = TemplateId>) -> Vec<TemplateId> {
    let (mut out, mut seen, mut head) = (Vec::with_capacity(4), None::<HashSet<TemplateId>>, 0usize);
    for r in roots {
      push_inline_unique(r, &mut out, &mut seen);
    }
    while head < out.len() {
      let cur = out[head];
      head += 1;
      for &p in self.entries.get(&cur).into_iter().flat_map(|e| &e.rdeps) {
        push_inline_unique(p, &mut out, &mut seen);
      }
    }
    out
  }
  fn evict_targets(&mut self, targets: Vec<TemplateId>, extra_affected: Vec<TemplateId>) -> Vec<TemplateId> {
    let affected = self.reverse_dependents_many(targets.iter().copied().chain(extra_affected));
    if affected.is_empty() {
      return affected;
    }
    let mut old_hashes = Vec::new();
    for &id in &targets {
      let prev = self.detach_bound(id, None, true);
      if let Some(h) = prev {
        self.release_ref(id, h);
        old_hashes.push(Some(h));
      }
      let _ = self.ledger.append("template.invalidate", prev.unwrap_or(Blake3Hash::ZERO));
    }
    self.invalidate_resolved_patched(&affected, &old_hashes);
    for &id in &targets {
      self.set_dependencies_inner(id, HashSet::new());
    }
    self.finish_unbound_many(targets);
    affected
  }
  pub fn invalidate(&mut self, root: TemplateId) -> Vec<TemplateId> {
    self.evict_targets(vec![root], Vec::new())
  }
  pub fn remove_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
    self.evict_paths(&[Some(path.as_ref())])
  }
  fn lookup_unchanged(&self, norm: &Path, hash: Blake3Hash) -> Option<CacheUpdateOutcome> {
    let id = *self.path_to_id.get(norm)?;
    let entry = self.entries.get(&id).filter(|e| e.hash == Some(hash))?;
    let a = self.artifacts.get(&hash)?;
    entry.referenced.store(true, AtomicOrdering::Release);
    self.skip_count.fetch_add(1, AtomicOrdering::Relaxed);
    Some(CacheUpdateOutcome { status: CacheStatus::Unchanged, id, hash, template: Arc::clone(&a.tpl) })
  }
  fn commit_compiled(&mut self, norm: &Path, hash: Blake3Hash, compiled: Arc<CompiledTemplate>) -> CacheUpdateOutcome {
    if let Some(outcome) = self.lookup_unchanged(norm, hash) {
      return outcome;
    }
    let (template, dedup) = self.artifacts.get(&hash).map_or((compiled, false), |a| (Arc::clone(&a.tpl), true));
    let prev_hash = self.path_to_id.get(norm).copied().and_then(|eid| {
      let h = self.detach_bound(eid, Some(hash), false)?;
      self.release_ref(eid, h);
      Some(h)
    });
    self.compile_count += u64::from(!dedup);
    self.evict_paths_to(self.max_artifacts.saturating_sub(1));
    let id = self.path_to_id.get(norm).copied().unwrap_or_else(|| self.intern_path_inner(norm.to_path_buf(), false));
    self.bind(id, norm, hash, &template, prev_hash);
    let _ = self.ledger.append(if dedup { "template.deduplicate" } else { "template.compile" }, hash);
    CacheUpdateOutcome { status: if dedup { CacheStatus::Deduplicated } else { CacheStatus::Compiled }, id, hash, template }
  }
  pub fn reload_source(&mut self, path: impl AsRef<Path>, new_source: &str) -> Result<(CacheUpdateOutcome, Vec<TemplateId>), TemplateError> {
    let outcome = self.compile_and_insert(path, new_source)?;
    if outcome.status == CacheStatus::Unchanged {
      return Ok((outcome, Vec::new()));
    }
    let affected = self.reverse_dependents_many([outcome.id]);
    let _ = self.ledger.append("template.reload", outcome.hash);
    Ok((outcome, affected))
  }
  fn lookup_node(&self, path: &Path) -> Option<ResolvedNode> {
    let id = *self.path_to_id.get(path)?;
    let e = self.entries.get(&id)?;
    let a = self.artifacts.get(&e.hash?)?;
    e.referenced.store(true, AtomicOrdering::Release);
    Some((id, Arc::clone(&e.path), Arc::clone(&a.tpl)))
  }
  #[allow(clippy::too_many_arguments)]
  fn bfs_imports(
    &self, queue: &mut VecDeque<(Arc<Path>, Arc<CompiledTemplate>)>, seen: &mut HashSet<TemplateId>, namespace: Option<&Path>, by_path: &mut ScopedByPath, hash_to_path: &mut HashPathTable,
    mut flat: Option<(&mut ComponentLibrary, &mut FlatPaths)>, mut has_host_call: Option<&mut bool>,
  ) -> Result<(), TemplateError> {
    while let Some((cur_path, cur_tpl)) = queue.pop_front() {
      let mut local = HashMap::with_capacity(cur_tpl.imports.len());
      for imp in &cur_tpl.imports {
        let Some((dep_id, dep_path, dep_tpl)) = resolve_import_with(&cur_path, &imp.path, namespace, |p| self.lookup_node(p))? else { continue };
        if let Some(h) = has_host_call.as_deref_mut() {
          *h |= dep_tpl.summary_flags().0;
        }
        let imp_name: Arc<str> = Arc::from(imp.name.as_str());
        if let Some((f, fp)) = flat.as_mut() {
          f.insert(imp.name.clone(), Arc::clone(&dep_tpl));
          fp.insert(Arc::clone(&imp_name), (dep_tpl.hash, Arc::clone(&dep_path)));
        }
        local.insert(imp_name, (Arc::clone(&dep_path), Arc::clone(&dep_tpl)));
        record_hash_path(hash_to_path, dep_tpl.hash, &dep_path);
        if seen.insert(dep_id) && !dep_tpl.imports.is_empty() {
          queue.push_back((dep_path, dep_tpl));
        }
      }
      if !local.is_empty() {
        by_path.insert(cur_path, local);
      }
    }
    Ok(())
  }
  fn resolve_graph_locked(&self, root: Option<ResolvedNode>, namespace: Option<&Path>) -> Result<(ResolvedGraph, bool), TemplateError> {
    if let Some((rid, rpath, rtpl)) = root {
      let mut has_host_call = rtpl.summary_flags().0;
      if rtpl.imports.is_empty() {
        return Ok((ResolvedGraph { components: Arc::clone(&EMPTY_COMPONENTS), scoped: Arc::new(ScopedComponents::with_root(Some(rpath), Some(rtpl.hash))) }, has_host_call));
      }
      let n = rtpl.imports.len();
      let (mut by_path, mut flat, mut local) = (HashMap::with_capacity(1), ComponentLibrary::with_capacity(n), HashMap::with_capacity(n));
      let (mut seen, mut queue) = (None::<HashSet<TemplateId>>, None::<VecDeque<(Arc<Path>, Arc<CompiledTemplate>)>>);
      for imp in &rtpl.imports {
        let Some((dep_id, dep_path, dep_tpl)) = resolve_import_with(&rpath, &imp.path, namespace, |p| self.lookup_node(p))? else { continue };
        has_host_call |= dep_tpl.summary_flags().0;
        let imp_name: Arc<str> = Arc::from(imp.name.as_str());
        flat.insert(imp.name.clone(), Arc::clone(&dep_tpl));
        local.insert(imp_name, (Arc::clone(&dep_path), Arc::clone(&dep_tpl)));
        if !dep_tpl.imports.is_empty() && dep_id != rid {
          let s = seen.get_or_insert_with(|| HashSet::from([rid]));
          if s.insert(dep_id) {
            queue.get_or_insert_with(|| VecDeque::with_capacity(4)).push_back((dep_path, dep_tpl));
          }
        }
      }
      if !local.is_empty() {
        by_path.insert(Arc::clone(&rpath), local);
      }
      let (mut hash_to_path, mut flat_paths) = (HashMap::new(), HashMap::new());
      if let (Some(seen), Some(queue)) = (seen.as_mut(), queue.as_mut()) {
        record_hash_path(&mut hash_to_path, rtpl.hash, &rpath);
        if let Some(root_local) = by_path.get(&rpath) {
          for (name, (dp, dt)) in root_local {
            flat_paths.insert(Arc::clone(name), (dt.hash, Arc::clone(dp)));
            record_hash_path(&mut hash_to_path, dt.hash, dp);
          }
        }
        self.bfs_imports(queue, seen, namespace, &mut by_path, &mut hash_to_path, None, Some(&mut has_host_call))?;
      }
      return Ok((ResolvedGraph { components: Arc::new(flat), scoped: Arc::new(ScopedComponents::from_parts(Some(rpath), Some(rtpl.hash), by_path, hash_to_path, flat_paths)) }, has_host_call));
    }
    let (mut by_path, mut hash_to_path, mut flat, mut flat_paths) = (HashMap::new(), HashMap::new(), ComponentLibrary::new(), HashMap::new());
    let (mut seen, mut queue) = (HashSet::new(), VecDeque::new());
    for (&id, e) in &self.entries {
      if let Some(tpl) = e.hash.and_then(|h| self.artifacts.get(&h)).map(|a| Arc::clone(&a.tpl)) {
        record_hash_path(&mut hash_to_path, tpl.hash, &e.path);
        if seen.insert(id) && !tpl.imports.is_empty() {
          queue.push_back((Arc::clone(&e.path), tpl));
        }
      }
    }
    self.bfs_imports(&mut queue, &mut seen, namespace, &mut by_path, &mut hash_to_path, Some((&mut flat, &mut flat_paths)), None)?;
    Ok((ResolvedGraph { components: Arc::new(flat), scoped: Arc::new(ScopedComponents::from_parts(None, None, by_path, hash_to_path, flat_paths)) }, false))
  }
  pub(crate) fn resolved_cache(&self) -> Arc<ResolvedCache> {
    Arc::clone(&self.resolved)
  }
  pub(crate) fn set_compiler(&mut self, compiler: TemplateCompiler) {
    self.compiler = compiler;
  }
  pub(crate) fn update_locked(cache: &RwLock<Self>, compiler: &TemplateCompiler, path: &Path, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    Self::compile_and_commit_with(
      &mut (),
      compiler,
      path,
      source,
      |_, norm, hash| lock::read(cache).lookup_for_compile(norm, hash),
      |_, norm, hash, tpl| lock::write(cache).commit_compiled(norm, hash, tpl),
    )
  }
  fn compile_and_commit_with<Ctx>(
    ctx: &mut Ctx, compiler: &TemplateCompiler, path: &Path, source: &str, lookup: impl FnOnce(&mut Ctx, &Path, Blake3Hash) -> Result<Option<Arc<CompiledTemplate>>, CacheUpdateOutcome>,
    commit: impl FnOnce(&mut Ctx, &Path, Blake3Hash, Arc<CompiledTemplate>) -> CacheUpdateOutcome,
  ) -> Result<CacheUpdateOutcome, TemplateError> {
    compiler.check_source_size(source)?;
    let (norm, hash) = (normalize_path_cow(path), compute_template_hash(source, &PropSchema::new()));
    let tpl = match lookup(ctx, norm.as_ref(), hash) {
      Err(unchanged) => return Ok(unchanged),
      Ok(Some(existing)) => existing,
      Ok(None) => Arc::new(compiler.compile_with_props_and_hash(source, PropSchema::new(), hash)?),
    };
    Ok(commit(ctx, norm.as_ref(), hash, tpl))
  }
  fn lookup_for_compile(&self, norm: &Path, hash: Blake3Hash) -> Result<Option<Arc<CompiledTemplate>>, CacheUpdateOutcome> {
    self.lookup_unchanged(norm, hash).map_or_else(|| Ok(self.artifacts.get(&hash).map(|a| Arc::clone(&a.tpl))), Err)
  }
  pub(crate) fn evict_paths(&mut self, paths: &[Option<&Path>]) -> Vec<TemplateId> {
    let (mut targets, mut waiting) = (Vec::new(), Vec::new());
    for p in paths.iter().flatten() {
      let norm = normalize_path_cow(p);
      if let Some(&id) = self.path_to_id.get(norm.as_ref())
        && !targets.contains(&id)
      {
        targets.push(id);
      }
      waiting.extend(self.waiting_deps.take_for_path(norm.as_ref()));
    }
    self.evict_targets(targets, waiting)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn enable_watcher_index(&mut self) {
    if self.dir_index.is_none() {
      let mut di = DirIndex::default();
      for (&id, e) in &self.entries {
        di.insert(&e.path, id);
      }
      self.dir_index = Some(di);
    }
    self.waiting_deps.ensure_dir_index();
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn has_dir_prefixes(&self, prefixes: &[Option<&Path>], strict: bool) -> bool {
    fn check<K: Eq + Hash + Clone>(idx: Option<&DirIndex<K>>, prefixes: &[Option<&Path>], strict: bool, has_any: bool, has_exact: impl Fn(&Path) -> bool, scan: impl Fn(&Path) -> bool) -> bool {
      if let Some(di) = idx {
        return if strict { di.has_strict_prefix(prefixes) } else { di.has_prefix(prefixes, has_any, has_exact) };
      }
      prefixes.iter().flatten().any(|p| {
        let norm = normalize_path_cow(p);
        if norm.as_os_str().is_empty() { !strict && has_any } else { scan(norm.as_ref()) }
      })
    }
    let m = |cand: &Path, norm: &Path| cand.starts_with(norm) && (!strict || cand != norm);
    check(self.dir_index.as_ref(), prefixes, strict, !self.entries.is_empty(), |p| self.path_to_id.contains_key(p), |n| self.entries.values().any(|e| m(&e.path, n)))
      || check(
        self.waiting_deps.dir_index.as_ref(),
        prefixes,
        strict,
        !self.waiting_deps.by_path.is_empty(),
        |p| self.waiting_deps.by_path.contains_key(p),
        |n| self.waiting_deps.by_path.keys().any(|k| m(k, n)),
      )
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn evict_dir_prefixes(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Vec<TemplateId> {
    self.enable_watcher_index();
    let targets: Vec<_> = match &self.dir_index {
      Some(di) => di.collect_prefixes(prefixes, include_relative, |s| s.extend(self.entries.keys().copied()), |p| self.path_to_id.get(p).copied()).into_iter().collect(),
      None => Vec::new(),
    };
    let waiting = self.waiting_deps.take_dir_prefixes(prefixes, include_relative);
    self.evict_targets(targets, waiting)
  }
  pub(crate) fn with_resolved_entry<R>(
    cache: &RwLock<Self>, resolved: &ResolvedCache, path: &Path, namespace: Option<&Path>, mut f: impl FnMut(&ResolvedEntry) -> Result<R, TemplateError>,
  ) -> Result<R, TemplateError> {
    if namespace.is_none()
      && let Some(res) = resolved.with_last_hit(path, |e| f(e))
    {
      return res;
    }
    let norm = normalize_path_cow(path);
    if let Some(res) = resolved.with_cached(&norm, namespace, &mut f) {
      return res;
    }
    f(&*Self::resolve_for_render_miss(cache, resolved, &norm, namespace)?)
  }
  pub(crate) fn resolve_for_render_cached(cache: &RwLock<Self>, resolved: &ResolvedCache, path: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    let norm = normalize_path_cow(path);
    if let Some(hit) = resolved.get(&norm, namespace) {
      return Ok(hit);
    }
    Self::resolve_for_render_miss(cache, resolved, &norm, namespace)
  }
  fn resolve_for_render_miss(cache: &RwLock<Self>, resolved: &ResolvedCache, norm: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    let _rl = lock::lock(&resolved.shards[path_shard_idx(norm)].resolve_lock);
    if let Some(hit) = resolved.get_shard(norm, namespace) {
      return Ok(hit);
    }
    let (ver, entry_path, tpl, graph, has_host_call) = {
      let guard = lock::read(cache);
      let ver = resolved.version.load(AtomicOrdering::Acquire);
      let (id, entry_path, tpl) = guard.lookup_node(norm).ok_or_else(|| TemplateError::Cache(format!("template `{}` not found in cache", norm.display())))?;
      let (graph, has_host_call) = guard.resolve_graph_locked(Some((id, Arc::clone(&entry_path), Arc::clone(&tpl))), namespace)?;
      (ver, entry_path, tpl, graph, has_host_call)
    };
    let entry = Arc::new(ResolvedEntry {
      tpl,
      root_path: Arc::clone(&entry_path),
      graph,
      plan: OnceLock::new(),
      warm: AtomicBool::new(false),
      has_host_call,
      #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
      inline_safe: OnceLock::new(),
    });
    resolved.insert_if_version(entry_path, namespace, Arc::clone(&entry), ver);
    Ok(entry)
  }
  pub(crate) fn resolve_all_components_cached(cache: &RwLock<Self>, resolved: &ResolvedCache) -> Arc<ResolvedGraph> {
    if let Some(hit) = resolved.all.load_full() {
      return hit;
    }
    let _rl = lock::lock(&resolved.all_resolve_lock);
    if let Some(hit) = resolved.all.load_full() {
      return hit;
    }
    let (ver, graph) = {
      let guard = lock::read(cache);
      (resolved.version.load(AtomicOrdering::Acquire), Arc::new(guard.resolve_graph_locked(None, None).map(|(g, _)| g).unwrap_or_default()))
    };
    let _wl = lock::lock(&resolved.all_write_lock);
    if resolved.version.load(AtomicOrdering::Acquire) == ver {
      resolved.all.store(Some(Arc::clone(&graph)));
    }
    graph
  }
}

fn record_hash_path(map: &mut HashMap<Blake3Hash, Option<Arc<Path>>>, hash: Blake3Hash, path: &Arc<Path>) {
  map
    .entry(hash)
    .and_modify(|s| {
      if s.as_deref() != Some(path.as_ref()) {
        *s = None;
      }
    })
    .or_insert_with(|| Some(Arc::clone(path)));
}

#[inline]
pub(crate) fn normalize_path_cow(path: &Path) -> Cow<'_, Path> {
  let b = path.as_os_str().as_encoded_bytes();
  let n = b.len();
  let needs_norm = n > 0
    && ((n == 1 && b[0] == b'.')
      || (n > 1 && b[n - 1] == b'/')
      || (b[0] == b'.' && n >= 2 && b[1] == b'/')
      || (0..n).any(|i| (b[i] == b'/' && i + 1 < n && (b[i + 1] == b'/' || b[i + 1] == b'.')) || (cfg!(windows) && b[i] == b'\\')));
  if needs_norm { Cow::Owned(normalize_path(path)) } else { Cow::Borrowed(path) }
}

pub(crate) fn normalize_path(path: &Path) -> PathBuf {
  let mut out = PathBuf::new();
  for c in path.components() {
    match c {
      PathComp::CurDir => {}
      PathComp::ParentDir if matches!(out.components().next_back(), Some(PathComp::Normal(_))) => {
        out.pop();
      }
      PathComp::ParentDir if out.is_absolute() => {}
      other => out.push(other.as_os_str()),
    }
  }
  out
}

fn resolve_rel(parent: &Path, spec: &str) -> Option<PathBuf> {
  (spec.starts_with("./") || spec.starts_with("../")).then(|| normalize_path(&parent.parent().unwrap_or(Path::new("")).join(spec))).filter(|p| !p.as_os_str().is_empty())
}

pub(crate) fn check_confined_rel<'a>(raw: &'a str, ns: &Path, label: &str) -> Result<&'a str, TemplateError> {
  (!raw.starts_with(['/', '\\']) && !raw.contains(['\\', '\0'])).then_some(raw).ok_or_else(|| TemplateError::Cache(format!("{label} `{raw}` is not allowed within namespace `{}`", ns.display())))
}

fn resolve_rel_fast_str<'a>(parent: &Path, spec: &str, buf: &'a mut [u8; 256]) -> Option<&'a str> {
  if cfg!(windows) {
    return None;
  }
  let parent_str = parent.parent().unwrap_or(Path::new("")).to_str()?;
  if parent_str.contains('\\') || spec.contains('\\') {
    return None;
  }
  let (mut segs, mut count, is_abs) = ([""; 32], 0usize, parent_str.starts_with('/'));
  for part in parent_str.split('/').chain(spec.split('/')) {
    match part {
      "" | "." => {}
      ".." if count > 0 && segs[count - 1] != ".." => count -= 1,
      ".." if is_abs => {}
      other => {
        if count >= segs.len() {
          return None;
        }
        segs[count] = other;
        count += 1;
      }
    }
  }
  let mut len = usize::from(is_abs);
  if is_abs {
    buf[0] = b'/';
  }
  for (i, seg) in segs[..count].iter().enumerate() {
    let sep = usize::from(i > 0);
    if len + sep + seg.len() > buf.len() {
      return None;
    }
    if sep == 1 {
      buf[len] = b'/';
      len += 1;
    }
    buf[len..len + seg.len()].copy_from_slice(seg.as_bytes());
    len += seg.len();
  }
  std::str::from_utf8(&buf[..len]).ok()
}

fn resolve_import_with<R>(cur_path: &Path, spec: &str, namespace: Option<&Path>, f: impl FnOnce(&Path) -> Option<R>) -> Result<Option<R>, TemplateError> {
  if let Some(ns) = namespace {
    check_confined_rel(spec, ns, "template import")?;
    if !spec.starts_with("./") && !spec.starts_with("../") && !matches!(spec, "." | "..") {
      return Ok(None);
    }
  } else if !spec.starts_with("./") && !spec.starts_with("../") {
    return Ok(None);
  }
  let mut stack = [0u8; 256];
  let fb_owned;
  let dep_path = match resolve_rel_fast_str(cur_path, spec, &mut stack) {
    Some(s) => Path::new(s),
    None => {
      fb_owned = normalize_path(&cur_path.parent().unwrap_or(Path::new("")).join(spec));
      &fb_owned
    }
  };
  if let Some(ns) = namespace {
    return (dep_path.starts_with(ns) && dep_path != ns).then(|| f(dep_path)).ok_or_else(|| TemplateError::Cache(format!("template import `{spec}` escapes namespace `{}`", ns.display())));
  }
  Ok((!dep_path.as_os_str().is_empty()).then(|| f(dep_path)).flatten())
}
