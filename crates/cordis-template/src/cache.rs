#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use crate::ir::DEFAULT_MAX_COMPONENT_DEPTH;
use crate::{
  compiler::TemplateCompiler,
  error::TemplateError,
  ir::{CompiledTemplate, ComponentLibrary, ExecProgram, PropSchema, compute_template_hash},
};
use arc_swap::ArcSwapOption;
use cordis_core::lock;
use cordis_integrity::{Blake3Hash, IntegrityLedger};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::{HashMap, HashSet, VecDeque},
  path::{Component as PathComp, Path, PathBuf},
  sync::{
    Arc, LazyLock, Mutex, OnceLock, RwLock,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering},
  },
};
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
type PlanCallEntry = (u32, Option<Box<[u8]>>, Option<Box<[u8]>>);
type PlanNode = (Arc<CompiledTemplate>, Arc<ExecProgram>, Option<Arc<Path>>, Vec<Option<PlanCallEntry>>);
type ResolvedPlanCall<'a> = (&'a CompiledTemplate, &'a ExecProgram, Option<&'a Path>, u32, Option<&'a [u8]>, Option<&'a [u8]>);
#[derive(Default)]
pub(crate) struct ResolvedPlan {
  nodes: Vec<PlanNode>,
}
impl ResolvedPlan {
  #[inline]
  pub fn root_prog(&self, tpl: &CompiledTemplate) -> Option<(&ExecProgram, Option<&Path>)> {
    self.nodes.first().filter(|n| std::ptr::eq(Arc::as_ptr(&n.0), tpl)).map(|n| (n.1.as_ref(), n.2.as_deref()))
  }
  #[inline]
  pub fn call(&self, node_idx: u32, call_idx: u32) -> Option<ResolvedPlanCall<'_>> {
    let (child_idx, pm, sm) = self.nodes[node_idx as usize].3.get(call_idx as usize)?.as_ref()?;
    let c = &self.nodes[*child_idx as usize];
    Some((c.0.as_ref(), c.1.as_ref(), c.2.as_deref(), *child_idx, pm.as_deref(), sm.as_deref()))
  }
  fn build(tpl: &Arc<CompiledTemplate>, root_path: Option<Arc<Path>>, graph: &ResolvedGraph) -> Option<Arc<Self>> {
    let mut nodes = vec![(Arc::clone(tpl), tpl.summary_flags().2.then(|| tpl.exec_program_arc())?, root_path.clone(), Vec::new())];
    let mut node_index: HashMap<(*const CompiledTemplate, Option<Arc<Path>>), u32> = HashMap::new();
    node_index.insert((Arc::as_ptr(tpl), root_path.clone()), 0);
    for cur in 0.. {
      let Some((cur_tpl, cur_prog, cur_path)) = nodes.get(cur).map(|n| (Arc::clone(&n.0), Arc::clone(&n.1), n.2.clone())) else { break };
      if !cur_tpl.summary_flags().2 || cur_prog.components.is_empty() {
        continue;
      }
      let (prog, allow_flat) = (cur_prog.as_ref(), !(cur_path.is_some() && root_path.as_deref() != cur_path.as_deref()));
      let scope_map = (!cur_tpl.imports.is_empty()).then(|| cur_path.as_deref().and_then(|p| graph.scoped.scope_map(p))).flatten();
      nodes[cur].3 = prog
        .components
        .iter()
        .map(|comp| {
          let (cp, ct) = graph.scoped.resolve_in_scope(&graph.components, scope_map, allow_flat, prog.pool_str(comp.name))?;
          let (cp, ct, cprog) = (cp.cloned(), Arc::clone(ct), ct.exec_program_arc());
          let (mut pm, mut sm) = (vec![u8::MAX; cprog.prop_names.len()], vec![u8::MAX; cprog.slots.len()]);
          let (plen, slen) = prog.fill_call_maps(comp, &cprog, &mut pm, &mut sm);
          let idx = *node_index.entry((Arc::as_ptr(&ct), cp.clone())).or_insert_with(|| {
            let i = nodes.len() as u32;
            nodes.push((ct, cprog, cp, Vec::new()));
            i
          });
          Some((idx, (plen > 0).then(|| pm.into_boxed_slice()), (slen > 0).then(|| sm.into_boxed_slice())))
        })
        .collect();
    }
    Some(Arc::new(Self { nodes }))
  }
}
#[derive(Clone, Default)]
pub(crate) struct ScopedComponents {
  root: Option<Arc<Path>>,
  root_hash: Option<Blake3Hash>,
  by_path: Arc<ScopedByPath>,
  hash_to_path: Arc<HashPathTable>,
  hash_delta: Vec<(Blake3Hash, Option<Option<Arc<Path>>>)>,
  flat_paths: Arc<FlatPaths>,
}
fn arc_or_empty<K, V>(map: HashMap<K, V>, empty: &LazyLock<Arc<HashMap<K, V>>>) -> Arc<HashMap<K, V>> {
  if map.is_empty() { Arc::clone(empty) } else { Arc::new(map) }
}
impl ScopedComponents {
  pub fn with_root(root: Option<Arc<Path>>, root_hash: Option<Blake3Hash>) -> Self {
    Self::from_parts(root, root_hash, HashMap::new(), HashMap::new(), HashMap::new())
  }
  fn from_parts(root: Option<Arc<Path>>, root_hash: Option<Blake3Hash>, by_path: ScopedByPath, hash_to_path: HashPathTable, flat_paths: FlatPaths) -> Self {
    let (by_path, hash_to_path, flat_paths) = (arc_or_empty(by_path, &EMPTY_BY_PATH), arc_or_empty(hash_to_path, &EMPTY_HASH_PATH), arc_or_empty(flat_paths, &EMPTY_FLAT_PATHS));
    Self { root, root_hash, by_path, hash_to_path, hash_delta: Vec::new(), flat_paths }
  }
  fn hash_path(&self, hash: &Blake3Hash) -> Option<&Arc<Path>> {
    if let Some((_, v)) = self.hash_delta.iter().find(|(h, _)| h == hash) {
      return v.as_ref().and_then(Option::as_ref);
    }
    self.hash_to_path.get(hash).and_then(Option::as_ref)
  }
  pub fn root_path_for(&self, tpl: &CompiledTemplate) -> Option<&Path> {
    self.root.as_deref().filter(|_| self.root_hash.is_none_or(|h| h == tpl.hash)).or_else(|| self.hash_path(&tpl.hash).map(Arc::as_ref))
  }
  pub fn scope_map(&self, path: &Path) -> Option<&ScopeMap> {
    (!self.by_path.is_empty()).then(|| self.by_path.get(path)).flatten()
  }
  pub fn resolve_fallback(&self, name: &str, hash: &Blake3Hash) -> Option<&Arc<Path>> {
    self
      .flat_paths
      .get(name)
      .filter(|(h, _)| h == hash)
      .map(|(_, p)| p)
      .or_else(|| self.root.as_ref().and_then(|r| self.by_path.get(r)).and_then(|m| m.get(name)).filter(|(_, t)| t.hash == *hash).map(|(p, _)| p))
      .or_else(|| self.hash_path(hash))
  }
  pub fn resolve_in_scope<'a>(&'a self, components: &'a ComponentLibrary, scope_map: Option<&'a ScopeMap>, allow_flat: bool, name: &str) -> Option<(Option<&'a Arc<Path>>, &'a Arc<CompiledTemplate>)> {
    scope_map.and_then(|m| m.get(name)).map(|(dp, dt)| (Some(dp), dt)).or_else(|| allow_flat.then(|| components.get(name).map(|dt| (self.resolve_fallback(name, &dt.hash), dt))).flatten())
  }
}
#[derive(Default)]
pub(crate) struct ResolvedGraph {
  pub components: Arc<ComponentLibrary>,
  pub scoped: Arc<ScopedComponents>,
  ctx_components: OnceLock<Arc<ComponentLibrary>>,
}
impl ResolvedGraph {
  pub fn components_for_context(&self) -> Arc<ComponentLibrary> {
    if !self.components.is_empty() {
      return Arc::clone(&self.components);
    }
    Arc::clone(self.ctx_components.get_or_init(|| {
      self
        .scoped
        .root
        .as_deref()
        .and_then(|r| self.scoped.scope_map(r))
        .map_or_else(|| Arc::clone(&EMPTY_COMPONENTS), |map| Arc::new(map.iter().map(|(k, (_, t))| (k.to_string(), Arc::clone(t))).collect()))
    }))
  }
}
pub(crate) struct ResolvedEntry {
  pub tpl: Arc<CompiledTemplate>,
  root_path: Arc<Path>,
  pub graph: ResolvedGraph,
  plan: OnceLock<Option<Arc<ResolvedPlan>>>,
  warm: AtomicBool,
  pub has_host_call: bool,
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  inline_safe: OnceLock<bool>,
}
impl ResolvedEntry {
  #[inline]
  pub fn plan_arc(&self) -> Option<&Arc<ResolvedPlan>> {
    if let Some(plan) = self.plan.get() {
      return plan.as_ref();
    }
    let (_, has_loop, has_comp, _) = self.tpl.summary_flags();
    (has_comp && (has_loop || self.warm.swap(true, AtomicOrdering::Relaxed)))
      .then(|| self.plan.get_or_init(|| ResolvedPlan::build(&self.tpl, Some(Arc::clone(&self.root_path)), &self.graph)).as_ref())
      .flatten()
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub fn is_inline_safe(&self) -> bool {
    *self.inline_safe.get_or_init(|| is_inline_safe(&self.tpl, &self.graph))
  }
}
fn push_inline_unique<T: Eq + std::hash::Hash + Clone>(item: T, out: &mut Vec<T>, seen: &mut Option<HashSet<T>>) {
  if let Some(set) = seen.as_mut() {
    set.insert(item.clone()).then(|| out.push(item));
  } else if !out.contains(&item) {
    out.push(item);
    (out.len() > 8).then(|| *seen = Some(out.iter().cloned().collect()));
  }
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
fn is_inline_safe(tpl: &CompiledTemplate, g: &ResolvedGraph) -> bool {
  fn visit<'a>(
    g: &'a ResolvedGraph, p: Option<&'a Path>, t: &'a CompiledTemplate, act: &mut Vec<*const CompiledTemplate>, seen: &mut HashSet<*const CompiledTemplate>, st: &mut (usize, usize),
  ) -> bool {
    let (ptr, (has_host, has_loop, has_comp, op_count)) = (std::ptr::from_ref(t), t.summary_flags());
    *st = (st.0.saturating_add(op_count), st.1.saturating_add(t.estimated_size));
    if act.len() > DEFAULT_MAX_COMPONENT_DEPTH || act.contains(&ptr) || has_host || has_loop || st.1 > 16 * 1024 || st.0 > 256 {
      return false;
    }
    seen.insert(ptr);
    act.push(ptr);
    let prog = t.exec_program();
    let ok = !has_comp
      || prog.components.iter().all(|comp| {
        let name = prog.pool_str(comp.name);
        g.scoped
          .resolve_in_scope(&g.components, p.and_then(|cp| g.scoped.scope_map(cp)), p.is_none() || g.scoped.root.as_deref() == p, name)
          .is_some_and(|(cp, ct)| visit(g, cp.map(Arc::as_ref), ct.as_ref(), act, seen, st))
      });
    (act.pop(), ok).1
  }
  let (mut act, mut seen, mut st) = (Vec::new(), HashSet::new(), (0, 0));
  let ok_u = |c: &CompiledTemplate, seen: &mut HashSet<*const CompiledTemplate>| !seen.insert(std::ptr::from_ref(c)) || matches!(c.summary_flags(), (false, false, _, _));
  visit(g, g.scoped.root.as_deref(), tpl, &mut act, &mut seen, &mut st)
    && g.components.values().all(|c| ok_u(c.as_ref(), &mut seen))
    && g.scoped.by_path.values().flat_map(|m| m.values().map(|(_, c)| c)).all(|c| ok_u(c, &mut seen))
}
#[inline]
fn path_shard_idx(path: &Path) -> usize {
  let h = path.as_os_str().as_encoded_bytes().iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3));
  ((h ^ (h >> 32)) as usize) & (RESOLVED_SHARDS - 1)
}
fn map_remove_if_empty<K: Eq + std::hash::Hash + std::borrow::Borrow<Q>, Q: std::hash::Hash + Eq + ?Sized, V>(map: &mut HashMap<K, V>, key: &Q, mut pred: impl FnMut(&mut V) -> bool) {
  map.get_mut(key).is_some_and(&mut pred).then(|| map.remove(key));
}
struct FifoMap<K1, K2, V> {
  map: HashMap<K1, HashMap<K2, (u64, V)>>,
  order: VecDeque<(u64, K1, K2)>,
  len: usize,
  seq: u64,
}
impl<K1, K2, V> Default for FifoMap<K1, K2, V> {
  fn default() -> Self {
    Self { map: HashMap::new(), order: VecDeque::new(), len: 0, seq: 0 }
  }
}
impl<K1: Eq + std::hash::Hash + Clone, K2: Eq + std::hash::Hash + Clone, V> FifoMap<K1, K2, V> {
  fn insert(&mut self, k1: K1, k2: K2, val: V, cap: usize, mut on_evict: impl FnMut(&K1, &K2)) -> bool {
    let seq = (self.seq, self.seq = self.seq.wrapping_add(1)).0;
    let inserted = self.map.entry(k1.clone()).or_default().insert(k2.clone(), (seq, val)).is_none();
    (self.len += usize::from(inserted), self.order.push_back((seq, k1, k2)), self.evict_to(cap, &mut on_evict), inserted).3
  }
  fn evict_to(&mut self, cap: usize, mut on_evict: impl FnMut(&K1, &K2)) {
    while self.len > cap
      && let Some((seq, k1, k2)) = self.order.pop_front()
    {
      if self.map.get(&k1).and_then(|m| m.get(&k2)).is_some_and(|(s, _)| *s == seq) {
        map_remove_if_empty(&mut self.map, &k1, |m| m.remove(&k2).is_some() && m.is_empty());
        self.len -= 1;
        on_evict(&k1, &k2);
      }
    }
    if self.len == 0 {
      self.order.clear()
    } else if self.order.len() > cap.saturating_mul(4).max(32) {
      self.order.retain(|(seq, k1, k2)| self.map.get(k1).and_then(|m| m.get(k2)).is_some_and(|(s, _)| *s == *seq));
    }
  }
  fn remove_k1<Q: std::hash::Hash + Eq + ?Sized>(&mut self, k1: &Q) -> Option<HashMap<K2, (u64, V)>>
  where
    K1: std::borrow::Borrow<Q>,
  {
    let removed = self.map.remove(k1)?;
    self.len -= removed.len();
    ((self.len == 0).then(|| self.order.clear()), Some(removed)).1
  }
}
#[cfg(not(target_arch = "wasm32"))]
struct DirIndex<V> {
  by_dir: HashMap<Arc<Path>, HashSet<V>>,
  relative: HashSet<V>,
}
#[cfg(not(target_arch = "wasm32"))]
impl<V> Default for DirIndex<V> {
  fn default() -> Self {
    Self { by_dir: HashMap::new(), relative: HashSet::new() }
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl<V: Eq + std::hash::Hash + Clone> DirIndex<V> {
  fn insert(&mut self, path: &Path, val: &V) {
    if path.is_relative() {
      self.relative.insert(val.clone());
    }
    for anc in path.ancestors().skip(1).filter(|a| !a.as_os_str().is_empty()) {
      if let Some(set) = self.by_dir.get_mut(anc) {
        set.insert(val.clone());
      } else {
        let mut set = HashSet::new();
        set.insert(val.clone());
        self.by_dir.insert(Arc::from(anc), set);
      }
    }
  }
  fn remove(&mut self, path: &Path, val: &V) {
    if path.is_relative() {
      self.relative.remove(val);
    }
    for anc in path.ancestors().skip(1).filter(|a| !a.as_os_str().is_empty()) {
      map_remove_if_empty(&mut self.by_dir, anc, |s| s.remove(val) && s.is_empty());
    }
  }
  fn has_descendants(&self, dir: &Path) -> bool {
    self.by_dir.contains_key(dir)
  }
  fn descendants(&self, dir: &Path) -> Option<&HashSet<V>> {
    self.by_dir.get(dir)
  }
}
#[cfg(target_arch = "wasm32")]
struct DirIndex<V>(std::marker::PhantomData<V>);
#[cfg(target_arch = "wasm32")]
impl<V> Default for DirIndex<V> {
  fn default() -> Self {
    Self(std::marker::PhantomData)
  }
}
#[cfg(target_arch = "wasm32")]
impl<V> DirIndex<V> {
  fn insert(&mut self, _: &Path, _: &V) {}
  fn remove(&mut self, _: &Path, _: &V) {}
}
#[derive(Default)]
struct ResolvedShard {
  unscoped: HashMap<Arc<Path>, Arc<ResolvedEntry>>,
  scoped: FifoMap<Arc<Path>, Arc<Path>, Arc<ResolvedEntry>>,
}
#[derive(Default)]
struct ShardSlot {
  last: ArcSwapOption<ResolvedEntry>,
  data: RwLock<ResolvedShard>,
  resolve_lock: Mutex<()>,
  version: AtomicU64,
}
pub(crate) struct ResolvedCache {
  shards: Box<[ShardSlot; RESOLVED_SHARDS]>,
  all: ArcSwapOption<ResolvedGraph>,
  all_resolve_lock: Mutex<()>,
  all_write_lock: Mutex<()>,
  all_version: AtomicU64,
  max_scoped: AtomicUsize,
}
impl Default for ResolvedCache {
  fn default() -> Self {
    let (all, shards) = (ArcSwapOption::empty(), Box::new(std::array::from_fn(|_| ShardSlot::default())));
    Self { shards, all, all_resolve_lock: Mutex::new(()), all_write_lock: Mutex::new(()), all_version: AtomicU64::new(0), max_scoped: AtomicUsize::new(DEFAULT_MAX_SCOPED_PER_SHARD) }
  }
}
impl ResolvedCache {
  #[inline(always)]
  fn with_shard_last_hit<R>(&self, norm_path: &Path, shard_idx: usize, f: impl FnOnce(&Arc<ResolvedEntry>) -> R) -> Option<R> {
    self.shards[shard_idx].last.load().as_ref().filter(|e| e.root_path.as_os_str() == norm_path.as_os_str()).map(f)
  }
  #[inline]
  fn get_shard_at(&self, norm_path: &Path, shard_idx: usize, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    let shard = lock::read(&self.shards[shard_idx].data);
    match namespace {
      None => shard.unscoped.get(norm_path).cloned(),
      Some(ns) => shard.scoped.map.get(norm_path)?.get(ns).map(|(_, e)| Arc::clone(e)),
    }
  }
  #[inline]
  fn get_in_shard(&self, norm_path: &Path, shard_idx: usize, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    namespace.is_none().then(|| self.with_shard_last_hit(norm_path, shard_idx, Arc::clone)).flatten().or_else(|| self.get_shard_at(norm_path, shard_idx, namespace))
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  #[inline]
  pub fn get(&self, norm_path: &Path, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    self.get_in_shard(norm_path, path_shard_idx(norm_path), namespace)
  }
  fn insert_if_version(&self, shard_idx: usize, norm_path: Arc<Path>, namespace: Option<&Path>, entry: Arc<ResolvedEntry>, expected_ver: u64) {
    let slot = &self.shards[shard_idx];
    let mut shard = lock::write(&slot.data);
    if slot.version.load(AtomicOrdering::Acquire) != expected_ver {
      return;
    }
    if let Some(ns) = namespace {
      shard.scoped.insert(norm_path, Arc::from(ns), entry, self.max_scoped.load(AtomicOrdering::Acquire).max(1), |_, _| {});
    } else {
      slot.last.store(Some(Arc::clone(&entry)));
      shard.unscoped.insert(norm_path, entry);
    }
  }
  fn invalidate_shard(&self, shard_idx: usize, mut remove: impl FnMut(&mut ResolvedShard), clear_last_if: Option<&Path>) {
    let slot = &self.shards[shard_idx];
    let mut s = lock::write(&slot.data);
    slot.version.fetch_add(1, AtomicOrdering::AcqRel);
    if clear_last_if.is_none_or(|p| slot.last.load().as_deref().is_some_and(|e| e.root_path.as_os_str() == p.as_os_str())) {
      slot.last.store(None);
    }
    remove(&mut s);
  }
  fn invalidate_paths<'a>(&self, paths: impl IntoIterator<Item = &'a Path>, clear_all: bool) -> bool {
    let mut iter = paths.into_iter();
    let Some(first) = iter.next() else {
      return false;
    };
    self.all_version.fetch_add(1, AtomicOrdering::AcqRel);
    if let Some(second) = iter.next() {
      let (mut stack, mut len, mut heap) = ([(path_shard_idx(first), first); 16], 2usize, Vec::new());
      stack[1] = (path_shard_idx(second), second);
      for p in iter {
        let pair = (path_shard_idx(p), p);
        if heap.is_empty() && len < stack.len() {
          (stack[len], len) = (pair, len + 1);
        } else {
          if heap.is_empty() {
            heap.reserve(len + 8);
            heap.extend_from_slice(&stack[..len]);
          }
          heap.push(pair);
        }
      }
      let items: &mut [(usize, &Path)] = if heap.is_empty() { &mut stack[..len] } else { &mut heap };
      items.sort_unstable_by_key(|&(s, _)| s);
      for group in items.chunk_by(|a, b| a.0 == b.0) {
        self.invalidate_shard(
          group[0].0,
          |s| {
            for &(_, p) in group {
              s.unscoped.remove(p);
              s.scoped.remove_k1(p);
            }
          },
          None,
        );
      }
    } else {
      self.invalidate_shard(
        path_shard_idx(first),
        |s| {
          s.unscoped.remove(first);
          s.scoped.remove_k1(first);
        },
        Some(first),
      );
    }
    clear_all.then(|| {
      let _g = lock::lock(&self.all_write_lock);
      self.all.store(None);
    });
    true
  }
}
#[derive(Default)]
struct WaitingDeps {
  by_path: HashMap<Arc<Path>, HashSet<TemplateId>>,
  by_parent: FifoMap<TemplateId, Arc<Path>, ()>,
  overflowed_parents: HashSet<TemplateId>,
  dirs: DirIndex<Arc<Path>>,
}
impl WaitingDeps {
  fn unlink_parent(by_path: &mut HashMap<Arc<Path>, HashSet<TemplateId>>, dirs: &mut DirIndex<Arc<Path>>, parent: TemplateId, dep_path: &Arc<Path>) {
    if by_path.get_mut(dep_path).is_some_and(|s| s.remove(&parent) && s.is_empty()) {
      by_path.remove(dep_path);
      dirs.remove(dep_path, dep_path);
    }
  }
  fn add(&mut self, parent: TemplateId, dep_path: Arc<Path>, cap: usize) {
    if cap == 0 {
      self.overflowed_parents.insert(parent);
      return;
    }
    if self.by_parent.insert(parent, Arc::clone(&dep_path), (), cap, |&p, dp| {
      Self::unlink_parent(&mut self.by_path, &mut self.dirs, p, dp);
      self.overflowed_parents.insert(p);
    }) {
      let entry = self.by_path.entry(Arc::clone(&dep_path));
      let is_new = matches!(entry, std::collections::hash_map::Entry::Vacant(_));
      entry.or_default().insert(parent);
      if is_new {
        self.dirs.insert(&dep_path, &dep_path);
      }
    }
  }
  fn take_for_path(&mut self, path: &Path) -> Vec<TemplateId> {
    let Some((key, parents)) = self.by_path.remove_entry(path) else { return Vec::new() };
    self.dirs.remove(&key, &key);
    let out = parents.into_iter().inspect(|&p| map_remove_if_empty(&mut self.by_parent.map, &p, |m| m.remove(path).inspect(|_| self.by_parent.len -= 1).is_some() && m.is_empty())).collect();
    ((self.by_parent.len == 0).then(|| self.by_parent.order.clear()), out).1
  }
  fn remove_parent(&mut self, parent: TemplateId) {
    self.overflowed_parents.remove(&parent);
    self.by_parent.remove_k1(&parent).into_iter().flat_map(HashMap::into_keys).for_each(|p| {
      Self::unlink_parent(&mut self.by_path, &mut self.dirs, parent, &p);
    });
  }
  fn evict_to(&mut self, cap: usize) {
    self.by_parent.evict_to(cap, |&p, dp| {
      Self::unlink_parent(&mut self.by_path, &mut self.dirs, p, dp);
      self.overflowed_parents.insert(p);
    });
  }
}
struct Artifact {
  tpl: Arc<CompiledTemplate>,
  ids: HashSet<TemplateId>,
}
struct Entry {
  path: Arc<Path>,
  hash: Option<Blake3Hash>,
  order_seq: u64,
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
  entry_dirs: OnceLock<DirIndex<TemplateId>>,
  evict_order: VecDeque<(u64, TemplateId)>,
  unbound_order: VecDeque<(u64, TemplateId)>,
  waiting_deps: WaitingDeps,
  bound_paths: usize,
  max_artifacts: usize,
  resolved: Arc<ResolvedCache>,
  ledger: IntegrityLedger,
  compiler: TemplateCompiler,
  next_seq: u64,
  order_seq: u64,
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
    let (artifacts, entries, path_to_id, evict_order, unbound_order, waiting_deps, bound_paths, compile_count, skip_count) = Default::default();
    let (max_artifacts, resolved, ledger, compiler, next_seq) = (DEFAULT_MAX_ARTIFACTS, Arc::new(ResolvedCache::default()), IntegrityLedger::new(), TemplateCompiler::new(), 1);
    Self {
      artifacts,
      entries,
      path_to_id,
      #[cfg(not(target_arch = "wasm32"))]
      entry_dirs: OnceLock::new(),
      evict_order,
      unbound_order,
      waiting_deps,
      bound_paths,
      max_artifacts,
      resolved,
      ledger,
      compiler,
      next_seq,
      order_seq: 0,
      compile_count,
      skip_count,
    }
  }
  #[inline]
  fn next_order_seq(&mut self) -> u64 {
    let seq = self.order_seq;
    self.order_seq = self.order_seq.wrapping_add(1);
    seq
  }
  fn compact_evict_order(&mut self) {
    if self.bound_paths == 0 {
      self.evict_order.clear();
    } else if self.evict_order.len() > self.max_artifacts.saturating_mul(4).max(32) {
      self.evict_order.retain(|&(seq, tid)| self.entries.get(&tid).is_some_and(|e| e.hash.is_some() && e.order_seq == seq));
    }
  }
  fn compact_unbound_order(&mut self) {
    if self.entries.len() == self.bound_paths {
      self.unbound_order.clear();
    } else if self.unbound_order.len() > self.max_artifacts.saturating_mul(8).max(32) {
      self.unbound_order.retain(|&(seq, tid)| self.entries.get(&tid).is_some_and(|e| e.hash.is_none() && e.order_seq == seq));
    }
  }
  pub(crate) fn configured(max_artifacts: usize, max_scoped: usize, compiler: TemplateCompiler) -> (Self, Arc<ResolvedCache>) {
    let mut cache = Self { compiler, ..Self::new() };
    cache.set_max_artifacts(max_artifacts);
    cache.set_max_scoped(max_scoped);
    let resolved = Arc::clone(&cache.resolved);
    (cache, resolved)
  }
  pub fn set_max_artifacts(&mut self, cap: usize) {
    self.max_artifacts = cap.max(1);
    self.evict_paths_to(self.max_artifacts);
    let lim = self.max_artifacts.saturating_mul(2);
    self.prune_unbound_to(lim);
    self.waiting_deps.evict_to(lim);
  }
  pub fn set_max_scoped(&mut self, cap: usize) {
    let cap = cap.max(1);
    self.resolved.max_scoped.store(cap, AtomicOrdering::Release);
    self.resolved.shards.iter().for_each(|slot| lock::write(&slot.data).scoped.evict_to(cap, |_, _| {}));
  }
  pub fn max_artifacts(&self) -> usize {
    self.max_artifacts
  }
  pub fn scoped_resolved_max_shard_len(&self) -> usize {
    self.resolved.shards.iter().map(|s| lock::read(&s.data).scoped.len).max().unwrap_or(0)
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
    self.get_entry_tpl(id).map(|(_, tpl)| Arc::clone(tpl))
  }
  fn get_entry_tpl(&self, id: TemplateId) -> Option<(&Entry, &Arc<CompiledTemplate>)> {
    let e = self.entries.get(&id)?;
    let a = self.artifacts.get(&e.hash?)?;
    (e.referenced.store(true, AtomicOrdering::Release), Some((e, &a.tpl))).1
  }
  pub fn get_by_path(&self, p: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
    self.get_by_id(*self.path_to_id.get(normalize_path_cow(p.as_ref()).as_ref())?)
  }
  fn compile_and_commit<S>(
    compiler: TemplateCompiler, state: &mut S, path: &Path, source: &str, lookup: impl FnOnce(&S, &Path, Blake3Hash) -> Result<Option<Arc<CompiledTemplate>>, CacheUpdateOutcome>,
    commit: impl FnOnce(&mut S, &Path, Blake3Hash, Arc<CompiledTemplate>) -> CacheUpdateOutcome,
  ) -> Result<CacheUpdateOutcome, TemplateError> {
    compiler.check_source_size(source)?;
    let (norm, hash) = (normalize_path_cow(path), compute_template_hash(source, &PropSchema::new()));
    let tpl = match lookup(state, &norm, hash) {
      Err(unchanged) => return Ok(unchanged),
      Ok(Some(t)) => t,
      Ok(None) => Arc::new(compiler.compile_with_props_and_hash(source, PropSchema::new(), hash)?),
    };
    Ok(commit(state, &norm, hash, tpl))
  }
  pub fn compile_and_insert(&mut self, path: impl AsRef<Path>, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    Self::compile_and_commit(self.compiler, self, path.as_ref(), source, Self::lookup_for_compile, Self::commit_compiled)
  }
  fn remove_entry(&mut self, id: TemplateId) -> Option<Entry> {
    let e = self.entries.remove(&id)?;
    self.waiting_deps.remove_parent(id);
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(dirs) = self.entry_dirs.get_mut() {
      dirs.remove(&e.path, &id);
    }
    (self.path_to_id.remove(&e.path), Some(e)).1
  }
  fn remove_if_orphan(&mut self, id: TemplateId) -> bool {
    self.entries.get(&id).is_some_and(|e| e.rdeps.is_empty() && e.hash.is_none()).then(|| self.remove_entry(id)).is_some()
  }
  fn prune_unbound_to(&mut self, target: usize) {
    let wait_cap = self.max_artifacts.saturating_mul(2);
    while self.entries.len().saturating_sub(self.bound_paths) > target {
      let Some((seq, tid)) = self.unbound_order.pop_front() else { break };
      let Some((dep_path, rdeps)) = self.entries.get_mut(&tid).filter(|e| e.hash.is_none() && e.order_seq == seq).map(|e| (Arc::clone(&e.path), std::mem::take(&mut e.rdeps))) else { continue };
      (!rdeps.is_empty()).then(|| self.invalidate_resolved_patched(&self.reverse_dependents_many(rdeps.iter().copied()), &[]));
      for parent in rdeps {
        self.entries.get_mut(&parent).is_some_and(|p| (p.deps.remove(&tid), p.hash.is_some()).1).then(|| self.waiting_deps.add(parent, Arc::clone(&dep_path), wait_cap));
      }
      self.set_dependencies_inner(tid, HashSet::new());
      self.remove_if_orphan(tid);
    }
    self.compact_unbound_order();
  }
  fn finish_unbound_many(&mut self, ids: impl IntoIterator<Item = TemplateId>) {
    let mut queued = false;
    for id in ids {
      if !self.remove_if_orphan(id) && self.entries.contains_key(&id) {
        let seq = self.next_order_seq();
        if let Some(e) = self.entries.get_mut(&id) {
          e.order_seq = seq;
        }
        self.unbound_order.push_back((seq, id));
        queued = true;
      }
    }
    if queued {
      self.prune_unbound_to(self.max_artifacts.saturating_mul(2));
    } else {
      self.compact_unbound_order();
    }
  }
  fn detach_and_release(&mut self, id: TemplateId, skip_if_hash: Option<Blake3Hash>, clear_waiters: bool) -> Option<Blake3Hash> {
    let h = self.entries.get_mut(&id).and_then(|e| (e.hash != skip_if_hash).then(|| e.hash.take()).flatten())?;
    self.bound_paths -= 1;
    clear_waiters.then(|| self.waiting_deps.remove_parent(id));
    map_remove_if_empty(&mut self.artifacts, &h, |a| {
      a.ids.remove(&id);
      a.ids.is_empty()
    });
    Some(h)
  }
  fn evict_paths_to(&mut self, target: usize) {
    let (mut detached, mut detached_paths, mut skips) = (Vec::new(), Vec::new(), 0usize);
    while self.bound_paths > target {
      let Some((seq, tid)) = self.evict_order.pop_front() else { break };
      let Some(entry) = self.entries.get(&tid).filter(|e| e.hash.is_some() && e.order_seq == seq) else { continue };
      if target > 0 && skips < MAX_CLOCK_SECOND_CHANCES && entry.referenced.swap(false, AtomicOrdering::AcqRel) {
        skips += 1;
        self.evict_order.push_back((seq, tid));
        continue;
      }
      let path = Arc::clone(&entry.path);
      skips = 0;
      (self.detach_and_release(tid, None, true).is_some()).then(|| _ = (self.set_dependencies_inner(tid, HashSet::new()), detached.push(tid), detached_paths.push(path)));
    }
    self.compact_evict_order();
    if !detached.is_empty() {
      let affected = self.reverse_dependents_many(detached.iter().copied());
      self.resolved.invalidate_paths(detached_paths.iter().map(Arc::as_ref).chain(affected.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_ref()))), true);
      self.finish_unbound_many(detached);
    }
  }
  fn intern_path_inner(&mut self, pb: PathBuf, bounded: bool) -> TemplateId {
    if let Some(&id) = self.path_to_id.get(pb.as_path()) {
      return id;
    }
    bounded.then(|| self.prune_unbound_to(self.max_artifacts.saturating_mul(2).saturating_sub(1)));
    let (id, path): (TemplateId, Arc<Path>) = (TemplateId(self.next_seq), Arc::from(pb));
    self.next_seq += 1;
    self.path_to_id.insert(Arc::clone(&path), id);
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(dirs) = self.entry_dirs.get_mut() {
      dirs.insert(&path, &id);
    }
    let seq = if bounded { self.next_order_seq() } else { 0 };
    self.entries.insert(id, Entry { path, hash: None, order_seq: seq, referenced: AtomicBool::new(false), deps: HashSet::new(), rdeps: HashSet::new() });
    if bounded {
      self.unbound_order.push_back((seq, id));
      self.compact_unbound_order();
    }
    id
  }
  pub fn intern_path(&mut self, path: impl AsRef<Path>) -> TemplateId {
    self.intern_path_inner(normalize_path(path.as_ref()), true)
  }
  fn add_dep_edge(&mut self, parent: TemplateId, dep: TemplateId) {
    self.entries.get_mut(&parent).into_iter().for_each(|p| _ = p.deps.insert(dep));
    self.entries.get_mut(&dep).into_iter().for_each(|d| _ = d.rdeps.insert(parent));
  }
  pub fn add_dependency(&mut self, parent: TemplateId, dep: TemplateId) {
    if parent != dep && self.entries.contains_key(&parent) && self.entries.contains_key(&dep) {
      self.add_dep_edge(parent, dep);
      self.invalidate_resolved_patched(&self.reverse_dependents_many([parent]), &[]);
    }
  }
  fn set_dependencies_inner(&mut self, parent: TemplateId, mut deps: HashSet<TemplateId>) {
    if !self.entries.contains_key(&parent) {
      return;
    }
    deps.retain(|&d| d != parent && self.entries.contains_key(&d));
    let old_deps = self.entries.get_mut(&parent).map(|e| std::mem::take(&mut e.deps)).unwrap_or_default();
    deps.iter().for_each(|d| _ = self.entries.get_mut(d).map(|e| e.rdeps.insert(parent)));
    let mut stack = if old_deps.is_empty() { Vec::new() } else { old_deps.into_iter().filter(|d| !deps.contains(d)).map(|d| (parent, d)).collect() };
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
      self.invalidate_resolved_patched(&self.reverse_dependents_many([parent]), &[]);
    }
  }
  fn bind(&mut self, id: TemplateId, path: &Path, hash: Blake3Hash, tpl: &Arc<CompiledTemplate>, detached_prev_hash: Option<Blake3Hash>) {
    let (mut prev, mut has_deps) = (None, false);
    if self.entries.contains_key(&id) {
      let seq = self.next_order_seq();
      if let Some(e) = self.entries.get_mut(&id) {
        e.referenced.store(false, AtomicOrdering::Release);
        e.order_seq = seq;
        self.bound_paths += usize::from(e.hash.is_none());
        (prev, has_deps) = (e.hash.replace(hash).filter(|&h| h != hash), !e.deps.is_empty());
        self.evict_order.push_back((seq, id));
      }
      self.compact_evict_order();
    }
    prev.into_iter().for_each(|p| {
      map_remove_if_empty(&mut self.artifacts, &p, |a| {
        a.ids.remove(&id);
        a.ids.is_empty()
      })
    });
    self.artifacts.entry(hash).or_insert_with(|| Artifact { tpl: Arc::clone(tpl), ids: HashSet::new() }).ids.insert(id);
    if self.waiting_deps.by_parent.len > 0 || !self.waiting_deps.overflowed_parents.is_empty() {
      self.waiting_deps.remove_parent(id);
    }
    if !tpl.imports.is_empty() {
      let (mut deps, mut dep_paths) = (HashSet::with_capacity(tpl.imports.len()), Vec::new());
      for imp in &tpl.imports {
        let Some(dep_path) = resolve_rel_path(path, &imp.path) else { continue };
        let did = self.path_to_id.get(dep_path.as_path()).copied().unwrap_or_else(|| self.intern_path_inner(dep_path.clone(), true));
        if did != id && deps.insert(did) && self.entries.get(&did).is_some_and(|e| e.hash.is_none()) {
          dep_paths.push((did, dep_path));
        }
      }
      let wait_cap = self.max_artifacts.saturating_mul(2);
      dep_paths.into_iter().filter(|(d, pb)| !self.entries.contains_key(d) && !self.path_to_id.contains_key(pb.as_path())).for_each(|(_, pb)| self.waiting_deps.add(id, Arc::from(pb), wait_cap));
      self.set_dependencies_inner(id, deps);
    } else if has_deps {
      self.set_dependencies_inner(id, HashSet::new());
    }
    if self.waiting_deps.by_parent.len > 0 {
      (self.waiting_deps.take_for_path(path)).into_iter().for_each(|pid| _ = (pid != id && self.entries.get(&pid).is_some_and(|e| e.hash.is_some())).then(|| self.add_dep_edge(pid, id)));
    }
    if !self.waiting_deps.overflowed_parents.is_empty() {
      let (mut to_link, mut to_prune) = (Vec::new(), Vec::new());
      for &pid in &self.waiting_deps.overflowed_parents {
        let Some((e, a)) = self.entries.get(&pid).and_then(|e| e.hash.and_then(|h| self.artifacts.get(&h)).map(|a| (e, a))) else {
          to_prune.push(pid);
          continue;
        };
        let mut missing_untracked = false;
        let tracked = self.waiting_deps.by_parent.map.get(&pid);
        for imp in &a.tpl.imports {
          let Some(dp) = resolve_rel_path(&e.path, &imp.path) else { continue };
          let dpath = dp.as_path();
          if dpath == e.path.as_ref() {
            continue;
          }
          if dpath == path {
            if pid != id {
              to_link.push((pid, id));
            }
          } else if let Some(&did) = self.path_to_id.get(dpath) {
            if !e.deps.contains(&did) {
              if self.entries.get(&did).is_some_and(|de| de.hash.is_some()) {
                if pid != did {
                  to_link.push((pid, did));
                }
              } else if !tracked.is_some_and(|m| m.contains_key(dpath)) {
                missing_untracked = true;
              }
            }
          } else if !tracked.is_some_and(|m| m.contains_key(dpath)) {
            missing_untracked = true;
          }
        }
        if !missing_untracked {
          to_prune.push(pid);
        }
      }
      for (pid, did) in to_link {
        self.add_dep_edge(pid, did);
      }
      for pid in to_prune {
        self.waiting_deps.overflowed_parents.remove(&pid);
      }
    }
    let old_hashes = [detached_prev_hash, prev];
    if self.entries.get(&id).is_some_and(|e| !e.rdeps.is_empty()) {
      self.invalidate_resolved_patched(&self.reverse_dependents_many([id]), &old_hashes);
    } else if prev.is_some() || detached_prev_hash.is_some() || self.resolved.all.load().is_some() {
      self.invalidate_resolved_patched(&[id], &old_hashes);
    }
  }
  fn invalidate_resolved_patched(&self, ids: &[TemplateId], old_hashes: &[Option<Blake3Hash>]) {
    if !self.resolved.invalidate_paths(ids.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_ref())), false) || self.resolved.all.load().is_none() {
      return;
    }
    let _g = lock::lock(&self.resolved.all_write_lock);
    let next = self.resolved.all.load_full().and_then(|prev| {
      let ok = ids.len() <= 16
        && self.waiting_deps.overflowed_parents.is_empty()
        && ids
          .iter()
          .all(|id| self.entries.get(id).is_some_and(|e| !prev.scoped.by_path.contains_key(&e.path) && e.hash.and_then(|h| self.artifacts.get(&h)).is_none_or(|a| a.tpl.imports.is_empty())));
      ok.then(|| {
        let mut hash_delta = prev.scoped.hash_delta.clone();
        for h in old_hashes.iter().copied().flatten().chain(ids.iter().filter_map(|id| self.entries.get(id)?.hash)) {
          let v = match self.artifacts.get(&h) {
            Some(a) if a.ids.len() == 1 => a.ids.iter().next().and_then(|id| self.entries.get(id)).map(|e| Some(Arc::clone(&e.path))),
            Some(a) if !a.ids.is_empty() => Some(None),
            _ => None,
          };
          if prev.scoped.hash_to_path.get(&h) == v.as_ref() {
            if let Some(pos) = hash_delta.iter().position(|(eh, _)| *eh == h) {
              hash_delta.swap_remove(pos);
            }
          } else if let Some(slot) = hash_delta.iter_mut().find(|(eh, _)| *eh == h) {
            slot.1 = v;
          } else {
            hash_delta.push((h, v));
          }
        }
        let hash_to_path = if hash_delta.len() > 64 {
          let mut base = (*prev.scoped.hash_to_path).clone();
          for (h, v) in hash_delta.drain(..) {
            if let Some(p) = v {
              base.insert(h, p);
            } else {
              base.remove(&h);
            }
          }
          Arc::new(base)
        } else {
          Arc::clone(&prev.scoped.hash_to_path)
        };
        let scoped = Arc::new(ScopedComponents { root: None, root_hash: None, by_path: Arc::clone(&prev.scoped.by_path), hash_to_path, hash_delta, flat_paths: Arc::clone(&prev.scoped.flat_paths) });
        Arc::new(ResolvedGraph { components: Arc::clone(&prev.components), scoped, ctx_components: OnceLock::new() })
      })
    });
    self.resolved.all.store(next);
  }
  fn reverse_dependents_many(&self, roots: impl IntoIterator<Item = TemplateId>) -> Vec<TemplateId> {
    let (mut out, mut seen, mut head) = (Vec::with_capacity(4), None::<HashSet<TemplateId>>, 0usize);
    roots.into_iter().for_each(|r| push_inline_unique(r, &mut out, &mut seen));
    while head < out.len() {
      let cur = out[head];
      head += 1;
      self.entries.get(&cur).into_iter().flat_map(|e| &e.rdeps).for_each(|&p| push_inline_unique(p, &mut out, &mut seen));
    }
    out
  }
  fn evict_targets(&mut self, targets: Vec<TemplateId>, extra_affected: Vec<TemplateId>) -> Vec<TemplateId> {
    let affected = self.reverse_dependents_many(targets.iter().copied().chain(extra_affected));
    if affected.is_empty() {
      return affected;
    }
    let old_hashes: Vec<_> = targets
      .iter()
      .filter_map(|&id| {
        self.detach_and_release(id, None, true).inspect(|&h| _ = self.ledger.append("template.invalidate", h)).or_else(|| (_ = self.ledger.append("template.invalidate", Blake3Hash::ZERO), None).1)
      })
      .map(Some)
      .collect();
    (
      self.compact_evict_order(),
      self.invalidate_resolved_patched(&affected, &old_hashes),
      targets.iter().for_each(|&id| self.set_dependencies_inner(id, HashSet::new())),
      self.finish_unbound_many(targets),
      affected,
    )
      .4
  }
  pub fn invalidate(&mut self, root: TemplateId) -> Vec<TemplateId> {
    self.evict_targets(vec![root], Vec::new())
  }
  pub fn remove_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
    self.evict_paths(&[Some(path.as_ref())])
  }
  fn lookup_unchanged_by_id(&self, id: TemplateId, hash: Blake3Hash) -> Option<CacheUpdateOutcome> {
    let (entry, a) = (self.entries.get(&id).filter(|e| e.hash == Some(hash))?, self.artifacts.get(&hash)?);
    entry.referenced.store(true, AtomicOrdering::Release);
    self.skip_count.fetch_add(1, AtomicOrdering::Relaxed);
    Some(CacheUpdateOutcome { status: CacheStatus::Unchanged, id, hash, template: Arc::clone(&a.tpl) })
  }
  fn commit_compiled(&mut self, norm: &Path, hash: Blake3Hash, compiled: Arc<CompiledTemplate>) -> CacheUpdateOutcome {
    let existing_id = self.path_to_id.get(norm).copied();
    if let Some(outcome) = existing_id.and_then(|id| self.lookup_unchanged_by_id(id, hash)) {
      return outcome;
    }
    let (template, dedup) = self.artifacts.get(&hash).map_or((compiled, false), |a| (Arc::clone(&a.tpl), true));
    let prev_hash = existing_id.and_then(|eid| self.detach_and_release(eid, Some(hash), false));
    self.compile_count += u64::from(!dedup);
    (self.bound_paths >= self.max_artifacts).then(|| self.evict_paths_to(self.max_artifacts.saturating_sub(1)));
    let id = existing_id.filter(|eid| self.entries.contains_key(eid)).unwrap_or_else(|| self.intern_path_inner(norm.to_path_buf(), false));
    self.bind(id, norm, hash, &template, prev_hash);
    _ = self.ledger.append(if dedup { "template.deduplicate" } else { "template.compile" }, hash);
    CacheUpdateOutcome { status: if dedup { CacheStatus::Deduplicated } else { CacheStatus::Compiled }, id, hash, template }
  }
  pub fn reload_source(&mut self, path: impl AsRef<Path>, new_source: &str) -> Result<(CacheUpdateOutcome, Vec<TemplateId>), TemplateError> {
    let outcome = self.compile_and_insert(path, new_source)?;
    if outcome.status == CacheStatus::Unchanged {
      return Ok((outcome, Vec::new()));
    }
    let affected = self.reverse_dependents_many([outcome.id]);
    (_ = self.ledger.append("template.reload", outcome.hash), Ok((outcome, affected))).1
  }
  fn lookup_node(&self, path: &Path) -> Option<ResolvedNode> {
    let id = *self.path_to_id.get(path)?;
    let (e, tpl) = self.get_entry_tpl(id)?;
    Some((id, Arc::clone(&e.path), Arc::clone(tpl)))
  }
  fn resolve_graph_locked(&self, root: Option<ResolvedNode>, namespace: Option<&Path>) -> Result<(ResolvedGraph, bool), TemplateError> {
    if let Some((_, ref rpath, ref rtpl)) = root
      && rtpl.imports.is_empty()
    {
      let scoped = Arc::new(ScopedComponents::from_parts(Some(Arc::clone(rpath)), Some(rtpl.hash), HashMap::new(), HashMap::new(), HashMap::new()));
      return Ok((ResolvedGraph { components: Arc::clone(&EMPTY_COMPONENTS), scoped, ctx_components: OnceLock::new() }, rtpl.summary_flags().0));
    }
    let (has_root, mut has_host, mut seen, mut queue) = (root.is_some(), root.as_ref().is_some_and(|(_, _, t)| t.summary_flags().0), HashSet::new(), VecDeque::new());
    let cap = root.as_ref().map_or(self.entries.len(), |(_, _, t)| t.imports.len() + 1);
    let (mut by_path, mut hash_to_path) = (HashMap::with_capacity(if has_root { 1 } else { cap }), HashMap::with_capacity(cap));
    let (mut flat, mut flat_paths) = if has_root { (ComponentLibrary::new(), HashMap::new()) } else { (ComponentLibrary::with_capacity(cap), HashMap::with_capacity(cap)) };
    let (skip_id, root_path, root_hash, mut next_item) = if let Some((rid, rpath, rtpl)) = root {
      record_hash_path(&mut hash_to_path, rtpl.hash, &rpath);
      (Some(rid), Some(Arc::clone(&rpath)), Some(rtpl.hash), Some((rpath, rtpl)))
    } else {
      for (&id, e) in &self.entries {
        if let Some(tpl) = e.hash.and_then(|h| self.artifacts.get(&h)).map(|a| Arc::clone(&a.tpl)) {
          record_hash_path(&mut hash_to_path, tpl.hash, &e.path);
          (!tpl.imports.is_empty() && seen.insert(id)).then(|| queue.push_back((Arc::clone(&e.path), tpl)));
        }
      }
      (None, None, None, None)
    };
    while let Some((cur_path, cur_tpl)) = next_item.take().or_else(|| queue.pop_front()) {
      let mut local = HashMap::with_capacity(cur_tpl.imports.len());
      for imp in &cur_tpl.imports {
        let Some((dep_id, dep_path, dep_tpl)) = resolve_import_path(&cur_path, &imp.path, namespace)?.and_then(|p| self.lookup_node(&p)) else {
          continue;
        };
        has_host |= skip_id.is_some() && dep_tpl.summary_flags().0;
        let imp_name: Arc<str> = Arc::from(imp.name.as_str());
        skip_id.is_none().then(|| (flat.insert(imp.name.clone(), Arc::clone(&dep_tpl)), flat_paths.insert(Arc::clone(&imp_name), (dep_tpl.hash, Arc::clone(&dep_path)))));
        local.insert(imp_name, (Arc::clone(&dep_path), Arc::clone(&dep_tpl)));
        record_hash_path(&mut hash_to_path, dep_tpl.hash, &dep_path);
        (!dep_tpl.imports.is_empty() && skip_id != Some(dep_id) && seen.insert(dep_id)).then(|| queue.push_back((dep_path, dep_tpl)));
      }
      (!local.is_empty()).then(|| by_path.insert(cur_path, local));
    }
    let components = if flat.is_empty() { Arc::clone(&EMPTY_COMPONENTS) } else { Arc::new(flat) };
    Ok((ResolvedGraph { components, scoped: Arc::new(ScopedComponents::from_parts(root_path, root_hash, by_path, hash_to_path, flat_paths)), ctx_components: OnceLock::new() }, has_host))
  }
  pub(crate) fn update_locked(cache: &RwLock<Self>, compiler: &TemplateCompiler, path: &Path, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    let mut c = cache;
    Self::compile_and_commit(*compiler, &mut c, path, source, |c, n, h| lock::read(c).lookup_for_compile(n, h), |c, n, h, t| lock::write(c).commit_compiled(n, h, t))
  }
  fn lookup_for_compile(&self, norm: &Path, hash: Blake3Hash) -> Result<Option<Arc<CompiledTemplate>>, CacheUpdateOutcome> {
    self.path_to_id.get(norm).and_then(|&id| self.lookup_unchanged_by_id(id, hash)).map_or_else(|| Ok(self.artifacts.get(&hash).map(|a| Arc::clone(&a.tpl))), Err)
  }
  pub(crate) fn evict_paths(&mut self, paths: &[Option<&Path>]) -> Vec<TemplateId> {
    let (mut targets, mut waiting, mut norms) = (Vec::new(), Vec::new(), Vec::new());
    for p in paths.iter().flatten() {
      let norm = normalize_path_cow(p);
      targets.extend(self.path_to_id.get(norm.as_ref()).copied().filter(|id| !targets.contains(id)));
      if let Some(parents) = self.waiting_deps.by_path.get(norm.as_ref()) {
        waiting.extend(parents.iter().copied());
      }
      if !self.waiting_deps.overflowed_parents.is_empty() {
        norms.push(norm);
      }
    }
    if !norms.is_empty() {
      for &pid in &self.waiting_deps.overflowed_parents {
        if self.overflowed_parent_matches(pid, |dp| norms.iter().any(|n| n.as_ref() == dp)) {
          waiting.push(pid);
        }
      }
    }
    self.evict_targets(targets, waiting)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn has_paths(&self, paths: &[Option<&Path>]) -> bool {
    paths.iter().flatten().any(|p| {
      let norm = normalize_path_cow(p);
      let n = norm.as_ref();
      self.path_to_id.contains_key(n) || self.waiting_deps.by_path.contains_key(n) || self.waiting_deps.overflowed_parents.iter().any(|&pid| self.overflowed_parent_matches(pid, |dp| dp == n))
    })
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn entry_dirs(&self) -> &DirIndex<TemplateId> {
    self.entry_dirs.get_or_init(|| {
      let mut dirs = DirIndex::default();
      for (&id, e) in &self.entries {
        dirs.insert(&e.path, &id);
      }
      dirs
    })
  }
  fn overflowed_parent_matches(&self, pid: TemplateId, mut pred: impl FnMut(&Path) -> bool) -> bool {
    self
      .entries
      .get(&pid)
      .and_then(|e| e.hash.and_then(|h| self.artifacts.get(&h)).map(|a| (e, a)))
      .is_some_and(|(e, a)| a.tpl.imports.iter().any(|imp| resolve_rel_path(&e.path, &imp.path).is_some_and(|dp| dp.as_path() != e.path.as_ref() && pred(dp.as_path()))))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn has_dir_prefixes(&self, prefixes: &[Option<&Path>], strict: bool) -> bool {
    let entry_dirs = self.entry_dirs();
    for p in prefixes.iter().flatten() {
      let norm = normalize_path_cow(p);
      let n = norm.as_ref();
      if n.as_os_str().is_empty() {
        if !strict && (!self.entries.is_empty() || !self.waiting_deps.by_path.is_empty() || self.waiting_deps.overflowed_parents.iter().any(|&pid| self.overflowed_parent_matches(pid, |_| true))) {
          return true;
        }
        continue;
      }
      if (!strict && (self.path_to_id.contains_key(n) || self.waiting_deps.by_path.contains_key(n)))
        || entry_dirs.has_descendants(n)
        || self.waiting_deps.dirs.has_descendants(n)
        || self.waiting_deps.overflowed_parents.iter().any(|&pid| self.overflowed_parent_matches(pid, |dp| if strict { dp != n && dp.starts_with(n) } else { dp == n || dp.starts_with(n) }))
      {
        return true;
      }
    }
    false
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn evict_dir_prefixes(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Vec<TemplateId> {
    self.evict_dir_prefixes_if_any(prefixes, include_relative).unwrap_or_default()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn evict_dir_prefixes_if_any(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Option<Vec<TemplateId>> {
    let (mut targets, mut seen_targets) = (Vec::new(), None::<HashSet<TemplateId>>);
    let (mut waiting, mut seen_waiting) = (Vec::new(), None::<HashSet<TemplateId>>);
    let mut match_all = false;
    let has_overflow = !self.waiting_deps.overflowed_parents.is_empty();
    let mut norm_prefixes = if has_overflow { Vec::with_capacity(prefixes.len()) } else { Vec::new() };
    let entry_dirs = self.entry_dirs();
    for p in prefixes.iter().flatten() {
      let norm = normalize_path_cow(p);
      let n = norm.as_ref();
      if n.as_os_str().is_empty() {
        match_all = true;
        break;
      }
      if let Some(&id) = self.path_to_id.get(n) {
        push_inline_unique(id, &mut targets, &mut seen_targets);
      }
      if let Some(ids) = entry_dirs.descendants(n) {
        ids.iter().for_each(|&id| push_inline_unique(id, &mut targets, &mut seen_targets));
      }
      if let Some(parents) = self.waiting_deps.by_path.get(n) {
        parents.iter().for_each(|&pid| push_inline_unique(pid, &mut waiting, &mut seen_waiting));
      }
      if let Some(paths) = self.waiting_deps.dirs.descendants(n) {
        paths.iter().filter_map(|wp| self.waiting_deps.by_path.get(wp)).flatten().for_each(|&pid| push_inline_unique(pid, &mut waiting, &mut seen_waiting));
      }
      if has_overflow {
        norm_prefixes.push(norm);
      }
    }
    if match_all {
      targets = self.entries.keys().copied().collect();
      waiting = self.waiting_deps.by_path.values().flatten().copied().collect();
      if has_overflow {
        waiting.extend(self.waiting_deps.overflowed_parents.iter().copied());
      }
    } else {
      if include_relative {
        entry_dirs.relative.iter().for_each(|&id| push_inline_unique(id, &mut targets, &mut seen_targets));
        self.waiting_deps.dirs.relative.iter().filter_map(|wp| self.waiting_deps.by_path.get(wp)).flatten().for_each(|&pid| push_inline_unique(pid, &mut waiting, &mut seen_waiting));
      }
      if has_overflow {
        for &pid in &self.waiting_deps.overflowed_parents {
          if self.overflowed_parent_matches(pid, |dp| (include_relative && dp.is_relative()) || norm_prefixes.iter().any(|n| dp == n.as_ref() || dp.starts_with(n.as_ref()))) {
            push_inline_unique(pid, &mut waiting, &mut seen_waiting);
          }
        }
      }
    }
    if targets.is_empty() && waiting.is_empty() {
      return None;
    }
    Some(self.evict_targets(targets, waiting))
  }
  #[inline]
  pub(crate) fn with_resolved_entry<R>(
    cache: &RwLock<Self>, resolved: &ResolvedCache, path: &Path, namespace: Option<&Path>, mut f: impl FnMut(&ResolvedEntry) -> Result<R, TemplateError>,
  ) -> Result<R, TemplateError> {
    if namespace.is_none()
      && let Some(res) = resolved.with_shard_last_hit(path, path_shard_idx(path), |e| f(e))
    {
      return res;
    }
    f(Self::resolve_for_render_cached(cache, resolved, path, namespace)?.as_ref())
  }
  pub(crate) fn resolve_for_render_cached(cache: &RwLock<Self>, resolved: &ResolvedCache, path: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    let norm = normalize_path_cow(path);
    let shard_idx = path_shard_idx(&norm);
    Self::resolve_for_render_cached_at(cache, resolved, &norm, shard_idx, namespace)
  }
  fn resolve_for_render_cached_at(cache: &RwLock<Self>, resolved: &ResolvedCache, norm: &Path, shard_idx: usize, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    if let Some(hit) = resolved.get_in_shard(norm, shard_idx, namespace) {
      return Ok(hit);
    }
    let _rl = lock::lock(&resolved.shards[shard_idx].resolve_lock);
    if let Some(hit) = resolved.get_shard_at(norm, shard_idx, namespace) {
      return Ok(hit);
    }
    let (ver, entry_path, entry) = {
      let guard = lock::read(cache);
      let ver = resolved.shards[shard_idx].version.load(AtomicOrdering::Acquire);
      let (id, entry_path, tpl) = guard.lookup_node(norm).ok_or_else(|| TemplateError::Cache(format!("template `{}` not found in cache", norm.display())))?;
      let (graph, has_host_call) = guard.resolve_graph_locked(Some((id, Arc::clone(&entry_path), Arc::clone(&tpl))), namespace)?;
      #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
      let entry = Arc::new(ResolvedEntry { tpl, root_path: Arc::clone(&entry_path), graph, plan: OnceLock::new(), warm: AtomicBool::new(false), has_host_call, inline_safe: OnceLock::new() });
      #[cfg(not(all(feature = "server", not(target_arch = "wasm32"))))]
      let entry = Arc::new(ResolvedEntry { tpl, root_path: Arc::clone(&entry_path), graph, plan: OnceLock::new(), warm: AtomicBool::new(false), has_host_call });
      (ver, entry_path, entry)
    };
    (resolved.insert_if_version(shard_idx, entry_path, namespace, Arc::clone(&entry), ver), Ok(entry)).1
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
      let ver = resolved.all_version.load(AtomicOrdering::Acquire);
      let graph = Arc::new(guard.resolve_graph_locked(None, None).map(|(g, _)| g).unwrap_or_default());
      (ver, graph)
    };
    let _wl = lock::lock(&resolved.all_write_lock);
    ((resolved.all_version.load(AtomicOrdering::Acquire) == ver).then(|| resolved.all.store(Some(Arc::clone(&graph)))), graph).1
  }
}
fn record_hash_path(map: &mut HashMap<Blake3Hash, Option<Arc<Path>>>, hash: Blake3Hash, path: &Arc<Path>) {
  map.entry(hash).and_modify(|s| *s = s.take().filter(|p| p.as_ref() == path.as_ref())).or_insert_with(|| Some(Arc::clone(path)));
}
#[inline]
pub(crate) fn normalize_path_cow(path: &Path) -> Cow<'_, Path> {
  let b = path.as_os_str().as_encoded_bytes();
  let needs_norm = !b.is_empty()
    && (b == b"." || (b.len() > 1 && b[b.len() - 1] == b'/') || b.starts_with(b"./") || b.windows(2).any(|w| w[0] == b'/' && (w[1] == b'/' || w[1] == b'.')) || (cfg!(windows) && b.contains(&b'\\')));
  if needs_norm { Cow::Owned(normalize_path(path)) } else { Cow::Borrowed(path) }
}
pub(crate) fn normalize_path(path: &Path) -> PathBuf {
  let mut out = PathBuf::new();
  path.components().for_each(|c| match c {
    PathComp::CurDir => {}
    PathComp::ParentDir if matches!(out.components().next_back(), Some(PathComp::Normal(_))) => _ = out.pop(),
    PathComp::ParentDir if out.is_absolute() => {}
    other => out.push(other.as_os_str()),
  });
  out
}
pub(crate) fn check_confined_rel<'a>(raw: &'a str, ns: &Path, label: &str) -> Result<&'a str, TemplateError> {
  (!raw.starts_with(['/', '\\']) && !raw.contains(['\\', '\0'])).then_some(raw).ok_or_else(|| TemplateError::Cache(format!("{label} `{raw}` is not allowed within namespace `{}`", ns.display())))
}
fn resolve_rel_path(cur_path: &Path, spec: &str) -> Option<PathBuf> {
  (spec.starts_with("./") || spec.starts_with("../")).then(|| normalize_path(&cur_path.parent().unwrap_or(Path::new("")).join(spec))).filter(|p| !p.as_os_str().is_empty())
}
fn resolve_import_path(cur_path: &Path, spec: &str, namespace: Option<&Path>) -> Result<Option<PathBuf>, TemplateError> {
  let Some(ns) = namespace else { return Ok(resolve_rel_path(cur_path, spec)) };
  check_confined_rel(spec, ns, "template import")?;
  if !spec.starts_with("./") && !spec.starts_with("../") && !matches!(spec, "." | "..") {
    return Ok(None);
  }
  let dep_path = normalize_path(&cur_path.parent().unwrap_or(Path::new("")).join(spec));
  (dep_path.starts_with(ns) && dep_path != ns).then_some(Some(dep_path)).ok_or_else(|| TemplateError::Cache(format!("template import `{spec}` escapes namespace `{}`", ns.display())))
}
