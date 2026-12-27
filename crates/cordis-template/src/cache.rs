use std::{
  borrow::Cow,
  collections::{HashMap, HashSet, VecDeque},
  path::{Component as PathComp, Path, PathBuf},
  sync::{
    Arc, LazyLock, Mutex, OnceLock, RwLock,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering},
  },
};

use arc_swap::ArcSwapOption;
use cordis_core::lock;
use cordis_integrity::{Blake3Hash, IntegrityLedger};
use serde::{Deserialize, Serialize};

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use crate::ir::DEFAULT_MAX_COMPONENT_DEPTH;
use crate::{
  compiler::TemplateCompiler,
  error::TemplateError,
  ir::{CompiledTemplate, ComponentLibrary, ComponentSlot, DEFAULT_SLOT, ExecProgram, FastPropArg, PropSchema, StrSpan, compute_template_hash},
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
type HashPathDelta = HashMap<Blake3Hash, Option<Option<Arc<Path>>>>;

const HASH_PATH_DELTA_LIMIT: usize = 64;

type PlanCallEntry = (u32, Option<Box<[u16]>>, Option<Box<[u16]>>);
type PlanNode = (Arc<CompiledTemplate>, Arc<ExecProgram>, Option<Arc<Path>>, Vec<Option<PlanCallEntry>>);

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
  #[allow(clippy::type_complexity)]
  pub fn call(&self, node_idx: u32, call_idx: u32) -> Option<(&CompiledTemplate, &ExecProgram, Option<&Path>, u32, Option<&[u16]>, Option<&[u16]>)> {
    let (child_idx, pm, sm) = self.nodes[node_idx as usize].3.get(call_idx as usize)?.as_ref()?;
    let c = &self.nodes[*child_idx as usize];
    Some((c.0.as_ref(), c.1.as_ref(), c.2.as_deref(), *child_idx, pm.as_deref(), sm.as_deref()))
  }
  fn build(tpl: &Arc<CompiledTemplate>, root_path: Option<Arc<Path>>, graph: &ResolvedGraph) -> Option<Arc<Self>> {
    let mut nodes = vec![(Arc::clone(tpl), tpl.summary_flags().2.then(|| tpl.exec_program_arc().ok()).flatten()?, root_path.clone(), Vec::new())];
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
          let (cp, ct, cprog) = (cp.cloned(), Arc::clone(ct), ct.exec_program_arc().ok()?);
          let mk = |ok: bool, len: usize, f: &dyn Fn(&mut [u16])| {
            ok.then(|| {
              let mut m = vec![u16::MAX; len];
              f(&mut m);
              m.into_boxed_slice()
            })
          };
          let pm = mk(!comp.has_dup_props && !comp.has_props_key && (2..=u16::MAX as usize).contains(&comp.props.len()), cprog.prop_names.len(), &|m| fill_prop_map(prog, &comp.props, &cprog, m));
          let sm = mk(!comp.slots.is_empty() && !cprog.slots.is_empty() && comp.slots.len() < u16::MAX as usize, cprog.slots.len(), &|m| fill_slot_map(prog, &comp.slots, &cprog, m));
          let idx = nodes.iter().position(|n| Arc::as_ptr(&n.0) == Arc::as_ptr(&ct) && n.2.as_deref() == cp.as_deref()).unwrap_or_else(|| {
            nodes.push((ct, cprog, cp, Vec::new()));
            nodes.len() - 1
          }) as u32;
          Some((idx, pm, sm))
        })
        .collect();
    }
    Some(Arc::new(Self { nodes }))
  }
}

pub(crate) fn fill_prop_map(caller: &ExecProgram, comp_props: &[(StrSpan, FastPropArg)], callee: &ExecProgram, dst: &mut [u16]) {
  for (cid, &n) in callee.prop_names.iter().enumerate() {
    if let Some(i) = comp_props.iter().position(|&(k, _)| k.1 == n.1 && caller.pool_str(k) == callee.pool_str(n)) {
      dst[cid] = i as u16;
    }
  }
}

pub(crate) fn fill_slot_map(caller: &ExecProgram, comp_slots: &[ComponentSlot], callee: &ExecProgram, dst: &mut [u16]) {
  for (oi, slot_dst) in dst.iter_mut().enumerate().take(callee.slots.len()) {
    let key = callee.slots[oi].0.map_or(DEFAULT_SLOT, |n| callee.pool_str(n));
    if let Some(ci) = comp_slots.iter().position(|cs| cs.0.1 as usize == key.len() && caller.pool_str(cs.0) == key) {
      *slot_dst = ci as u16;
    }
  }
}

#[derive(Clone, Default)]
struct HashPathMap {
  base: Arc<HashPathTable>,
  delta: Option<Arc<HashPathDelta>>,
}
impl HashPathMap {
  fn get_entry(&self, hash: &Blake3Hash) -> Option<&Arc<Path>> {
    self.delta.as_ref().and_then(|d| d.get(hash)).map_or_else(|| self.base.get(hash).and_then(Option::as_ref), |e| e.as_ref().and_then(Option::as_ref))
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
      delta.into_iter().for_each(|(h, v)| _ = if let Some(p) = v { base.insert(h, p) } else { base.remove(&h) });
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
fn arc_or_empty<K, V>(map: HashMap<K, V>, empty: &LazyLock<Arc<HashMap<K, V>>>) -> Arc<HashMap<K, V>> {
  if map.is_empty() { Arc::clone(empty) } else { Arc::new(map) }
}

impl ScopedComponents {
  pub fn with_root(root: Option<Arc<Path>>, root_hash: Option<Blake3Hash>) -> Self {
    Self::from_parts(root, root_hash, HashMap::new(), HashMap::new(), HashMap::new())
  }
  fn from_parts(root: Option<Arc<Path>>, root_hash: Option<Blake3Hash>, by_path: ScopedByPath, hash_to_path: HashPathTable, flat_paths: FlatPaths) -> Self {
    let (by_path, hash_to_path, flat_paths) =
      (arc_or_empty(by_path, &EMPTY_BY_PATH), HashPathMap { base: arc_or_empty(hash_to_path, &EMPTY_HASH_PATH), delta: None }, arc_or_empty(flat_paths, &EMPTY_FLAT_PATHS));
    Self { root, root_hash, by_path, hash_to_path, flat_paths }
  }
  pub fn root_path_for(&self, tpl: &CompiledTemplate) -> Option<&Path> {
    self.root.as_deref().filter(|_| self.root_hash.is_none_or(|h| h == tpl.hash)).or_else(|| self.hash_to_path.get_entry(&tpl.hash).map(Arc::as_ref))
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
      .or_else(|| self.hash_to_path.get_entry(hash))
  }
  pub fn resolve_in_scope<'a>(&'a self, components: &'a ComponentLibrary, scope_map: Option<&'a ScopeMap>, allow_flat: bool, name: &str) -> Option<(Option<&'a Arc<Path>>, &'a Arc<CompiledTemplate>)> {
    scope_map.and_then(|m| m.get(name)).map(|(dp, dt)| (Some(dp), dt)).or_else(|| allow_flat.then(|| components.get(name).map(|dt| (self.resolve_fallback(name, &dt.hash), dt))).flatten())
  }
}

#[derive(Default)]
pub(crate) struct ResolvedGraph {
  pub(crate) components: Arc<ComponentLibrary>,
  pub(crate) scoped: Arc<ScopedComponents>,
  ctx_components: OnceLock<Arc<ComponentLibrary>>,
}
impl ResolvedGraph {
  pub(crate) fn components_for_context(&self) -> Arc<ComponentLibrary> {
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
  pub(crate) tpl: Arc<CompiledTemplate>,
  root_path: Arc<Path>,
  pub(crate) graph: ResolvedGraph,
  plan: OnceLock<Option<Arc<ResolvedPlan>>>,
  warm: AtomicBool,
  pub(crate) has_host_call: bool,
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

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
fn is_inline_safe(tpl: &CompiledTemplate, g: &ResolvedGraph) -> bool {
  use crate::ir::IrOp;
  fn for_each_comp(ops: &[IrOp], f: &mut impl FnMut(&str) -> bool) -> bool {
    ops.iter().all(|op| match op {
      IrOp::ComponentCall { name, slots, .. } => f(name) && slots.values().all(|s| for_each_comp(s, f)),
      IrOp::Conditional { branches, else_ops } => branches.iter().all(|(_, _, b)| for_each_comp(b, f)) && for_each_comp(else_ops, f),
      IrOp::Loop { body, else_ops, .. } => for_each_comp(body, f) && for_each_comp(else_ops, f),
      IrOp::SlotOutlet { fallback: p, .. } | IrOp::SanitizedAttr { parts: p, .. } | IrOp::GuardedAttr { parts: p, .. } => for_each_comp(p, f),
      IrOp::StaticHtml(_) | IrOp::TextExpr { .. } | IrOp::RawExpr { .. } => true,
    })
  }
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
    let ok = !has_comp
      || for_each_comp(&t.ops, &mut |name| {
        g.scoped
          .resolve_in_scope(&g.components, p.and_then(|cp| g.scoped.scope_map(cp)), p.is_none() || g.scoped.root.as_deref() == p, name)
          .is_some_and(|(cp, ct)| visit(g, cp.map(Arc::as_ref), ct.as_ref(), act, seen, st))
      });
    act.pop();
    ok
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

fn map_remove_if_empty<K, Q, V>(map: &mut HashMap<K, V>, key: &Q, mut pred: impl FnMut(&mut V) -> bool)
where
  K: Eq + std::hash::Hash + std::borrow::Borrow<Q>,
  Q: std::hash::Hash + Eq + ?Sized,
{
  if map.get_mut(key).is_some_and(&mut pred) {
    map.remove(key);
  }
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
    let seq = self.seq;
    self.seq = seq.wrapping_add(1);
    let inserted = self.map.entry(k1.clone()).or_default().insert(k2.clone(), (seq, val)).is_none();
    self.len += usize::from(inserted);
    self.order.push_back((seq, k1, k2));
    self.evict_to(cap, &mut on_evict);
    inserted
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
      self.order.clear();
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
    if self.len == 0 {
      self.order.clear();
    }
    Some(removed)
  }
}

#[derive(Default)]
struct ResolvedShard {
  unscoped: HashMap<Arc<Path>, Arc<ResolvedEntry>>,
  scoped: FifoMap<Arc<Path>, Arc<Path>, Arc<ResolvedEntry>>,
}
impl ResolvedShard {
  fn remove_path(&mut self, path: &Path) {
    self.unscoped.remove(path);
    self.scoped.remove_k1(path);
  }
}

type ShardSlot = (RwLock<ResolvedShard>, Mutex<()>);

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
    let (last, shards, all) = (ArcSwapOption::empty(), Box::new(std::array::from_fn(|_| ShardSlot::default())), ArcSwapOption::empty());
    let (all_resolve_lock, all_write_lock, version, max_scoped) = (Mutex::new(()), Mutex::new(()), AtomicU64::new(0), AtomicUsize::new(DEFAULT_MAX_SCOPED_PER_SHARD));
    Self { last, shards, all, all_resolve_lock, all_write_lock, version, max_scoped }
  }
}
impl ResolvedCache {
  fn set_max_scoped(&self, cap: usize) {
    let cap = cap.max(1);
    self.max_scoped.store(cap, AtomicOrdering::Release);
    self.shards.iter().for_each(|slot| lock::write(&slot.0).scoped.evict_to(cap, |_, _| {}));
  }
  #[inline(always)]
  fn with_last_hit<R>(&self, raw_path: &Path, f: impl FnOnce(&Arc<ResolvedEntry>) -> R) -> Option<R> {
    let ver = self.version.load(AtomicOrdering::Acquire);
    self.last.load().as_deref().filter(|l| l.0 == ver && l.1.as_os_str() == raw_path.as_os_str()).map(|l| f(&l.2))
  }
  #[inline]
  fn get_shard(&self, norm_path: &Path, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    let shard = lock::read(&self.shards[path_shard_idx(norm_path)].0);
    match namespace {
      None => shard.unscoped.get(norm_path).cloned(),
      Some(ns) => shard.scoped.map.get(norm_path)?.get(ns).map(|(_, e)| Arc::clone(e)),
    }
  }
  #[inline]
  pub fn get(&self, norm_path: &Path, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    namespace.is_none().then(|| self.with_last_hit(norm_path, Arc::clone)).flatten().or_else(|| self.get_shard(norm_path, namespace))
  }
  fn insert_if_version(&self, norm_path: Arc<Path>, namespace: Option<&Path>, entry: Arc<ResolvedEntry>, expected_ver: u64) {
    let mut shard = lock::write(&self.shards[path_shard_idx(&norm_path)].0);
    if self.version.load(AtomicOrdering::Acquire) != expected_ver {
      return;
    }
    match namespace {
      None => {
        self.last.store(Some(Arc::new((expected_ver, Arc::clone(&norm_path), Arc::clone(&entry)))));
        shard.unscoped.insert(norm_path, entry);
      }
      Some(ns) => {
        let cap = self.max_scoped.load(AtomicOrdering::Acquire).max(1);
        shard.scoped.insert(norm_path, Arc::from(ns), entry, cap, |_, _| {});
      }
    }
  }
  fn invalidate_paths<'a>(&self, paths: impl IntoIterator<Item = &'a Path>, clear_all: bool) -> bool {
    let mut iter = paths.into_iter().peekable();
    if iter.peek().is_none() {
      return false;
    }
    self.version.fetch_add(1, AtomicOrdering::AcqRel);
    iter.for_each(|p| lock::write(&self.shards[path_shard_idx(p)].0).remove_path(p));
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
  by_parent: FifoMap<TemplateId, Arc<Path>, ()>,
}
impl WaitingDeps {
  fn add(&mut self, parent: TemplateId, dep_path: Arc<Path>, cap: usize) {
    if cap > 0 && self.by_parent.insert(parent, Arc::clone(&dep_path), (), cap, |&p, dp| map_remove_if_empty(&mut self.by_path, dp, |s| s.remove(&p) && s.is_empty())) {
      self.by_path.entry(dep_path).or_default().insert(parent);
    }
  }
  fn prune_to(&mut self, cap: usize) {
    self.by_parent.evict_to(cap, |&p, dp| map_remove_if_empty(&mut self.by_path, dp, |s| s.remove(&p) && s.is_empty()));
  }
  fn take_for_path(&mut self, path: &Path) -> Vec<TemplateId> {
    let Some(parents) = self.by_path.remove(path) else { return Vec::new() };
    let out = parents.into_iter().inspect(|&p| map_remove_if_empty(&mut self.by_parent.map, &p, |m| m.remove(path).inspect(|_| self.by_parent.len -= 1).is_some() && m.is_empty())).collect();
    if self.by_parent.len == 0 {
      self.by_parent.order.clear();
    }
    out
  }
  fn remove_parent(&mut self, parent: TemplateId) {
    self.by_parent.remove_k1(&parent).into_iter().flat_map(HashMap::into_keys).for_each(|p| map_remove_if_empty(&mut self.by_path, &p, |s| s.remove(&parent) && s.is_empty()));
  }
}

#[derive(Default)]
struct IdSet(Option<TemplateId>, Vec<TemplateId>);
impl IdSet {
  fn insert(&mut self, id: TemplateId) {
    if self.0.get_or_insert(id) != &id && !self.1.contains(&id) {
      self.1.push(id);
    }
  }
  fn remove_and_empty(&mut self, id: TemplateId) -> bool {
    if self.0 == Some(id) {
      self.0 = self.1.pop()
    } else {
      self.1.retain(|&x| x != id)
    }
    self.0.is_none()
  }
  fn only(&self) -> Option<TemplateId> {
    self.1.is_empty().then_some(self.0).flatten()
  }
}

struct Artifact {
  tpl: Arc<CompiledTemplate>,
  ids: IdSet,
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
    let (artifacts, entries, path_to_id, evict_order, unbound_order) = (HashMap::new(), HashMap::new(), HashMap::new(), VecDeque::new(), VecDeque::new());
    let (waiting_deps, bound_paths, max_artifacts, resolved) = (WaitingDeps::default(), 0, DEFAULT_MAX_ARTIFACTS, Arc::new(ResolvedCache::default()));
    let (ledger, compiler, next_seq, compile_count, skip_count) = (IntegrityLedger::new(), TemplateCompiler::new(), 1, 0, AtomicU64::new(0));
    Self { artifacts, entries, path_to_id, evict_order, unbound_order, waiting_deps, bound_paths, max_artifacts, resolved, ledger, compiler, next_seq, compile_count, skip_count }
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
    self.resolved.shards.iter().map(|s| lock::read(&s.0).scoped.len).max().unwrap_or(0)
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
    e.referenced.store(true, AtomicOrdering::Release);
    Some((e, &a.tpl))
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
    Some(e)
  }
  fn remove_if_orphan(&mut self, id: TemplateId) -> bool {
    let orphan = self.entries.get(&id).is_some_and(|e| e.rdeps.is_empty() && e.hash.is_none());
    orphan.then(|| self.remove_entry(id)).is_some()
  }
  fn prune_unbound_to(&mut self, target: usize) {
    let wait_cap = self.max_artifacts.saturating_mul(2);
    while self.entries.len().saturating_sub(self.bound_paths) > target {
      let Some(tid) = self.unbound_order.pop_front() else { break };
      let Some((dep_path, rdeps)) = self.entries.get_mut(&tid).filter(|e| e.hash.is_none()).map(|e| (Arc::clone(&e.path), std::mem::take(&mut e.rdeps))) else { continue };
      if !rdeps.is_empty() {
        self.invalidate_resolved_patched(&self.reverse_dependents_many(rdeps.iter().copied()), &[]);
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
      self.remove_if_orphan(tid);
    }
  }
  fn finish_unbound_many(&mut self, ids: impl IntoIterator<Item = TemplateId>) {
    let mut queued = false;
    for id in ids {
      if !self.remove_if_orphan(id) && self.entries.contains_key(&id) {
        self.unbound_order.push_back(id);
        queued = true;
      }
    }
    if queued {
      self.prune_unbound_to(self.max_artifacts.saturating_mul(2));
    }
  }
  fn detach_and_release(&mut self, id: TemplateId, skip_if_hash: Option<Blake3Hash>, clear_waiters: bool) -> Option<Blake3Hash> {
    let h = self.entries.get_mut(&id).and_then(|e| (e.hash != skip_if_hash).then(|| e.hash.take()).flatten())?;
    self.bound_paths -= 1;
    if clear_waiters {
      self.waiting_deps.remove_parent(id);
    }
    map_remove_if_empty(&mut self.artifacts, &h, |a| a.ids.remove_and_empty(id));
    Some(h)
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
      let path = Arc::clone(&entry.path);
      skips = 0;
      if self.detach_and_release(tid, None, true).is_some() {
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
  fn intern_path_inner(&mut self, pb: PathBuf, bounded: bool) -> TemplateId {
    if let Some(&id) = self.path_to_id.get(pb.as_path()) {
      return id;
    }
    if bounded {
      self.prune_unbound_to(self.max_artifacts.saturating_mul(2).saturating_sub(1));
    }
    let (id, path): (TemplateId, Arc<Path>) = (TemplateId(self.next_seq), Arc::from(pb));
    self.next_seq += 1;
    self.path_to_id.insert(Arc::clone(&path), id);
    self.entries.insert(id, Entry { path, hash: None, referenced: AtomicBool::new(false), deps: HashSet::new(), rdeps: HashSet::new() });
    if bounded {
      self.unbound_order.push_back(id);
    }
    id
  }
  pub fn intern_path(&mut self, path: impl AsRef<Path>) -> TemplateId {
    self.intern_path_inner(normalize_path(path.as_ref()), true)
  }
  fn add_dep_edge(&mut self, parent: TemplateId, dep: TemplateId) {
    if let Some(p) = self.entries.get_mut(&parent) {
      p.deps.insert(dep);
    }
    if let Some(d) = self.entries.get_mut(&dep) {
      d.rdeps.insert(parent);
    }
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
    if let Some(e) = self.entries.get_mut(&id) {
      e.referenced.store(false, AtomicOrdering::Release);
      self.bound_paths += usize::from(e.hash.is_none());
      (prev, has_deps) = (e.hash.replace(hash).filter(|&h| h != hash), !e.deps.is_empty());
      self.evict_order.push_back(id);
    }
    if let Some(p) = prev {
      map_remove_if_empty(&mut self.artifacts, &p, |a| a.ids.remove_and_empty(id));
    }
    self.artifacts.entry(hash).or_insert_with(|| Artifact { tpl: Arc::clone(tpl), ids: IdSet::default() }).ids.insert(id);
    if self.waiting_deps.by_parent.len > 0 {
      self.waiting_deps.remove_parent(id);
    }
    if !tpl.imports.is_empty() {
      let (mut deps, mut dep_paths, mut rbuf) = (HashSet::with_capacity(tpl.imports.len()), Vec::new(), [0u8; 256]);
      for imp in &tpl.imports {
        let Some(dep_path) = resolve_rel_fast_str(path, &imp.path, &mut rbuf).map(|s| Cow::Borrowed(Path::new(s))).or_else(|| resolve_rel_path(path, &imp.path).map(Cow::Owned)) else { continue };
        let did = self.path_to_id.get(dep_path.as_ref()).copied().unwrap_or_else(|| {
          let pb = dep_path.into_owned();
          let did = self.intern_path_inner(pb.clone(), true);
          dep_paths.extend((did != id).then_some((did, pb)));
          did
        });
        if did != id {
          deps.insert(did);
        }
      }
      let wait_cap = self.max_artifacts.saturating_mul(2);
      dep_paths.into_iter().filter(|(d, _)| !self.entries.contains_key(d)).for_each(|(_, pb)| self.waiting_deps.add(id, Arc::from(pb), wait_cap));
      self.set_dependencies_inner(id, deps);
    } else if has_deps {
      self.set_dependencies_inner(id, HashSet::new());
    }
    if self.waiting_deps.by_parent.len > 0 {
      for pid in self.waiting_deps.take_for_path(path) {
        if pid != id && self.entries.get(&pid).is_some_and(|e| e.hash.is_some()) {
          self.add_dep_edge(pid, id);
        }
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
    self.resolved.patch_all(|prev| {
      let ok = ids.len() <= 16
        && ids
          .iter()
          .all(|id| self.entries.get(id).is_some_and(|e| !prev.scoped.by_path.contains_key(&e.path) && e.hash.and_then(|h| self.artifacts.get(&h)).is_none_or(|a| a.tpl.imports.is_empty())));
      ok.then(|| {
        let updates = old_hashes.iter().copied().flatten().chain(ids.iter().filter_map(|id| self.entries.get(id)?.hash)).map(|h| {
          let val = match self.artifacts.get(&h) {
            Some(a) if let Some(only) = a.ids.only() => self.entries.get(&only).map(|e| Some(Arc::clone(&e.path))),
            Some(a) if a.ids.0.is_some() => Some(None),
            _ => None,
          };
          (h, val)
        });
        let (by_path, hash_to_path, flat_paths) = (Arc::clone(&prev.scoped.by_path), prev.scoped.hash_to_path.with_patched(updates), Arc::clone(&prev.scoped.flat_paths));
        let scoped = Arc::new(ScopedComponents { root: None, root_hash: None, by_path, hash_to_path, flat_paths });
        ResolvedGraph { components: Arc::clone(&prev.components), scoped, ctx_components: OnceLock::new() }
      })
    });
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
        let prev = self.detach_and_release(id, None, true);
        let _ = self.ledger.append("template.invalidate", prev.unwrap_or(Blake3Hash::ZERO));
        prev
      })
      .map(Some)
      .collect();
    self.invalidate_resolved_patched(&affected, &old_hashes);
    targets.iter().for_each(|&id| self.set_dependencies_inner(id, HashSet::new()));
    self.finish_unbound_many(targets);
    affected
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
    if self.bound_paths >= self.max_artifacts {
      self.evict_paths_to(self.max_artifacts.saturating_sub(1));
    }
    let id = existing_id.filter(|eid| self.entries.contains_key(eid)).unwrap_or_else(|| self.intern_path_inner(norm.to_path_buf(), false));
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
    let (e, tpl) = self.get_entry_tpl(id)?;
    Some((id, Arc::clone(&e.path), Arc::clone(tpl)))
  }
  fn resolve_graph_locked(&self, root: Option<ResolvedNode>, namespace: Option<&Path>) -> Result<(ResolvedGraph, bool), TemplateError> {
    if let Some((_, ref rpath, ref rtpl)) = root
      && rtpl.imports.is_empty()
    {
      return Ok((
        ResolvedGraph { components: Arc::clone(&EMPTY_COMPONENTS), scoped: Arc::new(ScopedComponents::with_root(Some(Arc::clone(rpath)), Some(rtpl.hash))), ctx_components: OnceLock::new() },
        rtpl.summary_flags().0,
      ));
    }
    let (has_root, mut has_host, mut seen, mut queue) = (root.is_some(), root.as_ref().is_some_and(|(_, _, t)| t.summary_flags().0), HashSet::new(), VecDeque::new());
    let cap = root.as_ref().map_or(self.entries.len(), |(_, _, t)| t.imports.len() + 1);
    let (mut by_path, mut hash_to_path) = (HashMap::with_capacity(if has_root { 1 } else { cap }), HashMap::with_capacity(cap));
    let (mut flat, mut flat_paths) = if has_root { (ComponentLibrary::new(), HashMap::new()) } else { (ComponentLibrary::with_capacity(cap), HashMap::with_capacity(cap)) };
    let (skip_id, root_path, root_hash, mut next_item) = match root {
      Some((rid, rpath, rtpl)) => {
        let rhash = rtpl.hash;
        record_hash_path(&mut hash_to_path, rhash, &rpath);
        (Some(rid), Some(Arc::clone(&rpath)), Some(rhash), Some((rpath, rtpl)))
      }
      None => {
        for (&id, e) in &self.entries {
          if let Some(tpl) = e.hash.and_then(|h| self.artifacts.get(&h)).map(|a| Arc::clone(&a.tpl)) {
            record_hash_path(&mut hash_to_path, tpl.hash, &e.path);
            if !tpl.imports.is_empty() && seen.insert(id) {
              queue.push_back((Arc::clone(&e.path), tpl));
            }
          }
        }
        (None, None, None, None)
      }
    };
    let mut rbuf = [0u8; 256];
    while let Some((cur_path, cur_tpl)) = next_item.take().or_else(|| queue.pop_front()) {
      let mut local = HashMap::with_capacity(cur_tpl.imports.len());
      for imp in &cur_tpl.imports {
        let Some((dep_id, dep_path, dep_tpl)) = (if let Some(fast) = namespace.is_none().then(|| resolve_rel_fast_str(&cur_path, &imp.path, &mut rbuf)).flatten() {
          self.lookup_node(Path::new(fast))
        } else {
          resolve_import_path(&cur_path, &imp.path, namespace)?.and_then(|p| self.lookup_node(&p))
        }) else {
          continue;
        };
        has_host |= skip_id.is_some() && dep_tpl.summary_flags().0;
        let imp_name: Arc<str> = Arc::from(imp.name.as_str());
        if skip_id.is_none() {
          flat.insert(imp.name.clone(), Arc::clone(&dep_tpl));
          flat_paths.insert(Arc::clone(&imp_name), (dep_tpl.hash, Arc::clone(&dep_path)));
        }
        local.insert(imp_name, (Arc::clone(&dep_path), Arc::clone(&dep_tpl)));
        record_hash_path(&mut hash_to_path, dep_tpl.hash, &dep_path);
        if !dep_tpl.imports.is_empty() && skip_id != Some(dep_id) && seen.insert(dep_id) {
          queue.push_back((dep_path, dep_tpl));
        }
      }
      if !local.is_empty() {
        by_path.insert(cur_path, local);
      }
    }
    let components = if flat.is_empty() { Arc::clone(&EMPTY_COMPONENTS) } else { Arc::new(flat) };
    Ok((ResolvedGraph { components, scoped: Arc::new(ScopedComponents::from_parts(root_path, root_hash, by_path, hash_to_path, flat_paths)), ctx_components: OnceLock::new() }, has_host))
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
    match lookup(ctx, &norm, hash) {
      Err(unchanged) => Ok(unchanged),
      Ok(Some(t)) => Ok(commit(ctx, &norm, hash, t)),
      Ok(None) => Ok(commit(ctx, &norm, hash, Arc::new(compiler.compile_with_props_and_hash(source, PropSchema::new(), hash)?))),
    }
  }
  fn lookup_for_compile(&self, norm: &Path, hash: Blake3Hash) -> Result<Option<Arc<CompiledTemplate>>, CacheUpdateOutcome> {
    self.path_to_id.get(norm).and_then(|&id| self.lookup_unchanged_by_id(id, hash)).map_or_else(|| Ok(self.artifacts.get(&hash).map(|a| Arc::clone(&a.tpl))), Err)
  }
  pub(crate) fn evict_paths(&mut self, paths: &[Option<&Path>]) -> Vec<TemplateId> {
    let (mut targets, mut waiting) = (Vec::new(), Vec::new());
    for p in paths.iter().flatten() {
      let norm = normalize_path_cow(p);
      if let Some(id) = self.path_to_id.get(norm.as_ref()).copied().filter(|id| !targets.contains(id)) {
        targets.push(id);
      }
      waiting.extend(self.waiting_deps.take_for_path(norm.as_ref()));
    }
    self.evict_targets(targets, waiting)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn has_dir_prefixes(&self, prefixes: &[Option<&Path>], strict: bool) -> bool {
    let norms: Vec<_> = prefixes.iter().flatten().map(|p| normalize_path_cow(p)).collect();
    self.entries.values().any(|e| matches_dir_prefixes(&e.path, &norms, strict, false)) || self.waiting_deps.by_path.keys().any(|k| matches_dir_prefixes(k, &norms, strict, false))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn evict_dir_prefixes(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Vec<TemplateId> {
    let norms: Vec<_> = prefixes.iter().flatten().map(|p| normalize_path_cow(p)).collect();
    let targets: Vec<_> = self.entries.iter().filter(|(_, e)| matches_dir_prefixes(&e.path, &norms, false, include_relative)).map(|(&id, _)| id).collect();
    let matched: Vec<_> = self.waiting_deps.by_path.keys().filter(|p| matches_dir_prefixes(p, &norms, false, include_relative)).cloned().collect();
    let waiting: Vec<_> = matched.into_iter().flat_map(|p| self.waiting_deps.take_for_path(&p)).collect();
    self.evict_targets(targets, waiting)
  }
  #[inline]
  pub(crate) fn with_resolved_entry<R>(
    cache: &RwLock<Self>, resolved: &ResolvedCache, path: &Path, namespace: Option<&Path>, mut f: impl FnMut(&ResolvedEntry) -> Result<R, TemplateError>,
  ) -> Result<R, TemplateError> {
    if namespace.is_none()
      && let Some(res) = resolved.with_last_hit(path, |e| f(e))
    {
      return res;
    }
    f(Self::resolve_for_render_cached(cache, resolved, path, namespace)?.as_ref())
  }
  pub(crate) fn resolve_for_render_cached(cache: &RwLock<Self>, resolved: &ResolvedCache, path: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    let norm = normalize_path_cow(path);
    resolved.get(&norm, namespace).map_or_else(|| Self::resolve_for_render_miss(cache, resolved, &norm, namespace), Ok)
  }
  fn resolve_for_render_miss(cache: &RwLock<Self>, resolved: &ResolvedCache, norm: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    let _rl = lock::lock(&resolved.shards[path_shard_idx(norm)].1);
    if let Some(hit) = resolved.get_shard(norm, namespace) {
      return Ok(hit);
    }
    let (ver, entry_path, entry) = {
      let guard = lock::read(cache);
      let ver = resolved.version.load(AtomicOrdering::Acquire);
      let (id, entry_path, tpl) = guard.lookup_node(norm).ok_or_else(|| TemplateError::Cache(format!("template `{}` not found in cache", norm.display())))?;
      let (graph, has_host_call) = guard.resolve_graph_locked(Some((id, Arc::clone(&entry_path), Arc::clone(&tpl))), namespace)?;
      let (root_path, plan, warm) = (Arc::clone(&entry_path), OnceLock::new(), AtomicBool::new(false));
      let entry = ResolvedEntry {
        tpl,
        root_path,
        graph,
        plan,
        warm,
        has_host_call,
        #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
        inline_safe: OnceLock::new(),
      };
      (ver, entry_path, Arc::new(entry))
    };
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
    let (ver, graph) = (resolved.version.load(AtomicOrdering::Acquire), Arc::new(lock::read(cache).resolve_graph_locked(None, None).map(|(g, _)| g).unwrap_or_default()));
    let _wl = lock::lock(&resolved.all_write_lock);
    if resolved.version.load(AtomicOrdering::Acquire) == ver {
      resolved.all.store(Some(Arc::clone(&graph)));
    }
    graph
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn matches_dir_prefixes(cand: &Path, norms: &[Cow<'_, Path>], strict: bool, include_relative: bool) -> bool {
  (include_relative && cand.is_relative()) || norms.iter().any(|n| if n.as_os_str().is_empty() { !strict } else { cand.starts_with(n.as_ref()) && (!strict || cand != n.as_ref()) })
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
  for c in path.components() {
    match c {
      PathComp::CurDir => {}
      PathComp::ParentDir if matches!(out.components().next_back(), Some(PathComp::Normal(_))) => _ = out.pop(),
      PathComp::ParentDir if out.is_absolute() => {}
      other => out.push(other.as_os_str()),
    }
  }
  out
}

pub(crate) fn check_confined_rel<'a>(raw: &'a str, ns: &Path, label: &str) -> Result<&'a str, TemplateError> {
  (!raw.starts_with(['/', '\\']) && !raw.contains(['\\', '\0'])).then_some(raw).ok_or_else(|| TemplateError::Cache(format!("{label} `{raw}` is not allowed within namespace `{}`", ns.display())))
}

fn resolve_rel_fast_str<'a>(cur_path: &Path, spec: &str, buf: &'a mut [u8; 256]) -> Option<&'a str> {
  if cfg!(windows) || !(spec.starts_with("./") || spec.starts_with("../")) || spec.contains('\\') {
    return None;
  }
  let parent = cur_path.parent().unwrap_or(Path::new("")).to_str().filter(|p| !p.contains('\\'))?;
  let (mut segs, mut count, is_abs) = ([""; 32], 0usize, parent.starts_with('/'));
  for part in parent.split('/').chain(spec.split('/')) {
    match part {
      "" | "." => {}
      ".." if count > 0 && segs[count - 1] != ".." => count -= 1,
      ".." if is_abs => {}
      other if count < segs.len() => (segs[count], count) = (other, count + 1),
      _ => return None,
    }
  }
  let mut len = usize::from(is_abs);
  buf[0] = b'/';
  for (i, seg) in segs[..count].iter().enumerate() {
    let sep = usize::from(i > 0);
    (len + sep + seg.len() <= buf.len()).then_some(())?;
    buf[len] = b'/';
    buf[len + sep..len + sep + seg.len()].copy_from_slice(seg.as_bytes());
    len += sep + seg.len();
  }
  (len > 0).then(|| std::str::from_utf8(&buf[..len]).ok()).flatten()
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
