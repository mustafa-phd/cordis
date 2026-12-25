use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Component as PathComp, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, RwLock};

use arc_swap::ArcSwapOption;
use cordis_core::chain::{Chain, Key as ChainKey};
use cordis_core::lock;
use cordis_integrity::{Blake3Hash, IntegrityLedger};
use serde::{Deserialize, Serialize};

use crate::compiler::TemplateCompiler;
use crate::error::TemplateError;
use crate::ir::{CompiledTemplate, ComponentLibrary, PropSchema, compute_template_hash};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use crate::ir::{DEFAULT_MAX_COMPONENT_DEPTH, ExprNode, IrOp};
use crate::render::{ScopedByPath, ScopedComponents};

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
const INLINE_RENDER_MAX_BYTES: usize = 16 * 1024;
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
const INLINE_RENDER_MAX_OPS: usize = 256;

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
fn tpl_has_loop_or_call(tpl: &CompiledTemplate) -> bool {
  if tpl.exprs.iter().any(|n| matches!(n, ExprNode::Call { .. })) {
    return true;
  }
  let mut stack: Vec<&IrOp> = tpl.ops.iter().collect();
  while let Some(op) = stack.pop() {
    match op {
      IrOp::Loop { .. } => return true,
      IrOp::SanitizedAttr { parts, .. } | IrOp::GuardedAttr { parts, .. } => stack.extend(parts.iter()),
      IrOp::Conditional { branches, else_ops } => {
        for (_, _, bops) in branches {
          stack.extend(bops.iter());
        }
        stack.extend(else_ops.iter());
      }
      IrOp::SlotOutlet { fallback, .. } => stack.extend(fallback.iter()),
      IrOp::ComponentCall { slots, .. } => {
        for sops in slots.values() {
          stack.extend(sops.iter());
        }
      }
      IrOp::StaticHtml(_) | IrOp::TextExpr { .. } | IrOp::RawExpr { .. } => {}
    }
  }
  false
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
fn resolve_component<'a>(graph: &'a ResolvedGraph, cur_path: Option<&Path>, name: &str) -> Option<(Option<&'a Path>, &'a CompiledTemplate)> {
  if let Some((dp, dt)) = cur_path.and_then(|p| graph.scoped.by_path.get(p)).and_then(|m| m.get(name)) {
    return Some((Some(dp.as_ref()), dt.as_ref()));
  }
  let allow_flat = !(cur_path.is_some() && graph.scoped.root.as_deref() != cur_path);
  allow_flat
    .then(|| {
      graph.components.get(name).map(|dt| {
        let p = graph.scoped.flat_paths.get(name).filter(|(h, _)| h == &dt.hash).map(|(_, p)| p.as_ref()).or_else(|| graph.scoped.hash_to_path.get(&dt.hash).and_then(Option::as_deref));
        (p, dt.as_ref())
      })
    })
    .flatten()
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
struct InlineAnalyzer<'a> {
  graph: &'a ResolvedGraph,
  total_ops: usize,
  total_bytes: usize,
  active_stack: Vec<*const CompiledTemplate>,
  checked: HashSet<*const CompiledTemplate>,
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
impl<'a> InlineAnalyzer<'a> {
  fn visit_tpl(&mut self, cur_path: Option<&'a Path>, tpl: &'a CompiledTemplate) -> bool {
    let ptr = std::ptr::from_ref(tpl);
    if self.active_stack.len() > DEFAULT_MAX_COMPONENT_DEPTH || self.active_stack.contains(&ptr) {
      return false;
    }
    self.total_bytes = self.total_bytes.saturating_add(tpl.estimated_size);
    if self.total_bytes > INLINE_RENDER_MAX_BYTES || tpl.exprs.iter().any(|n| matches!(n, ExprNode::Call { .. })) {
      return false;
    }
    self.checked.insert(ptr);
    self.active_stack.push(ptr);
    let ok = self.visit_ops(cur_path, &tpl.ops);
    self.active_stack.pop();
    ok
  }
  fn visit_ops(&mut self, cur_path: Option<&'a Path>, ops: &'a [IrOp]) -> bool {
    let mut stack: Vec<&'a IrOp> = ops.iter().rev().collect();
    while let Some(op) = stack.pop() {
      self.total_ops = self.total_ops.saturating_add(1);
      if self.total_ops > INLINE_RENDER_MAX_OPS {
        return false;
      }
      match op {
        IrOp::Loop { .. } => return false,
        IrOp::SanitizedAttr { parts, .. } | IrOp::GuardedAttr { parts, .. } => stack.extend(parts.iter().rev()),
        IrOp::Conditional { branches, else_ops } => {
          stack.extend(else_ops.iter().rev());
          for (_, _, bops) in branches.iter().rev() {
            stack.extend(bops.iter().rev());
          }
        }
        IrOp::SlotOutlet { fallback, .. } => stack.extend(fallback.iter().rev()),
        IrOp::ComponentCall { name, slots, .. } => {
          for sops in slots.values() {
            stack.extend(sops.iter().rev());
          }
          let Some((child_path, child_tpl)) = resolve_component(self.graph, cur_path, name) else {
            return false;
          };
          if !self.visit_tpl(child_path, child_tpl) {
            return false;
          }
        }
        IrOp::StaticHtml(_) | IrOp::TextExpr { .. } | IrOp::RawExpr { .. } => {}
      }
    }
    true
  }
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
fn is_inline_safe(tpl: &CompiledTemplate, graph: &ResolvedGraph) -> bool {
  let mut analyzer = InlineAnalyzer { graph, total_ops: 0, total_bytes: 0, active_stack: Vec::new(), checked: HashSet::new() };
  if !analyzer.visit_tpl(graph.scoped.root.as_deref(), tpl) {
    return false;
  }
  for comp in graph.components.values() {
    if analyzer.checked.insert(std::ptr::from_ref(comp.as_ref())) && tpl_has_loop_or_call(comp) {
      return false;
    }
  }
  for scope in graph.scoped.by_path.values() {
    for (_, comp) in scope.values() {
      if analyzer.checked.insert(std::ptr::from_ref(comp.as_ref())) && tpl_has_loop_or_call(comp) {
        return false;
      }
    }
  }
  true
}

pub const DEFAULT_MAX_ARTIFACTS: usize = 1024;
pub const DEFAULT_MAX_SCOPED_PER_SHARD: usize = 256;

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

#[inline]
fn touch_flag(flag: &AtomicBool) {
  if !flag.load(AtomicOrdering::Acquire) {
    flag.store(true, AtomicOrdering::Release);
  }
}

#[derive(Default)]
pub(crate) struct ResolvedGraph {
  pub(crate) components: Arc<ComponentLibrary>,
  pub(crate) scoped: Arc<ScopedComponents>,
  touch_flags: Arc<[Arc<AtomicBool>]>,
  touched_epoch: AtomicU64,
  cache_version: u64,
}
impl ResolvedGraph {
  fn touch(&self, eviction_epoch: &AtomicU64) {
    if self.touch_flags.is_empty() {
      return;
    }
    let epoch = eviction_epoch.load(AtomicOrdering::Acquire);
    if self.touched_epoch.load(AtomicOrdering::Acquire) < epoch {
      self.touch_flags.iter().for_each(|f| touch_flag(f));
      self.touched_epoch.fetch_max(epoch, AtomicOrdering::Release);
    }
  }
}

type ResolvedNode = (TemplateId, Arc<Path>, Arc<AtomicBool>, Arc<CompiledTemplate>);

pub(crate) struct ResolvedEntry {
  pub(crate) tpl: Arc<CompiledTemplate>,
  pub(crate) graph: ResolvedGraph,
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub(crate) inline_safe: bool,
}

const RESOLVED_SHARDS: usize = 32;
const MAX_CLOCK_SECOND_CHANCES: usize = 8;

fn shard_index(path: &Path) -> usize {
  let mut h: u64 = 0xcbf2_9ce4_8422_2325;
  for &b in path.as_os_str().as_encoded_bytes() {
    h ^= u64::from(b);
    h = h.wrapping_mul(0x0100_0000_01b3);
  }
  (h as usize) & (RESOLVED_SHARDS - 1)
}

fn map_remove_nested<K1: Eq + std::hash::Hash, K2: Eq + std::hash::Hash, V>(map: &mut HashMap<K1, HashMap<K2, V>>, k1: &K1, k2: &K2) {
  if map.get_mut(k1).is_some_and(|m| m.remove(k2).is_some() && m.is_empty()) {
    map.remove(k1);
  }
}

#[cfg(not(target_arch = "wasm32"))]
fn set_map_remove<K: Eq + std::hash::Hash + std::borrow::Borrow<Q>, V: Eq + std::hash::Hash, Q: Eq + std::hash::Hash + ?Sized>(map: &mut HashMap<K, HashSet<V>>, k: &Q, v: &V) {
  if map.get_mut(k).is_some_and(|s| s.remove(v) && s.is_empty()) {
    map.remove(k);
  }
}

fn chain_touch<T>(chain: &mut Chain<T>, slot: &mut Option<ChainKey>, val: T) {
  if let Some(key) = *slot {
    chain.move_to_back(key);
  } else {
    *slot = Some(chain.push_back(val));
  }
}

type ScopedShardMap = HashMap<Arc<Path>, HashMap<Arc<Path>, (Arc<ResolvedEntry>, ChainKey)>>;

#[derive(Default)]
struct ResolvedShard {
  unscoped: HashMap<Arc<Path>, Arc<ResolvedEntry>>,
  scoped: ScopedShardMap,
  scoped_order: Chain<(Arc<Path>, Arc<Path>)>,
}
impl ResolvedShard {
  fn evict_scoped_to(&mut self, cap: usize) {
    while self.scoped_order.len() > cap {
      let Some((old_path, old_ns)) = self.scoped_order.pop_front() else { break };
      map_remove_nested(&mut self.scoped, &old_path, &old_ns);
    }
  }
  fn remove_path(&mut self, path: &Path) {
    self.unscoped.remove(path);
    if let Some(removed) = self.scoped.remove(path) {
      for (_, (_, key)) in removed {
        self.scoped_order.remove(key);
      }
    }
  }
}

pub(crate) struct ResolvedCache {
  all_version: AtomicU64,
  shard_versions: Box<[AtomicU64]>,
  eviction_epoch: AtomicU64,
  max_scoped: AtomicUsize,
  all: ArcSwapOption<ResolvedGraph>,
  all_writer: Mutex<()>,
  shards: Box<[RwLock<ResolvedShard>]>,
}
impl Default for ResolvedCache {
  fn default() -> Self {
    let shards = (0..RESOLVED_SHARDS).map(|_| RwLock::new(ResolvedShard::default())).collect::<Vec<_>>().into_boxed_slice();
    let shard_versions = (0..RESOLVED_SHARDS).map(|_| AtomicU64::new(0)).collect::<Vec<_>>().into_boxed_slice();
    Self {
      all_version: AtomicU64::new(0),
      shard_versions,
      eviction_epoch: AtomicU64::new(1),
      max_scoped: AtomicUsize::new(DEFAULT_MAX_SCOPED_PER_SHARD),
      all: ArcSwapOption::empty(),
      all_writer: Mutex::new(()),
      shards,
    }
  }
}
impl ResolvedCache {
  #[inline]
  fn shard_version(&self, idx: usize) -> u64 {
    self.shard_versions[idx].load(AtomicOrdering::Acquire)
  }
  pub(crate) fn set_max_scoped(&self, cap: usize) {
    let cap = cap.max(1);
    self.max_scoped.store(cap, AtomicOrdering::Release);
    for shard in &self.shards {
      lock::write(shard).evict_scoped_to(cap);
    }
  }
  fn max_scoped_shard_len(&self) -> usize {
    self.shards.iter().map(|s| lock::read(s).scoped_order.len()).max().unwrap_or(0)
  }
  fn get_all(&self) -> Option<Arc<ResolvedGraph>> {
    let ver = self.all_version.load(AtomicOrdering::Acquire);
    self.all.load_full().filter(|g| g.cache_version == ver)
  }
  fn store_all(&self, graph: Arc<ResolvedGraph>) {
    let _g = lock::lock(&self.all_writer);
    if self.all_version.load(AtomicOrdering::Acquire) == graph.cache_version {
      self.all.store(Some(graph));
    }
  }
  pub(crate) fn get(&self, norm_path: &Path, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    let entry = {
      let shard = lock::read(&self.shards[shard_index(norm_path)]);
      let hit = match namespace {
        None => shard.unscoped.get(norm_path),
        Some(ns) => shard.scoped.get(norm_path).and_then(|m| m.get(ns)).map(|(e, _)| e),
      };
      Arc::clone(hit?)
    };
    entry.graph.touch(&self.eviction_epoch);
    Some(entry)
  }
  fn insert_if_version(&self, idx: usize, norm_path: Arc<Path>, namespace: Option<&Path>, entry: Arc<ResolvedEntry>, expected_version: u64) {
    let mut shard = lock::write(&self.shards[idx]);
    if self.shard_versions[idx].load(AtomicOrdering::Acquire) != expected_version {
      return;
    }
    match namespace {
      None => {
        shard.unscoped.insert(norm_path, entry);
      }
      Some(ns) => {
        let cap = self.max_scoped.load(AtomicOrdering::Acquire).max(1);
        let existing_key = shard.scoped.get_mut(&norm_path).and_then(|m| m.get_mut(ns)).map(|(slot, key)| {
          *slot = Arc::clone(&entry);
          *key
        });
        if let Some(key) = existing_key {
          shard.scoped_order.move_to_back(key);
        } else {
          let ns_arc: Arc<Path> = Arc::from(ns);
          let key = shard.scoped_order.push_back((Arc::clone(&norm_path), Arc::clone(&ns_arc)));
          shard.scoped.entry(norm_path).or_default().insert(ns_arc, (entry, key));
          shard.evict_scoped_to(cap);
        }
      }
    }
  }
  fn invalidate_paths<'a>(&self, paths: impl IntoIterator<Item = &'a Path>) {
    let mut it = paths.into_iter().peekable();
    if it.peek().is_none() {
      return;
    }
    self.all_version.fetch_add(1, AtomicOrdering::AcqRel);
    {
      let _g = lock::lock(&self.all_writer);
      self.all.store(None);
    }
    for path in it {
      let idx = shard_index(path);
      let mut shard = lock::write(&self.shards[idx]);
      self.shard_versions[idx].fetch_add(1, AtomicOrdering::AcqRel);
      shard.remove_path(path);
    }
  }
}

struct Artifact {
  tpl: Arc<CompiledTemplate>,
  ids: HashSet<TemplateId>,
}

struct Entry {
  path: Arc<Path>,
  hash: Option<Blake3Hash>,
  queue_idx: Option<ChainKey>,
  referenced: Arc<AtomicBool>,
  deps: HashSet<TemplateId>,
  rdeps: HashSet<TemplateId>,
}
impl Entry {
  fn new(path: Arc<Path>) -> Self {
    Self { path, hash: None, queue_idx: None, referenced: Arc::new(AtomicBool::new(false)), deps: HashSet::new(), rdeps: HashSet::new() }
  }
  #[inline]
  fn touch(&self) {
    touch_flag(&self.referenced);
  }
}

pub struct TemplateCache {
  artifacts: HashMap<Blake3Hash, Artifact>,
  evict_list: Chain<TemplateId>,
  unbound_list: Chain<TemplateId>,
  waiting_parents_by_dep: HashMap<Arc<Path>, HashSet<TemplateId>>,
  waiting_deps_by_parent: HashMap<TemplateId, HashMap<Arc<Path>, ChainKey>>,
  waiting_order: Chain<(TemplateId, Arc<Path>)>,
  #[cfg(not(target_arch = "wasm32"))]
  waiting_dir_index: HashMap<PathBuf, HashSet<Arc<Path>>>,
  #[cfg(not(target_arch = "wasm32"))]
  waiting_relative_deps: HashSet<Arc<Path>>,
  bound_paths: usize,
  max_artifacts: usize,
  path_to_id: HashMap<Arc<Path>, TemplateId>,
  #[cfg(not(target_arch = "wasm32"))]
  dir_index: HashMap<PathBuf, HashSet<TemplateId>>,
  #[cfg(not(target_arch = "wasm32"))]
  relative_ids: HashSet<TemplateId>,
  entries: HashMap<TemplateId, Entry>,
  pub(crate) resolved: Arc<ResolvedCache>,
  ledger: IntegrityLedger,
  pub(crate) compiler: TemplateCompiler,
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
      evict_list: Chain::new(),
      unbound_list: Chain::new(),
      waiting_parents_by_dep: HashMap::new(),
      waiting_deps_by_parent: HashMap::new(),
      waiting_order: Chain::new(),
      #[cfg(not(target_arch = "wasm32"))]
      waiting_dir_index: HashMap::new(),
      #[cfg(not(target_arch = "wasm32"))]
      waiting_relative_deps: HashSet::new(),
      bound_paths: 0,
      max_artifacts: DEFAULT_MAX_ARTIFACTS,
      path_to_id: HashMap::new(),
      #[cfg(not(target_arch = "wasm32"))]
      dir_index: HashMap::new(),
      #[cfg(not(target_arch = "wasm32"))]
      relative_ids: HashSet::new(),
      entries: HashMap::new(),
      resolved: Arc::new(ResolvedCache::default()),
      ledger: IntegrityLedger::new(),
      compiler: TemplateCompiler::new(),
      next_seq: 1,
      compile_count: 0,
      skip_count: AtomicU64::new(0),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn update_path_index(&mut self, id: TemplateId, path: &Path, add: bool) {
    if path.is_relative() {
      let _ = if add { self.relative_ids.insert(id) } else { self.relative_ids.remove(&id) };
    }
    for anc in path.ancestors().filter(|a| !a.as_os_str().is_empty()) {
      if add {
        self.dir_index.entry(anc.to_path_buf()).or_default().insert(id);
      } else {
        set_map_remove(&mut self.dir_index, anc, &id);
      }
    }
  }
  #[cfg(target_arch = "wasm32")]
  fn update_path_index(&mut self, _id: TemplateId, _path: &Path, _add: bool) {}
  #[cfg(not(target_arch = "wasm32"))]
  fn update_waiting_dir_index(&mut self, dep_path: &Arc<Path>, add: bool) {
    if dep_path.is_relative() {
      let _ = if add { self.waiting_relative_deps.insert(Arc::clone(dep_path)) } else { self.waiting_relative_deps.remove(dep_path) };
    }
    for anc in dep_path.ancestors().filter(|a| !a.as_os_str().is_empty()) {
      if add {
        self.waiting_dir_index.entry(anc.to_path_buf()).or_default().insert(Arc::clone(dep_path));
      } else {
        set_map_remove(&mut self.waiting_dir_index, anc, dep_path);
      }
    }
  }
  #[cfg(target_arch = "wasm32")]
  fn update_waiting_dir_index(&mut self, _dep_path: &Arc<Path>, _add: bool) {}
  fn max_unbound(&self) -> usize {
    self.max_artifacts.saturating_mul(2)
  }
  pub fn set_max_artifacts(&mut self, cap: usize) {
    self.max_artifacts = cap.max(1);
    self.evict_paths_to(self.max_artifacts);
    let max_unbound = self.max_unbound();
    self.prune_unbound_to(max_unbound);
    self.evict_waiting_to(max_unbound);
  }
  pub fn set_max_scoped(&mut self, cap: usize) {
    self.resolved.set_max_scoped(cap);
  }
  fn enqueue_unbound(&mut self, id: TemplateId) {
    if let Some(e) = self.entries.get_mut(&id) {
      chain_touch(&mut self.unbound_list, &mut e.queue_idx, id);
    }
  }
  fn finish_unbound_many(&mut self, ids: impl IntoIterator<Item = TemplateId>) {
    let mut queued = false;
    for id in ids {
      self.prune_if_orphan(id);
      if self.entries.contains_key(&id) {
        self.enqueue_unbound(id);
        queued = true;
      }
    }
    if queued {
      self.prune_unbound_to(self.max_unbound());
    }
  }
  fn evict_waiting_to(&mut self, cap: usize) {
    while self.waiting_order.len() > cap {
      let Some((parent, dep_path)) = self.waiting_order.pop_front() else { break };
      map_remove_nested(&mut self.waiting_deps_by_parent, &parent, &dep_path);
      if self.waiting_parents_by_dep.get_mut(&dep_path).is_some_and(|s| s.remove(&parent) && s.is_empty()) {
        self.waiting_parents_by_dep.remove(&dep_path);
        self.update_waiting_dir_index(&dep_path, false);
      }
    }
  }
  fn add_waiting_dep(&mut self, parent: TemplateId, dep_path: Arc<Path>) {
    if let Some(&key) = self.waiting_deps_by_parent.get(&parent).and_then(|m| m.get(&dep_path)) {
      self.waiting_order.move_to_back(key);
      return;
    }
    let cap = self.max_unbound();
    if cap == 0 {
      return;
    }
    self.evict_waiting_to(cap.saturating_sub(1));
    let key = self.waiting_order.push_back((parent, Arc::clone(&dep_path)));
    self.waiting_deps_by_parent.entry(parent).or_default().insert(Arc::clone(&dep_path), key);
    let parents = self.waiting_parents_by_dep.entry(Arc::clone(&dep_path)).or_default();
    let is_new = parents.is_empty();
    parents.insert(parent);
    if is_new {
      self.update_waiting_dir_index(&dep_path, true);
    }
  }
  fn clear_waiting_deps(&mut self, parent: TemplateId) {
    if let Some(dep_paths) = self.waiting_deps_by_parent.remove(&parent) {
      for (dep_path, key) in dep_paths {
        self.waiting_order.remove(key);
        if self.waiting_parents_by_dep.get_mut(&dep_path).is_some_and(|s| s.remove(&parent) && s.is_empty()) {
          self.waiting_parents_by_dep.remove(&dep_path);
          self.update_waiting_dir_index(&dep_path, false);
        }
      }
    }
  }
  fn take_waiting_parents(&mut self, dep_path: &Path) -> Vec<TemplateId> {
    let Some((dep_key, waiters)) = self.waiting_parents_by_dep.remove_entry(dep_path) else {
      return Vec::new();
    };
    self.update_waiting_dir_index(&dep_key, false);
    for &parent_id in &waiters {
      if let Some(key) = self.waiting_deps_by_parent.get_mut(&parent_id).and_then(|m| m.remove(&dep_key)) {
        self.waiting_order.remove(key);
        if self.waiting_deps_by_parent.get(&parent_id).is_some_and(HashMap::is_empty) {
          self.waiting_deps_by_parent.remove(&parent_id);
        }
      }
    }
    waiters.into_iter().collect()
  }
  fn prune_unbound_entry(&mut self, tid: TemplateId) {
    let Some((dep_path, rdeps)) = self.entries.get_mut(&tid).filter(|e| e.hash.is_none()).map(|e| (Arc::clone(&e.path), std::mem::take(&mut e.rdeps))) else {
      return;
    };
    if !rdeps.is_empty() {
      self.invalidate_reverse(rdeps.iter().copied());
    }
    for parent in rdeps {
      if let Some(p) = self.entries.get_mut(&parent) {
        p.deps.remove(&tid);
        if p.hash.is_some() {
          self.add_waiting_dep(parent, Arc::clone(&dep_path));
        }
      }
    }
    self.set_dependencies_inner(tid, HashSet::new());
    self.prune_if_orphan(tid);
  }
  fn prune_unbound_to(&mut self, target: usize) {
    while self.entries.len().saturating_sub(self.bound_paths) > target {
      let Some(tid) = self.unbound_list.pop_front() else { break };
      if let Some(e) = self.entries.get_mut(&tid) {
        e.queue_idx = None;
      }
      self.prune_unbound_entry(tid);
    }
  }
  pub fn max_artifacts(&self) -> usize {
    self.max_artifacts
  }
  pub fn scoped_resolved_max_shard_len(&self) -> usize {
    self.resolved.max_scoped_shard_len()
  }
  pub fn entry_count(&self) -> usize {
    self.entries.len()
  }
  pub fn get_by_id(&self, id: TemplateId) -> Option<Arc<CompiledTemplate>> {
    let entry = self.entries.get(&id)?;
    let a = self.artifacts.get(&entry.hash?)?;
    entry.touch();
    Some(Arc::clone(&a.tpl))
  }
  fn artifact_tpl(&self, hash: &Blake3Hash) -> Option<Arc<CompiledTemplate>> {
    self.artifacts.get(hash).map(|a| Arc::clone(&a.tpl))
  }
  fn lookup_id(&self, path: &Path) -> Option<TemplateId> {
    self.path_to_id.get(normalize_path_cow(path).as_ref()).copied()
  }
  pub fn get_by_path(&self, p: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
    self.get_by_id(self.lookup_id(p.as_ref())?)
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
  pub(crate) fn compile_and_commit_with<Ctx>(
    ctx: &mut Ctx, compiler: &TemplateCompiler, path: &Path, source: &str, lookup: impl FnOnce(&mut Ctx, &Path, Blake3Hash) -> Result<Option<Arc<CompiledTemplate>>, CacheUpdateOutcome>,
    commit: impl FnOnce(&mut Ctx, &Path, Blake3Hash, Arc<CompiledTemplate>) -> CacheUpdateOutcome,
  ) -> Result<CacheUpdateOutcome, TemplateError> {
    compiler.check_source_size(source)?;
    let norm = normalize_path(path);
    let hash = compute_template_hash(source, &PropSchema::new());
    let tpl = match lookup(ctx, &norm, hash) {
      Err(unchanged) => return Ok(unchanged),
      Ok(Some(existing)) => existing,
      Ok(None) => Arc::new(compiler.compile(source)?),
    };
    Ok(commit(ctx, &norm, hash, tpl))
  }
  pub(crate) fn lookup_for_compile(&self, norm: &Path, hash: Blake3Hash) -> Result<Option<Arc<CompiledTemplate>>, CacheUpdateOutcome> {
    match self.lookup_unchanged(norm, hash) {
      Some(outcome) => Err(outcome),
      None => Ok(self.artifact_tpl(&hash)),
    }
  }
  pub fn compile_and_insert(&mut self, path: impl AsRef<Path>, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    let compiler = self.compiler;
    Self::compile_and_commit_with(self, &compiler, path.as_ref(), source, |this, n, h| this.lookup_for_compile(n, h), |this, n, h, tpl| this.commit_compiled(n, h, tpl))
  }
  fn invalidate_resolved(&self, ids: &[TemplateId]) {
    self.resolved.invalidate_paths(ids.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_ref())));
  }
  fn invalidate_reverse(&self, roots: impl IntoIterator<Item = TemplateId>) {
    let affected = self.reverse_dependents_many(roots);
    self.invalidate_resolved(&affected);
  }
  fn link_dep(&mut self, parent: TemplateId, dep: TemplateId) {
    if let Some(p) = self.entries.get_mut(&parent) {
      p.deps.insert(dep);
    }
    if let Some(d) = self.entries.get_mut(&dep) {
      d.rdeps.insert(parent);
    }
  }
  pub fn add_dependency(&mut self, parent: TemplateId, dep: TemplateId) {
    if parent == dep || !self.entries.contains_key(&parent) || !self.entries.contains_key(&dep) {
      return;
    }
    self.link_dep(parent, dep);
    self.invalidate_reverse([parent]);
  }
  fn evict_root_ids(&mut self, roots: impl IntoIterator<Item = TemplateId>) -> Vec<TemplateId> {
    let evicted = self.reverse_dependents_many(roots);
    if !evicted.is_empty() {
      self.evict_ids(&evicted);
    }
    evicted
  }
  pub(crate) fn evict_paths(&mut self, paths: &[Option<&Path>]) -> Vec<TemplateId> {
    let mut ids = Vec::new();
    for p in paths.iter().flatten() {
      let norm = normalize_path_cow(p);
      if let Some(&id) = self.path_to_id.get(norm.as_ref()) {
        ids.push(id);
      }
      ids.extend(self.take_waiting_parents(norm.as_ref()));
    }
    self.evict_root_ids(ids)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn has_dir_prefixes(&self, prefixes: &[Option<&Path>]) -> bool {
    prefixes.iter().flatten().any(|p| self.dir_index.get(*p).is_some_and(|s| !s.is_empty()) || self.waiting_dir_index.get(*p).is_some_and(|s| !s.is_empty()))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn evict_dir_prefixes(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Vec<TemplateId> {
    let mut ids: Vec<_> =
      include_relative.then(|| self.relative_ids.iter().copied()).into_iter().flatten().chain(prefixes.iter().flatten().filter_map(|p| self.dir_index.get(*p)).flatten().copied()).collect();
    let waiting_deps: Vec<Arc<Path>> = include_relative
      .then(|| self.waiting_relative_deps.iter().cloned())
      .into_iter()
      .flatten()
      .chain(prefixes.iter().flatten().filter_map(|p| self.waiting_dir_index.get(*p)).flatten().cloned())
      .collect();
    for dep in waiting_deps {
      ids.extend(self.take_waiting_parents(&dep));
    }
    self.evict_root_ids(ids)
  }
  fn remove_entry(&mut self, id: TemplateId) -> Option<Entry> {
    let e = self.entries.remove(&id)?;
    if let Some(key) = e.queue_idx {
      (if e.hash.is_some() { &mut self.evict_list } else { &mut self.unbound_list }).remove(key);
    }
    self.clear_waiting_deps(id);
    self.path_to_id.remove(&e.path);
    self.update_path_index(id, &e.path, false);
    Some(e)
  }
  fn prune_if_orphan(&mut self, id: TemplateId) {
    if self.entries.get(&id).is_some_and(|e| e.rdeps.is_empty() && e.hash.is_none()) {
      self.remove_entry(id);
    }
  }
  fn evict_paths_to(&mut self, target: usize) {
    let (mut detached, mut detached_paths, mut cleared_ref) = (Vec::new(), Vec::new(), false);
    let mut skips = 0usize;
    while self.bound_paths > target {
      let Some(tid) = self.evict_list.pop_front() else { break };
      let Some(entry) = self.entries.get_mut(&tid) else { continue };
      entry.queue_idx = None;
      if target > 0 && skips < MAX_CLOCK_SECOND_CHANCES && entry.referenced.swap(false, AtomicOrdering::AcqRel) {
        cleared_ref = true;
        skips += 1;
        entry.queue_idx = Some(self.evict_list.push_back(tid));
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
    if cleared_ref {
      self.resolved.eviction_epoch.fetch_add(1, AtomicOrdering::Release);
    }
    if !detached.is_empty() {
      let affected = self.reverse_dependents_many(detached.iter().copied());
      self.resolved.invalidate_paths(detached_paths.iter().map(Arc::as_ref).chain(affected.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_ref()))));
      self.finish_unbound_many(detached);
    }
  }
  fn release_ref(&mut self, id: TemplateId, hash: Blake3Hash) {
    if self.artifacts.get_mut(&hash).is_some_and(|a| a.ids.remove(&id) && a.ids.is_empty()) {
      self.artifacts.remove(&hash);
    }
  }
  fn bind(&mut self, id: TemplateId, path: &Path, hash: Blake3Hash, tpl: &Arc<CompiledTemplate>) {
    let mut prev = None;
    if let Some(e) = self.entries.get_mut(&id) {
      e.referenced.store(false, AtomicOrdering::Release);
      if e.hash.is_none() {
        if let Some(key) = e.queue_idx.take() {
          self.unbound_list.remove(key);
        }
        e.queue_idx = Some(self.evict_list.push_back(id));
        self.bound_paths += 1;
        e.hash = Some(hash);
      } else {
        chain_touch(&mut self.evict_list, &mut e.queue_idx, id);
        if e.hash != Some(hash) {
          prev = e.hash.replace(hash);
        }
      }
    }
    if let Some(p) = prev {
      self.release_ref(id, p);
    }
    self.artifacts.entry(hash).or_insert_with(|| Artifact { tpl: Arc::clone(tpl), ids: HashSet::new() }).ids.insert(id);
    self.clear_waiting_deps(id);
    let mut deps = HashSet::new();
    let mut dep_paths = Vec::new();
    for imp in &tpl.imports {
      if let Some(p) = resolve_rel(path, &imp.path) {
        let dep_id = self.intern_path_bounded(p.clone());
        if dep_id != id {
          deps.insert(dep_id);
          dep_paths.push((dep_id, p));
        }
      }
    }
    for (dep_id, dep_pb) in dep_paths {
      if !self.entries.contains_key(&dep_id) {
        self.add_waiting_dep(id, Arc::from(dep_pb));
      }
    }
    self.set_dependencies_inner(id, deps);
    for parent_id in self.take_waiting_parents(path) {
      if parent_id != id && self.entries.get(&parent_id).is_some_and(|e| e.hash.is_some()) {
        self.link_dep(parent_id, id);
      }
    }
    self.invalidate_reverse([id]);
  }
  fn reverse_dependents_many(&self, roots: impl IntoIterator<Item = TemplateId>) -> Vec<TemplateId> {
    let (mut seen, mut q, mut out) = (HashSet::new(), VecDeque::new(), Vec::new());
    for root in roots {
      if seen.insert(root) {
        q.push_back(root);
      }
    }
    while let Some(cur) = q.pop_front() {
      out.push(cur);
      for &p in self.entries.get(&cur).into_iter().flat_map(|e| &e.rdeps) {
        if seen.insert(p) {
          q.push_back(p);
        }
      }
    }
    out
  }
  fn intern_path_raw(&mut self, pb: PathBuf) -> TemplateId {
    if let Some(&id) = self.path_to_id.get(pb.as_path()) {
      return id;
    }
    let id = TemplateId(self.next_seq);
    self.next_seq += 1;
    let path: Arc<Path> = Arc::from(pb);
    self.update_path_index(id, &path, true);
    self.path_to_id.insert(Arc::clone(&path), id);
    self.entries.insert(id, Entry::new(path));
    id
  }
  fn intern_path_bounded(&mut self, pb: PathBuf) -> TemplateId {
    if let Some(&id) = self.path_to_id.get(pb.as_path()) {
      return id;
    }
    self.prune_unbound_to(self.max_unbound().saturating_sub(1));
    let id = self.intern_path_raw(pb);
    self.enqueue_unbound(id);
    id
  }
  pub fn intern_path(&mut self, path: impl AsRef<Path>) -> TemplateId {
    self.intern_path_bounded(normalize_path(path.as_ref()))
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
    let mut stack: Vec<_> = old_deps.into_iter().filter(|d| !deps.contains(d)).map(|d| (parent, d)).collect();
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
    if !self.entries.contains_key(&parent) {
      return;
    }
    self.set_dependencies_inner(parent, deps);
    self.invalidate_reverse([parent]);
  }
  fn detach_bound(&mut self, id: TemplateId, skip_if_hash: Option<Blake3Hash>, clear_waiters: bool) -> Option<Blake3Hash> {
    let e = self.entries.get_mut(&id)?;
    let h = (e.hash != skip_if_hash).then(|| e.hash.take()).flatten()?;
    if let Some(key) = e.queue_idx.take() {
      self.evict_list.remove(key);
    }
    self.bound_paths -= 1;
    if clear_waiters {
      self.clear_waiting_deps(id);
    }
    Some(h)
  }
  fn evict_ids(&mut self, evicted: &[TemplateId]) {
    for &id in evicted {
      let prev = self.detach_bound(id, None, true);
      if let Some(h) = prev {
        self.release_ref(id, h);
      }
      let _ = self.ledger.append("template.invalidate", prev.unwrap_or(Blake3Hash::ZERO));
    }
    self.invalidate_resolved(evicted);
    evicted.iter().for_each(|&id| self.set_dependencies_inner(id, HashSet::new()));
    self.finish_unbound_many(evicted.iter().copied());
  }
  pub fn invalidate(&mut self, root: TemplateId) -> Vec<TemplateId> {
    self.evict_root_ids([root])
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
  pub(crate) fn commit_compiled(&mut self, norm: &Path, hash: Blake3Hash, compiled: Arc<CompiledTemplate>) -> CacheUpdateOutcome {
    if let Some(outcome) = self.lookup_unchanged(norm, hash) {
      return outcome;
    }
    let (template, dedup) = match self.artifacts.get(&hash) {
      Some(a) => (Arc::clone(&a.tpl), true),
      None => (compiled, false),
    };
    if let Some(&existing_id) = self.path_to_id.get(norm)
      && let Some(prev_hash) = self.detach_bound(existing_id, Some(hash), false)
    {
      self.release_ref(existing_id, prev_hash);
    }
    self.compile_count += u64::from(!dedup);
    self.evict_paths_to(self.max_artifacts.saturating_sub(1));
    let id = self.intern_path_raw(norm.to_path_buf());
    self.bind(id, norm, hash, &template);
    let _ = self.ledger.append(if dedup { "template.deduplicate" } else { "template.compile" }, hash);
    CacheUpdateOutcome { status: if dedup { CacheStatus::Deduplicated } else { CacheStatus::Compiled }, id, hash, template }
  }
  pub fn reload_source(&mut self, path: impl AsRef<Path>, new_source: &str) -> Result<(CacheUpdateOutcome, Vec<TemplateId>), TemplateError> {
    let outcome = self.compile_and_insert(path, new_source)?;
    if outcome.status == CacheStatus::Unchanged {
      return Ok((outcome, Vec::new()));
    }
    let affected = self.reverse_dependents_many([outcome.id]);
    self.evict_ids(&affected[1..]);
    let _ = self.ledger.append("template.reload", outcome.hash);
    Ok((outcome, affected))
  }
  fn lookup_node(&self, path: &Path, normalized: bool) -> Option<ResolvedNode> {
    let id = if normalized { self.path_to_id.get(path).copied()? } else { self.lookup_id(path)? };
    let entry = self.entries.get(&id)?;
    let a = self.artifacts.get(&entry.hash?)?;
    entry.touch();
    Some((id, Arc::clone(&entry.path), Arc::clone(&entry.referenced), Arc::clone(&a.tpl)))
  }
  fn resolve_graph_locked(&self, resolved: &ResolvedCache, root: Option<ResolvedNode>, namespace: Option<&Path>, ver: u64) -> Result<ResolvedGraph, TemplateError> {
    let (mut by_path, mut hash_to_path, mut flat, mut flat_paths) = (ScopedByPath::new(), HashMap::new(), ComponentLibrary::new(), HashMap::new());
    let (mut touch_flags, mut seen, mut visited, mut queue) = (Vec::new(), HashSet::new(), HashSet::new(), VecDeque::new());
    let mut enqueue = |q: &mut VecDeque<_>, path: Arc<Path>, tpl: Arc<CompiledTemplate>| {
      record_hash_path(&mut hash_to_path, tpl.hash, &path);
      if visited.insert(Arc::clone(&path)) {
        q.push_back((path, tpl));
      }
    };
    let root_path = if let Some((rid, rpath, rref, rtpl)) = root {
      seen.insert(rid);
      touch_flags.push(rref);
      enqueue(&mut queue, Arc::clone(&rpath), rtpl);
      Some(rpath)
    } else {
      for (_, &id) in self.evict_list.iter() {
        if let Some(e) = self.entries.get(&id)
          && let Some(tpl) = e.hash.and_then(|h| self.artifacts.get(&h)).map(|a| Arc::clone(&a.tpl))
        {
          enqueue(&mut queue, Arc::clone(&e.path), tpl);
        }
      }
      None
    };
    while let Some((cur_path, cur_tpl)) = queue.pop_front() {
      if cur_tpl.imports.is_empty() {
        continue;
      }
      let mut local = HashMap::new();
      for imp in &cur_tpl.imports {
        let Some(dep_pb) = resolve_import_path(&cur_path, &imp.path, namespace)? else { continue };
        let Some((dep_id, dep_path, dep_ref, dep_tpl)) = self.lookup_node(&dep_pb, true) else { continue };
        let imp_name: Arc<str> = Arc::from(imp.name.as_str());
        if root_path.as_deref().is_none_or(|rp| rp == cur_path.as_ref()) {
          flat.insert(imp.name.clone(), Arc::clone(&dep_tpl));
          flat_paths.insert(Arc::clone(&imp_name), (dep_tpl.hash, Arc::clone(&dep_path)));
        }
        local.insert(imp_name, (Arc::clone(&dep_path), Arc::clone(&dep_tpl)));
        if root_path.is_some() && seen.insert(dep_id) {
          touch_flags.push(dep_ref);
        }
        enqueue(&mut queue, dep_path, dep_tpl);
      }
      if !local.is_empty() {
        by_path.insert(cur_path, local);
      }
    }
    Ok(ResolvedGraph {
      components: Arc::new(flat),
      scoped: Arc::new(ScopedComponents { root: root_path, by_path, hash_to_path, flat_paths }),
      touch_flags: Arc::from(touch_flags),
      touched_epoch: AtomicU64::new(resolved.eviction_epoch.load(AtomicOrdering::Acquire)),
      cache_version: ver,
    })
  }
  pub(crate) fn resolve_for_render_cached(cache: &RwLock<Self>, resolved: &ResolvedCache, path: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    let norm = normalize_path_cow(path);
    if let Some(hit) = resolved.get(&norm, namespace) {
      return Ok(hit);
    }
    let shard_idx = shard_index(norm.as_ref());
    let not_found = || TemplateError::Cache(format!("template `{}` not found in cache", path.display()));
    let (ver, entry_path, tpl, graph) = {
      let guard = lock::read(cache);
      let ver = resolved.shard_version(shard_idx);
      let (id, entry_path, entry_ref, tpl) = guard.lookup_node(norm.as_ref(), true).ok_or_else(not_found)?;
      let graph = guard.resolve_graph_locked(resolved, Some((id, Arc::clone(&entry_path), entry_ref, Arc::clone(&tpl))), namespace, ver)?;
      (ver, entry_path, tpl, graph)
    };
    #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
    let inline_safe = is_inline_safe(&tpl, &graph);
    let entry = Arc::new(ResolvedEntry {
      tpl,
      graph,
      #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
      inline_safe,
    });
    resolved.insert_if_version(shard_idx, entry_path, namespace, Arc::clone(&entry), ver);
    Ok(entry)
  }
  pub(crate) fn resolve_all_components_cached(cache: &RwLock<Self>, resolved: &ResolvedCache) -> Arc<ResolvedGraph> {
    if let Some(hit) = resolved.get_all() {
      return hit;
    }
    let (ver, graph) = {
      let guard = lock::read(cache);
      let ver = resolved.all_version.load(AtomicOrdering::Acquire);
      let graph = guard.resolve_graph_locked(resolved, None, None, ver).unwrap_or_default();
      (ver, graph)
    };
    let graph = Arc::new(graph);
    if resolved.all_version.load(AtomicOrdering::Acquire) == ver {
      resolved.store_all(Arc::clone(&graph));
    }
    graph
  }
}

fn record_hash_path(map: &mut HashMap<Blake3Hash, Option<Arc<Path>>>, hash: Blake3Hash, path: &Arc<Path>) {
  map
    .entry(hash)
    .and_modify(|slot| {
      if slot.as_deref() != Some(path.as_ref()) {
        *slot = None;
      }
    })
    .or_insert_with(|| Some(Arc::clone(path)));
}

pub(crate) fn normalize_path_cow(path: &Path) -> Cow<'_, Path> {
  let b = path.as_os_str().as_encoded_bytes();
  let needs_norm = b == b"." || b.starts_with(b"./") || (b.len() > 1 && b.ends_with(b"/")) || b.windows(2).any(|w| w == b"//" || w == b"/.") || (cfg!(windows) && b.contains(&b'\\'));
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
  if raw.starts_with(['/', '\\']) || raw.contains(['\\', '\0']) {
    return Err(TemplateError::Cache(format!("{label} `{raw}` is not allowed within namespace `{}`", ns.display())));
  }
  Ok(raw)
}

fn resolve_import_path(cur_path: &Path, spec: &str, namespace: Option<&Path>) -> Result<Option<PathBuf>, TemplateError> {
  let Some(ns) = namespace else { return Ok(resolve_rel(cur_path, spec)) };
  check_confined_rel(spec, ns, "template import")?;
  if !spec.starts_with("./") && !spec.starts_with("../") && spec != "." && spec != ".." {
    return Ok(None);
  }
  let dep_path = normalize_path(&cur_path.parent().unwrap_or(Path::new("")).join(spec));
  (dep_path.starts_with(ns) && dep_path != ns).then_some(Some(dep_path)).ok_or_else(|| TemplateError::Cache(format!("template import `{spec}` escapes namespace `{}`", ns.display())))
}
