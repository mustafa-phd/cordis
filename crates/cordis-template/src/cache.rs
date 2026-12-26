use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Component as PathComp, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};

use arc_swap::ArcSwapOption;
use cordis_core::lock;
use cordis_integrity::{Blake3Hash, IntegrityLedger};
use serde::{Deserialize, Serialize};

use crate::compiler::TemplateCompiler;
use crate::error::TemplateError;
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use crate::ir::DEFAULT_MAX_COMPONENT_DEPTH;
use crate::ir::{CompiledTemplate, ComponentLibrary, PropSchema, compute_template_hash};
use crate::render::{ResolvedCall, ResolvedNodePlan, ResolvedPlan, ScopedComponents, build_prop_map};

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

#[derive(Default)]
pub(crate) struct ResolvedGraph {
  components: Arc<ComponentLibrary>,
  scoped: Arc<ScopedComponents>,
}
impl ResolvedGraph {
  #[inline]
  pub(crate) fn components(&self) -> &Arc<ComponentLibrary> {
    &self.components
  }
  #[inline]
  pub(crate) fn scoped(&self) -> &Arc<ScopedComponents> {
    &self.scoped
  }
}

pub(crate) struct ResolvedEntry {
  tpl: Arc<CompiledTemplate>,
  graph: ResolvedGraph,
  plan: ResolvedPlan,
  has_host_call: bool,
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  inline_safe: bool,
}
impl ResolvedEntry {
  #[inline]
  pub(crate) fn tpl(&self) -> &Arc<CompiledTemplate> {
    &self.tpl
  }
  #[inline]
  pub(crate) fn graph(&self) -> &ResolvedGraph {
    &self.graph
  }
  #[inline]
  pub(crate) fn plan(&self) -> Option<&ResolvedPlan> {
    (!self.plan.nodes.is_empty()).then_some(&self.plan)
  }
  #[inline]
  pub(crate) fn has_host_call(&self) -> bool {
    self.has_host_call
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  #[inline]
  pub(crate) fn inline_safe(&self) -> bool {
    self.inline_safe
  }
}

fn build_resolved_plan(tpl: &Arc<CompiledTemplate>, root_path: Option<Arc<Path>>, graph: &ResolvedGraph) -> ResolvedPlan {
  if !tpl.summary_flags().2 {
    return ResolvedPlan::default();
  }
  let mut nodes: Vec<ResolvedNodePlan> = Vec::with_capacity(4);
  nodes.push(ResolvedNodePlan { tpl: Arc::clone(tpl), path: root_path.clone(), children: Vec::new() });
  let mut cur = 0usize;
  while cur < nodes.len() {
    if !nodes[cur].tpl.summary_flags().2 {
      cur += 1;
      continue;
    }
    let cur_tpl = Arc::clone(&nodes[cur].tpl);
    let cur_path = nodes[cur].path.clone();
    let Ok(prog) = cur_tpl.exec_program() else {
      cur += 1;
      continue;
    };
    let count = prog.component_count();
    if count == 0 {
      cur += 1;
      continue;
    }
    let scope_map = (!cur_tpl.imports.is_empty()).then(|| cur_path.as_deref().and_then(|p| graph.scoped.scope_map(p))).flatten();
    let allow_flat = !(cur_path.is_some() && root_path.as_deref() != cur_path.as_deref());
    let mut children = Vec::with_capacity(count);
    for idx in 0..count {
      let (name, comp_props, _, has_dup_props, has_props_key) = prog.component(idx as u32);
      let resolved = scope_map
        .and_then(|m| m.get(name))
        .map(|(dp, dt)| (Some(Arc::clone(dp)), Arc::clone(dt)))
        .or_else(|| allow_flat.then(|| graph.components.get(name).map(|dt| (graph.scoped.resolve_fallback_arc_path(name, &dt.hash), Arc::clone(dt)))).flatten());
      let call = resolved.map(|(child_path, child_tpl)| {
        let prop_map = if !has_dup_props && !has_props_key && comp_props.len() > 1 {
          child_tpl.exec_program().ok().and_then(|cprog| build_prop_map(prog, comp_props, cprog, has_dup_props, has_props_key))
        } else {
          None
        };
        let ptr = Arc::as_ptr(&child_tpl);
        let node_idx = if let Some(existing) = nodes.iter().position(|n| Arc::as_ptr(&n.tpl) == ptr && n.path.as_deref() == child_path.as_deref()) {
          existing as u32
        } else {
          let next_idx = nodes.len() as u32;
          nodes.push(ResolvedNodePlan { tpl: child_tpl, path: child_path, children: Vec::new() });
          next_idx
        };
        ResolvedCall { node_idx, prop_map }
      });
      children.push(call);
    }
    nodes[cur].children = children;
    cur += 1;
  }
  ResolvedPlan { nodes }
}

fn graph_has_host_call(tpl: &CompiledTemplate, graph: &ResolvedGraph) -> bool {
  tpl.summary_flags().0 || graph.components.values().any(|c| c.summary_flags().0) || graph.scoped.any_scoped_component(|c| c.summary_flags().0)
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
fn for_each_component_name(ops: &[crate::ir::IrOp], mut f: impl FnMut(&str) -> bool) -> bool {
  use crate::ir::IrOp;
  let mut stack = vec![ops];
  while let Some(slice) = stack.pop() {
    for op in slice {
      match op {
        IrOp::ComponentCall { name, slots, .. } => {
          if !f(name) {
            return false;
          }
          stack.extend(slots.values().map(Vec::as_slice));
        }
        IrOp::Conditional { branches, else_ops } => {
          stack.push(else_ops);
          stack.extend(branches.iter().map(|(_, _, b)| b.as_slice()));
        }
        IrOp::Loop { body, else_ops, .. } => {
          stack.push(else_ops);
          stack.push(body);
        }
        IrOp::SlotOutlet { fallback, .. } => stack.push(fallback),
        IrOp::SanitizedAttr { parts, .. } | IrOp::GuardedAttr { parts, .. } => stack.push(parts),
        IrOp::StaticHtml(_) | IrOp::TextExpr { .. } | IrOp::RawExpr { .. } => {}
      }
    }
  }
  true
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
fn is_inline_safe(tpl: &CompiledTemplate, g: &ResolvedGraph) -> bool {
  fn visit<'a>(
    g: &'a ResolvedGraph, p: Option<&'a Path>, t: &'a CompiledTemplate, act: &mut Vec<*const CompiledTemplate>, seen: &mut HashSet<*const CompiledTemplate>, ops: &mut usize, bytes: &mut usize,
  ) -> bool {
    let (ptr, (has_host_call, has_loop, has_component_call, op_count)) = (std::ptr::from_ref(t), t.summary_flags());
    *bytes = bytes.saturating_add(t.estimated_size);
    *ops = ops.saturating_add(op_count);
    if act.len() > DEFAULT_MAX_COMPONENT_DEPTH || act.contains(&ptr) || has_host_call || has_loop || *bytes > 16 * 1024 || *ops > 256 {
      return false;
    }
    seen.insert(ptr);
    act.push(ptr);
    let ok = if !has_component_call {
      true
    } else {
      for_each_component_name(&t.ops, |name| {
        let hit = p
          .and_then(|cp| g.scoped.scope_map(cp))
          .and_then(|m| m.get(name))
          .map(|(dp, dt)| (Some(dp.as_ref()), dt.as_ref()))
          .or_else(|| (p.is_none() || g.scoped.root() == p).then(|| g.components.get(name).map(|dt| (g.scoped.resolve_fallback_path(name, &dt.hash), dt.as_ref()))).flatten());
        hit.is_some_and(|(cp, ct)| visit(g, cp, ct, act, seen, ops, bytes))
      })
    };
    act.pop();
    ok
  }
  let (mut act, mut seen, mut ops, mut bytes) = (Vec::new(), HashSet::new(), 0, 0);
  let check_unvisited = |c: &CompiledTemplate, seen: &mut HashSet<*const CompiledTemplate>| {
    !seen.insert(std::ptr::from_ref(c)) || {
      let (has_host_call, has_loop, _, _) = c.summary_flags();
      !has_host_call && !has_loop
    }
  };
  visit(g, g.scoped.root(), tpl, &mut act, &mut seen, &mut ops, &mut bytes)
    && g.components.values().all(|c| check_unvisited(c.as_ref(), &mut seen))
    && g.scoped.all_scoped_components(|c| check_unvisited(c, &mut seen))
}

#[inline]
fn path_shard_idx(path: &Path) -> usize {
  let mut h: u64 = 0xcbf2_9ce4_8422_2325;
  for &b in path.as_os_str().as_encoded_bytes() {
    h ^= u64::from(b);
    h = h.wrapping_mul(0x0000_0100_0000_01b3);
  }
  ((h ^ (h >> 32)) as usize) & (RESOLVED_SHARDS - 1)
}

type ScopedNsMap = HashMap<Arc<Path>, (u64, Arc<ResolvedEntry>)>;
type ScopedPathMap = HashMap<Arc<Path>, ScopedNsMap>;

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
    while self.scoped_count > cap {
      let Some((seq, path, ns)) = self.scoped_order.pop_front() else {
        break;
      };
      if let Some(by_ns) = self.scoped.get_mut(&path)
        && by_ns.get(&ns).is_some_and(|(s, _)| *s == seq)
      {
        by_ns.remove(&ns);
        self.scoped_count -= 1;
        if by_ns.is_empty() {
          self.scoped.remove(&path);
        }
      }
    }
    if self.scoped_count == 0 {
      self.scoped_order.clear();
    } else if self.scoped_order.len() > cap.saturating_mul(4).max(32) {
      let scoped = &self.scoped;
      self.scoped_order.retain(|(seq, path, ns)| scoped.get(path).and_then(|m| m.get(ns)).is_some_and(|(s, _)| *s == *seq));
    }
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

struct ShardSlot {
  data: RwLock<ResolvedShard>,
  resolve_lock: Mutex<()>,
}
impl Default for ShardSlot {
  fn default() -> Self {
    Self { data: RwLock::new(ResolvedShard::default()), resolve_lock: Mutex::new(()) }
  }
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
  pub(crate) fn set_max_scoped(&self, cap: usize) {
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
  pub(crate) fn with_last_hit<R>(&self, raw_path: &Path, f: impl FnOnce(&ResolvedEntry) -> R) -> Option<R> {
    let ver = self.version.load(AtomicOrdering::Acquire);
    let guard = self.last.load();
    if let Some(last) = guard.as_deref()
      && last.0 == ver
      && last.1.as_os_str() == raw_path.as_os_str()
    {
      return Some(f(&last.2));
    }
    None
  }
  #[inline]
  pub(crate) fn with_cached<R>(&self, norm_path: &Path, namespace: Option<&Path>, f: impl FnOnce(&ResolvedEntry) -> R) -> Option<R> {
    if namespace.is_none() {
      let ver = self.version.load(AtomicOrdering::Acquire);
      let guard = self.last.load();
      if let Some(last) = guard.as_deref()
        && last.0 == ver
        && last.1.as_ref() == norm_path
      {
        return Some(f(&last.2));
      }
    }
    let entry = {
      let shard = lock::read(&self.shards[path_shard_idx(norm_path)].data);
      match namespace {
        None => shard.unscoped.get(norm_path).cloned(),
        Some(ns) => shard.scoped.get(norm_path)?.get(ns).map(|(_, e)| Arc::clone(e)),
      }
    }?;
    Some(f(&entry))
  }
  #[inline]
  pub(crate) fn get(&self, norm_path: &Path, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    if namespace.is_none() {
      let ver = self.version.load(AtomicOrdering::Acquire);
      if let Some(last) = self.last.load().as_deref()
        && last.0 == ver
        && last.1.as_ref() == norm_path
      {
        return Some(Arc::clone(&last.2));
      }
    }
    let shard = lock::read(&self.shards[path_shard_idx(norm_path)].data);
    match namespace {
      None => shard.unscoped.get(norm_path).cloned(),
      Some(ns) => shard.scoped.get(norm_path)?.get(ns).map(|(_, e)| Arc::clone(e)),
    }
  }
  fn max_scoped_shard_len(&self) -> usize {
    self.shards.iter().map(|s| lock::read(&s.data).scoped_count).max().unwrap_or(0)
  }
  fn insert_if_version(&self, norm_path: Arc<Path>, namespace: Option<&Path>, entry: Arc<ResolvedEntry>, expected_ver: u64) {
    let idx = path_shard_idx(&norm_path);
    let mut shard = lock::write(&self.shards[idx].data);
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
        let seq = shard.scoped_seq;
        shard.scoped_seq = seq.wrapping_add(1);
        let ns_arc: Arc<Path> = Arc::from(ns);
        let by_ns = shard.scoped.entry(Arc::clone(&norm_path)).or_default();
        if by_ns.insert(Arc::clone(&ns_arc), (seq, entry)).is_none() {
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
  dir_index: HashMap<PathBuf, HashSet<Arc<Path>>>,
  #[cfg(not(target_arch = "wasm32"))]
  relative_paths: HashSet<Arc<Path>>,
  order: VecDeque<(u64, TemplateId, Arc<Path>)>,
  len: usize,
  next_seq: u64,
}
impl WaitingDeps {
  fn is_empty(&self) -> bool {
    self.len == 0
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn index_path(&mut self, path: &Arc<Path>) {
    for anc in path.ancestors().skip(1) {
      if !anc.as_os_str().is_empty() {
        if let Some(set) = self.dir_index.get_mut(anc) {
          set.insert(Arc::clone(path));
        } else {
          let mut set = HashSet::new();
          set.insert(Arc::clone(path));
          self.dir_index.insert(anc.to_path_buf(), set);
        }
      }
    }
    if path.is_relative() {
      self.relative_paths.insert(Arc::clone(path));
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn unindex_path(&mut self, path: &Path) {
    for anc in path.ancestors().skip(1) {
      if !anc.as_os_str().is_empty()
        && let Some(set) = self.dir_index.get_mut(anc)
      {
        set.remove(path);
        if set.is_empty() {
          self.dir_index.remove(anc);
        }
      }
    }
    if path.is_relative() {
      self.relative_paths.remove(path);
    }
  }
  fn add(&mut self, parent: TemplateId, dep_path: Arc<Path>, cap: usize) {
    if cap == 0 {
      return;
    }
    let seq = self.next_seq;
    self.next_seq = seq.wrapping_add(1);
    let paths = self.by_parent.entry(parent).or_default();
    if paths.insert(Arc::clone(&dep_path), seq).is_none() {
      self.len += 1;
      let is_new_path = !self.by_path.contains_key(&dep_path);
      self.by_path.entry(Arc::clone(&dep_path)).or_default().insert(parent);
      #[cfg(not(target_arch = "wasm32"))]
      if is_new_path {
        self.index_path(&dep_path);
      }
      #[cfg(target_arch = "wasm32")]
      let _ = is_new_path;
    }
    self.order.push_back((seq, parent, dep_path));
    self.prune_to(cap);
  }
  fn prune_to(&mut self, cap: usize) {
    while self.len > cap {
      let Some((seq, parent, dep_path)) = self.order.pop_front() else {
        break;
      };
      if let Some(paths) = self.by_parent.get_mut(&parent)
        && paths.get(&dep_path) == Some(&seq)
      {
        paths.remove(&dep_path);
        if paths.is_empty() {
          self.by_parent.remove(&parent);
        }
        let mut removed_key = false;
        if let Some(parents) = self.by_path.get_mut(&dep_path) {
          parents.remove(&parent);
          if parents.is_empty() {
            self.by_path.remove(&dep_path);
            removed_key = true;
          }
        }
        #[cfg(not(target_arch = "wasm32"))]
        if removed_key {
          self.unindex_path(&dep_path);
        }
        #[cfg(target_arch = "wasm32")]
        let _ = removed_key;
        self.len -= 1;
      }
    }
    if self.len == 0 {
      self.order.clear();
    } else if self.order.len() > cap.saturating_mul(4).max(32) {
      let by_parent = &self.by_parent;
      self.order.retain(|(seq, parent, dep_path)| by_parent.get(parent).and_then(|m| m.get(dep_path)) == Some(seq));
    }
  }
  fn take_for_path(&mut self, path: &Path) -> Vec<TemplateId> {
    let Some(parents) = self.by_path.remove(path) else {
      return Vec::new();
    };
    #[cfg(not(target_arch = "wasm32"))]
    self.unindex_path(path);
    let mut out = Vec::with_capacity(parents.len());
    for parent in parents {
      if let Some(paths) = self.by_parent.get_mut(&parent)
        && paths.remove(path).is_some()
      {
        self.len -= 1;
        if paths.is_empty() {
          self.by_parent.remove(&parent);
        }
      }
      out.push(parent);
    }
    if self.len == 0 {
      self.order.clear();
    }
    out
  }
  fn remove_parent(&mut self, parent: TemplateId) {
    let Some(paths) = self.by_parent.remove(&parent) else {
      return;
    };
    self.len -= paths.len();
    for (dep_path, _) in paths {
      let mut removed_key = false;
      if let Some(parents) = self.by_path.get_mut(&dep_path) {
        parents.remove(&parent);
        if parents.is_empty() {
          self.by_path.remove(&dep_path);
          removed_key = true;
        }
      }
      #[cfg(not(target_arch = "wasm32"))]
      if removed_key {
        self.unindex_path(&dep_path);
      }
      #[cfg(target_arch = "wasm32")]
      let _ = removed_key;
    }
    if self.len == 0 {
      self.order.clear();
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn has_dir_prefixes(&self, prefixes: &[Option<&Path>]) -> bool {
    prefixes.iter().flatten().any(|p| {
      let norm = normalize_path_cow(p);
      if norm.as_os_str().is_empty() { !self.by_path.is_empty() } else { self.by_path.contains_key(norm.as_ref()) || self.dir_index.contains_key(norm.as_ref()) }
    })
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn has_strict_dir_prefixes(&self, prefixes: &[Option<&Path>]) -> bool {
    prefixes.iter().flatten().any(|p| {
      let norm = normalize_path_cow(p);
      !norm.as_os_str().is_empty() && self.dir_index.contains_key(norm.as_ref())
    })
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn take_dir_prefixes(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Vec<TemplateId> {
    let mut matched: HashSet<Arc<Path>> = HashSet::new();
    if include_relative {
      matched.extend(self.relative_paths.iter().cloned());
    }
    for p in prefixes.iter().flatten() {
      let norm = normalize_path_cow(p);
      if norm.as_os_str().is_empty() {
        matched.extend(self.by_path.keys().cloned());
      } else {
        if let Some((k, _)) = self.by_path.get_key_value(norm.as_ref()) {
          matched.insert(Arc::clone(k));
        }
        if let Some(children) = self.dir_index.get(norm.as_ref()) {
          matched.extend(children.iter().cloned());
        }
      }
    }
    let mut out = Vec::new();
    for p in matched {
      out.extend(self.take_for_path(&p));
    }
    out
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
  dir_index: HashMap<PathBuf, HashSet<TemplateId>>,
  #[cfg(not(target_arch = "wasm32"))]
  relative_entries: HashSet<TemplateId>,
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
      dir_index: HashMap::new(),
      #[cfg(not(target_arch = "wasm32"))]
      relative_entries: HashSet::new(),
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
    self.resolved.max_scoped_shard_len()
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
  fn add_waiting_dep(&mut self, parent: TemplateId, dep_path: Arc<Path>) {
    self.waiting_deps.add(parent, dep_path, self.max_artifacts.saturating_mul(2));
  }
  fn remove_entry(&mut self, id: TemplateId) -> Option<Entry> {
    let e = self.entries.remove(&id)?;
    self.waiting_deps.remove_parent(id);
    self.path_to_id.remove(&e.path);
    #[cfg(not(target_arch = "wasm32"))]
    {
      for anc in e.path.ancestors().skip(1) {
        if !anc.as_os_str().is_empty()
          && let Some(set) = self.dir_index.get_mut(anc)
        {
          set.remove(&id);
          if set.is_empty() {
            self.dir_index.remove(anc);
          }
        }
      }
      if e.path.is_relative() {
        self.relative_entries.remove(&id);
      }
    }
    Some(e)
  }
  fn prune_unbound_to(&mut self, target: usize) {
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
            self.add_waiting_dep(parent, Arc::clone(&dep_path));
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
    {
      for anc in path.ancestors().skip(1) {
        if !anc.as_os_str().is_empty() {
          if let Some(set) = self.dir_index.get_mut(anc) {
            set.insert(id);
          } else {
            let mut set = HashSet::new();
            set.insert(id);
            self.dir_index.insert(anc.to_path_buf(), set);
          }
        }
      }
      if path.is_relative() {
        self.relative_entries.insert(id);
      }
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
    if !self.waiting_deps.is_empty() {
      self.waiting_deps.remove_parent(id);
    }
    if tpl.imports.is_empty() {
      if self.entries.get(&id).is_some_and(|e| !e.deps.is_empty()) {
        self.set_dependencies_inner(id, HashSet::new());
      }
    } else {
      let (mut deps, mut dep_paths) = (HashSet::with_capacity(tpl.imports.len()), Vec::with_capacity(tpl.imports.len()));
      for imp in &tpl.imports {
        if let Some(p) = resolve_rel(path, &imp.path) {
          let dep_id = self.intern_path_inner(p.clone(), true);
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
    }
    if !self.waiting_deps.is_empty() {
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
    let old_hashes: Vec<Blake3Hash> = detached_prev_hash.into_iter().chain(prev).collect();
    let affected = self.reverse_dependents_many([id]);
    self.invalidate_resolved_patched(&affected, &old_hashes);
  }
  fn invalidate_resolved_patched(&self, ids: &[TemplateId], old_hashes: &[Blake3Hash]) {
    if !self.resolved.invalidate_paths(ids.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_ref())), false) {
      return;
    }
    if self.resolved.all.load().is_none() {
      return;
    }
    self.resolved.patch_all(|prev| {
      let can_preserve = ids.len() <= 16
        && ids.iter().all(|id| self.entries.get(id).is_some_and(|e| !prev.scoped.contains_scope(&e.path) && e.hash.and_then(|h| self.artifacts.get(&h)).is_none_or(|a| a.tpl.imports.is_empty())));
      if !can_preserve {
        return None;
      }
      let updates = old_hashes.iter().copied().chain(ids.iter().filter_map(|id| self.entries.get(id)?.hash)).map(|h| {
        let val = match self.artifacts.get(&h) {
          Some(a) if a.ids.len() == 1 => a.ids.iter().next().and_then(|i| self.entries.get(i)).map(|e| Some(Arc::clone(&e.path))),
          Some(a) if !a.ids.is_empty() => Some(None),
          _ => None,
        };
        (h, val)
      });
      let scoped = prev.scoped.with_patched_hash_paths(updates);
      Some(ResolvedGraph { components: Arc::clone(&prev.components), scoped: Arc::new(scoped) })
    });
  }
  fn reverse_dependents_many(&self, roots: impl IntoIterator<Item = TemplateId>) -> Vec<TemplateId> {
    let mut out = Vec::with_capacity(4);
    let mut seen: Option<HashSet<TemplateId>> = None;
    let mut head = 0usize;
    let push_unique = |id: TemplateId, out: &mut Vec<TemplateId>, seen: &mut Option<HashSet<TemplateId>>| {
      if let Some(set) = seen.as_mut() {
        if set.insert(id) {
          out.push(id);
        }
      } else if !out.contains(&id) {
        out.push(id);
        if out.len() > 8 {
          *seen = Some(out.iter().copied().collect());
        }
      }
    };
    for r in roots {
      push_unique(r, &mut out, &mut seen);
    }
    while head < out.len() {
      let cur = out[head];
      head += 1;
      for &p in self.entries.get(&cur).into_iter().flat_map(|e| &e.rdeps) {
        push_unique(p, &mut out, &mut seen);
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
        old_hashes.push(h);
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
  fn commit_compiled_inner(&mut self, norm: &Path, hash: Blake3Hash, compiled: Arc<CompiledTemplate>) -> CacheUpdateOutcome {
    if let Some(outcome) = self.lookup_unchanged(norm, hash) {
      return outcome;
    }
    let (template, dedup) = self.artifacts.get(&hash).map_or((compiled, false), |a| (Arc::clone(&a.tpl), true));
    let mut prev_hash = None;
    if let Some(&existing_id) = self.path_to_id.get(norm)
      && let Some(h) = self.detach_bound(existing_id, Some(hash), false)
    {
      self.release_ref(existing_id, h);
      prev_hash = Some(h);
    }
    self.compile_count += u64::from(!dedup);
    self.evict_paths_to(self.max_artifacts.saturating_sub(1));
    let id = match self.path_to_id.get(norm).copied() {
      Some(existing) => existing,
      None => self.intern_path_inner(norm.to_path_buf(), false),
    };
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
  fn resolve_graph_locked(&self, root: Option<ResolvedNode>, namespace: Option<&Path>) -> Result<ResolvedGraph, TemplateError> {
    if let Some((rid, rpath, rtpl)) = root {
      if rtpl.imports.is_empty() {
        return Ok(ResolvedGraph { components: Arc::clone(&EMPTY_COMPONENTS), scoped: Arc::new(ScopedComponents::with_root(Some(rpath))) });
      }
      let n = rtpl.imports.len();
      let mut by_path = HashMap::with_capacity(1);
      let mut hash_to_path = HashMap::with_capacity(n + 1);
      let mut flat = ComponentLibrary::with_capacity(n);
      let mut flat_paths = HashMap::with_capacity(n);
      record_hash_path(&mut hash_to_path, rtpl.hash, &rpath);
      let mut local = HashMap::with_capacity(n);
      let mut sub_queue = None;
      for imp in &rtpl.imports {
        let Some((dep_id, dep_path, dep_tpl)) = resolve_import_with(&rpath, &imp.path, namespace, |p| self.lookup_node(p))? else { continue };
        let imp_name: Arc<str> = Arc::from(imp.name.as_str());
        flat.insert(imp.name.clone(), Arc::clone(&dep_tpl));
        flat_paths.insert(Arc::clone(&imp_name), (dep_tpl.hash, Arc::clone(&dep_path)));
        local.insert(imp_name, (Arc::clone(&dep_path), Arc::clone(&dep_tpl)));
        record_hash_path(&mut hash_to_path, dep_tpl.hash, &dep_path);
        if !dep_tpl.imports.is_empty() && dep_id != rid {
          let (seen, queue) = sub_queue.get_or_insert_with(|| {
            let mut s = HashSet::with_capacity(4);
            s.insert(rid);
            (s, VecDeque::with_capacity(4))
          });
          if seen.insert(dep_id) {
            queue.push_back((dep_path, dep_tpl));
          }
        }
      }
      if !local.is_empty() {
        by_path.insert(Arc::clone(&rpath), local);
      }
      if let Some((mut seen, mut queue)) = sub_queue {
        while let Some((cur_path, cur_tpl)) = queue.pop_front() {
          let mut local = HashMap::with_capacity(cur_tpl.imports.len());
          for imp in &cur_tpl.imports {
            let Some((dep_id, dep_path, dep_tpl)) = resolve_import_with(&cur_path, &imp.path, namespace, |p| self.lookup_node(p))? else { continue };
            let imp_name: Arc<str> = Arc::from(imp.name.as_str());
            local.insert(imp_name, (Arc::clone(&dep_path), Arc::clone(&dep_tpl)));
            record_hash_path(&mut hash_to_path, dep_tpl.hash, &dep_path);
            if seen.insert(dep_id) && !dep_tpl.imports.is_empty() {
              queue.push_back((dep_path, dep_tpl));
            }
          }
          if !local.is_empty() {
            by_path.insert(cur_path, local);
          }
        }
      }
      return Ok(ResolvedGraph { components: Arc::new(flat), scoped: Arc::new(ScopedComponents::from_parts(Some(rpath), by_path, hash_to_path, flat_paths)) });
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
    while let Some((cur_path, cur_tpl)) = queue.pop_front() {
      let mut local = HashMap::with_capacity(cur_tpl.imports.len());
      for imp in &cur_tpl.imports {
        let Some((dep_id, dep_path, dep_tpl)) = resolve_import_with(&cur_path, &imp.path, namespace, |p| self.lookup_node(p))? else { continue };
        let imp_name: Arc<str> = Arc::from(imp.name.as_str());
        flat.insert(imp.name.clone(), Arc::clone(&dep_tpl));
        flat_paths.insert(Arc::clone(&imp_name), (dep_tpl.hash, Arc::clone(&dep_path)));
        local.insert(imp_name, (Arc::clone(&dep_path), Arc::clone(&dep_tpl)));
        record_hash_path(&mut hash_to_path, dep_tpl.hash, &dep_path);
        if seen.insert(dep_id) && !dep_tpl.imports.is_empty() {
          queue.push_back((dep_path, dep_tpl));
        }
      }
      if !local.is_empty() {
        by_path.insert(cur_path, local);
      }
    }
    Ok(ResolvedGraph { components: Arc::new(flat), scoped: Arc::new(ScopedComponents::from_parts(None, by_path, hash_to_path, flat_paths)) })
  }
  pub(crate) fn resolved_cache(&self) -> Arc<ResolvedCache> {
    Arc::clone(&self.resolved)
  }
  pub(crate) fn set_compiler(&mut self, compiler: TemplateCompiler) {
    self.compiler = compiler;
  }
  pub(crate) fn compile_and_commit_with<Ctx>(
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
  pub(crate) fn lookup_for_compile(&self, norm: &Path, hash: Blake3Hash) -> Result<Option<Arc<CompiledTemplate>>, CacheUpdateOutcome> {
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
  pub(crate) fn has_dir_prefixes(&self, prefixes: &[Option<&Path>]) -> bool {
    prefixes.iter().flatten().any(|p| {
      let norm = normalize_path_cow(p);
      if norm.as_os_str().is_empty() { !self.entries.is_empty() } else { self.path_to_id.contains_key(norm.as_ref()) || self.dir_index.contains_key(norm.as_ref()) }
    }) || self.waiting_deps.has_dir_prefixes(prefixes)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn has_strict_dir_prefixes(&self, prefixes: &[Option<&Path>]) -> bool {
    prefixes.iter().flatten().any(|p| {
      let norm = normalize_path_cow(p);
      !norm.as_os_str().is_empty() && self.dir_index.contains_key(norm.as_ref())
    }) || self.waiting_deps.has_strict_dir_prefixes(prefixes)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn evict_dir_prefixes(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Vec<TemplateId> {
    let mut target_set: HashSet<TemplateId> = HashSet::new();
    if include_relative {
      target_set.extend(self.relative_entries.iter().copied());
    }
    for p in prefixes.iter().flatten() {
      let norm = normalize_path_cow(p);
      if norm.as_os_str().is_empty() {
        target_set.extend(self.entries.keys().copied());
      } else {
        if let Some(&id) = self.path_to_id.get(norm.as_ref()) {
          target_set.insert(id);
        }
        if let Some(ids) = self.dir_index.get(norm.as_ref()) {
          target_set.extend(ids.iter().copied());
        }
      }
    }
    let targets: Vec<_> = target_set.into_iter().collect();
    let waiting = self.waiting_deps.take_dir_prefixes(prefixes, include_relative);
    self.evict_targets(targets, waiting)
  }
  pub(crate) fn commit_compiled(&mut self, norm: &Path, hash: Blake3Hash, compiled: Arc<CompiledTemplate>) -> CacheUpdateOutcome {
    self.commit_compiled_inner(norm, hash, compiled)
  }
  pub(crate) fn resolve_for_render_cached(cache: &RwLock<Self>, resolved: &ResolvedCache, path: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    let norm = normalize_path_cow(path);
    if let Some(hit) = resolved.get(&norm, namespace) {
      return Ok(hit);
    }
    let _rl = lock::lock(&resolved.shards[path_shard_idx(&norm)].resolve_lock);
    if let Some(hit) = resolved.get(&norm, namespace) {
      return Ok(hit);
    }
    let (ver, entry_path, tpl, graph) = {
      let guard = lock::read(cache);
      let ver = resolved.version.load(AtomicOrdering::Acquire);
      let (id, entry_path, tpl) = guard.lookup_node(norm.as_ref()).ok_or_else(|| TemplateError::Cache(format!("template `{}` not found in cache", path.display())))?;
      let graph = guard.resolve_graph_locked(Some((id, Arc::clone(&entry_path), Arc::clone(&tpl))), namespace)?;
      (ver, entry_path, tpl, graph)
    };
    let plan = build_resolved_plan(&tpl, Some(Arc::clone(&entry_path)), &graph);
    let has_host_call = graph_has_host_call(&tpl, &graph);
    #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
    let inline_safe = is_inline_safe(&tpl, &graph);
    let entry = Arc::new(ResolvedEntry {
      tpl,
      graph,
      plan,
      has_host_call,
      #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
      inline_safe,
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
      (resolved.version.load(AtomicOrdering::Acquire), Arc::new(guard.resolve_graph_locked(None, None).unwrap_or_default()))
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
  if n == 0 {
    return Cow::Borrowed(path);
  }
  if (n == 1 && b[0] == b'.')
    || (n > 1 && b[n - 1] == b'/')
    || (b[0] == b'.' && n >= 2 && b[1] == b'/')
    || (0..n).any(|i| (b[i] == b'/' && i + 1 < n && (b[i + 1] == b'/' || b[i + 1] == b'.')) || (cfg!(windows) && b[i] == b'\\'))
  {
    return Cow::Owned(normalize_path(path));
  }
  Cow::Borrowed(path)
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
  let mut segs = [""; 32];
  let mut count = 0usize;
  let is_abs = parent_str.starts_with('/');
  for part in parent_str.split('/').chain(spec.split('/')) {
    match part {
      "" | "." => {}
      ".." => {
        if count > 0 && segs[count - 1] != ".." {
          count -= 1;
        } else if !is_abs {
          if count >= segs.len() {
            return None;
          }
          segs[count] = "..";
          count += 1;
        }
      }
      other => {
        if count >= segs.len() {
          return None;
        }
        segs[count] = other;
        count += 1;
      }
    }
  }
  let mut len = 0usize;
  if is_abs {
    buf[0] = b'/';
    len = 1;
  }
  for (i, seg) in segs[..count].iter().enumerate() {
    let add_slash = usize::from(i > 0);
    if len + add_slash + seg.len() > buf.len() {
      return None;
    }
    if add_slash == 1 {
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
    if !spec.starts_with("./") && !spec.starts_with("../") && spec != "." && spec != ".." {
      return Ok(None);
    }
    let mut stack = [0u8; 256];
    if let Some(s) = resolve_rel_fast_str(cur_path, spec, &mut stack) {
      let dep_path = Path::new(s);
      return (dep_path.starts_with(ns) && dep_path != ns).then(|| f(dep_path)).ok_or_else(|| TemplateError::Cache(format!("template import `{spec}` escapes namespace `{}`", ns.display())));
    }
    let dep_path = normalize_path(&cur_path.parent().unwrap_or(Path::new("")).join(spec));
    return (dep_path.starts_with(ns) && dep_path != ns).then(|| f(&dep_path)).ok_or_else(|| TemplateError::Cache(format!("template import `{spec}` escapes namespace `{}`", ns.display())));
  }
  if !spec.starts_with("./") && !spec.starts_with("../") {
    return Ok(None);
  }
  let mut stack = [0u8; 256];
  if let Some(s) = resolve_rel_fast_str(cur_path, spec, &mut stack) {
    return Ok((!s.is_empty()).then(|| f(Path::new(s))).flatten());
  }
  Ok(resolve_rel(cur_path, spec).and_then(|p| f(&p)))
}
