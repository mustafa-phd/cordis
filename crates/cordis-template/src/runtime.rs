//! Bounded O(1) content-addressed template cache, `std:template` service, and native HMR watcher.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Component as PathComp, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use arc_swap::{ArcSwap, ArcSwapOption};
use cordis_core::{CallableService, Component, Context, CoreError, EffectOutput, Scoped, Service, lock};
use cordis_integrity::{Blake3Hash, IntegrityLedger};
use cordis_ssr::RenderOptions;
use serde::{Deserialize, Serialize};

use crate::{
  CompiledTemplate, ComponentLibrary, HostRegistry, PropSchema, RenderContext, ScopedByPath, ScopedComponents, TemplateCompiler, TemplateError, TemplateStream, TemplateValue, VmLimits,
  compute_template_hash, render_stream, render_to_string_borrowed,
};

struct ResolvedGraph {
  components: Arc<ComponentLibrary>,
  scoped: Arc<ScopedComponents>,
  dep_ids: Arc<[u64]>,
  touched_epoch: AtomicU64,
}

type ResolvedEntry = (Arc<CompiledTemplate>, Arc<ResolvedGraph>);

pub const TEMPLATE_SERVICE_NAME: &str = "std:template";
pub const DEFAULT_MAX_ARTIFACTS: usize = 1024;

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

struct Artifact {
  tpl: Arc<CompiledTemplate>,
  generation: u64,
  referenced: AtomicBool,
  ids: HashSet<TemplateId>,
}

#[derive(Default)]
struct Entry {
  path: PathBuf,
  hash: Option<Blake3Hash>,
  path_gen: u64,
  referenced: AtomicBool,
  props: PropSchema,
  deps: HashSet<TemplateId>,
  rdeps: HashSet<TemplateId>,
  resolved_unscoped: ArcSwapOption<ResolvedEntry>,
  resolved_scoped: ArcSwapOption<HashMap<PathBuf, ResolvedEntry>>,
}

fn pop_second_chance_victim<'a, K: Copy>(queue: &mut VecDeque<(K, u64)>, referenced: impl Fn(K, u64) -> Option<&'a AtomicBool>) -> (Option<K>, bool) {
  let mut cleared = false;
  while let Some((k, g)) = queue.pop_front() {
    let Some(flag) = referenced(k, g) else { continue };
    if flag.swap(false, Ordering::Relaxed) {
      cleared = true;
      queue.push_back((k, g));
      continue;
    }
    return (Some(k), cleared);
  }
  (None, cleared)
}

pub struct TemplateCache {
  artifacts: HashMap<Blake3Hash, Artifact>,
  order: VecDeque<(Blake3Hash, u64)>,
  path_order: VecDeque<(TemplateId, u64)>,
  bound_paths: usize,
  max_artifacts: usize,
  path_to_id: HashMap<PathBuf, TemplateId>,
  entries: HashMap<TemplateId, Entry>,
  resolved_all: Arc<ArcSwapOption<ResolvedGraph>>,
  eviction_epoch: Arc<AtomicU64>,
  ledger: IntegrityLedger,
  compiler: TemplateCompiler,
  next_seq: u64,
  compile_count: u64,
  skip_count: u64,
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
      order: VecDeque::new(),
      path_order: VecDeque::new(),
      bound_paths: 0,
      max_artifacts: DEFAULT_MAX_ARTIFACTS,
      path_to_id: HashMap::new(),
      entries: HashMap::new(),
      resolved_all: Arc::new(ArcSwapOption::empty()),
      eviction_epoch: Arc::new(AtomicU64::new(1)),
      ledger: IntegrityLedger::new(),
      compiler: TemplateCompiler::new(),
      next_seq: 1,
      compile_count: 0,
      skip_count: 0,
    }
  }
  /// Updates the artifact capacity in O(1) amortized time using second-chance eviction queues.
  pub fn set_max_artifacts(&mut self, cap: usize) {
    self.max_artifacts = cap.max(1);
    self.evict_to(self.max_artifacts);
    self.evict_paths_to(self.max_artifacts);
  }
  pub fn max_artifacts(&self) -> usize {
    self.max_artifacts
  }
  pub fn get_by_hash(&self, h: &Blake3Hash) -> Option<Arc<CompiledTemplate>> {
    self.artifacts.get(h).map(|a| {
      a.referenced.store(true, Ordering::Relaxed);
      Arc::clone(&a.tpl)
    })
  }
  pub fn get_by_id(&self, id: TemplateId) -> Option<Arc<CompiledTemplate>> {
    let entry = self.entries.get(&id)?;
    let tpl = self.get_by_hash(&entry.hash?)?;
    entry.referenced.store(true, Ordering::Relaxed);
    Some(tpl)
  }
  fn lookup_id(&self, path: &Path) -> Option<TemplateId> {
    self.path_to_id.get(path).copied().or_else(|| {
      let norm = normalize_path(path);
      self.path_to_id.get(&norm).copied()
    })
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
    self.skip_count
  }
  pub fn ledger(&self) -> &IntegrityLedger {
    &self.ledger
  }
  pub fn compile_and_insert(&mut self, path: impl AsRef<Path>, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    self.compile_and_insert_with_props(path, source, PropSchema::new())
  }
  fn invalidate_resolved_for(&mut self, ids: &[TemplateId]) {
    if self.resolved_all.load().is_some() {
      self.resolved_all.store(None);
    }
    for &id in ids {
      if let Some(entry) = self.entries.get(&id) {
        if entry.resolved_unscoped.load().is_some() {
          entry.resolved_unscoped.store(None);
        }
        if entry.resolved_scoped.load().is_some() {
          entry.resolved_scoped.store(None);
        }
      }
    }
  }
  pub fn add_dependency(&mut self, parent: TemplateId, dep: TemplateId) {
    if let Some(p) = self.entries.get_mut(&parent) {
      p.deps.insert(dep);
    }
    if let Some(d) = self.entries.get_mut(&dep) {
      d.rdeps.insert(parent);
    }
    let affected = self.reverse_dependents(parent);
    self.invalidate_resolved_for(&affected);
  }
  pub fn invalidate_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
    let norm = normalize_path(path.as_ref());
    self.path_to_id.get(&norm).copied().map_or_else(Vec::new, |id| self.invalidate(id))
  }
  fn detach_entry_uninvalidated(&mut self, tid: TemplateId, expected_hash: Option<Blake3Hash>) -> Option<Blake3Hash> {
    let detached = match self.entries.get_mut(&tid) {
      Some(e) if expected_hash.is_none_or(|h| e.hash == Some(h)) => e.hash.take()?,
      _ => return None,
    };
    self.bound_paths -= 1;
    self.set_dependencies_uninvalidated(tid, HashSet::new());
    if self.entries.get(&tid).is_some_and(|e| e.rdeps.is_empty())
      && let Some(e) = self.entries.remove(&tid)
    {
      self.path_to_id.remove(&e.path);
    }
    Some(detached)
  }
  fn evict_to(&mut self, target: usize) {
    let mut cleared = false;
    let mut detached = Vec::new();
    while self.artifacts.len() > target {
      let (victim, sweep_cleared) = pop_second_chance_victim(&mut self.order, |h, g| self.artifacts.get(&h).filter(|a| a.generation == g).map(|a| &a.referenced));
      cleared |= sweep_cleared;
      let Some(h) = victim else {
        break;
      };
      if let Some(art) = self.artifacts.remove(&h) {
        for tid in art.ids {
          if self.detach_entry_uninvalidated(tid, Some(h)).is_some() {
            detached.push(tid);
          }
        }
      }
    }
    if !detached.is_empty() {
      let affected = self.reverse_dependents_many(detached);
      self.invalidate_resolved_for(&affected);
    }
    if cleared {
      self.eviction_epoch.fetch_add(1, Ordering::Relaxed);
    }
  }
  fn evict_paths_to(&mut self, target: usize) {
    let mut cleared = false;
    let mut detached = Vec::new();
    while self.bound_paths > target {
      let (victim, sweep_cleared) = pop_second_chance_victim(&mut self.path_order, |tid, g| self.entries.get(&tid).filter(|e| e.hash.is_some() && e.path_gen == g).map(|e| &e.referenced));
      cleared |= sweep_cleared;
      let Some(tid) = victim else {
        break;
      };
      if let Some(h) = self.detach_entry_uninvalidated(tid, None) {
        self.release_ref(tid, h);
        detached.push(tid);
      }
    }
    if !detached.is_empty() {
      let affected = self.reverse_dependents_many(detached);
      self.invalidate_resolved_for(&affected);
    }
    if cleared {
      self.eviction_epoch.fetch_add(1, Ordering::Relaxed);
    }
  }
  fn insert_artifact(&mut self, hash: Blake3Hash, tpl: Arc<CompiledTemplate>) {
    if self.artifacts.contains_key(&hash) {
      return;
    }
    self.evict_to(self.max_artifacts.saturating_sub(1));
    let g = self.next_seq;
    self.next_seq += 1;
    self.artifacts.insert(hash, Artifact { tpl, generation: g, referenced: AtomicBool::new(false), ids: HashSet::new() });
    self.order.push_back((hash, g));
    if self.order.len() > self.artifacts.len().saturating_mul(2).saturating_add(64) {
      self.order.retain(|(h, g)| self.artifacts.get(h).is_some_and(|a| a.generation == *g));
    }
  }
  fn release_ref(&mut self, id: TemplateId, hash: Blake3Hash) {
    if self.artifacts.get_mut(&hash).is_some_and(|a| a.ids.remove(&id) && a.ids.is_empty()) {
      self.artifacts.remove(&hash);
    }
  }
  fn bind(&mut self, id: TemplateId, path: &Path, hash: Blake3Hash, props: PropSchema, tpl: &Arc<CompiledTemplate>, invalidate_resolved: bool) {
    let g = self.next_seq;
    self.next_seq += 1;
    let mut prev = None;
    if let Some(e) = self.entries.get_mut(&id) {
      e.props = props;
      e.path_gen = g;
      e.referenced.store(false, Ordering::Relaxed);
      if e.hash.is_none() {
        self.bound_paths += 1;
      }
      if e.hash != Some(hash) {
        prev = e.hash.replace(hash);
      }
    }
    self.path_order.push_back((id, g));
    if self.path_order.len() > self.bound_paths.saturating_mul(2).saturating_add(64) {
      self.path_order.retain(|(tid, pg)| self.entries.get(tid).is_some_and(|e| e.hash.is_some() && e.path_gen == *pg));
    }
    if let Some(p) = prev {
      self.release_ref(id, p);
    }
    if let Some(a) = self.artifacts.get_mut(&hash) {
      a.ids.insert(id);
    }
    let deps = tpl.imports.iter().filter_map(|i| resolve_rel(path, &i.path)).map(|p| self.intern_path(p)).filter(|&d| d != id).collect();
    if invalidate_resolved {
      self.set_dependencies(id, deps);
    } else {
      self.set_dependencies_uninvalidated(id, deps);
    }
  }
  fn reverse_dependents(&self, root: TemplateId) -> Vec<TemplateId> {
    self.reverse_dependents_many([root])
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
  pub fn intern_path(&mut self, path: impl AsRef<Path>) -> TemplateId {
    let pb = normalize_path(path.as_ref());
    if let Some(&id) = self.path_to_id.get(&pb) {
      return id;
    }
    let id = TemplateId(self.next_seq);
    self.next_seq += 1;
    self.path_to_id.insert(pb.clone(), id);
    self.entries.insert(id, Entry { path: pb, ..Default::default() });
    id
  }
  fn set_dependencies_uninvalidated(&mut self, parent: TemplateId, deps: HashSet<TemplateId>) {
    let old_deps = self.entries.get_mut(&parent).map(|e| std::mem::replace(&mut e.deps, deps.clone())).unwrap_or_default();
    for &d in &deps {
      if let Some(e) = self.entries.get_mut(&d) {
        e.rdeps.insert(parent);
      }
    }
    let mut stack: Vec<_> = old_deps.into_iter().filter(|d| !deps.contains(d)).map(|d| (parent, d)).collect();
    while let Some((from, child)) = stack.pop() {
      let prune = self.entries.get_mut(&child).is_some_and(|e| e.rdeps.remove(&from) && child != parent && e.rdeps.is_empty() && e.hash.is_none());
      if prune && let Some(e) = self.entries.remove(&child) {
        self.path_to_id.remove(&e.path);
        for next in e.deps {
          stack.push((child, next));
        }
      }
    }
  }
  pub fn set_dependencies(&mut self, parent: TemplateId, deps: HashSet<TemplateId>) {
    self.set_dependencies_uninvalidated(parent, deps);
    let affected = self.reverse_dependents(parent);
    self.invalidate_resolved_for(&affected);
  }
  fn evict_ids_uninvalidated(&mut self, evicted: &[TemplateId]) {
    let mut to_release = Vec::new();
    for &id in evicted {
      let prev = self.entries.get_mut(&id).and_then(|e| e.hash.take());
      if let Some(h) = prev {
        self.bound_paths -= 1;
        to_release.push((id, h));
      }
      self.ledger.append("template.invalidate", prev.unwrap_or(Blake3Hash::ZERO));
    }
    to_release.into_iter().for_each(|(id, h)| self.release_ref(id, h));
  }
  fn evict_ids(&mut self, evicted: Vec<TemplateId>) -> Vec<TemplateId> {
    self.evict_ids_uninvalidated(&evicted);
    self.invalidate_resolved_for(&evicted);
    evicted
  }
  pub fn invalidate(&mut self, root: TemplateId) -> Vec<TemplateId> {
    let evicted = self.reverse_dependents(root);
    self.evict_ids(evicted)
  }
  pub fn remove_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
    let norm = normalize_path(path.as_ref());
    let Some(&id) = self.path_to_id.get(&norm) else { return Vec::new() };
    let evicted = self.reverse_dependents(id);
    self.evict_ids_uninvalidated(&evicted);
    self.set_dependencies_uninvalidated(id, HashSet::new());
    if self.entries.get(&id).is_some_and(|e| !e.rdeps.is_empty()) {
      if let Some(e) = self.entries.get_mut(&id) {
        e.hash = None;
      }
    } else {
      self.path_to_id.remove(&norm);
      self.entries.remove(&id);
    }
    self.invalidate_resolved_for(&evicted);
    evicted
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn remove_paths_batch(&mut self, paths: &[PathBuf]) -> Vec<TemplateId> {
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for p in paths {
      let norm = normalize_path(p);
      if let Some(&id) = self.path_to_id.get(&norm)
        && seen.insert(id)
      {
        ids.push(id);
      }
    }
    if ids.is_empty() {
      return Vec::new();
    }
    let evicted = self.reverse_dependents_many(ids.iter().copied());
    self.evict_ids_uninvalidated(&evicted);
    for &id in &ids {
      self.set_dependencies_uninvalidated(id, HashSet::new());
    }
    for &id in &ids {
      if self.entries.get(&id).is_some_and(|e| e.rdeps.is_empty() && e.hash.is_none())
        && let Some(e) = self.entries.remove(&id)
      {
        self.path_to_id.remove(&e.path);
      }
    }
    self.invalidate_resolved_for(&evicted);
    evicted
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn invalidate_paths_batch(&mut self, paths: &[PathBuf]) -> Vec<TemplateId> {
    let ids: Vec<TemplateId> = paths.iter().filter_map(|p| self.path_to_id.get(&normalize_path(p)).copied()).collect();
    if ids.is_empty() {
      return Vec::new();
    }
    let evicted = self.reverse_dependents_many(ids);
    self.evict_ids(evicted)
  }
  pub fn compile_and_insert_with_props(&mut self, path: impl AsRef<Path>, source: &str, props: PropSchema) -> Result<CacheUpdateOutcome, TemplateError> {
    self.compile_and_insert_inner(path.as_ref(), source, props, true)
  }
  fn compile_and_insert_inner(&mut self, path: &Path, source: &str, props: PropSchema, invalidate_resolved: bool) -> Result<CacheUpdateOutcome, TemplateError> {
    let norm = normalize_path(path);
    let hash = compute_template_hash(source, &props);
    if let Some(&id) = self.path_to_id.get(&norm)
      && self.entries.get(&id).and_then(|e| e.hash) == Some(hash)
      && let Some(a) = self.artifacts.get(&hash)
    {
      a.referenced.store(true, Ordering::Relaxed);
      let template = Arc::clone(&a.tpl);
      if let Some(e) = self.entries.get_mut(&id) {
        e.referenced.store(true, Ordering::Relaxed);
        e.props = props;
      }
      self.skip_count += 1;
      return Ok(CacheUpdateOutcome { status: CacheStatus::Unchanged, id, hash, template });
    }
    let (template, dedup) = match self.artifacts.get(&hash) {
      Some(a) => {
        a.referenced.store(true, Ordering::Relaxed);
        (Arc::clone(&a.tpl), true)
      }
      None => (Arc::new(self.compiler.compile_with_props(source, props.clone())?), false),
    };
    if let Some(&existing_id) = self.path_to_id.get(&norm)
      && let Some(prev_hash) = self.entries.get_mut(&existing_id).and_then(|e| (e.hash != Some(hash)).then(|| e.hash.take()).flatten())
    {
      self.bound_paths -= 1;
      self.release_ref(existing_id, prev_hash);
    }
    if !dedup {
      self.insert_artifact(hash, Arc::clone(&template));
      self.compile_count += 1;
    }
    self.evict_paths_to(self.max_artifacts.saturating_sub(1));
    if dedup && !self.artifacts.contains_key(&hash) {
      self.insert_artifact(hash, Arc::clone(&template));
    }
    let id = self.intern_path(&norm);
    self.bind(id, &norm, hash, props, &template, invalidate_resolved);
    self.ledger.append(if dedup { "template.deduplicate" } else { "template.compile" }, hash);
    Ok(CacheUpdateOutcome { status: if dedup { CacheStatus::Deduplicated } else { CacheStatus::Compiled }, id, hash, template })
  }
  pub fn reload_source(&mut self, path: impl AsRef<Path>, new_source: &str) -> Result<(CacheUpdateOutcome, Vec<TemplateId>), TemplateError> {
    let norm = normalize_path(path.as_ref());
    let props = self.path_to_id.get(&norm).and_then(|id| self.entries.get(id)).map(|e| e.props.clone()).unwrap_or_default();
    let outcome = self.compile_and_insert_inner(&norm, new_source, props, false)?;
    if outcome.status == CacheStatus::Unchanged {
      return Ok((outcome, Vec::new()));
    }
    let affected = self.reverse_dependents(outcome.id);
    self.evict_ids_uninvalidated(&affected[1..]);
    self.invalidate_resolved_for(&affected);
    self.ledger.append("template.reload", outcome.hash);
    Ok((outcome, affected))
  }
  fn touch_entry(&self, id: TemplateId) {
    if let Some(entry) = self.entries.get(&id) {
      entry.referenced.store(true, Ordering::Relaxed);
      if let Some(h) = entry.hash
        && let Some(a) = self.artifacts.get(&h)
      {
        a.referenced.store(true, Ordering::Relaxed);
      }
    }
  }
  fn touch_resolved(&self, id: TemplateId, graph: &ResolvedGraph) {
    let epoch = self.eviction_epoch.load(Ordering::Relaxed);
    if graph.touched_epoch.load(Ordering::Relaxed) == epoch || graph.touched_epoch.swap(epoch, Ordering::Relaxed) == epoch {
      return;
    }
    self.touch_entry(id);
    for &dep_id in graph.dep_ids.iter() {
      self.touch_entry(TemplateId(dep_id));
    }
  }
  fn build_resolved_graph(&self, root_id: TemplateId, root: PathBuf, root_tpl: Arc<CompiledTemplate>, namespace: Option<&Path>) -> Result<ResolvedGraph, TemplateError> {
    let (mut by_path, mut hash_to_path, mut direct, mut flat_paths) = (ScopedByPath::new(), HashMap::new(), ComponentLibrary::new(), HashMap::new());
    let (mut visited, mut queue) = (HashSet::new(), VecDeque::new());
    let mut dep_ids = Vec::new();
    let mut seen_dep_ids = HashSet::from([root_id.0]);
    visited.insert(root.clone());
    record_hash_path(&mut hash_to_path, root_tpl.hash, &root);
    queue.push_back((root.clone(), root_tpl));
    while let Some((cur_path, cur_tpl)) = queue.pop_front() {
      let mut local = HashMap::new();
      for imp in &cur_tpl.imports {
        if let Some(dep_path) = resolve_import_path(&cur_path, &imp.path, namespace)?
          && let Some(dep_id) = self.lookup_id(&dep_path)
          && let Some(dep_tpl) = self.get_by_id(dep_id)
        {
          if seen_dep_ids.insert(dep_id.0) {
            dep_ids.push(dep_id.0);
          }
          if cur_path == root {
            direct.insert(imp.name.clone(), Arc::clone(&dep_tpl));
            flat_paths.insert(imp.name.clone(), (dep_tpl.hash, dep_path.clone()));
          }
          local.insert(imp.name.clone(), (dep_path.clone(), Arc::clone(&dep_tpl)));
          record_hash_path(&mut hash_to_path, dep_tpl.hash, &dep_path);
          if visited.insert(dep_path.clone()) {
            queue.push_back((dep_path, dep_tpl));
          }
        }
      }
      if !local.is_empty() {
        by_path.insert(cur_path, local);
      }
    }
    Ok(ResolvedGraph {
      components: Arc::new(direct),
      scoped: Arc::new(ScopedComponents::new(Some(root), by_path, hash_to_path, flat_paths)),
      dep_ids: Arc::from(dep_ids),
      touched_epoch: AtomicU64::new(self.eviction_epoch.load(Ordering::Relaxed)),
    })
  }
  fn resolve_for_render_cached(&self, path: &Path, namespace: Option<&Path>) -> Result<ResolvedEntry, TemplateError> {
    let Some(id) = self.lookup_id(path) else {
      return Err(TemplateError::Cache(format!("template `{}` not found in cache", path.display())));
    };
    let Some(entry) = self.entries.get(&id) else {
      return Err(TemplateError::Cache(format!("template `{}` not found in cache", path.display())));
    };
    match namespace {
      None => {
        if let Some(hit) = entry.resolved_unscoped.load_full() {
          self.touch_resolved(id, &hit.1);
          return Ok((*hit).clone());
        }
      }
      Some(ns) => {
        if let Some(map) = entry.resolved_scoped.load_full()
          && let Some(hit) = map.get(ns)
        {
          self.touch_resolved(id, &hit.1);
          return Ok(hit.clone());
        }
      }
    }
    let Some(tpl) = self.get_by_id(id) else {
      return Err(TemplateError::Cache(format!("template `{}` not found in cache", path.display())));
    };
    let graph = Arc::new(self.build_resolved_graph(id, entry.path.clone(), Arc::clone(&tpl), namespace)?);
    let resolved: ResolvedEntry = (tpl, graph);
    match namespace {
      None => entry.resolved_unscoped.store(Some(Arc::new(resolved.clone()))),
      Some(ns) => {
        let ns_buf = ns.to_path_buf();
        entry.resolved_scoped.rcu(|cur| {
          let mut next = cur.as_deref().cloned().unwrap_or_default();
          next.insert(ns_buf.clone(), resolved.clone());
          Some(Arc::new(next))
        });
      }
    }
    Ok(resolved)
  }
  fn resolve_components_for_cached(&self, root_path: &Path) -> Arc<ResolvedGraph> {
    if let Ok((_, graph)) = self.resolve_for_render_cached(root_path, None) {
      return graph;
    }
    Arc::new(ResolvedGraph {
      components: Arc::new(ComponentLibrary::new()),
      scoped: Arc::new(ScopedComponents::new(Some(normalize_path(root_path)), HashMap::new(), HashMap::new(), HashMap::new())),
      dep_ids: Arc::from([]),
      touched_epoch: AtomicU64::new(0),
    })
  }
  fn resolve_all_components_cached(&self) -> Arc<ResolvedGraph> {
    if let Some(hit) = self.resolved_all.load_full() {
      return hit;
    }
    let (mut by_path, mut hash_to_path, mut flat, mut flat_paths) = (ScopedByPath::new(), HashMap::new(), ComponentLibrary::new(), HashMap::new());
    let mut ids: Vec<TemplateId> = self.entries.keys().copied().collect();
    ids.sort_unstable_by_key(|id| id.0);
    for id in ids {
      let Some(entry) = self.entries.get(&id) else { continue };
      let Some(h) = entry.hash else { continue };
      let Some(cur_tpl) = self.artifacts.get(&h).map(|a| Arc::clone(&a.tpl)) else { continue };
      record_hash_path(&mut hash_to_path, cur_tpl.hash, &entry.path);
      let mut local = HashMap::new();
      for imp in &cur_tpl.imports {
        if let Some(dep_path) = resolve_rel(&entry.path, &imp.path)
          && let Some(dep_tpl) = self.lookup_id(&dep_path).and_then(|did| self.entries.get(&did)?.hash).and_then(|dh| self.artifacts.get(&dh)).map(|a| Arc::clone(&a.tpl))
        {
          flat.insert(imp.name.clone(), Arc::clone(&dep_tpl));
          flat_paths.insert(imp.name.clone(), (dep_tpl.hash, dep_path.clone()));
          local.insert(imp.name.clone(), (dep_path, dep_tpl));
        }
      }
      if !local.is_empty() {
        by_path.insert(entry.path.clone(), local);
      }
    }
    let graph = Arc::new(ResolvedGraph {
      components: Arc::new(flat),
      scoped: Arc::new(ScopedComponents::new(None, by_path, hash_to_path, flat_paths)),
      dep_ids: Arc::from([]),
      touched_epoch: AtomicU64::new(0),
    });
    self.resolved_all.store(Some(Arc::clone(&graph)));
    graph
  }
}

fn record_hash_path(map: &mut HashMap<Blake3Hash, Option<PathBuf>>, hash: Blake3Hash, path: &Path) {
  map
    .entry(hash)
    .and_modify(|slot| {
      if slot.as_deref() != Some(path) {
        *slot = None;
      }
    })
    .or_insert_with(|| Some(path.to_path_buf()));
}

fn is_canonical_path(path: &Path) -> bool {
  let Some(s) = path.to_str() else {
    return false;
  };
  if s.contains("//") || (s.len() > 1 && s.ends_with('/')) {
    return false;
  }
  !path.components().any(|c| matches!(c, PathComp::CurDir | PathComp::ParentDir))
}

fn normalize_path_cow(path: &Path) -> Cow<'_, Path> {
  if is_canonical_path(path) { Cow::Borrowed(path) } else { Cow::Owned(normalize_path(path)) }
}

fn normalize_path(path: &Path) -> PathBuf {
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
  if !spec.starts_with("./") && !spec.starts_with("../") {
    return None;
  }
  let out = normalize_path(&parent.parent().unwrap_or(Path::new("")).join(spec));
  (!out.as_os_str().is_empty()).then_some(out)
}

fn resolve_import_path(cur_path: &Path, spec: &str, namespace: Option<&Path>) -> Result<Option<PathBuf>, TemplateError> {
  let Some(ns) = namespace else {
    return Ok(resolve_rel(cur_path, spec));
  };
  if spec.starts_with(['/', '\\']) || spec.contains(['\\', '\0']) {
    return Err(TemplateError::Cache(format!("template import `{spec}` is not allowed within namespace `{}`", ns.display())));
  }
  if !spec.starts_with("./") && !spec.starts_with("../") && spec != "." && spec != ".." {
    return Ok(None);
  }
  let dep_path = normalize_path(&cur_path.parent().unwrap_or(Path::new("")).join(spec));
  if !dep_path.starts_with(ns) || dep_path == ns {
    return Err(TemplateError::Cache(format!("template import `{spec}` escapes namespace `{}`", ns.display())));
  }
  Ok(Some(dep_path))
}

#[derive(Clone)]
pub struct TemplateConfig {
  pub limits: VmLimits,
  pub render_options: RenderOptions,
  pub max_artifacts: usize,
}
impl Default for TemplateConfig {
  fn default() -> Self {
    Self { limits: VmLimits::default(), render_options: RenderOptions::default(), max_artifacts: DEFAULT_MAX_ARTIFACTS }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateInterceptMeta {
  pub namespace: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateRequest {
  pub path: String,
  pub props: HashMap<String, TemplateValue>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateResponse {
  pub digest: Blake3Hash,
  pub html: String,
}

pub struct TemplateService {
  cache: Arc<RwLock<TemplateCache>>,
  resolved_all: Arc<ArcSwapOption<ResolvedGraph>>,
  hosts: ArcSwap<HostRegistry>,
  limits: VmLimits,
  render_options: RenderOptions,
}
impl Default for TemplateService {
  fn default() -> Self {
    Self::new()
  }
}
impl TemplateService {
  pub fn new() -> Self {
    Self::with_config(TemplateConfig::default())
  }
  pub fn with_config(cfg: TemplateConfig) -> Self {
    let mut cache = TemplateCache::new();
    cache.set_max_artifacts(cfg.max_artifacts);
    cache.compiler.limits = cfg.limits;
    let resolved_all = Arc::clone(&cache.resolved_all);
    Self { cache: Arc::new(RwLock::new(cache)), resolved_all, hosts: ArcSwap::from_pointee(HostRegistry::new()), limits: cfg.limits, render_options: cfg.render_options }
  }
  pub fn cache(&self) -> Arc<RwLock<TemplateCache>> {
    Arc::clone(&self.cache)
  }
  pub fn get_by_path(&self, p: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
    lock::read(&self.cache).get_by_path(p)
  }
  pub fn register_template(&self, path: impl AsRef<Path>, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    lock::write(&self.cache).compile_and_insert(path, source)
  }
  pub fn register_host_fn<F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static>(&self, name: impl Into<String>, f: F) {
    let name = name.into();
    let func: crate::eval::HostFn = Arc::new(f);
    self.hosts.rcu(|cur| {
      let mut next = (**cur).clone();
      next.insert(name.clone(), Arc::clone(&func));
      next
    });
  }
  fn build_render_context(&self, resolved: &ResolvedGraph) -> RenderContext {
    RenderContext::from_parts(Arc::clone(&resolved.components), self.hosts.load_full(), self.limits, self.render_options.for_request(), Some(Arc::clone(&resolved.scoped)))
  }
  fn resolve_entry(&self, path: &Path, namespace: Option<&Path>) -> Result<ResolvedEntry, TemplateError> {
    lock::read(&self.cache).resolve_for_render_cached(path, namespace)
  }
  fn render_with_graph(&self, tpl: &CompiledTemplate, graph: &ResolvedGraph, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    let hosts = self.hosts.load();
    let html = render_to_string_borrowed(tpl, props, &graph.components, &hosts, self.limits, Some(&graph.scoped))?;
    Ok(TemplateResponse { digest: tpl.hash, html })
  }
  fn render_buffered(&self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    let (tpl, graph) = self.resolve_entry(path, namespace)?;
    self.render_with_graph(&tpl, &graph, props)
  }
  pub fn render_context(&self) -> RenderContext {
    if let Some(resolved) = self.resolved_all.load_full() {
      return self.build_render_context(&resolved);
    }
    let resolved = lock::read(&self.cache).resolve_all_components_cached();
    self.build_render_context(&resolved)
  }
  pub fn render_context_for(&self, path: impl AsRef<Path>) -> RenderContext {
    if let Ok((_, resolved)) = self.resolve_entry(path.as_ref(), None) {
      return self.build_render_context(&resolved);
    }
    let resolved = lock::read(&self.cache).resolve_components_for_cached(path.as_ref());
    self.build_render_context(&resolved)
  }
  fn resolve_for_render_in(&self, path: &Path, namespace: Option<&Path>) -> Result<(Arc<CompiledTemplate>, RenderContext), TemplateError> {
    let (tpl, resolved) = self.resolve_entry(path, namespace)?;
    Ok((tpl, self.build_render_context(&resolved)))
  }
  pub fn render(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered(path.as_ref(), None, props)
  }
  pub fn render_stream(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateStream, TemplateError> {
    let (tpl, rc) = self.resolve_for_render_in(path.as_ref(), None)?;
    render_stream(&tpl, props, &rc)
  }
}

impl Service for TemplateService {
  const NAME: &'static str = TEMPLATE_SERVICE_NAME;
  type Metadata = TemplateInterceptMeta;
}
fn resolve_scoped_path(ns: &str, raw_path: &str) -> Result<(PathBuf, PathBuf), TemplateError> {
  let ns_path = normalize_path(Path::new(ns));
  if ns_path.as_os_str().is_empty() || ns_path.components().any(|c| matches!(c, PathComp::ParentDir)) {
    return Err(TemplateError::Cache(format!("invalid template namespace `{ns}`")));
  }
  if raw_path.starts_with(['/', '\\']) || raw_path.contains(['\\', '\0']) {
    return Err(TemplateError::Cache(format!("template path `{raw_path}` is not allowed within namespace `{ns}`")));
  }
  let mut joined = ns_path.clone();
  let mut has_normal = false;
  for comp in Path::new(raw_path).components() {
    match comp {
      PathComp::CurDir => {}
      PathComp::Normal(seg) => {
        joined.push(seg);
        has_normal = true;
      }
      PathComp::ParentDir | PathComp::RootDir | PathComp::Prefix(_) => {
        return Err(TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")));
      }
    }
  }
  if !has_normal {
    return Err(TemplateError::Cache(format!("template path `{raw_path}` is empty within namespace `{ns}`")));
  }
  if !joined.starts_with(&ns_path) || joined == ns_path {
    return Err(TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")));
  }
  Ok((ns_path, joined))
}

fn resolve_scoped_entry<'a>(scope: &Scoped<TemplateService>, raw_path: &'a str) -> Result<(Cow<'a, Path>, Option<PathBuf>), TemplateError> {
  match scope.resolve_intercept().namespace {
    Some(ref ns) if !ns.is_empty() => {
      let (ns_path, joined) = resolve_scoped_path(ns, raw_path)?;
      Ok((Cow::Owned(joined), Some(ns_path)))
    }
    _ => Ok((normalize_path_cow(Path::new(raw_path)), None)),
  }
}

impl CallableService for TemplateService {
  type Input = TemplateRequest;
  type Output = Result<TemplateResponse, TemplateError>;
  fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output {
    let (path, ns) = resolve_scoped_entry(scope, &input.path)?;
    self.render_buffered(&path, ns.as_deref(), &input.props)
  }
}

pub fn template_component() -> Component {
  template_component_with_config(TemplateConfig::default())
}
pub fn template_component_with_config(config: TemplateConfig) -> Component {
  Component::new(move |ctx: Context| -> Result<EffectOutput, CoreError> { Ok(EffectOutput::children(vec![ctx.provide(Arc::new(TemplateService::with_config(config.clone())))?])) })
    .with_name(TEMPLATE_SERVICE_NAME)
    .with_provide([TEMPLATE_SERVICE_NAME])
}

#[cfg(not(target_arch = "wasm32"))]
mod watcher_impl {
  use super::{TemplateCache, TemplateId, normalize_path};
  use cordis_core::lock;
  use cordis_fs::{Fs, FsResult, PathInput, WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use std::collections::HashSet;
  use std::path::{Path, PathBuf};
  use std::sync::{Arc, Mutex, RwLock};

  pub const DEFAULT_TEMPLATE_DEBOUNCE_MS: u64 = 50;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct TemplateWatchInvalidation {
    pub path: PathBuf,
    pub kind: WatchEventKind,
    pub invalidated: Vec<TemplateId>,
  }
  pub type InvalidationListener = Arc<dyn Fn(TemplateWatchInvalidation) + Send + Sync>;

  pub struct TemplateWatcher {
    watcher: Arc<Watcher>,
    unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    owns_watcher: bool,
  }
  impl TemplateWatcher {
    pub fn watch(fs: &Fs, root: impl Into<PathInput>, cache: Arc<RwLock<TemplateCache>>, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>) -> FsResult<Self> {
      let w = fs.watch(root, WatchOptions { filter: None, debounce_ms: debounce_ms.or(Some(DEFAULT_TEMPLATE_DEBOUNCE_MS)) })?;
      Ok(Self::attach_inner(w, cache, on_inv, true))
    }
    pub fn attach(watcher: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>) -> Self {
      Self::attach_inner(watcher, cache, on_inv, false)
    }
    fn attach_inner(watcher: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>, owns_watcher: bool) -> Self {
      let (raw_root, canonical_root) = match watcher.url().to_file_path() {
        Ok(p) => {
          let raw = normalize_path(&p);
          let canon = std::fs::canonicalize(&raw).map(|c| normalize_path(&c)).unwrap_or_else(|_| raw.clone());
          (raw, canon)
        }
        Err(()) => {
          let raw = normalize_path(&PathBuf::from(watcher.url().path()));
          (raw.clone(), raw)
        }
      };
      let unsub = watcher.on_event(move |ev: WatchEvent| {
        let raw_path = ev.url.to_file_path().unwrap_or_else(|()| PathBuf::from(ev.url.path()));
        let path = normalize_path(&raw_path);
        let is_root = path == raw_root || path == canonical_root;
        let rel_path = path.strip_prefix(&canonical_root).or_else(|_| path.strip_prefix(&raw_root)).ok().map(normalize_path).filter(|p| !p.as_os_str().is_empty());
        let alt_path =
          (raw_root != canonical_root).then(|| rel_path.as_deref().map(|rp| normalize_path(&if path.starts_with(&canonical_root) { raw_root.join(rp) } else { canonical_root.join(rp) }))).flatten();
        let inv = match ev.kind {
          WatchEventKind::RemoveDir => {
            let prefixes = if is_root { [Some(raw_root.as_path()), Some(canonical_root.as_path()), None] } else { [Some(path.as_path()), alt_path.as_deref(), rel_path.as_deref()] };
            Some(evict_dir(&mut lock::write(&cache), &prefixes, is_root, TemplateCache::remove_paths_batch))
          }
          WatchEventKind::Any if !is_template_path(&path) && is_root => {
            Some(evict_dir(&mut lock::write(&cache), &[Some(raw_root.as_path()), Some(canonical_root.as_path())], true, TemplateCache::invalidate_paths_batch))
          }
          WatchEventKind::Remove if is_template_path(&path) => Some(apply_paths(&mut lock::write(&cache), &path, alt_path.as_deref(), rel_path.as_deref(), |c, p| c.remove_path(p))),
          WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any if is_template_path(&path) => {
            Some(apply_paths(&mut lock::write(&cache), &path, alt_path.as_deref(), rel_path.as_deref(), |c, p| c.invalidate_path(p)))
          }
          _ => None,
        };
        if let (Some(invalidated), Some(l)) = (inv, on_inv.as_ref()) {
          l(TemplateWatchInvalidation { path, kind: ev.kind, invalidated });
        }
      });
      Self { watcher, unsub: Mutex::new(Some(unsub)), owns_watcher }
    }
    pub fn dispose(&self) {
      if let Some(u) = lock::lock(&self.unsub).take() {
        u();
      }
      if self.owns_watcher {
        self.watcher.dispose();
      }
    }
  }
  impl Drop for TemplateWatcher {
    fn drop(&mut self) {
      self.dispose();
    }
  }
  fn collect_invalidations<'a>(cache: &mut TemplateCache, paths: impl IntoIterator<Item = &'a Path>, op: impl Fn(&mut TemplateCache, &Path) -> Vec<TemplateId>) -> Vec<TemplateId> {
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for p in paths {
      out.extend(op(cache, p).into_iter().filter(|id| seen.insert(*id)));
    }
    out
  }
  fn evict_dir(cache: &mut TemplateCache, prefixes: &[Option<&Path>], include_relative: bool, op: impl Fn(&mut TemplateCache, &[PathBuf]) -> Vec<TemplateId>) -> Vec<TemplateId> {
    let paths: Vec<_> = cache.path_to_id.keys().filter(|p| (include_relative && p.is_relative()) || prefixes.iter().flatten().any(|pre| p.starts_with(pre))).cloned().collect();
    op(cache, &paths)
  }
  fn apply_paths(cache: &mut TemplateCache, path: &Path, alt_path: Option<&Path>, rel_path: Option<&Path>, op: impl Fn(&mut TemplateCache, &Path) -> Vec<TemplateId>) -> Vec<TemplateId> {
    collect_invalidations(cache, [Some(path), alt_path, rel_path].into_iter().flatten(), op)
  }
  pub fn is_template_path(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("cordis") || e.eq_ignore_ascii_case("astro"))
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use watcher_impl::{DEFAULT_TEMPLATE_DEBOUNCE_MS, InvalidationListener, TemplateWatchInvalidation, TemplateWatcher, is_template_path};

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
mod server_impl {
  use std::collections::HashMap;
  use std::sync::Arc;

  use cordis_core::Context as CordisContext;
  use cordis_server::{HttpError, HttpMiddleware, HttpRoute, Request, RouteOptions, RoutePath, Server, ServerError};

  use super::{TemplateService, resolve_scoped_entry};
  use crate::{TemplateError, TemplateValue, render_to_ssr_html, render_to_string};

  fn mount<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F, stream: bool,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    let server = ctx.get_service::<Server>().ok_or_else(|| TemplateError::Render("cordis-server `Server` service is not registered".into()))?;
    let templates = ctx.get_service::<TemplateService>().ok_or_else(|| TemplateError::Render("std:template `TemplateService` is not registered".into()))?;
    let tid = template_id.into();
    let (resolved_path, resolved_ns) = resolve_scoped_entry(&templates, &tid)?;
    let resolved = Arc::new((resolved_path.into_owned(), resolved_ns));
    let pfn = Arc::new(props_fn);
    let h: HttpMiddleware = Arc::new(move |req, res, _| {
      let (t, resolved, f) = (templates.clone(), Arc::clone(&resolved), Arc::clone(&pfn));
      Box::pin(async move {
        let map_e = |e: TemplateError| match e {
          TemplateError::Cache(_) => HttpError::new(404, Some("Not Found")).with_code("TEMPLATE_NOT_FOUND").into(),
          o => ServerError::internal(o.to_string()),
        };
        let (tpl, rc) = t.resolve_for_render_in(&resolved.0, resolved.1.as_deref()).map_err(map_e)?;
        if stream {
          res.set_html_stream_with_options(render_to_ssr_html(&tpl, &f(&req), &rc).map_err(map_e)?, rc.options);
        } else {
          res.set_html_with_options(render_to_string(&tpl, &f(&req), &rc).map_err(map_e)?, &rc.options);
        }
        Ok(None)
      })
    });
    server.get(ctx, path, h, RouteOptions::new()).map_err(|e| TemplateError::Render(e.to_string()))
  }
  pub fn mount_template_route<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    mount(ctx, path, template_id, props_fn, false)
  }
  pub fn mount_template_stream_route<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    mount(ctx, path, template_id, props_fn, true)
  }
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use server_impl::{mount_template_route, mount_template_stream_route};
