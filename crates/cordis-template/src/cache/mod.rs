mod evict;
mod path;
mod resolved;
#[cfg(not(target_arch = "wasm32"))]
mod watcher;

use self::path::normalize_path_cow;
#[cfg(not(target_arch = "wasm32"))]
use self::resolved::DirIndex;
#[cfg(not(target_arch = "wasm32"))]
pub use self::watcher::{InvalidationListener, TemplateWatchEviction, TemplateWatchInvalidation, TemplateWatchOptions, TemplateWatcher, is_template_path};
use self::{
  evict::WaitingDeps,
  path::{record_hash_path, resolve_import_path, resolve_rel_path},
  resolved::{EMPTY_COMPONENTS, map_remove_if_empty, path_shard_idx, push_inline_unique},
};
pub(crate) use self::{
  path::{normalize_path, resolve_scoped_path},
  resolved::{ResolvedCache, ResolvedEntry, ResolvedGraph, ResolvedPlan, ScopeMap, ScopedComponents},
};
use crate::{
  error::TemplateError,
  ir::{CompiledTemplate, ComponentLibrary, PropSchema, TemplateCompiler, compute_template_hash},
};
use cordis_core::{FastBuildHasher, FastMap, FastSet, lock};
use cordis_integrity::{Blake3Hash, IntegrityLedger};
use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;
use std::{
  collections::{HashSet, VecDeque},
  path::{Path, PathBuf},
  sync::{
    Arc, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering},
  },
};

pub const DEFAULT_MAX_ARTIFACTS: usize = 1024;
const DEFAULT_MAX_SCOPED_PER_SHARD: usize = 256;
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

struct Artifact {
  tpl: Arc<CompiledTemplate>,
  ids: FastSet<TemplateId>,
}

struct Entry {
  path: Arc<Path>,
  hash: Option<Blake3Hash>,
  order_seq: u64,
  referenced: AtomicBool,
  deps: FastSet<TemplateId>,
  rdeps: FastSet<TemplateId>,
}

type ResolvedNode = (TemplateId, Arc<Path>, Arc<CompiledTemplate>);

pub struct TemplateCache {
  artifacts: FastMap<Blake3Hash, Artifact>,
  entries: FastMap<TemplateId, Entry>,
  path_to_id: FastMap<Arc<Path>, TemplateId>,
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
  fn compact_order_queue(queue: &mut VecDeque<(u64, TemplateId)>, entries: &FastMap<TemplateId, Entry>, empty: bool, limit: usize, bound: bool) {
    if empty {
      queue.clear();
    } else if queue.len() > limit {
      queue.retain(|&(seq, tid)| entries.get(&tid).is_some_and(|e| e.hash.is_some() == bound && e.order_seq == seq));
    }
  }
  fn compact_evict_order(&mut self) {
    Self::compact_order_queue(&mut self.evict_order, &self.entries, self.bound_paths == 0, self.max_artifacts.saturating_mul(4).max(32), true);
  }
  fn compact_unbound_order(&mut self) {
    Self::compact_order_queue(&mut self.unbound_order, &self.entries, self.entries.len() == self.bound_paths, self.max_artifacts.saturating_mul(8).max(32), false);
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
    if source.len() > compiler.max_source_bytes {
      return Err(TemplateError::parse(format!("template source size ({} bytes) exceeds maximum limit ({} bytes)", source.len(), compiler.max_source_bytes), crate::error::SourceSpan::new(1, 1, 0)));
    }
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
    self.entries.insert(id, Entry { path, hash: None, order_seq: seq, referenced: AtomicBool::new(false), deps: FastSet::default(), rdeps: FastSet::default() });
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
  fn set_dependencies_inner(&mut self, parent: TemplateId, mut deps: FastSet<TemplateId>) {
    let Some(old_deps) = self.entries.get_mut(&parent).map(|e| std::mem::take(&mut e.deps)) else {
      return;
    };
    deps.retain(|&d| d != parent && self.entries.contains_key(&d));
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
      self.set_dependencies_inner(parent, deps.into_iter().collect());
      self.invalidate_resolved_patched(&self.reverse_dependents_many([parent]), &[]);
    }
  }
  fn bind(&mut self, id: TemplateId, path: &Path, hash: Blake3Hash, tpl: &Arc<CompiledTemplate>, detached_prev_hash: Option<Blake3Hash>) {
    let (mut prev, mut has_deps) = (None, false);
    let seq = self.next_order_seq();
    if let Some(e) = self.entries.get_mut(&id) {
      e.referenced.store(false, AtomicOrdering::Release);
      e.order_seq = seq;
      self.bound_paths += usize::from(e.hash.is_none());
      (prev, has_deps) = (e.hash.replace(hash).filter(|&h| h != hash), !e.deps.is_empty());
      self.evict_order.push_back((seq, id));
      self.compact_evict_order();
    }
    prev.into_iter().for_each(|p| {
      map_remove_if_empty(&mut self.artifacts, &p, |a| {
        a.ids.remove(&id);
        a.ids.is_empty()
      })
    });
    self.artifacts.entry(hash).or_insert_with(|| Artifact { tpl: Arc::clone(tpl), ids: FastSet::default() }).ids.insert(id);
    if self.waiting_deps.by_parent.len > 0 || !self.waiting_deps.overflowed_parents.is_empty() {
      self.waiting_deps.remove_parent(id);
    }
    if !tpl.imports.is_empty() {
      let (mut deps, mut dep_paths) = (FastSet::with_capacity_and_hasher(tpl.imports.len(), FastBuildHasher::default()), Vec::new());
      for imp in &tpl.imports {
        let Some(dep_path) = resolve_rel_path(path, &imp.path) else { continue };
        let did = self.path_to_id.get(dep_path.as_path()).copied().unwrap_or_else(|| self.intern_path_inner(dep_path.clone(), true));
        if did != id && deps.insert(did) && self.entries.get(&did).is_some_and(|e| e.hash.is_none()) {
          dep_paths.push((did, dep_path));
        }
      }
      let wait_cap = self.max_artifacts.saturating_mul(2);
      dep_paths.into_iter().filter(|(d, pb)| !self.entries.contains_key(d) && !self.path_to_id.contains_key(pb.as_path())).for_each(|(_, pb)| self.waiting_deps.add(id, &Arc::from(pb), wait_cap));
      self.set_dependencies_inner(id, deps);
    } else if has_deps {
      self.set_dependencies_inner(id, FastSet::default());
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
        && ids.iter().all(|id| self.entries.get(id).is_some_and(|e| !prev.scoped.has_by_path(&e.path) && e.hash.and_then(|h| self.artifacts.get(&h)).is_none_or(|a| a.tpl.imports.is_empty())));
      ok.then(|| {
        let updates = old_hashes.iter().copied().flatten().chain(ids.iter().filter_map(|id| self.entries.get(id)?.hash)).map(|h| {
          let v = match self.artifacts.get(&h) {
            Some(a) if a.ids.len() == 1 => a.ids.iter().next().and_then(|id| self.entries.get(id)).map(|e| Some(Arc::clone(&e.path))),
            Some(a) if !a.ids.is_empty() => Some(None),
            _ => None,
          };
          (h, v)
        });
        Arc::new(ResolvedGraph::new(Arc::clone(&prev.components), Arc::new(prev.scoped.patch_hashes(updates))))
      })
    });
    self.resolved.all.store(next);
  }
  fn reverse_dependents_many(&self, roots: impl IntoIterator<Item = TemplateId>) -> Vec<TemplateId> {
    let (mut out, mut seen, mut head) = (Vec::with_capacity(4), None::<FastSet<TemplateId>>, 0usize);
    roots.into_iter().for_each(|r| push_inline_unique(r, &mut out, &mut seen));
    while head < out.len() {
      let cur = out[head];
      head += 1;
      self.entries.get(&cur).into_iter().flat_map(|e| &e.rdeps).for_each(|&p| push_inline_unique(p, &mut out, &mut seen));
    }
    out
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
      let scoped = Arc::new(ScopedComponents::from_parts(Some(Arc::clone(rpath)), Some(rtpl.hash), FastMap::default(), FastMap::default(), FastMap::default()));
      return Ok((ResolvedGraph::new(Arc::clone(&EMPTY_COMPONENTS), scoped), rtpl.exec_meta().1.has_host));
    }
    let (has_root, mut has_host, mut seen, mut queue) = (root.is_some(), root.as_ref().is_some_and(|(_, _, t)| t.exec_meta().1.has_host), FastSet::default(), VecDeque::new());
    let cap = root.as_ref().map_or(self.entries.len(), |(_, _, t)| t.imports.len() + 1);
    let (mut by_path, mut hash_to_path) =
      (FastMap::with_capacity_and_hasher(if has_root { 1 } else { cap }, FastBuildHasher::default()), FastMap::with_capacity_and_hasher(cap, FastBuildHasher::default()));
    let (mut flat, mut flat_paths) =
      if has_root { (ComponentLibrary::new(), FastMap::default()) } else { (ComponentLibrary::with_capacity(cap), FastMap::with_capacity_and_hasher(cap, FastBuildHasher::default())) };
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
      let mut local = FastMap::with_capacity_and_hasher(cur_tpl.imports.len(), FastBuildHasher::default());
      for imp in &cur_tpl.imports {
        let Some((dep_id, dep_path, dep_tpl)) = resolve_import_path(&cur_path, &imp.path, namespace)?.and_then(|p| self.lookup_node(&p)) else {
          continue;
        };
        has_host |= skip_id.is_some() && dep_tpl.exec_meta().1.has_host;
        let imp_name: Arc<str> = Arc::from(imp.name.as_str());
        skip_id.is_none().then(|| (flat.insert(imp.name.clone(), Arc::clone(&dep_tpl)), flat_paths.insert(Arc::clone(&imp_name), (dep_tpl.hash, Arc::clone(&dep_path)))));
        local.insert(imp_name, (Arc::clone(&dep_path), Arc::clone(&dep_tpl)));
        record_hash_path(&mut hash_to_path, dep_tpl.hash, &dep_path);
        (!dep_tpl.imports.is_empty() && skip_id != Some(dep_id) && seen.insert(dep_id)).then(|| queue.push_back((dep_path, dep_tpl)));
      }
      (!local.is_empty()).then(|| by_path.insert(cur_path, local));
    }
    let components = if flat.is_empty() { Arc::clone(&EMPTY_COMPONENTS) } else { Arc::new(flat) };
    Ok((ResolvedGraph::new(components, Arc::new(ScopedComponents::from_parts(root_path, root_hash, by_path, hash_to_path, flat_paths))), has_host))
  }
  pub(crate) fn update_locked(cache: &RwLock<Self>, compiler: &TemplateCompiler, path: &Path, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    let mut c = cache;
    Self::compile_and_commit(*compiler, &mut c, path, source, |c, n, h| lock::read(c).lookup_for_compile(n, h), |c, n, h, t| lock::write(c).commit_compiled(n, h, t))
  }
  fn lookup_for_compile(&self, norm: &Path, hash: Blake3Hash) -> Result<Option<Arc<CompiledTemplate>>, CacheUpdateOutcome> {
    self.path_to_id.get(norm).and_then(|&id| self.lookup_unchanged_by_id(id, hash)).map_or_else(|| Ok(self.artifacts.get(&hash).map(|a| Arc::clone(&a.tpl))), Err)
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
      let entry = Arc::new(ResolvedEntry::new(tpl, Arc::clone(&entry_path), graph, has_host_call));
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
      let graph = Arc::new(guard.resolve_graph_locked(None, None).map_or_default(|(g, _)| g));
      (ver, graph)
    };
    let _wl = lock::lock(&resolved.all_write_lock);
    ((resolved.all_version.load(AtomicOrdering::Acquire) == ver).then(|| resolved.all.store(Some(Arc::clone(&graph)))), graph).1
  }
}
