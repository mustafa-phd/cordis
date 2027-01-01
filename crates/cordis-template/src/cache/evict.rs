#[cfg(not(target_arch = "wasm32"))]
use super::resolved::push_inline_unique;
use super::{
  MAX_CLOCK_SECOND_CHANCES, TemplateCache, TemplateId,
  path::{normalize_path_cow, resolve_rel_path},
  resolved::{DirIndex, FifoMap, map_remove_if_empty},
};
use cordis_core::{FastMap, FastSet};
use cordis_integrity::Blake3Hash;
use std::{
  path::Path,
  sync::{Arc, atomic::Ordering as AtomicOrdering},
};

#[derive(Default)]
pub(super) struct WaitingDeps {
  by_path: FastMap<Arc<Path>, FastSet<TemplateId>>,
  pub(super) by_parent: FifoMap<TemplateId, Arc<Path>, ()>,
  pub(super) overflowed_parents: FastSet<TemplateId>,
  dirs: DirIndex<Arc<Path>>,
}

impl WaitingDeps {
  fn unlink_parent(by_path: &mut FastMap<Arc<Path>, FastSet<TemplateId>>, dirs: &mut DirIndex<Arc<Path>>, parent: TemplateId, dep_path: &Arc<Path>) {
    if by_path.get_mut(dep_path).is_some_and(|s| s.remove(&parent) && s.is_empty()) {
      by_path.remove(dep_path);
      dirs.remove(dep_path, dep_path);
    }
  }
  pub(super) fn add(&mut self, parent: TemplateId, dep_path: &Arc<Path>, cap: usize) {
    if cap == 0 {
      self.overflowed_parents.insert(parent);
      return;
    }
    if self.by_parent.insert(parent, Arc::clone(dep_path), (), cap, |&p, dp| {
      Self::unlink_parent(&mut self.by_path, &mut self.dirs, p, dp);
      self.overflowed_parents.insert(p);
    }) {
      let entry = self.by_path.entry(Arc::clone(dep_path));
      let is_new = matches!(entry, std::collections::hash_map::Entry::Vacant(_));
      entry.or_default().insert(parent);
      if is_new {
        self.dirs.insert(dep_path, dep_path);
      }
    }
  }
  pub(super) fn take_for_path(&mut self, path: &Path) -> Vec<TemplateId> {
    let Some((key, parents)) = self.by_path.remove_entry(path) else { return Vec::new() };
    self.dirs.remove(&key, &key);
    let out = parents.into_iter().inspect(|&p| map_remove_if_empty(&mut self.by_parent.map, &p, |m| m.remove(path).inspect(|_| self.by_parent.len -= 1).is_some() && m.is_empty())).collect();
    ((self.by_parent.len == 0).then(|| self.by_parent.order.clear()), out).1
  }
  pub(super) fn remove_parent(&mut self, parent: TemplateId) {
    self.overflowed_parents.remove(&parent);
    self.by_parent.remove_k1(&parent).into_iter().flat_map(FastMap::into_keys).for_each(|p| {
      Self::unlink_parent(&mut self.by_path, &mut self.dirs, parent, &p);
    });
  }
  pub(super) fn evict_to(&mut self, cap: usize) {
    self.by_parent.evict_to(cap, |&p, dp| {
      Self::unlink_parent(&mut self.by_path, &mut self.dirs, p, dp);
      self.overflowed_parents.insert(p);
    });
  }
}

impl TemplateCache {
  pub(super) fn prune_unbound_to(&mut self, target: usize) {
    let wait_cap = self.max_artifacts.saturating_mul(2);
    while self.entries.len().saturating_sub(self.bound_paths) > target {
      let Some((seq, tid)) = self.unbound_order.pop_front() else { break };
      let Some((dep_path, rdeps)) = self.entries.get_mut(&tid).filter(|e| e.hash.is_none() && e.order_seq == seq).map(|e| (Arc::clone(&e.path), std::mem::take(&mut e.rdeps))) else { continue };
      (!rdeps.is_empty()).then(|| self.invalidate_resolved_patched(&self.reverse_dependents_many(rdeps.iter().copied()), &[]));
      for parent in rdeps {
        self.entries.get_mut(&parent).is_some_and(|p| (p.deps.remove(&tid), p.hash.is_some()).1).then(|| self.waiting_deps.add(parent, &dep_path, wait_cap));
      }
      self.set_dependencies_inner(tid, FastSet::default());
      self.remove_if_orphan(tid);
    }
    self.compact_unbound_order();
  }
  fn finish_unbound_many(&mut self, ids: impl IntoIterator<Item = TemplateId>) {
    let mut queued = false;
    for id in ids {
      if !self.remove_if_orphan(id) {
        let seq = self.next_order_seq();
        if let Some(e) = self.entries.get_mut(&id) {
          e.order_seq = seq;
          self.unbound_order.push_back((seq, id));
          queued = true;
        }
      }
    }
    if queued {
      self.prune_unbound_to(self.max_artifacts.saturating_mul(2));
    } else {
      self.compact_unbound_order();
    }
  }
  pub(super) fn evict_paths_to(&mut self, target: usize) {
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
      (self.detach_and_release(tid, None, true).is_some()).then(|| _ = (self.set_dependencies_inner(tid, FastSet::default()), detached.push(tid), detached_paths.push(path)));
    }
    self.compact_evict_order();
    if !detached.is_empty() {
      let affected = self.reverse_dependents_many(detached.iter().copied());
      self.resolved.invalidate_paths(detached_paths.iter().map(Arc::as_ref).chain(affected.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_ref()))), true);
      self.finish_unbound_many(detached);
    }
  }
  pub(super) fn evict_targets(&mut self, targets: Vec<TemplateId>, extra_affected: Vec<TemplateId>) -> Vec<TemplateId> {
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
      targets.iter().for_each(|&id| self.set_dependencies_inner(id, FastSet::default())),
      self.finish_unbound_many(targets),
      affected,
    )
      .4
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn has_direct_path(&self, n: &Path) -> bool {
    self.path_to_id.contains_key(n) || self.waiting_deps.by_path.contains_key(n)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn any_overflowed_matches(&self, mut pred: impl FnMut(&Path) -> bool) -> bool {
    self.waiting_deps.overflowed_parents.iter().any(|&pid| self.overflowed_parent_matches(pid, &mut pred))
  }
  fn push_matching_overflowed(&self, mut pred: impl FnMut(&Path) -> bool, mut on_match: impl FnMut(TemplateId)) {
    for &pid in &self.waiting_deps.overflowed_parents {
      if self.overflowed_parent_matches(pid, &mut pred) {
        on_match(pid);
      }
    }
  }
  pub(super) fn evict_paths(&mut self, paths: &[Option<&Path>]) -> Vec<TemplateId> {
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
      self.push_matching_overflowed(|dp| norms.iter().any(|n| n.as_ref() == dp), |pid| waiting.push(pid));
    }
    self.evict_targets(targets, waiting)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn has_paths(&self, paths: &[Option<&Path>]) -> bool {
    paths.iter().flatten().any(|p| {
      let norm = normalize_path_cow(p);
      let n = norm.as_ref();
      self.has_direct_path(n) || self.any_overflowed_matches(|dp| dp == n)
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
  fn has_dir_prefixes(&self, prefixes: &[Option<&Path>], strict: bool) -> bool {
    let entry_dirs = self.entry_dirs();
    prefixes.iter().flatten().any(|p| {
      let norm = normalize_path_cow(p);
      let n = norm.as_ref();
      if n.as_os_str().is_empty() {
        !strict && (!self.entries.is_empty() || !self.waiting_deps.by_path.is_empty() || self.any_overflowed_matches(|_| true))
      } else {
        (!strict && self.has_direct_path(n))
          || entry_dirs.has_descendants(n)
          || self.waiting_deps.dirs.has_descendants(n)
          || self.any_overflowed_matches(|dp| if strict { dp != n && dp.starts_with(n) } else { dp == n || dp.starts_with(n) })
      }
    })
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn evict_dir_prefixes(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Vec<TemplateId> {
    self.evict_dir_prefixes_if_any(prefixes, include_relative).unwrap_or_default()
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn evict_dir_prefixes_if_any(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Option<Vec<TemplateId>> {
    let (mut targets, mut seen_targets) = (Vec::new(), None::<FastSet<TemplateId>>);
    let (mut waiting, mut seen_waiting) = (Vec::new(), None::<FastSet<TemplateId>>);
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
      self.path_to_id.get(n).into_iter().chain(entry_dirs.descendants(n).into_iter().flatten()).for_each(|&id| push_inline_unique(id, &mut targets, &mut seen_targets));
      self
        .waiting_deps
        .by_path
        .get(n)
        .into_iter()
        .flatten()
        .chain(self.waiting_deps.dirs.descendants(n).into_iter().flatten().filter_map(|wp| self.waiting_deps.by_path.get(wp)).flatten())
        .for_each(|&pid| push_inline_unique(pid, &mut waiting, &mut seen_waiting));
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
        self.push_matching_overflowed(
          |dp| (include_relative && dp.is_relative()) || norm_prefixes.iter().any(|n| dp == n.as_ref() || dp.starts_with(n.as_ref())),
          |pid| push_inline_unique(pid, &mut waiting, &mut seen_waiting),
        );
      }
    }
    (!(targets.is_empty() && waiting.is_empty())).then(|| self.evict_targets(targets, waiting))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(super) fn apply_watch_evict(cache: &std::sync::RwLock<Self>, op: &WatchEvict<'_>) -> Option<Vec<TemplateId>> {
    match *op {
      WatchEvict::Paths(keys) => Some(if cordis_core::lock::read(cache).has_paths(keys) { cordis_core::lock::write(cache).evict_paths(keys) } else { Vec::new() }),
      WatchEvict::Dir { prefixes, include_relative, check_first, non_empty } => {
        if check_first {
          let has = cordis_core::lock::read(cache).has_dir_prefixes(prefixes, false);
          has.then(|| cordis_core::lock::write(cache).evict_dir_prefixes(prefixes, include_relative)).filter(|e| !non_empty || !e.is_empty())
        } else if include_relative {
          Some(cordis_core::lock::write(cache).evict_dir_prefixes(prefixes, true))
        } else {
          cordis_core::lock::write(cache).evict_dir_prefixes_if_any(prefixes, false)
        }
      }
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub(super) enum WatchEvict<'a> {
  Paths(&'a [Option<&'a Path>]),
  Dir { prefixes: &'a [Option<&'a Path>], include_relative: bool, check_first: bool, non_empty: bool },
}
