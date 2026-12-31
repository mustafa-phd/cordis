use super::*;

struct WatchSub {
  id: u64,
  weak: Weak<Watcher>,
  filter: Option<CompiledWatchFilter>,
}
struct PrefixBucket {
  prefix: Arc<str>,
  subs: crate::watcher::WatchBucket<WatchSub>,
}
impl PrefixBucket {
  fn new(prefix: Arc<str>) -> Self {
    Self { prefix, subs: crate::watcher::WatchBucket::default() }
  }
}
struct RootWatchers {
  root: Arc<str>,
  base_url: Url,
  by_prefix: FastHashMap<Arc<str>, PrefixBucket>,
}
struct WatchLoc {
  root: Arc<str>,
  prefix: Arc<str>,
  recursive: bool,
  idx: usize,
}
#[derive(Default)]
struct WatchRegistry {
  next_id: u64,
  roots: FastHashMap<Arc<str>, RootWatchers>,
  by_id: FastHashMap<u64, WatchLoc>,
}
impl WatchRegistry {
  fn remove_in_root(re: &mut RootWatchers, by_id: &mut FastHashMap<u64, WatchLoc>, loc: &WatchLoc) {
    if let Some(bucket) = re.by_prefix.get_mut(&loc.prefix) {
      bucket.subs.swap_remove(loc.recursive, loc.idx, |moved, new_idx| {
        if let Some(moved_loc) = by_id.get_mut(&moved.id) {
          moved_loc.idx = new_idx;
        }
      });
      if bucket.subs.is_empty() {
        re.by_prefix.remove(&loc.prefix);
      }
    }
  }
  fn remove_by_id(&mut self, id: u64) -> bool {
    let Some(loc) = self.by_id.remove(&id) else { return false };
    if let Some(re) = self.roots.get_mut(&loc.root) {
      Self::remove_in_root(re, &mut self.by_id, &loc);
      if re.by_prefix.is_empty() {
        self.roots.remove(&loc.root);
      }
    }
    true
  }
  fn prune_root_ids(&mut self, root: &str, ids: &[u64]) -> usize {
    let mut removed = 0usize;
    if let Some(re) = self.roots.get_mut(root) {
      for &id in ids {
        if let Some(loc) = self.by_id.remove(&id) {
          Self::remove_in_root(re, &mut self.by_id, &loc);
          removed += 1;
        }
      }
      if re.by_prefix.is_empty() {
        self.roots.remove(root);
      }
    }
    removed
  }
}

fn visit_watch_prefixes(key: &str, mut f: impl FnMut(&str, &str, bool)) {
  f(key, "", false);
  if key.is_empty() {
    return;
  }
  let (mut cur, mut is_nested) = (key, false);
  while let Some((parent, _)) = cur.rsplit_once('/') {
    f(parent, &key[parent.len() + 1..], is_nested);
    (cur, is_nested) = (parent, true);
  }
  f("", key, is_nested);
}

fn key_rel<'a>(prefix: &str, key: &'a str, recursive: bool) -> Option<&'a str> {
  if prefix == key {
    Some("")
  } else if prefix.is_empty() {
    (recursive || !key.contains('/')).then_some(key)
  } else {
    key.strip_prefix(prefix).and_then(|r| r.strip_prefix('/')).filter(|rel| recursive || !rel.contains('/'))
  }
}

fn rename_side_ok(key: &str, rel: &str, is_dir: bool, sub: &WatchSub, w: &Watcher, url: &Url) -> bool {
  (rel.is_empty() || (!is_temporary_file(split_parent_name(key).1) && sub.filter.as_ref().is_none_or(|f| f.matches(rel, is_dir)))) && w.policy().is_none_or(|p| p.permits(url, FsPermissionSet::WATCH))
}

#[derive(Default)]
pub(super) struct WatchHub {
  active: AtomicUsize,
  registry: RwLock<WatchRegistry>,
}
impl WatchHub {
  pub(super) fn has_any(&self) -> bool {
    self.active.load(Ordering::Acquire) > 0
  }
  pub(super) fn register(&self, root: &str, prefix: &str, recursive: bool, weak: Weak<Watcher>, filter: Option<CompiledWatchFilter>) -> FsResult<u64> {
    let mut reg = write(&self.registry);
    let root_arc = if let Some(re) = reg.roots.get(root) {
      Arc::clone(&re.root)
    } else {
      let base_url = parse_url(root)?;
      let r: Arc<str> = Arc::from(root);
      reg.roots.insert(Arc::clone(&r), RootWatchers { root: Arc::clone(&r), base_url, by_prefix: FastHashMap::default() });
      r
    };
    let id = (reg.next_id, reg.next_id += 1).0;
    let Some(re) = reg.roots.get_mut(root) else { return Ok(id) };
    let (prefix_arc, idx) = if let Some(bucket) = re.by_prefix.get_mut(prefix) {
      let idx = bucket.subs.push(recursive, WatchSub { id, weak, filter });
      (Arc::clone(&bucket.prefix), idx)
    } else {
      let p: Arc<str> = Arc::from(prefix);
      let mut bucket = PrefixBucket::new(Arc::clone(&p));
      bucket.subs.push(recursive, WatchSub { id, weak, filter });
      re.by_prefix.insert(Arc::clone(&p), bucket);
      (p, 0)
    };
    reg.by_id.insert(id, WatchLoc { root: root_arc, prefix: prefix_arc, recursive, idx });
    self.active.fetch_add(1, Ordering::Release);
    Ok(id)
  }
  pub(super) fn unregister(&self, id: u64) {
    if write(&self.registry).remove_by_id(id) {
      self.active.fetch_sub(1, Ordering::AcqRel);
    }
  }
  pub(super) fn dispatch(&self, (root, events): PendingBatch) {
    if events.is_empty() || !self.has_any() {
      return;
    }
    let (mut notes, mut dead) = (Vec::new(), Vec::new());
    if let Some(re) = read(&self.registry).roots.get(root.as_str()) {
      let base_url = &re.base_url;
      for ev in &events {
        let Some(src_key) = ev.from_key.as_deref() else {
          let mut url_cache = None;
          visit_watch_prefixes(&ev.key, |pre, rel, is_nested| {
            if let Some(bucket) = re.by_prefix.get(pre) {
              let iter = bucket.subs.recursive.iter().chain(if is_nested { &[][..] } else { &bucket.subs.direct[..] });
              for sub in iter {
                match sub.weak.upgrade().filter(|w| !w.is_closed()) {
                  None => dead.push(sub.id),
                  Some(w) if rel.is_empty() || sub.filter.as_ref().is_none_or(|f| f.matches(rel, ev.kind.is_dir())) => {
                    notes.push((w, WatchEvent { url: url_cache.get_or_insert_with(|| key_to_url_from_base(base_url, &ev.key, ev.is_dir)).clone(), kind: ev.kind, from_url: None }));
                  }
                  Some(_) => {}
                }
              }
            }
          });
          continue;
        };
        let (mut src_url_cache, mut dst_url_cache) = (None, None);
        let dst_kind = if ev.is_dir {
          WatchEventKind::CreateDir
        } else if ev.overwrote {
          WatchEventKind::Modify
        } else {
          WatchEventKind::Create
        };
        let src_kind = if ev.is_dir { WatchEventKind::RemoveDir } else { WatchEventKind::Remove };
        visit_watch_prefixes(src_key, |pre, src_rel, is_nested| {
          let Some(bucket) = re.by_prefix.get(pre) else { return };
          for (recursive, subs) in [(true, bucket.subs.recursive.as_slice()), (false, if is_nested { &[] } else { bucket.subs.direct.as_slice() })] {
            let dst_rel = key_rel(pre, &ev.key, recursive);
            for sub in subs {
              let Some(w) = sub.weak.upgrade().filter(|w| !w.is_closed()) else {
                dead.push(sub.id);
                continue;
              };
              let src_url = src_url_cache.get_or_insert_with(|| key_to_url_from_base(base_url, src_key, ev.is_dir));
              let src_ok = rename_side_ok(src_key, src_rel, ev.is_dir, sub, &w, src_url);
              let dst_ok = dst_rel.is_some_and(|dr| {
                let dst_url = dst_url_cache.get_or_insert_with(|| key_to_url_from_base(base_url, &ev.key, ev.is_dir));
                rename_side_ok(&ev.key, dr, ev.is_dir, sub, &w, dst_url)
              });
              match (src_ok, dst_ok) {
                (true, true) => {
                  let dst_url = dst_url_cache.get_or_insert_with(|| key_to_url_from_base(base_url, &ev.key, ev.is_dir)).clone();
                  notes.push((w, WatchEvent { url: dst_url, kind: ev.kind, from_url: Some(src_url.clone()) }));
                }
                (true, false) => notes.push((w, WatchEvent { url: src_url.clone(), kind: src_kind, from_url: None })),
                (false, true) => {
                  let dst_url = dst_url_cache.get_or_insert_with(|| key_to_url_from_base(base_url, &ev.key, ev.is_dir)).clone();
                  notes.push((w, WatchEvent { url: dst_url, kind: dst_kind, from_url: None }));
                }
                (false, false) => {}
              }
            }
          }
        });
        visit_watch_prefixes(&ev.key, |pre, dst_rel, is_nested| {
          let Some(bucket) = re.by_prefix.get(pre) else { return };
          for (recursive, subs) in [(true, bucket.subs.recursive.as_slice()), (false, if is_nested { &[] } else { bucket.subs.direct.as_slice() })] {
            if key_rel(pre, src_key, recursive).is_some() {
              continue;
            }
            for sub in subs {
              let Some(w) = sub.weak.upgrade().filter(|w| !w.is_closed()) else {
                dead.push(sub.id);
                continue;
              };
              let dst_url = dst_url_cache.get_or_insert_with(|| key_to_url_from_base(base_url, &ev.key, ev.is_dir));
              if rename_side_ok(&ev.key, dst_rel, ev.is_dir, sub, &w, dst_url) {
                notes.push((w, WatchEvent { url: dst_url.clone(), kind: dst_kind, from_url: None }));
              }
            }
          }
        });
      }
    }
    if !dead.is_empty() {
      let removed = write(&self.registry).prune_root_ids(&root, &dead);
      if removed > 0 {
        self.active.fetch_sub(removed, Ordering::AcqRel);
      }
    }
    notes.into_iter().for_each(|(w, ev)| w.emit_event(ev));
  }
}
