use super::*;

impl MemoryFs {
  pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
  pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
  pub const DEFAULT_MAX_ENTRIES: usize = 100_000;
  pub const FULL_CAPABILITIES: Capabilities = Capabilities {
    range: Some(RangeCapability::Signed),
    atomic: true,
    exclusive: true,
    conditional: ConditionalCapabilities { stat: true, read: true, write: true },
    append: true,
    local_confinement: false,
  };
  pub fn new() -> Self {
    Self::with_limits(Self::DEFAULT_MAX_FILE_BYTES, Self::DEFAULT_MAX_TOTAL_BYTES, Self::DEFAULT_MAX_ENTRIES)
  }
  pub fn with_max_file_bytes(max_file_bytes: u64) -> Self {
    Self::with_limits(max_file_bytes, Self::DEFAULT_MAX_TOTAL_BYTES.max(max_file_bytes), Self::DEFAULT_MAX_ENTRIES)
  }
  pub fn with_limits(max_file_bytes: u64, max_total_bytes: u64, max_entries: usize) -> Self {
    let ctr = |max, label, unit| QuotaCounter { max: AtomicU64::new(max), cur: AtomicU64::new(0), label, unit };
    let quota = Arc::new(MemoryQuota { bytes: ctr(max_total_bytes, "total size", "bytes"), entries: ctr(max_entries as u64, "entry count", "entries") });
    Self { inner: Arc::new(MemInner { state: RwLock::new(State::default()), watchers: WatchHub::default(), next_ver: AtomicU64::new(0), max_file_bytes, quota }) }
  }
  pub fn with_max_total_bytes(self, max_total_bytes: u64) -> Self {
    self.inner.quota.bytes.max.store(max_total_bytes, Ordering::Release);
    self
  }
  pub fn with_max_entries(self, max_entries: usize) -> Self {
    self.inner.quota.entries.max.store(max_entries as u64, Ordering::Release);
    self
  }
  pub fn max_file_bytes(&self) -> u64 {
    self.inner.max_file_bytes
  }
  pub fn max_total_bytes(&self) -> u64 {
    self.inner.quota.bytes.max.load(Ordering::Acquire)
  }
  pub fn max_entries(&self) -> usize {
    self.inner.quota.entries.max.load(Ordering::Acquire) as usize
  }
  pub fn total_bytes(&self) -> u64 {
    self.inner.quota.bytes.cur.load(Ordering::Acquire)
  }
  pub fn entry_count(&self) -> usize {
    self.inner.quota.entries.cur.load(Ordering::Acquire) as usize
  }
  pub fn populate(&self, mount_prefix: &str, tree: &BTreeMap<String, MemoryTree>) -> FsResult<()> {
    let base = match mount_prefix {
      "" => parse_url("memory:///")?,
      s if s.ends_with(':') => parse_url(&format!("{s}///"))?,
      s => {
        let mut u = parse_url(s)?;
        (crate::assert_location(&u)?, ensure_trailing_slash(&mut u), u).2
      }
    };
    fn visit(inner: &MemInner, st: &mut State, now: i64, tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
      for (k, v) in tree {
        let url = if crate::is_url(k) { parse_url(k).and_then(|u| crate::assert_location(&u).map(|()| u))? } else { resolve_path(k.as_str(), Some(base))? };
        let loc = locate(url)?;
        if let MemoryTree::File(data) = v {
          check_file_target(loc.trail, loc.segs.is_empty(), false, &loc.url)?;
          ensure((data.len() as u64) <= inner.max_file_bytes, || size_limit_err(data.len() as u64, inner.max_file_bytes, &loc.url))?;
        }
        let dir_depth = loc.segs.len() - usize::from(matches!(v, MemoryTree::File(_)));
        let mut cur = String::with_capacity(loc.segs.iter().map(|s| s.len() + 1).sum());
        let store = st.root_mut(&loc.root, now);
        for seg in &loc.segs[..dir_depth] {
          push_seg(&mut cur, seg);
          match store.entries.get(&cur) {
            Some(e) if e.is_dir() => {}
            Some(_) => return Err(err(FsErrorCode::NotADirectory, &loc.url)),
            None => store.insert_dir(&inner.quota, cur.clone(), now, &loc.url)?,
          }
        }
        match v {
          MemoryTree::File(data) => {
            push_seg(&mut cur, &loc.segs[dir_depth]);
            let prev = store.entries.get(&cur);
            ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &loc.url))?;
            inner.quota.reserve_file(prev, data.len() as u64, &loc.url)?;
            store.touch_parent(&cur, now);
            store.insert(cur, Entry::file(data.clone(), Arc::clone(&inner.quota), now, 0o644, inner.next_ver()));
          }
          MemoryTree::Dir(children) => {
            let mut sub = loc.url;
            ensure_trailing_slash(&mut sub);
            visit(inner, st, now, children, &sub)?;
          }
        }
      }
      Ok(())
    }
    visit(&self.inner, &mut write(&self.inner.state), now_millis(), tree, &base)
  }
  pub(super) fn with_write<T>(&self, f: impl FnOnce(&mut State, bool) -> FsResult<(T, Option<PendingBatch>)>) -> FsResult<T> {
    let (val, pending) = f(&mut write(&self.inner.state), self.inner.watchers.has_any())?;
    if let Some(b) = pending {
      self.inner.watchers.dispatch(b);
    }
    Ok(val)
  }
  pub(super) fn read_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &State) -> FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
    ready_fut(locate(url).and_then(|loc| f(loc, &read(&self.inner.state))))
  }
  pub(super) fn write_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &mut State, bool) -> FsResult<(T, Option<PendingBatch>)>) -> BoxFuture<'a, FsResult<T>> {
    ready_fut(locate(url).and_then(|loc| self.with_write(|st, hw| f(loc, st, hw))))
  }
  pub(super) fn mutate_meta(&self, url: Url, f: impl FnOnce(&mut Meta)) -> FsResult<()> {
    let loc = locate(url)?;
    self.with_write(|st, hw| {
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      let entry = exists.then(|| st.roots.get_mut(&loc.root).and_then(|m| m.entries.get_mut(&key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      let is_dir = entry.is_dir();
      check_trail_dir(loc.trail, is_dir, &loc.url)?;
      match &entry.kind {
        EntryKind::File(node) => {
          let mut g = write(node);
          f(&mut g.meta);
          g.version = self.inner.next_ver();
        }
        _ => f(&mut entry.meta),
      }
      Ok(((), (!is_dir).then(|| pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)).flatten()))
    })
  }
  #[inline]
  pub(super) fn read_lookup<T>(
    &self, url: Url, follow: bool, has_im: bool, file_only: bool, on_virtual_root: Option<fn() -> T>, f: impl FnOnce(&RootStore, &str, &Entry, bool, &Url) -> FsResult<T>,
  ) -> FsResult<T> {
    if let Some((key, trail)) = fast_key(&url) {
      file_only.then(|| check_file_target(trail, key.is_empty(), has_im, &url)).transpose()?;
      let (root, st) = (fast_root(&url), read(&self.inner.state));
      match (st.roots.get(root.as_ref()), on_virtual_root) {
        (None, Some(vr)) if key.is_empty() => return Ok(vr()),
        (Some(store), _) if store.symlink_count == 0 => {
          if let Some(entry) = store.entries.get(key) {
            return f(store, key, entry, trail, &url);
          }
        }
        _ => {}
      }
    }
    let loc = locate(url)?;
    file_only.then(|| check_file_target(loc.trail, loc.segs.is_empty(), has_im, &loc.url)).transpose()?;
    let st = read(&self.inner.state);
    if loc.segs.is_empty()
      && !st.roots.contains_key(&loc.root)
      && let Some(vr) = on_virtual_root
    {
      return Ok(vr());
    }
    let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, if follow || loc.trail { FOLLOW } else { NO_FOLLOW }).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
    let miss = || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::NotFound }, &loc.url, "not found");
    let store = st.roots.get(&loc.root).ok_or_else(miss)?;
    let entry = exists.then(|| store.entries.get(&key)).flatten().ok_or_else(miss)?;
    f(store, &key, entry, loc.trail, &loc.url)
  }
  #[inline]
  pub(super) fn write_in_store(
    &self, store: &mut RootStore, (root, key, url): (&str, &str, &Url), incoming: &mut Option<Vec<u8>>, opts: &WriteOptions, (now, hw): (i64, bool),
  ) -> FsResult<(WriteResult, Option<PendingBatch>)> {
    let inc_len = incoming.as_deref().map_or(0, <[u8]>::len) as u64;
    let (ver, kind) = if let Some(entry) = store.entries.get_mut(key) {
      let node = entry.file_node().ok_or_else(|| match (opts.if_match.is_some(), opts.exclusive) {
        (true, _) => fserr(FsErrorCode::VersionMismatch, url, "version mismatch"),
        (false, true) => err(FsErrorCode::AlreadyExists, url),
        (false, false) => err(FsErrorCode::IsADirectory, url),
      })?;
      let (prev_mode, ver) = {
        let mut g = write(node);
        check_ver(g.version, &opts.if_match, url)?;
        ensure(!opts.exclusive, || err(FsErrorCode::AlreadyExists, url))?;
        let ver = self.inner.next_ver();
        if opts.atomic && !opts.append {
          (Some(g.meta.mode), ver)
        } else {
          let new_len = if opts.append { (g.data.len() as u64).saturating_add(inc_len) } else { inc_len };
          ensure(!opts.append || new_len <= self.inner.max_file_bytes, || size_limit_err(new_len, self.inner.max_file_bytes, url))?;
          self.inner.quota.bytes.adjust(g.tracked_bytes, new_len, url)?;
          let inc = incoming.take().unwrap_or_default();
          match (opts.append, Arc::get_mut(&mut g.data)) {
            (true, _) => Arc::make_mut(&mut g.data).extend_from_slice(&inc),
            (false, Some(v)) => *v = inc,
            (false, None) => g.data = Arc::new(inc),
          }
          (g.tracked_bytes, g.meta.mtime, g.version) = (new_len, now, ver);
          if let Some(m) = opts.mode {
            g.meta.mode = m & 0o7777;
          }
          (None, ver)
        }
      };
      if let Some(pm) = prev_mode {
        self.inner.quota.reserve_replace(Some(entry), inc_len, url)?;
        *entry = Entry::file(incoming.take().unwrap_or_default(), Arc::clone(&self.inner.quota), now, opts.mode.unwrap_or(pm) & 0o7777, ver);
      }
      store.touch_parent(key, now);
      (ver, WatchEventKind::Modify)
    } else {
      ensure(opts.if_match.is_none(), || fserr(FsErrorCode::VersionMismatch, url, "version mismatch"))?;
      self.inner.quota.reserve_file(None, inc_len, url)?;
      let ver = self.inner.next_ver();
      store.touch_parent(key, now);
      store.insert(key.to_owned(), Entry::file(incoming.take().unwrap_or_default(), Arc::clone(&self.inner.quota), now, opts.mode.unwrap_or(0o644) & 0o7777, ver));
      (ver, WatchEventKind::Create)
    };
    Ok((WriteResult { version: Some(format_version(ver)) }, pending_one(hw, root, key, false, kind)))
  }
  pub(super) fn remove_in_store(&self, store: &mut RootStore, (root, key): (&str, &str), (trail, recursive, hw): (bool, bool, bool), url: &Url) -> FsResult<Option<PendingBatch>> {
    let is_dir = store.entries.get(key).ok_or_else(|| err(FsErrorCode::NotFound, url))?.is_dir();
    check_trail_dir(trail, is_dir, url)?;
    ensure(!(is_dir && !recursive && store.children.get(key).is_some_and(|s| !s.is_empty())), || fserr(FsErrorCode::DirectoryNotEmpty, url, "dir not empty"))?;
    let mut keys = if is_dir && recursive { store.collect_subtree_keys(key) } else { vec![key.to_owned()] };
    keys.reverse();
    let mut events = Vec::with_capacity(if hw { keys.len() } else { 0 });
    for k in keys {
      if let Some(e) = store.remove(&k) {
        self.inner.quota.entries.cur.fetch_sub(1, Ordering::AcqRel);
        hw.then(|| events.push((k, e.is_dir(), if e.is_dir() { WatchEventKind::RemoveDir } else { WatchEventKind::Remove })));
      }
    }
    store.touch_parent(key, now_millis());
    Ok((hw && !events.is_empty()).then_some((root.to_owned(), events)))
  }
  pub(super) fn remove_sync_inner(&self, url: Url, recursive: bool, _ctx: &OpContext) -> FsResult<()> {
    let fast = self.try_fast_write(&url, |store, root, key, trail, hw| {
      store.entries.contains_key(key).then(|| self.remove_in_store(store, (root, key), (trail, recursive, hw), &url)).transpose().map(|p| (p.is_some().then_some(()), p.flatten()))
    })?;
    if fast.is_some() {
      return Ok(());
    }
    let loc = locate(url)?;
    self.with_write(|st, hw| {
      ensure(!loc.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
      ensure(!key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
      let store = st.roots.get_mut(&loc.root).filter(|_| exists).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      Ok(((), self.remove_in_store(store, (&loc.root, &key), (loc.trail, recursive, hw), &loc.url)?))
    })
  }
  pub(super) fn try_fast_write<T>(&self, url: &Url, f: impl FnOnce(&mut RootStore, &str, &str, bool, bool) -> FsResult<(Option<T>, Option<PendingBatch>)>) -> FsResult<Option<T>> {
    let Some((key, trail)) = fast_key(url).filter(|(k, _)| !k.is_empty()) else { return Ok(None) };
    let root = fast_root(url);
    self.with_write(|st, hw| {
      let Some(store) = st.roots.get_mut(root.as_ref()).filter(|s| s.symlink_count == 0) else { return Ok((None, None)) };
      f(store, root.as_ref(), key, trail, hw)
    })
  }
  pub(super) fn apply_write(&self, url: Url, incoming: Vec<u8>, opts: WriteOptions) -> FsResult<WriteResult> {
    let (mut incoming, has_im) = (Some(incoming), opts.if_match.is_some());
    if let Some((key, trail)) = fast_key(&url) {
      check_file_target(trail, key.is_empty(), has_im, &url)?;
      if let Some(res) = self.try_fast_write(&url, |store, root, key, _, hw| {
        if !store.can_fast_write(key) {
          return Ok((None, None));
        }
        let now = now_millis();
        store.ensure_root(now);
        self.write_in_store(store, (root, key, &url), &mut incoming, &opts, (now, hw)).map(|(r, p)| (Some(r), p))
      })? {
        return Ok(res);
      }
    }
    let loc = locate(url)?;
    check_file_target(loc.trail, loc.segs.is_empty(), has_im, &loc.url)?;
    self.with_write(|st, hw| {
      let now = now_millis();
      st.root_mut(&loc.root, now);
      let (key, _) = st.resolve(&loc.root, &loc.segs, &loc.url, if opts.exclusive { NO_FOLLOW_MISS } else { FOLLOW_MISS }).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
      check_file_target(false, key.is_empty(), has_im, &loc.url)?;
      let store = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      self.write_in_store(store, (&loc.root, &key, &loc.url), &mut incoming, &opts, (now, hw))
    })
  }
  pub(super) fn fast_stat_in(store: Option<&RootStore>, key: &str, trail: bool, url: &Url) -> Option<FsResult<crate::ResolveAndStatResult>> {
    match store {
      None if key.is_empty() => Some(Ok(crate::ResolveAndStatResult { url: url.clone(), stats: virtual_root_stats() })),
      Some(s) if s.symlink_count == 0 => s.entries.get(key).map(|entry| check_trail_dir(trail, entry.is_dir(), url).map(|()| crate::ResolveAndStatResult { url: url.clone(), stats: entry.stats() })),
      _ => None,
    }
  }
  pub(super) fn readdir_sync(&self, url: Url) -> FsResult<Vec<DirEntry>> {
    self.read_lookup(url, true, false, false, Some(Vec::new), |store, key, entry, _, u| ensure(entry.is_dir(), || err(FsErrorCode::NotADirectory, u)).map(|()| store.direct_children(key)))
  }
  pub(super) fn resolve_and_stat_one(st: &State, url: &Url, follow: bool) -> FsResult<crate::ResolveAndStatResult> {
    let fl = follow || crate::path::is_trailing_dir(url);
    if let Some((key, trail)) = fast_key(url)
      && let Some(res) = Self::fast_stat_in(st.roots.get(fast_root(url).as_ref()), key, trail, url)
    {
      return res;
    }
    let loc = locate(url.clone())?;
    if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
      return Ok(crate::ResolveAndStatResult { url: key_to_url(&loc.root, "", loc.trail)?, stats: virtual_root_stats() });
    }
    let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, if fl { FOLLOW } else { NO_FOLLOW })?;
    let entry = st.require_entry(&loc.root, &key, exists, &loc.url)?;
    check_trail_dir(loc.trail, entry.is_dir(), &loc.url)?;
    Ok(crate::ResolveAndStatResult { url: key_to_url(&loc.root, &key, loc.trail)?, stats: entry.stats() })
  }
}
