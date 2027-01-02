use super::*;

impl FsProvider for MemoryFs {
  fn capabilities(&self) -> Capabilities {
    Self::FULL_CAPABILITIES
  }
  fn supported_ops(&self) -> SupportedOps {
    SupportedOps { hard_link: false, ..SupportedOps::ALL }
  }
  fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
    Some(locate(url.clone()).and_then(|loc| {
      let (key, _) = read(&self.inner.state).resolve(&loc.root, &loc.segs, &loc.url, DEEP)?;
      key_to_url(&loc.root, &key, loc.trail)
    }))
  }
  fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
    self.read_op(url, |loc, st| {
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW_MISS)?;
      ensure(!(loc.trail && !key.is_empty() && exists && !st.entry(&loc.root, &key).is_some_and(Entry::is_dir)), || err(FsErrorCode::NotADirectory, &loc.url))?;
      Ok(RealpathResult { url: key_to_url(&loc.root, &key, loc.trail)? })
    })
  }
  fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
    let (loc, filter) = (locate(watcher.url().clone())?, watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?);
    let inner = Arc::clone(&self.inner);
    let prefix = loc.segs.join("/");
    let id = inner.watchers.register(&loc.root, &prefix, watcher.options().recursive, Arc::downgrade(&watcher), filter)?;
    watcher.emit_ready();
    Ok(Box::new(move || inner.watchers.unregister(id)))
  }
  fn read_bytes(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<u8>>> {
    ready_fut(self.read_lookup(url, true, false, true, None, |_, _, entry, _, u| match &entry.kind {
      EntryKind::File(node) => Ok((*read(node).data).clone()),
      _ => Err(fserr(FsErrorCode::IsADirectory, u, "is a directory")),
    }))
  }
  fn read(&self, url: Url, opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    let has_im = opts.if_match.is_some();
    ready_fut(
      self
        .read_lookup(url, true, has_im, true, None, |_, _, entry, _, u| {
          let guard = read(entry.file_node().ok_or_else(|| dir_err(has_im, u))?);
          check_ver(guard.version, &opts.if_match, u)?;
          let (from, to) = clamp_range(opts.start, opts.end, guard.data.len() as u64);
          Ok((guard.data[from as usize..to as usize].to_vec(), guard.version))
        })
        .map(|(bytes, ver)| ReadResult { stream: bytes_stream(bytes), version: Some(format_version(ver)) }),
    )
  }
  fn write_bytes(&self, url: Url, data: Vec<u8>, opts: WriteOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    ready_fut((|| {
      validate_write_opts(&opts, &url)?;
      ensure((data.len() as u64) <= self.inner.max_file_bytes, || size_limit_err(data.len() as u64, self.inner.max_file_bytes, &url))?;
      self.apply_write(url, data, &opts)
    })())
  }
  fn write(&self, url: Url, body: ByteStream, opts: WriteOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    if let Err(e) = validate_write_opts(&opts, &url) {
      return ready_fut(Err(e));
    }
    let cap = self.inner.max_file_bytes.min(self.max_total_bytes());
    Box::pin(async move {
      let data = collect_stream_with(body, |total| ensure(total <= cap, || size_limit_err(total, cap, &url))).await?;
      self.apply_write(url, data, &opts)
    })
  }
  fn copy(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    self.copy_with(src, dest, CopyOptions::default(), ctx)
  }
  fn copy_with(&self, src: Url, dest: Url, opts: CopyOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    self.write_op(src, |sl, st, hw| {
      enum CopyPayload {
        Symlink(String),
        File(Arc<Vec<u8>>, Meta, u64),
      }
      let dl = locate(dest)?;
      check_file_target(sl.trail, sl.segs.is_empty(), false, &sl.url)?;
      check_file_target(dl.trail, dl.segs.is_empty(), false, &dl.url)?;
      let (s_key, s_ok) = st.resolve(&sl.root, &sl.segs, &sl.url, if opts.dereference { FOLLOW } else { NO_FOLLOW })?;
      let src_entry = st.require_entry(&sl.root, &s_key, s_ok, &sl.url)?;
      let payload = if !opts.dereference
        && let EntryKind::Symlink(target) = &src_entry.kind
      {
        CopyPayload::Symlink(target.clone())
      } else {
        let src_node = src_entry.file_node().ok_or_else(|| err(FsErrorCode::IsADirectory, &sl.url))?;
        let (data, meta, len) = {
          let g = read(src_node);
          (Arc::clone(&g.data), g.meta, g.data.len() as u64)
        };
        ensure(len <= self.inner.max_file_bytes, || size_limit_err(len, self.inner.max_file_bytes, &dl.url))?;
        CopyPayload::File(data, meta, len)
      };
      let no_clobber = opts.is_no_clobber();
      let err_on_exist = opts.is_error_on_exist();
      let (dest_mode, copied_len) = match &payload {
        CopyPayload::Symlink(_) => (NO_FOLLOW_MISS, 0),
        CopyPayload::File(_, _, len) => (if no_clobber { NO_FOLLOW_MISS } else { FOLLOW_MISS }, *len),
      };
      let now = now_millis();
      st.root_mut(&dl.root, now);
      let (d_key, d_ok) = st.resolve(&dl.root, &dl.segs, &dl.url, dest_mode)?;
      ensure(!d_key.is_empty(), || err(FsErrorCode::IsADirectory, &dl.url))?;
      let prev = d_ok.then(|| st.entry(&dl.root, &d_key)).flatten();
      ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &dl.url))?;
      if no_clobber && prev.is_some() {
        return if err_on_exist { Err(err(FsErrorCode::AlreadyExists, &dl.url)) } else { Ok((0, None)) };
      }
      if !no_clobber && sl.root == dl.root && s_key == d_key {
        return Ok((copied_len, None));
      }
      let created = prev.is_none();
      let entry = match payload {
        CopyPayload::Symlink(target) => {
          if created {
            self.inner.quota.entries.reserve(1, &dl.url)?;
          }
          Entry { kind: EntryKind::Symlink(target), meta: Meta::new(now, 0o777) }
        }
        CopyPayload::File(data, mut meta, len) => {
          self.inner.quota.reserve_file(prev, len, &dl.url)?;
          meta.birthtime = now;
          if !opts.preserve_timestamps {
            (meta.mtime, meta.atime) = (now, now);
          }
          Entry::file_arc(data, Arc::clone(&self.inner.quota), meta, self.inner.next_ver())
        }
      };
      let store = st.root_mut(&dl.root, now);
      store.touch_parent(&d_key, now);
      store.insert(d_key.clone(), entry);
      Ok((copied_len, pending_one(hw, &dl.root, &d_key, false, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
    })
  }
  fn symlink(&self, target: String, link: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(link, |loc, st, hw| {
      check_file_target(loc.trail, loc.segs.is_empty(), false, &loc.url)?;
      ensure(!target.is_empty(), || FsError::invalid_path(Some(loc.url.clone()), "invalid symlink target"))?;
      let now = now_millis();
      st.root_mut(&loc.root, now);
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
      ensure(!key.is_empty(), || err(FsErrorCode::IsADirectory, &loc.url))?;
      ensure(!exists, || err(FsErrorCode::AlreadyExists, &loc.url))?;
      self.inner.quota.entries.reserve(1, &loc.url)?;
      let store = st.root_mut(&loc.root, now);
      store.touch_parent(&key, now);
      store.insert(key.clone(), Entry { kind: EntryKind::Symlink(target), meta: Meta::new(now, 0o777) });
      Ok(((), pending_one(hw, &loc.root, &key, false, WatchEventKind::Create)))
    })
  }
  fn read_link(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
    self.read_op(url, |loc, st| {
      ensure(!loc.trail, || err(FsErrorCode::NotADirectory, &loc.url))?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
      match &st.require_entry(&loc.root, &key, exists, &loc.url)?.kind {
        EntryKind::Symlink(t) => Ok(t.clone()),
        _ => Err(fserr(FsErrorCode::NotALink, &loc.url, "not a symlink")),
      }
    })
  }
  fn set_permissions(&self, url: Url, mode: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.mutate_meta(url, |m| m.mode = mode & 0o7777))
  }
  fn truncate(&self, url: Url, len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(url, |loc, st, hw| {
      check_file_target(loc.trail, loc.segs.is_empty(), false, &loc.url)?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      let node = st.require_entry(&loc.root, &key, exists, &loc.url)?.file_node().ok_or_else(|| err(FsErrorCode::IsADirectory, &loc.url))?;
      let mut g = write(node);
      truncate_node(&mut g, len, self.inner.max_file_bytes, &loc.url)?;
      (g.meta.mtime, g.version) = (now_millis(), self.inner.next_ver());
      Ok(((), pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)))
    })
  }
  fn set_times(&self, url: Url, times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.mutate_meta(url, |m| {
      if let Some(mt) = times.modified_ms {
        m.mtime = mt;
      }
      if let Some(at) = times.accessed_ms {
        m.atime = at;
      }
    }))
  }
  fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(src, |sl, st, hw| {
      let dl = locate(dest)?;
      ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &sl.url, "cross-root rename"))?;
      ensure(!sl.segs.is_empty() && !dl.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
      let ((s_key, s_ok), (d_key, d_ok)) = (st.resolve(&sl.root, &sl.segs, &sl.url, NO_FOLLOW_MISS)?, st.resolve(&dl.root, &dl.segs, &dl.url, NO_FOLLOW_MISS)?);
      ensure(!s_key.is_empty() && !d_key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
      let store = st.roots.get_mut(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
      let src_dir = s_ok.then(|| store.entries.get(&s_key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?.is_dir();
      ensure(!((sl.trail || dl.trail) && !src_dir), || err(FsErrorCode::NotADirectory, if sl.trail { &sl.url } else { &dl.url }))?;
      if s_key == d_key {
        return Ok(((), None));
      }
      ensure(!d_key.starts_with(&format!("{s_key}/")), || FsError::invalid_path(Some(dl.url.clone()), "cannot rename into self"))?;
      if let Some(dn) = d_ok.then(|| store.entries.get(&d_key)).flatten() {
        ensure(dn.is_dir() == src_dir, || fserr(if dn.is_dir() { FsErrorCode::IsADirectory } else { FsErrorCode::NotADirectory }, &dl.url, "type mismatch"))?;
        ensure(!(dn.is_dir() && store.children.get(&d_key).is_some_and(|s| !s.is_empty())), || fserr(FsErrorCode::DirectoryNotEmpty, &dl.url, "dir not empty"))?;
      }
      let now = now_millis();
      store.remove(&d_key).map(|_| self.inner.quota.entries.cur.fetch_sub(1, Ordering::AcqRel));
      let mut keys = if src_dir { store.collect_subtree_keys(&s_key) } else { vec![s_key.clone()] };
      keys.reverse();
      let detached: Vec<_> =
        keys.into_iter().filter_map(|old_k| Some((old_k.clone(), if old_k == s_key { d_key.clone() } else { format!("{d_key}{}", &old_k[s_key.len()..]) }, store.remove(&old_k)?))).collect();
      let mut events = Vec::with_capacity(if hw { detached.len() } else { 0 });
      for (old_k, new_k, entry) in detached.into_iter().rev() {
        if hw {
          let is_d = entry.is_dir();
          events.push(PendingEvent::rename(old_k, new_k.clone(), is_d, d_ok && !src_dir));
        }
        store.insert(new_k, entry);
      }
      store.touch_parent(&s_key, now);
      store.touch_parent(&d_key, now);
      Ok(((), (hw && !events.is_empty()).then_some((sl.root, events))))
    })
  }
  fn open(&self, url: Url, opts: OpenOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Box<dyn FileHandle>>> {
    if let Err(e) = validate_open_opts(&opts, &url) {
      return ready_fut(Err(e));
    }
    let has_im = opts.if_match.is_some();
    self.write_op(url, |loc, st, hw| {
      check_file_target(loc.trail, loc.segs.is_empty(), has_im, &loc.url)?;
      let (now, allow_create) = (now_millis(), !has_im && (opts.create || opts.create_new));
      if allow_create {
        st.root_mut(&loc.root, now);
      }
      let mode = match (opts.create_new, allow_create) {
        (true, _) => NO_FOLLOW_MISS,
        (false, true) => FOLLOW_MISS,
        _ => FOLLOW,
      };
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, mode).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
      check_file_target(false, key.is_empty(), has_im, &loc.url)?;
      let (node, pending) = if exists {
        ensure(!opts.create_new, || err(FsErrorCode::AlreadyExists, &loc.url))?;
        let node = Arc::clone(st.entry(&loc.root, &key).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?.file_node().ok_or_else(|| dir_err(has_im, &loc.url))?);
        let pending = {
          let mut g = write(&node);
          check_ver(g.version, &opts.if_match, &loc.url)?;
          opts
            .truncate
            .then(|| {
              let _ = truncate_node(&mut g, 0, self.inner.max_file_bytes, &loc.url);
              (g.meta.mtime, g.version) = (now, self.inner.next_ver());
              pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)
            })
            .flatten()
        };
        (node, pending)
      } else {
        ensure(!has_im, || fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch"))?;
        ensure(allow_create, || err(FsErrorCode::NotFound, &loc.url))?;
        self.inner.quota.entries.reserve(1, &loc.url)?;
        let entry = Entry::file(Vec::new(), Arc::clone(&self.inner.quota), now, opts.mode.unwrap_or(0o644) & 0o7777, self.inner.next_ver());
        let node = Arc::clone(entry.file_node().unwrap());
        let store = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        store.touch_parent(&key, now);
        store.insert(key.clone(), entry);
        (node, pending_one(hw, &loc.root, &key, false, WatchEventKind::Create))
      };
      let h = MemoryFileHandle {
        handle_id: NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed),
        fs: Arc::clone(&self.inner),
        node,
        root: loc.root,
        key,
        url: loc.url,
        can_read: opts.read,
        can_write: opts.write || opts.append,
        append: opts.append,
        closed: AtomicBool::new(false),
        held_lock: AtomicU8::new(LOCK_NONE),
      };
      Ok((Box::new(h) as Box<dyn FileHandle>, pending))
    })
  }
  fn open_temp_file(&self, dir: Url, mode: Option<u32>, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Box<dyn FileHandle>>> {
    ready_fut((|| {
      self.read_lookup(dir.clone(), true, false, false, Some(|| ()), |_, _, entry, _, u| ensure(entry.is_dir(), || err(FsErrorCode::NotADirectory, u)))?;
      let now = now_millis();
      let node = Arc::new(RwLock::new(FileNode {
        data: Arc::new(Vec::new()),
        tracked_bytes: 0,
        quota: Arc::clone(&self.inner.quota),
        version: self.inner.next_ver(),
        meta: Meta::new(now, mode.unwrap_or(0o600) & 0o7777),
        lock: Mutex::new(InodeLock::default()),
      }));
      let h = MemoryFileHandle {
        handle_id: NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed),
        fs: Arc::clone(&self.inner),
        node,
        root: fast_root(&dir).into_owned(),
        key: String::new(),
        url: dir,
        can_read: true,
        can_write: true,
        append: false,
        closed: AtomicBool::new(false),
        held_lock: AtomicU8::new(LOCK_NONE),
      };
      Ok(Box::new(h) as Box<dyn FileHandle>)
    })())
  }
  fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.remove_sync_inner(url, recursive))
  }
  fn remove_sync(&self, url: &Url, recursive: bool, _ctx: &OpContext) -> Option<FsResult<()>> {
    Some(self.remove_sync_inner(url.clone(), recursive))
  }
  fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    ready_fut(self.read_lookup(url, follow, false, false, Some(virtual_root_stats), |_, _, entry, trail, u| check_trail_dir(trail, entry.is_dir(), u).map(|()| entry.stats())))
  }
  fn access(&self, url: Url, mode: crate::AccessMode, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.read_lookup(url, true, false, false, Some(|| ()), |_, _, entry, trail, u| {
      check_trail_dir(trail, entry.is_dir(), u)?;
      let perms = match &entry.kind {
        EntryKind::File(node) => read(node).meta.mode,
        EntryKind::Dir | EntryKind::Symlink(_) => entry.meta.mode,
      };
      let deny = || fserr(FsErrorCode::PermissionDenied, u, "permission denied");
      if mode.wants_read() {
        ensure((perms & 0o444) != 0, deny)?;
      }
      if mode.wants_write() {
        ensure((perms & 0o222) != 0, deny)?;
      }
      if mode.wants_execute() {
        ensure((perms & 0o111) != 0, deny)?;
      }
      Ok(())
    }))
  }
  fn statfs(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<crate::StatFs>> {
    const BSIZE: u64 = 4096;
    ready_fut(self.read_lookup(url, true, false, false, Some(|| ()), |_, _, entry, trail, u| check_trail_dir(trail, entry.is_dir(), u)).map(|()| {
      let (max_bytes, max_entries) = (self.max_total_bytes(), self.max_entries() as u64);
      let bfree = max_bytes.saturating_sub(self.total_bytes()) / BSIZE;
      crate::StatFs { fs_type: 0, bsize: BSIZE, blocks: max_bytes / BSIZE, bfree, bavail: bfree, files: max_entries, ffree: max_entries.saturating_sub(self.entry_count() as u64) }
    }))
  }
  fn resolve_and_stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<crate::ResolveAndStatResult>> {
    ready_fut(Self::resolve_and_stat_one(&read(&self.inner.state), &url, follow))
  }
  fn resolve_and_stat_batch(&self, urls: &[Url], opts: crate::StatOptions, _ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<crate::ResolveAndStatResult>>> {
    let st = read(&self.inner.state);
    let mut last_root: Option<(Cow<'_, str>, &RootStore)> = None;
    let out = urls
      .iter()
      .map(|u| {
        if let Some((key, trail)) = fast_key(u) {
          let root = fast_root(u);
          let store = match &last_root {
            Some((lr, ls)) if lr.as_ref() == root.as_ref() => Some(*ls),
            _ => st.roots.get(root.as_ref()).inspect(|s| last_root = Some((root, *s))),
          };
          if let Some(res) = Self::fast_stat_in(store, key, trail, u) {
            return res;
          }
        }
        Self::resolve_and_stat_one(&st, u, opts.follow)
      })
      .collect();
    Box::pin(std::future::ready(out))
  }
  fn walk(
    &self, root: Url, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>, _ctx: &OpContext,
  ) -> Option<BoxStream<'static, FsResult<WalkEntry>>> {
    Some(Box::pin(MemoryWalkState {
      fs: Arc::clone(&self.inner),
      root_key: None,
      start_key: None,
      base_url: None,
      driver: WalkDriver::new(root, opts, exclude, matcher, policy),
      batch: VecDeque::new(),
    }))
  }
  fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
    ready_fut(self.readdir_sync(url).map(|entries| Box::pin(stream::iter(entries.into_iter().map(Ok))) as DirEntryStream))
  }
  fn readdir_all(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<DirEntry>>> {
    ready_fut(self.readdir_sync(url))
  }
  fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.mkdir_with_mode(url, recursive, None, ctx)
  }
  fn mkdir_with_mode(&self, url: Url, recursive: bool, mode: Option<u32>, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut((|| {
      if !recursive
        && self
          .try_fast_write(&url, |store, root, key, _, hw| {
            let now = now_millis();
            store.ensure_root(now);
            ensure(!store.entries.contains_key(key), || err(FsErrorCode::AlreadyExists, &url))?;
            let Some(p) = store.entries.get(split_parent_name(key).0) else { return Ok((None, None)) };
            ensure(p.is_dir(), || err(FsErrorCode::NotADirectory, &url))?;
            store.insert_dir_with_mode(&self.inner.quota, key.to_owned(), now, mode, &url)?;
            Ok((Some(()), pending_one(hw, root, key, true, WatchEventKind::CreateDir)))
          })?
          .is_some()
      {
        return Ok(());
      }
      let loc = locate(url)?;
      self.with_write(|st, hw| {
        if loc.segs.is_empty() {
          return if recursive { Ok(((), None)) } else { Err(err(FsErrorCode::AlreadyExists, &loc.url)) };
        }
        let now = now_millis();
        st.root_mut(&loc.root, now);
        if !recursive {
          let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
          ensure(!exists && !key.is_empty(), || err(FsErrorCode::AlreadyExists, &loc.url))?;
          st.root_mut(&loc.root, now).insert_dir_with_mode(&self.inner.quota, key.clone(), now, mode, &loc.url)?;
          Ok(((), pending_one(hw, &loc.root, &key, true, WatchEventKind::CreateDir)))
        } else {
          let (mut cur, mut events) = (String::with_capacity(loc.segs.iter().map(|s| s.len() + 1).sum()), Vec::new());
          for (idx, seg) in loc.segs.iter().enumerate() {
            let is_last = idx + 1 == loc.segs.len();
            push_seg(&mut cur, seg);
            let et = match st.entry(&loc.root, &cur).map(Entry::entry_type) {
              Some(EntryType::Symlink) => {
                let cur_segs: Vec<String> = cur.split('/').map(str::to_owned).collect();
                let (res, ok) = st.resolve(&loc.root, &cur_segs, &loc.url, FOLLOW).map_err(|e| if e.code == FsErrorCode::NotFound { err(FsErrorCode::AlreadyExists, &loc.url) } else { e })?;
                let t = ok.then(|| st.entry(&loc.root, &res)).flatten().ok_or_else(|| err(FsErrorCode::AlreadyExists, &loc.url))?;
                if t.is_dir() {
                  cur = res;
                  Some(EntryType::Directory)
                } else {
                  Some(EntryType::File)
                }
              }
              other => other,
            };
            match et {
              Some(EntryType::Directory) if is_last => return Ok(((), None)),
              Some(EntryType::Directory) => {}
              Some(_) => return Err(err(if is_last { FsErrorCode::AlreadyExists } else { FsErrorCode::NotADirectory }, &loc.url)),
              None => {
                st.root_mut(&loc.root, now).insert_dir_with_mode(&self.inner.quota, cur.clone(), now, mode, &loc.url)?;
                if hw {
                  events.push(PendingEvent::simple(cur.clone(), true, WatchEventKind::CreateDir));
                }
              }
            }
          }
          Ok(((), (!events.is_empty()).then_some((loc.root, events))))
        }
      })
    })())
  }
}

struct MemoryWalkState {
  fs: Arc<MemInner>,
  root_key: Option<String>,
  start_key: Option<String>,
  base_url: Option<Url>,
  driver: WalkDriver<String>,
  batch: VecDeque<FsResult<WalkEntry>>,
}
impl futures_util::Stream for MemoryWalkState {
  type Item = FsResult<WalkEntry>;
  fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    if let Some(item) = this.batch.pop_front() {
      return Poll::Ready(Some(item));
    }
    if this.driver.is_done() {
      return Poll::Ready(None);
    }
    let st = read(&this.fs.state);
    let mut backend =
      MemWalkBackend { st: &st, store: this.root_key.as_deref().and_then(|k| st.roots.get(k)), root_key: &mut this.root_key, start_key: &mut this.start_key, base_url: &mut this.base_url };
    while this.batch.len() < 512 && !this.driver.is_done() {
      match this.driver.next_entry_sync(&mut backend) {
        Ok(Some(entry)) => this.batch.push_back(Ok(entry)),
        Ok(None) => break,
        Err(e) => this.batch.push_back(Err(e)),
      }
    }
    Poll::Ready(this.batch.pop_front())
  }
}
fn read_mem_ignore_file(store: &RootStore, key: &str) -> Option<String> {
  store.entries.get(key).and_then(Entry::file_node).and_then(|n| {
    let g = read(n);
    (g.data.len() <= crate::service::MAX_GITIGNORE_BYTES).then(|| std::str::from_utf8(&g.data).ok().map(str::to_owned)).flatten()
  })
}
fn resolve_mem_rel_key(base: &str, rel: &str) -> Option<String> {
  let mut segs: Vec<&str> = if rel.starts_with('/') { Vec::new() } else { base.split('/').filter(|s| !s.is_empty()).collect() };
  for part in rel.split('/') {
    match part {
      "" | "." => {}
      ".." => {
        segs.pop()?;
      }
      s => segs.push(s),
    }
  }
  Some(segs.join("/"))
}
struct MemWalkBackend<'a> {
  st: &'a State,
  root_key: &'a mut Option<String>,
  start_key: &'a mut Option<String>,
  store: Option<&'a RootStore>,
  base_url: &'a mut Option<Url>,
}
impl WalkBackend for MemWalkBackend<'_> {
  type Dir = String;
  fn child_dir(parent: &String, name: &str) -> String {
    join_key(parent, name)
  }
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, _same_fs: bool) -> impl Future<Output = FsResult<Option<(String, Option<u64>, Option<Url>)>>> {
    std::future::ready((|| {
      let loc = locate(root_url.clone())?;
      let (start_key, exists) = if loc.segs.is_empty() && !self.st.roots.contains_key(&loc.root) { (String::new(), false) } else { self.st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)? };
      let root = loc.root;
      let canon = follow_symlinks.then(|| FsResult::Ok(key_to_url_from_base(self.base_url.insert(parse_url(&root)?), &start_key, true))).transpose()?;
      ensure(exists || (start_key.is_empty() && !self.st.roots.contains_key(&root)), || err(FsErrorCode::NotFound, root_url))?;
      ensure(!exists || self.st.entry(&root, &start_key).is_some_and(Entry::is_dir), || err(FsErrorCode::NotADirectory, root_url))?;
      self.store = self.st.roots.get(&root);
      *self.root_key = Some(root);
      *self.start_key = Some(start_key.clone());
      Ok(Some((start_key, None, canon)))
    })())
  }
  fn read_dir(&mut self, dir: &String, _dir_url: &Url, _depth: usize) -> impl Future<Output = FsResult<Option<Vec<DirEntry>>>> {
    std::future::ready(Ok(Some(self.store.map_or_else(Vec::new, |s| s.direct_children(dir)))))
  }
  fn stat_child(&self, parent: &String, name: &str, _url: &Url) -> impl Future<Output = FsResult<Option<Stats>>> {
    std::future::ready(Ok(self.store.and_then(|s| s.entries.get(&join_key(parent, name))).map(Entry::stats)))
  }
  fn resolve_symlink(&mut self, parent: &String, name: &str, sym_url: &Url) -> impl Future<Output = FsResult<Option<WalkSymTarget<String>>>> {
    std::future::ready((|| {
      let Some(root_key) = self.root_key.as_deref() else { return Ok(None) };
      let segs: Vec<String> = join_key(parent, name).split('/').filter(|s| !s.is_empty()).map(str::to_owned).collect();
      let (target_key, exists) = self.st.resolve(root_key, &segs, sym_url, FOLLOW)?;
      let target_entry = exists.then(|| self.store.and_then(|s| s.entries.get(&target_key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, sym_url))?;
      let et = target_entry.entry_type();
      let base_url = if let Some(u) = self.base_url.as_ref() { u } else { self.base_url.insert(parse_url(root_key)?) };
      Ok(Some(WalkSymTarget { canonical: key_to_url_from_base(base_url, &target_key, et == EntryType::Directory), entry_type: et, target_dir: target_key, stats: Some(target_entry.stats()) }))
    })())
  }
  fn read_ignore_file(&self, dir: &String, _dir_url: &Url, filename: &str) -> impl Future<Output = Option<String>> {
    std::future::ready(self.store.and_then(|s| read_mem_ignore_file(s, &join_key(dir, filename))))
  }
  fn load_ancestor_ignores(&self, _root_url: &Url, opts: &WalkOptions, policy: Option<&FsPolicy>) -> impl Future<Output = Vec<AncestorIgnoreLayer>> {
    std::future::ready((|| {
      let (Some(store), Some(root_key), Some(start_key)) = (self.store, self.root_key.as_deref(), self.start_key.as_deref()) else {
        return Vec::new();
      };
      let parsed_base;
      let base_url = if let Some(u) = self.base_url.as_ref() {
        u
      } else {
        let Ok(u) = parse_url(root_key) else { return Vec::new() };
        parsed_base = u;
        &parsed_base
      };
      let permits = |key: &str, is_dir: bool| policy.is_none_or(|p| p.permits(&key_to_url_from_base(base_url, key, is_dir), FsPermissionSet::READ));
      let read_git_exclude = |dir_key: &str| -> (bool, Option<String>) {
        let git_key = join_key(dir_key, ".git");
        if !permits(&git_key, false) {
          return (false, None);
        }
        match store.entries.get(&git_key).map(Entry::entry_type) {
          Some(EntryType::Directory) => {
            let ex_key = join_key(&git_key, "info/exclude");
            let content = permits(&ex_key, false).then(|| read_mem_ignore_file(store, &ex_key)).flatten();
            (true, content)
          }
          Some(EntryType::File) => {
            let content = read_mem_ignore_file(store, &git_key)
              .as_deref()
              .and_then(parse_gitdir_file)
              .and_then(|raw| resolve_mem_rel_key(dir_key, raw))
              .map(|gd| join_key(&gd, "info/exclude"))
              .filter(|ex_key| permits(ex_key, false))
              .and_then(|ex_key| read_mem_ignore_file(store, &ex_key));
            (true, content)
          }
          _ => (false, None),
        }
      };
      let want_parents = opts.parents && opts.has_dir_ignore_files();
      let mut found_git = false;
      let mut git_exclude: Option<AncestorIgnoreLayer> = None;
      let mut anc_groups: Vec<Vec<AncestorIgnoreLayer>> = Vec::new();
      if opts.git_exclude {
        let (found, content) = read_git_exclude(start_key);
        found_git = found;
        if let Some(content) = content {
          git_exclude = Some(AncestorIgnoreLayer { prefix: String::new(), content });
        }
      }
      let mut cur = start_key;
      let mut prefix = String::new();
      while !cur.is_empty() && (want_parents || (opts.git_exclude && !found_git)) {
        let (parent, leaf) = split_parent_name(cur);
        if prefix.is_empty() {
          prefix = leaf.to_owned();
        } else {
          prefix = format!("{leaf}/{prefix}");
        }
        cur = parent;
        if !permits(cur, true) {
          continue;
        }
        if opts.git_exclude && !found_git {
          let (found, content) = read_git_exclude(cur);
          found_git = found;
          if let Some(content) = content {
            git_exclude = Some(AncestorIgnoreLayer { prefix: prefix.clone(), content });
          }
        }
        if want_parents {
          let mut group = Vec::new();
          for filename in opts.dir_ignore_filenames() {
            let fk = join_key(cur, filename);
            if permits(&fk, false)
              && let Some(content) = read_mem_ignore_file(store, &fk)
            {
              group.push(AncestorIgnoreLayer { prefix: prefix.clone(), content });
            }
          }
          if !group.is_empty() {
            anc_groups.push(group);
          }
        }
      }
      let mut out = Vec::new();
      if let Some(layer) = git_exclude {
        out.push(layer);
      }
      for group in anc_groups.into_iter().rev() {
        out.extend(group);
      }
      out
    })())
  }
}
