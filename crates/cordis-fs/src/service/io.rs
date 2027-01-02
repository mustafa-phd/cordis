use super::*;

impl Fs {
  async fn create_temp_entry_in(&self, parent: Url, (prefix, suffix, rand_bytes): (&str, &str, usize), op: &str, is_dir: bool, mode: u32) -> FsResult<Url> {
    let chk: fn(SupportedOps) -> bool = if is_dir { |o| o.mkdir } else { |o| o.write };
    let (m, mut rp, _) = self.prep_confined(&parent, FsPermissionSet::WRITE, chk, op, true).await?;
    if !is_dir {
      ensure(m.provider.capabilities().exclusive, || not_sup(&parent, "exclusive write not supported"))?;
    }
    ensure_trailing_slash(&mut rp);
    let attempts = if rand_bytes == 0 { 1 } else { ATOMIC_TEMP_ATTEMPTS };
    retry_async(
      attempts,
      || {
        let (parent, rp, m) = (&parent, &rp, &m);
        async move {
          let seg = format!("{prefix}{}{suffix}", next_temp_hex(rand_bytes));
          let cand_req = append_encoded_segments(parent, std::slice::from_ref(&seg), is_dir);
          self.check_policy(&cand_req, FsPermissionSet::WRITE, op).map_err(|e| (e, false))?;
          let cand = append_encoded_segments(rp, std::slice::from_ref(&seg), is_dir);
          let ctx = op_ctx(conf_root(self.policy.as_deref(), &cand, &cand_req, FsPermissionSet::WRITE, op).map_err(|e| (e, false))?);
          let res = if is_dir {
            m.provider.mkdir_with_mode(cand.clone(), false, Some(mode), &ctx).await
          } else {
            m.provider.write_bytes(cand.clone(), Vec::new(), WriteOptions { exclusive: true, mode: Some(mode), ..Default::default() }, &ctx).await.map(|_| ())
          };
          res.map(|()| cand).map_err(|e| {
            let r = e.code == FsErrorCode::AlreadyExists;
            (self.redact_err(e, &cand_req, FsPermissionSet::WRITE, op), r)
          })
        }
      },
      |_| std::future::ready(()),
    )
    .await
  }
  async fn create_temp_entry(&self, prefix: impl Into<PathInput>, op: &str, is_dir: bool, mode: u32) -> FsResult<Url> {
    let pu = self.resolve(prefix)?;
    ensure(is_hierarchical(&pu), || inv_path(&pu, format!("non-hierarchical {pu}")))?;
    let (parent, leaf) = temp::split_temp_prefix(pu)?;
    self.create_temp_entry_in(parent, (&leaf, "", temp::DEFAULT_TEMP_RAND_BYTES), op, is_dir, mode).await
  }
  pub async fn mkdtemp(&self, prefix: impl Into<PathInput>) -> FsResult<Url> {
    self.create_temp_entry(prefix, "mkdtemp", true, 0o700).await
  }
  pub async fn temp_dir(&self, prefix: impl Into<PathInput>) -> FsResult<TempDir> {
    let url = self.mkdtemp(prefix).await?;
    self.finish_temp_dir(url, true).await
  }
  pub async fn temp_dir_with(&self, dir: impl Into<PathInput>, builder: &TempFileBuilder) -> FsResult<TempDir> {
    let parent = self.resolve_dir(dir)?;
    builder.validate(&parent)?;
    let url = self.create_temp_entry_in(parent, (&builder.prefix, &builder.suffix, builder.rand_bytes), "temp_dir", true, builder.mode.unwrap_or(0o700)).await?;
    self.finish_temp_dir(url, builder.cleanup).await
  }
  async fn finish_temp_dir(&self, url: Url, armed: bool) -> FsResult<TempDir> {
    match TempDir::from_created(self.clone(), url.clone(), armed) {
      Ok(td) => Ok(td),
      Err(err) => {
        let _ = self.remove_with(&url, RemoveOptions { recursive: true, force: true }).await;
        Err(err)
      }
    }
  }
  pub async fn temp_file(&self, prefix: impl Into<PathInput>) -> FsResult<TempFile> {
    let url = self.create_temp_entry(prefix, "temp_file", false, 0o600).await?;
    Ok(TempFile::from_created(self.clone(), url, true))
  }
  pub async fn temp_file_with(&self, dir: impl Into<PathInput>, builder: &TempFileBuilder) -> FsResult<TempFile> {
    let parent = self.resolve_dir(dir)?;
    builder.validate(&parent)?;
    let url = self.create_temp_entry_in(parent, (&builder.prefix, &builder.suffix, builder.rand_bytes), "temp_file", false, builder.mode.unwrap_or(0o600)).await?;
    Ok(TempFile::from_created(self.clone(), url, builder.cleanup))
  }
  async fn open_temp_file_inner(&self, dir: impl Into<PathInput>, mode: Option<u32>) -> FsResult<OpenedFile> {
    let dir_url = self.resolve_dir(dir)?;
    let req = FsPermissionSet::READ | FsPermissionSet::WRITE;
    let (m, c, ctx) = self.prep_confined(&dir_url, req, |o| o.open_temp_file, "open_temp_file", true).await?;
    let handle = m.provider.open_temp_file(c, mode.map(|m| m & 0o7777), &ctx).await.map_err(|e| self.redact_err(e, &dir_url, req, "open_temp_file"))?;
    Ok(OpenedFile::new(dir_url, handle, true, true, false))
  }
  pub async fn open_temp_file(&self, dir: impl Into<PathInput>) -> FsResult<OpenedFile> {
    self.open_temp_file_inner(dir, None).await
  }
  pub async fn open_temp_file_with_mode(&self, dir: impl Into<PathInput>, mode: u32) -> FsResult<OpenedFile> {
    self.open_temp_file_inner(dir, Some(mode)).await
  }
  pub(super) fn remove_best_effort_sync(&self, url: &Url, recursive: bool) {
    #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
    let runtime = tokio::runtime::Handle::try_current().ok();
    #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
    let mut local_confined = false;
    if let Ok(m) = self.route_op(url, FsPermissionSet::WRITE, |o| o.remove, "remove") {
      let is_local = m.provider.capabilities().local_confinement;
      #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
      {
        local_confined = is_local;
      }
      #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
      let allow_inline = !is_local || runtime.is_none();
      #[cfg(not(all(not(target_arch = "wasm32"), feature = "local")))]
      let allow_inline = true;
      if allow_inline {
        let fast_ctx = if let Some(pol) = self.policy.as_deref() {
          if is_local {
            conf_root(Some(pol), url, url, FsPermissionSet::WRITE, "remove").ok().map(op_ctx)
          } else if !m.provider.supported_ops().realpath {
            Some(OpContext::unconfined())
          } else {
            None
          }
        } else {
          Some(OpContext::unconfined())
        };
        if let Some(ctx) = fast_ctx
          && m.provider.remove_sync(url, recursive, &ctx).is_some()
        {
          return;
        }
      }
    }
    let fs = self.clone();
    let target = url.clone();
    let mut fut = Box::pin(async move {
      let _ = fs.remove_with(&target, RemoveOptions { recursive, force: true }).await;
    });
    #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
    if local_confined && let Some(handle) = runtime {
      handle.spawn(fut);
      return;
    }
    let waker = futures_util::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    if fut.as_mut().poll(&mut cx).is_pending() {
      #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
      if let Some(handle) = runtime {
        handle.spawn(fut);
      }
    }
  }
  pub async fn remove_with(&self, p: impl Into<PathInput>, opts: RemoveOptions) -> FsResult<()> {
    match self.run_op(p, FsPermissionSet::WRITE, |o| o.remove, "remove", false, |p, c, ctx| p.remove(c, opts.recursive, ctx)).await {
      Err(e) if opts.force && e.code == FsErrorCode::NotFound => Ok(()),
      other => other,
    }
  }
  pub(super) async fn run_same_mount_pair(
    &self, sm: &Mount, (from, sp): (&Url, FsPermissionSet), (to, dp): (&Url, FsPermissionSet), chk: fn(SupportedOps) -> bool, op: &str,
    f: impl for<'a> FnOnce(&'a dyn FsProvider, Url, Url, &'a OpContext) -> BoxFuture<'a, FsResult<()>>,
  ) -> FsResult<()> {
    sm.require_op(chk, op, from)?;
    let (cf, ct, ctx) = self.prep_pair((sm, from, sp), (sm, to, dp), op, (false, false)).await?;
    f(sm.provider.as_ref(), cf, ct, &ctx).await.map_err(|e| redact_err_any(self.policy.as_deref(), e, &[(from, sp), (to, dp)], op))
  }
  pub(super) async fn check_containment(&self, from: &Url, to: &Url, sm: &Mount, dm: &Mount, op: &str) -> FsResult<()> {
    ensure(!Self::is_same_or_descendant(from, to), || inv_path(to, format!("cannot {op} {from} into {to}")))?;
    if sm.provider.supported_ops().realpath || dm.provider.supported_ops().realpath {
      let (sc, dc) = (self.resolve_for_containment(from).await, self.resolve_for_containment(to).await);
      ensure(!Self::is_same_or_descendant(&sc, &dc), || inv_path(to, format!("cannot {op} {from} into {to}")))?;
    }
    Ok(())
  }
  pub(super) async fn rename_same_mount(&self, from: &Url, to: &Url) -> FsResult<()> {
    let (sm, dm) = self.route_pair(from, FsPermissionSet::WRITE, to, FsPermissionSet::WRITE, "rename")?;
    ensure(sm.id == dm.id, || fserr(FsErrorCode::CrossesDevices, from, format!("cross-mount rename {from} -> {to}")))?;
    self.run_same_mount_pair(&sm, (from, FsPermissionSet::WRITE), (to, FsPermissionSet::WRITE), |o| o.rename, "rename", |p, cf, ct, ctx| p.rename(cf, ct, ctx)).await
  }
  pub(super) fn check_cross_device_persist(&self, src: &Url, target: &Url, noclobber: bool) -> FsResult<bool> {
    let op = if noclobber { "hard_link" } else { "rename" };
    let (_, dm) = self.route_pair(src, FsPermissionSet::READ | FsPermissionSet::WRITE, target, FsPermissionSet::WRITE, op)?;
    if noclobber {
      dm.require_op(|o| o.hard_link, "hard_link", target)?;
    } else {
      dm.require_op(|o| o.rename, "rename", target)?;
    }
    Ok(dm.provider.supported_ops().open)
  }
  pub(super) async fn sync_parent_dir_best_effort(&self, target: &Url) {
    let Ok((m, c, ctx)) = self.prep_confined(target, FsPermissionSet::WRITE, |_| true, "sync_parent_dir", false).await else { return };
    let _ = m.provider.sync_parent_dir(c, &ctx).await;
  }
  pub async fn hard_link(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<()> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    let src_perms = FsPermissionSet::READ | FsPermissionSet::WRITE;
    let (sm, dm) = self.route_pair(&from, src_perms, &to, FsPermissionSet::WRITE, "hard_link")?;
    ensure(sm.id == dm.id, || fserr(FsErrorCode::CrossesDevices, &from, format!("cross-mount hard_link {from} -> {to}")))?;
    self.run_same_mount_pair(&sm, (&from, src_perms), (&to, FsPermissionSet::WRITE), |o| o.hard_link, "hard_link", |p, cf, ct, ctx| p.hard_link(cf, ct, ctx)).await
  }
  pub async fn symlink(&self, target: impl Into<String>, link: impl Into<PathInput>) -> FsResult<()> {
    let (target, u) = (target.into(), self.resolve(link)?);
    ensure(!target.is_empty(), || inv_path(&u, "empty symlink target"))?;
    let m = self.route_op(&u, FsPermissionSet::WRITE, |o| o.symlink, "symlink")?;
    let c = resolve_policy_url_with(self.policy.as_deref(), &m, &u, FsPermissionSet::WRITE, "symlink", false).await?;
    let ctx = op_ctx(conf_root(self.policy.as_deref(), &c, &u, FsPermissionSet::WRITE, "symlink")?);
    if self.policy.is_some() {
      let parent = split_parent_leaf(&c).map_or_else(|| c.clone(), |(p, _, _)| p);
      self.check_policy(&resolve_path(target.as_str(), Some(&parent))?, FsPermissionSet::READ, "symlink")?;
    }
    m.provider.symlink(target, c, &ctx).await.map_err(|e| self.redact_err(e, &u, FsPermissionSet::WRITE, "symlink"))
  }
  pub async fn rename(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<()> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    let (sm, dm) = self.route_pair(&from, FsPermissionSet::WRITE, &to, FsPermissionSet::WRITE, "rename")?;
    if sm.id != dm.id {
      self.check_policy(&from, FsPermissionSet::READ, "rename")?;
      let src_type = if sm.provider.supported_ops().stat { Some(self.lstat(&strip_trailing_slash(&from)).await?.entry_type) } else { None };
      let is_dir = src_type == Some(EntryType::Directory);
      ensure(!((is_trailing_dir(&from) || is_trailing_dir(&to)) && src_type.is_some_and(|et| et != EntryType::Directory)), || {
        fserr(FsErrorCode::NotADirectory, if is_trailing_dir(&from) { &from } else { &to }, "expected dir")
      })?;
      let mut existing_empty_dir = false;
      if is_dir {
        self.check_containment(&from, &to, &sm, &dm, "rename").await?;
        if dm.provider.supported_ops().stat {
          match self.lstat_dest(&dm, &strip_trailing_slash(&to), "rename").await {
            Ok(st) if st.entry_type == EntryType::Directory => {
              ensure(self.readdir_stream(&to).await?.next().await.transpose()?.is_none(), || fserr(FsErrorCode::DirectoryNotEmpty, &to, "directory not empty"))?;
              existing_empty_dir = true;
            }
            Ok(_) => return Err(fserr(FsErrorCode::NotADirectory, &to, "not a directory")),
            Err(e) if e.code == FsErrorCode::NotFound => {}
            Err(e) => return Err(e),
          }
        }
      }
      let target_absent = !is_dir && self.target_is_absent(&dm, &to, "rename").await;
      let res = match self.copy_tree_tracked(from.clone(), to.clone(), CopyOptions { recursive: existing_empty_dir, ..CopyOptions::default() }).await {
        (Ok(_), created_dir) => match self.remove_with(&from, RemoveOptions { recursive: is_dir, force: false }).await {
          Ok(()) => return Ok(()),
          Err(e) => (Err(e), created_dir),
        },
        (Err(e), created_dir) => (Err(e), created_dir),
      };
      if res.1 || target_absent {
        let _ = self.remove_with(&to, RemoveOptions { recursive: is_dir, force: true }).await;
      } else if existing_empty_dir {
        self.clear_dir_children(&to).await;
      }
      return res.0;
    }
    self.run_same_mount_pair(&sm, (&from, FsPermissionSet::WRITE), (&to, FsPermissionSet::WRITE), |o| o.rename, "rename", |p, cf, ct, ctx| p.rename(cf, ct, ctx)).await
  }
  pub async fn stat_with(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<Stats> {
    let u = self.resolve(p)?;
    let fl = opts.follow || is_trailing_dir(&u);
    self.run_op_resolved(u, FsPermissionSet::READ, |o| o.stat, "stat", fl, |p, c, ctx| p.stat(c, opts.follow, ctx)).await
  }
  pub async fn exists(&self, p: impl Into<PathInput>) -> FsResult<bool> {
    match self.stat(p).await {
      Ok(_) => Ok(true),
      Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => Ok(false),
      Err(e) => Err(e),
    }
  }
  pub(super) async fn readdir_all_resolved(&self, dir_url: Url) -> FsResult<Vec<crate::DirEntry>> {
    self.run_op_resolved(dir_url, FsPermissionSet::READ, |o| o.readdir, "readdir", true, |p, c, ctx| p.readdir_all(c, ctx)).await
  }
  pub async fn realpath(&self, p: impl Into<PathInput>) -> FsResult<Url> {
    let u = self.resolve(p)?;
    self.check_policy(&u, FsPermissionSet::READ, "realpath")?;
    let m = self.route(&u)?;
    if !m.provider.supported_ops().realpath {
      return Ok(u);
    }
    let (c, ctx) = resolve_target_with(self.policy.as_deref(), &m, &u, FsPermissionSet::READ, "realpath", true).await?;
    let r = m.provider.realpath(c, &ctx).await.map_err(|e| self.redact_err(e, &u, FsPermissionSet::READ, "realpath"))?.url;
    self.check_policy(&r, FsPermissionSet::READ, "realpath").map(|()| r)
  }
  pub async fn watch_root(&self, p: impl Into<PathInput>) -> Option<crate::WatchedRoot> {
    let u = self.resolve(p).ok()?;
    self.check_policy(&u, FsPermissionSet::READ, "watch_root").ok()?;
    let m = self.route(&u).ok()?;
    let fast_root = if self.policy.is_some() && m.provider.capabilities().local_confinement { conf_root(self.policy.as_deref(), &u, &u, FsPermissionSet::READ, "watch_root").ok()? } else { None };
    m.provider.watch_root(&u, &op_ctx(fast_root)).await
  }
  pub fn with_intercept(&self, intercept: FsIntercept) -> FsResult<Fs> {
    let base_url = intercept.base_url().map(|u| norm_base(u.clone())).transpose()?.or_else(|| self.base_url.clone());
    let merged = match self.policy.as_ref() {
      Some(e) => e.intercept().intersect(&intercept),
      None => intercept,
    };
    let policy = (!merged.is_unrestricted()).then(|| FsPolicy::compile(merged).map(Arc::new)).transpose()?;
    Ok(Self { inner: Arc::clone(&self.inner), base_url, policy })
  }
  pub fn mount(&self, prefix: &str, provider: Arc<dyn FsProvider>) -> FsResult<MountGuard> {
    ensure(self.policy.is_none(), || FsError::intercept_denied(None, format!("mount denied for {prefix}")))?;
    let key = normalize_prefix(prefix, false, "mount")?;
    {
      let mut st = write(&self.inner.state);
      let id = st.next_mount_id;
      st.mounts
        .insert_unique(&key, Arc::new(MountInner { id, prefix: Box::from(key.as_str()), provider }))
        .map_err(|e| FsError::new(FsErrorCode::AlreadyExists, None, format!("mount {key} overlaps {}", e.map_or(key.as_str(), |o| &o.prefix))))?;
      st.next_mount_id += 1;
      self.inner.mounts.store(Arc::new(st.mounts.clone()));
      self.inner.mount_generation.fetch_add(1, Ordering::Release);
    }
    self.reroute_watchers();
    Ok(MountGuard { fs: Some(self.clone()), prefix: key })
  }
  pub async fn resolve_and_stat_with(&self, p: impl Into<PathInput>, opts: StatOptions) -> FsResult<ResolveAndStatResult> {
    let u = self.resolve(p)?;
    let fl = opts.follow || is_trailing_dir(&u);
    let res = self.run_op_resolved(u, FsPermissionSet::READ, |o| o.stat, "resolve_and_stat", fl, |p, c, ctx| p.resolve_and_stat(c, fl, ctx)).await?;
    self.check_policy(&res.url, FsPermissionSet::READ, "resolve_and_stat").map(|()| res)
  }
  async fn run_resolve_batch<T>(
    &self, urls: &[Url], opts: StatOptions, op: &str, need_read: bool, url_of: impl Fn(&T) -> &Url,
    run: impl for<'a> Fn(&'a dyn FsProvider, &'a [Url], &'a OpContext) -> BoxFuture<'a, Vec<FsResult<T>>>,
  ) -> FsResult<Vec<FsResult<T>>> {
    if urls.is_empty() {
      return Ok(Vec::new());
    }
    struct ResolveRun {
      mount: Mount,
      root: Option<Arc<Path>>,
      start: usize,
      end: usize,
    }
    let mut runs: Vec<ResolveRun> = Vec::new();
    {
      let mounts = self.inner.mounts.load();
      for (idx, u) in urls.iter().enumerate() {
        assert_location(u)?;
        let root = conf_root(self.policy.as_deref(), u, u, FsPermissionSet::READ, op)?;
        let m = match_mount_ref(&mounts, u).ok_or_else(|| fserr(FsErrorCode::NoProvider, u, format!("no provider for {u}")))?;
        m.require_op(|o| o.stat, op, u)?;
        need_read.then(|| m.require_op(|o| o.read, op, u)).transpose()?;
        if let Some(last) = runs.last_mut().filter(|l| l.mount.id == m.id && l.root == root) {
          last.end = idx + 1;
        } else {
          runs.push(ResolveRun { mount: m.clone(), root, start: idx, end: idx + 1 });
        }
      }
    }
    let check = |item: Option<FsResult<T>>, u: &Url| match item {
      Some(Ok(r)) => self.check_policy(url_of(&r), FsPermissionSet::READ, op).map(|()| r),
      Some(Err(e)) => Err(self.redact_err(e, u, FsPermissionSet::READ, op)),
      None => Err(fserr(FsErrorCode::Unknown, u, "provider returned short batch")),
    };
    let mut out = Vec::with_capacity(urls.len());
    for ResolveRun { mount: m, root, start, end } in runs {
      let slice = &urls[start..end];
      if self.policy.is_some() && m.provider.supported_ops().realpath && (root.is_none() || !m.provider.capabilities().local_confinement) {
        let (mut pre, mut dispatch) = (Vec::with_capacity(slice.len()), Vec::with_capacity(slice.len()));
        for u in slice {
          pre.push(resolve_policy_url_with(self.policy.as_deref(), &m, u, FsPermissionSet::READ, op, opts.follow || is_trailing_dir(u)).await.map(|c| dispatch.push(c)));
        }
        let mut batch = if dispatch.is_empty() { Vec::new() } else { run(m.provider.as_ref(), &dispatch, &op_ctx(root)).await }.into_iter();
        out.extend(slice.iter().zip(pre).map(|(u, p)| p.and_then(|()| check(batch.next(), u))));
      } else {
        let mut batch = run(m.provider.as_ref(), slice, &op_ctx(root)).await.into_iter();
        out.extend(slice.iter().map(|u| check(batch.next(), u)));
      }
    }
    Ok(out)
  }
  pub async fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions) -> FsResult<Vec<FsResult<ResolveAndStatResult>>> {
    self.run_resolve_batch(urls, opts, "resolve_and_stat_batch", false, |r: &ResolveAndStatResult| &r.url, |p, s, ctx| p.resolve_and_stat_batch(s, opts, ctx)).await
  }
  pub async fn resolve_and_open_batch(&self, urls: &[Url], opts: StatOptions, inline_limit: usize) -> FsResult<Vec<FsResult<ResolveAndOpenResult>>> {
    self.run_resolve_batch(urls, opts, "resolve_and_open_batch", inline_limit > 0, |r: &ResolveAndOpenResult| &r.url, |p, s, ctx| p.resolve_and_open_batch(s, opts, inline_limit, ctx)).await
  }
  pub(super) fn open_read(&self, url: &Url, slices: Vec<SliceRange>, if_match: Option<String>) -> FsResult<impl Future<Output = FsResult<ReadResult>> + Send + 'static> {
    let mount = self.route_op(url, FsPermissionSet::READ, |o| o.read, "read")?;
    let (ops, caps) = (mount.provider.supported_ops(), mount.provider.capabilities());
    let versioned = caps.conditional.stat && ops.stat;
    let native = if_match.is_some() && caps.conditional.read;
    ensure(if_match.is_none() || native || versioned, || not_sup(url, "conditional read not supported"))?;
    let (req_url, policy) = (url.clone(), self.policy.clone());
    Ok(async move {
      let (p, redact) = (mount.provider.as_ref(), |e| redact_err_any(policy.as_deref(), e, &[(&req_url, FsPermissionSet::READ)], "read"));
      let (url, ctx) = resolve_target_with(policy.as_deref(), &mount, &req_url, FsPermissionSet::READ, "read", true).await?;
      let precheck = if_match.is_some() && !native;
      let (first_opt, rest) = match (caps.range, slices.split_first()) {
        (None, _) | (_, None) => {
          if precheck && let Some(ref exp) = if_match {
            let s = p.stat(url.clone(), true, &ctx).await.map_err(redact)?;
            match_version(&url, Some(&s), exp, &mount.prefix)?;
          }
          (SliceRange::default(), slices.as_slice())
        }
        (Some(range_cap), Some((&first, rest))) => {
          let can_read_first = range_cap == RangeCapability::Signed || (first.start.unwrap_or(0) >= 0 && first.end.unwrap_or(0) >= 0);
          if can_read_first && rest.is_empty() {
            if precheck && let Some(ref exp) = if_match {
              let s = p.stat(url.clone(), true, &ctx).await.map_err(redact)?;
              match_version(&url, Some(&s), exp, &mount.prefix)?;
            }
            (first, &[][..])
          } else {
            let size = if let Some(ref exp) = if_match {
              if versioned {
                let s = p.stat(url.clone(), true, &ctx).await.map_err(redact)?;
                match_version(&url, Some(&s), exp, &mount.prefix)?;
                (s.entry_type == EntryType::File).then_some(s.size)
              } else {
                None
              }
            } else if ops.stat {
              p.stat(url.clone(), true, &ctx).await.ok().filter(|s| s.entry_type == EntryType::File).map(|s| s.size)
            } else {
              None
            };
            if let Some(sz) = size {
              (resolve_slices(&slices, sz), &[][..])
            } else if can_read_first {
              (first, rest)
            } else {
              (SliceRange::default(), slices.as_slice())
            }
          }
        }
      };
      let mut res = p.read(url, ReadOptions { start: first_opt.start, end: first_opt.end, if_match: if native { if_match } else { None } }, &ctx).await.map_err(redact)?;
      for &s in rest {
        res.stream = slice_stream(res.stream, s);
      }
      Ok(res)
    })
  }
  pub(super) async fn write_source(&self, url: Url, source: WriteSource, opts: WriteOptions) -> FsResult<WriteResult> {
    let fast_root = conf_root(self.policy.as_deref(), &url, &url, FsPermissionSet::WRITE, "write")?;
    validate_write_opts(&opts, &url)?;
    let mount = self.route(&url)?;
    mount.require_op(|o| o.write, "write", &url)?;
    let (p, caps, ops) = (mount.provider.as_ref(), mount.provider.capabilities(), mount.provider.supported_ops());
    ensure(!opts.append || caps.append, || not_sup(&url, "append not supported"))?;
    ensure(!opts.exclusive || caps.exclusive, || not_sup(&url, "exclusive write not supported"))?;
    let staged = opts.atomic && !caps.atomic;
    ensure(!staged || (!opts.exclusive && caps.exclusive && ops.rename && ops.remove), || not_sup(&url, "atomic write not supported"))?;
    let native = opts.if_match.is_some() && !staged && caps.conditional.write;
    ensure(opts.if_match.is_none() || native || (caps.conditional.stat && ops.stat), || not_sup(&url, "conditional write not supported"))?;
    let if_match = opts.if_match;
    let mut fwd = WriteOptions { atomic: opts.atomic && !staged, if_match: if native { if_match.clone() } else { None }, ..opts };
    let dispatch_write = |dest: Url, src: WriteSource, opts: WriteOptions, ctx: &OpContext| match src {
      WriteSource::Bytes(b) => p.write_bytes(dest, b, opts, ctx),
      WriteSource::Stream(s) => p.write(dest, s, opts, ctx),
    };
    if self.policy.is_none() && !staged && (p.is_confined() || !(opts.exclusive && ops.realpath)) && (if_match.is_none() || native) {
      return dispatch_write(url, source, fwd, &OpContext::unconfined()).await;
    }
    let (url, redact) = (&url, |e| self.redact_err(e, &url, FsPermissionSet::WRITE, "write"));
    let conf = |target: &Url| conf_root(self.policy.as_deref(), target, url, FsPermissionSet::WRITE, "write");
    if !staged && caps.local_confinement && self.policy.is_some() && (if_match.is_none() || native) {
      let root = if opts.atomic {
        ensure(!has_dir_slash(url), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
        let probe = if url.path().ends_with("/.cordis-000000000000.tmp") { ".cordis-000000000001.tmp" } else { ".cordis-000000000000.tmp" };
        conf(&join_sibling_url(url, fast_parent_prefix(url), probe)?)?
      } else {
        fast_root
      };
      if let Some(root) = root {
        return dispatch_write(url.clone(), source, fwd, &op_ctx(Some(root))).await.map_err(redact);
      }
    }
    let canon = resolve_policy_url_with(self.policy.as_deref(), &mount, url, FsPermissionSet::WRITE, "write", !opts.exclusive).await?;
    let canon_ctx = op_ctx(conf(&canon)?);
    if !staged && !(opts.exclusive && ops.realpath) {
      if if_match.is_some() && !native {
        check_ver(p, &mount.prefix, &canon, if_match.as_deref(), true, &canon_ctx).await.map_err(redact)?;
        ensure(!has_dir_slash(&canon), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
      }
      return dispatch_write(canon, source, fwd, &canon_ctx).await.map_err(redact);
    }
    let owns = |loc: &Url| self.match_mount(loc).is_some_and(|m| m.id == mount.id);
    let (dest, stats) = resolve_write_target(&canon, &mount.prefix, p, &owns, staged, opts.exclusive, &canon_ctx)
      .await
      .map_err(|err| if err.code == FsErrorCode::NotFound && if_match.is_some() { fserr(FsErrorCode::VersionMismatch, url, format!("missing {url}")) } else { redact(err) })?;
    let dest_root = conf(&dest)?;
    if_match.as_deref().map_or(Ok(()), |exp| match_version(&dest, stats.as_ref(), exp, &mount.prefix))?;
    ensure(!has_dir_slash(&dest) && stats.as_ref().map(|s| s.entry_type) != Some(EntryType::Directory), || fserr(FsErrorCode::IsADirectory, url, "expected file"))?;
    ensure(!(opts.exclusive && stats.is_some()), || fserr(FsErrorCode::AlreadyExists, &dest, "file exists"))?;
    let dest_ctx = op_ctx(dest_root.clone());
    if !staged {
      return dispatch_write(dest, source, fwd, &dest_ctx).await.map_err(redact);
    }
    validate_atomic_target(stats.as_ref(), url, &dest, opts.exclusive)?;
    (fwd.exclusive, fwd.mode) = (true, opts.mode.or_else(|| stats.as_ref().and_then(|s| s.mode)));
    let (mut src_opt, dest_leaf, dest_par) = (Some(source), decoded_leaf(&dest, false), fast_parent_prefix(&dest));
    let (temp, temp_root) = retry_async(
      ATOMIC_TEMP_ATTEMPTS,
      || {
        let next_src = match src_opt.take() {
          Some(WriteSource::Bytes(b)) => {
            src_opt = Some(WriteSource::Bytes(b.clone()));
            Some((bytes_stream(b), true))
          }
          Some(WriteSource::Stream(s)) => Some((s, false)),
          None => None,
        };
        let (dest, dest_leaf, fwd, owns, redact, conf) = (&dest, &dest_leaf, &fwd, &owns, &redact, &conf);
        async move {
          let cand = join_sibling_url(dest, dest_par, &next_temp_name(dest_leaf)).map_err(|e| (e, false))?;
          ensure(owns(&cand), || not_sup(url, "cannot stage in mount")).map_err(|e| (e, false))?;
          let tr = conf(&cand).map_err(|e| (e, false))?;
          let tr_ctx = op_ctx(tr.clone());
          let Some((stream, can_retry)) = next_src else { return Err((fserr(FsErrorCode::AlreadyExists, url, "failed to allocate temporary file"), false)) };
          match p.write(cand.clone(), stream, fwd.clone(), &tr_ctx).await {
            Ok(_) => Ok((cand, tr)),
            Err(e) if e.code == FsErrorCode::AlreadyExists && can_retry => Err((redact(e), true)),
            Err(e) => {
              if e.code != FsErrorCode::AlreadyExists {
                let _ = p.remove(cand, false, &tr_ctx).await;
              }
              Err((redact(e), false))
            }
          }
        }
      },
      |_| std::future::ready(()),
    )
    .await?;
    let rename_ctx = OpContext::from_arcs(temp_root.clone(), dest_root);
    let commit = retry_async(
      ATOMIC_RENAME_RETRIES + 1,
      || {
        let (mount, dest, temp, if_match, dest_ctx, rename_ctx) = (&mount, &dest, &temp, &if_match, &dest_ctx, &rename_ctx);
        async move {
          check_ver(p, &mount.prefix, dest, if_match.as_deref(), false, dest_ctx).await.map_err(|e| (e, false))?;
          p.rename(temp.clone(), dest.clone(), rename_ctx).await.map(|()| WriteResult::default()).map_err(|e| (e.code == FsErrorCode::Busy, e)).map_err(|(b, e)| (e, b))
        }
      },
      retry_backoff,
    )
    .await;
    if commit.is_err() {
      let _ = p.remove(temp, false, &op_ctx(temp_root)).await;
    }
    commit.map_err(redact)
  }
}
