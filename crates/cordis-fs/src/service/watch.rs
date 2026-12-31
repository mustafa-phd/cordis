use super::*;

impl Fs {
  fn resolve_watch_for_mount(mount: &Mount, url: &Url, policy: Option<&FsPolicy>) -> FsResult<Url> {
    let chk = |u: &Url| ensure(policy.is_none_or(|pol| pol.permits(u, FsPermissionSet::WATCH)), || denied(url, format!("policy denied watch() for {url}")));
    chk(url)?;
    mount.require_op(|o| o.watch, "watch", url)?;
    if (policy.is_some() || mount.provider.is_confined()) && mount.provider.supported_ops().realpath {
      let r = mount
        .provider
        .resolve_watch_url_with_policy(url, policy)
        .ok_or_else(|| denied(url, "provider missing resolve_watch_url()"))?
        .map_err(|e| redact_err_any(policy, e, &[(url, FsPermissionSet::WATCH)], "watch"))?;
      return chk(&r).map(|()| r);
    }
    Ok(url.clone())
  }
  fn watch_on_remount(mount: &Mount, w: &Arc<Watcher>) -> FsResult<crate::WatchDisposer> {
    let pol = w.policy().map(AsRef::as_ref);
    let redact = |e| redact_err_any(pol, e, &[(w.url(), FsPermissionSet::WATCH)], "watch");
    Self::resolve_watch_for_mount(mount, w.url(), pol).and_then(|resolved| {
      ensure(resolved == *w.url(), || redact(denied(w.url(), "watch target URL changed on remount")))?;
      mount.provider.watch(Arc::clone(w)).map_err(redact)
    })
  }
  fn apply_remounts(&self, conn: Vec<(u64, Arc<Watcher>, Mount)>) {
    for (id, w, m) in conn.into_iter().filter(|(_, w, _)| !w.is_closed()) {
      match Self::watch_on_remount(&m, &w) {
        Ok(d) => {
          let to_dispose = {
            let st = read(&self.inner.state);
            if st.watchers.get(&id).is_some_and(|e| e.active && e.mount_id == Some(m.id)) { w.set_disposer(Some(d)).unwrap_or_else(Some) } else { Some(d) }
          };
          if let Some(old) = to_dispose {
            old();
          }
        }
        Err(e) => {
          if read(&self.inner.state).watchers.get(&id).is_some_and(|e| e.active && e.mount_id == Some(m.id)) {
            w.emit_error(e);
          }
        }
      }
    }
  }
  pub(super) fn reroute_watchers(&self) {
    let (mut disp, mut conn) = (Vec::new(), Vec::new());
    {
      let FsState { mounts, watchers, .. } = &mut *write(&self.inner.state);
      watchers.retain(|&id, entry| {
        let Some(w) = entry.weak.upgrade().filter(|w| !w.is_closed()) else { return false };
        if !entry.active {
          return true;
        }
        let matched = match_mount_ref(mounts, w.url()).cloned();
        if matched.as_ref().map(|m| m.id) != entry.mount_id {
          if let Ok(Some(old)) = w.set_disposer(None) {
            disp.push(old);
          }
          entry.mount_id = matched.as_ref().map(|m| m.id);
          if let Some(m) = matched {
            conn.push((id, w, m));
          }
        }
        true
      });
    }
    disp.into_iter().for_each(|d| d());
    #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
    if !crate::local::in_watch_blocking_offload()
      && let Ok(handle) = tokio::runtime::Handle::try_current()
    {
      let (local_conn, other_conn): (Vec<_>, Vec<_>) = conn.into_iter().partition(|(_, _, m)| m.provider.capabilities().local_confinement);
      if !other_conn.is_empty() {
        self.apply_remounts(other_conn);
      }
      if !local_conn.is_empty() {
        let fs = self.clone();
        drop(handle.spawn_blocking(move || crate::local::with_watch_blocking_offload(|| fs.apply_remounts(local_conn))));
      }
      return;
    }
    self.apply_remounts(conn);
  }
  fn install_watch_unregister(&self, w: &Watcher, id: u64) {
    let wi = Arc::downgrade(&self.inner);
    let unreg = Box::new(move || wi.upgrade().into_iter().for_each(|i| _ = write(&i.state).watchers.remove(&id)));
    if let Some(f) = w.set_unregister(Some(unreg)).unwrap_or_else(Some) {
      f();
    }
  }
  fn prep_watch(&self, p: impl Into<PathInput>) -> FsResult<(Url, Mount)> {
    let url = self.resolve(p)?;
    let mount = self.route_op(&url, FsPermissionSet::WATCH, |o| o.watch, "watch")?;
    Ok((url, mount))
  }
  fn reconcile_remount_err(&self, w: &Arc<Watcher>, id: u64, mount_id: u64, err: FsError) -> Option<Mount> {
    enum Action {
      Closed,
      EmitAndActivate,
      DetachAndActivate,
      Retry(Mount),
    }
    let action = {
      let mut st = write(&self.inner.state);
      if w.is_closed() {
        st.watchers.remove(&id);
        Action::Closed
      } else {
        match match_mount_ref(&st.mounts, w.url()).cloned() {
          Some(m) if m.id == mount_id => {
            if let Some(entry) = st.watchers.get_mut(&id) {
              entry.mount_id = Some(mount_id);
              entry.active = true;
            }
            Action::EmitAndActivate
          }
          Some(next) => Action::Retry(next),
          None => {
            if let Some(entry) = st.watchers.get_mut(&id) {
              entry.mount_id = None;
              entry.active = true;
            }
            Action::DetachAndActivate
          }
        }
      }
    };
    match action {
      Action::Closed => None,
      Action::EmitAndActivate => {
        w.emit_error(err);
        self.install_watch_unregister(w, id);
        None
      }
      Action::DetachAndActivate => {
        self.install_watch_unregister(w, id);
        None
      }
      Action::Retry(next) => Some(next),
    }
  }
  fn start_watcher(&self, mount: &Mount, req_url: &Url, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let url = Self::resolve_watch_for_mount(mount, req_url, self.policy.as_deref())?;
    let w = Arc::new(Watcher::new(url, opts).with_policy(self.policy.clone()));
    let id = {
      let mut st = write(&self.inner.state);
      if let Some(max) = st.max_watchers {
        st.watchers.retain(|_, entry| entry.weak.upgrade().is_some_and(|w| !w.is_closed()));
        ensure(st.watchers.len() < max, || fserr(FsErrorCode::Busy, req_url, format!("watcher limit of {max} reached")))?;
      }
      let id = st.next_watcher_id;
      st.next_watcher_id = id.wrapping_add(1);
      st.watchers.insert(id, WatchEntry { weak: Arc::downgrade(&w), mount_id: None, active: false });
      id
    };
    let mut cur_mount = Arc::clone(mount);
    let mut is_remount = false;
    loop {
      let res = if is_remount { Self::watch_on_remount(&cur_mount, &w) } else { cur_mount.provider.watch(Arc::clone(&w)).map_err(|e| self.redact_err(e, req_url, FsPermissionSet::WATCH, "watch")) };
      let d = match res {
        Ok(d) => d,
        Err(err) => {
          if !is_remount {
            write(&self.inner.state).watchers.remove(&id);
            return Err(err);
          }
          if let Some(next) = self.reconcile_remount_err(&w, id, cur_mount.id, err) {
            cur_mount = next;
            continue;
          }
          return Ok(w);
        }
      };
      match w.set_disposer(Some(d)) {
        Ok(Some(prev)) => prev(),
        Ok(None) => {}
        Err(rejected) => {
          write(&self.inner.state).watchers.remove(&id);
          rejected();
          return Ok(w);
        }
      }
      let (published, next_mount, stale) = {
        let mut st = write(&self.inner.state);
        let matched = match_mount_ref(&st.mounts, w.url()).cloned();
        if matched.as_ref().map(|m| m.id) == Some(cur_mount.id) {
          if let Some(entry) = st.watchers.get_mut(&id) {
            entry.mount_id = Some(cur_mount.id);
            entry.active = true;
          }
          (true, None, None)
        } else {
          let stale = w.set_disposer(None).ok().flatten();
          if matched.is_none()
            && let Some(entry) = st.watchers.get_mut(&id)
          {
            entry.mount_id = None;
            entry.active = true;
          }
          (false, matched, stale)
        }
      };
      if let Some(s) = stale {
        s();
      }
      if published {
        self.install_watch_unregister(&w, id);
        return Ok(w);
      }
      if w.is_closed() {
        write(&self.inner.state).watchers.remove(&id);
        return Ok(w);
      }
      let Some(next) = next_mount else {
        self.install_watch_unregister(&w, id);
        return Ok(w);
      };
      cur_mount = next;
      is_remount = true;
    }
  }
  pub fn watch(&self, p: impl Into<PathInput>) -> FsResult<Arc<Watcher>> {
    self.watch_with(p, WatchOptions::default())
  }
  pub fn watch_with(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    self.start_watcher(&mount, &url, opts)
  }
  pub async fn watch_async(&self, p: impl Into<PathInput>) -> FsResult<Arc<Watcher>> {
    self.watch_async_with(p, WatchOptions::default()).await
  }
  pub async fn watch_async_with(&self, p: impl Into<PathInput>, opts: WatchOptions) -> FsResult<Arc<Watcher>> {
    let (url, mount) = self.prep_watch(p)?;
    #[cfg(all(not(target_arch = "wasm32"), feature = "local"))]
    return {
      let (fs, url_err) = (self.clone(), url.clone());
      tokio::task::spawn_blocking(move || crate::local::with_watch_blocking_offload(|| fs.start_watcher(&mount, &url, opts)))
        .await
        .map_err(|e| fserr(FsErrorCode::Unknown, &url_err, format!("watch setup task failed: {e}")))?
    };
    #[cfg(any(target_arch = "wasm32", not(feature = "local")))]
    self.start_watcher(&mount, &url, opts)
  }
}
