use super::{
  atomic::{commit_atomic_temp, flush_file, open_atomic_temp},
  confinement::{ConfinedRoot, RootCache, Target, fast_confined_root, resolve_realpath_sync},
  io_util::{Op, assert_file, denied, err_for, io_err, is_escape_err, not_dir, to_entry, to_entry_owned, to_path, to_path_cow, to_version},
  ops::{
    LocalFileHandle, LocalWalkState, READDIR_BATCH, batched_stream, check_read_limit, copy_sync, ensure_dir_stats, hard_link_sync, initial_read_len, max_probe_for, mkdir_sync, open_for_write,
    open_local, read_chunk_std, read_dir_batch, read_link_sync, read_to_eof_std, rename_sync, resolve_with_root, spawn_fs, stat_sync, statfs_sync, stream_from_file, stream_write_chunks, symlink_sync,
    sync_parent_dir_sync, to_std_file_times, unlink_if_inode, walk_next_batch,
  },
  safe_open::{CapDir, SafeOpenOptions},
  watcher::{WatcherQuotaSlot, watch_path_with_root},
};
use crate::{
  BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, CopyOptions, DirEntryStream, EntryType, FileHandle, FileTimes, FsError, FsErrorCode, FsPolicy, FsProvider, FsResult, GlobMatcher,
  OpContext, OpenOptions, RangeCapability, ReadOptions, ReadResult, RealpathResult, ResolveAndOpenResult, ResolveAndStatResult, StatFs, StatOptions, Stats, SupportedOps, WalkEntry, WalkOptions,
  WatchDisposer, Watcher, WriteOptions, WriteResult,
  entry::{validate_open_opts, validate_write_opts},
  error::{ensure, fserr},
  provider::ready_fut,
};
use futures_util::stream::{self, BoxStream};
use std::{
  collections::VecDeque,
  io::{Seek, SeekFrom, Write},
  path::{Path, PathBuf},
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
};
use url::Url;

const INLINE_READ_MAX: u64 = 64 * 1024;
const INLINE_BATCH_MAX: usize = 16;

thread_local! {
  static INLINE_COOP_COUNT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

#[inline]
fn inline_fut<'a, T: Send + 'a>(val: T) -> BoxFuture<'a, T> {
  let should_yield = INLINE_COOP_COUNT.with(|c| {
    let next = c.get().wrapping_add(1);
    c.set(next);
    (next & 3) == 0
  });
  if should_yield {
    Box::pin(async move {
      tokio::task::yield_now().await;
      val
    })
  } else {
    Box::pin(std::future::ready(val))
  }
}

struct WatcherSlotGuard {
  slot: Option<Arc<WatcherQuotaSlot>>,
}
impl WatcherSlotGuard {
  fn disarm(&mut self) -> Option<Arc<WatcherQuotaSlot>> {
    self.slot.take()
  }
}
impl Drop for WatcherSlotGuard {
  fn drop(&mut self) {
    if let Some(slot) = self.slot.take() {
      slot.release();
    }
  }
}

#[derive(Clone)]
pub struct LocalFs {
  roots: Arc<RootCache>,
  confined_root: Option<Arc<Path>>,
  max_watchers: Option<usize>,
  active_watchers: Arc<AtomicUsize>,
  max_read_bytes: Option<u64>,
}
impl std::fmt::Debug for LocalFs {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let mut ds = f.debug_struct("LocalFs");
    ds.field("cached_roots", &self.roots.len());
    self.confined_root.as_ref().map(|r| ds.field("confined_root", r));
    self.max_watchers.as_ref().map(|m| ds.field("max_watchers", m));
    self.max_read_bytes.as_ref().map(|m| ds.field("max_read_bytes", m));
    ds.finish()
  }
}
impl Default for LocalFs {
  fn default() -> Self {
    Self { roots: Arc::new(RootCache::new()), confined_root: None, max_watchers: None, active_watchers: Arc::new(AtomicUsize::new(0)), max_read_bytes: None }
  }
}
impl LocalFs {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn confined(root: impl Into<PathBuf>) -> Self {
    let root: Arc<Path> = Arc::from(root.into().into_boxed_path());
    Self { roots: Arc::new(RootCache::new_pinned(Arc::clone(&root))), confined_root: Some(root), ..Self::default() }
  }
  pub fn with_max_watchers(mut self, max: usize) -> Self {
    self.max_watchers = Some(max);
    self
  }
  pub fn max_watchers(&self) -> Option<usize> {
    self.max_watchers
  }
  pub fn with_max_read_bytes(mut self, max: u64) -> Self {
    self.max_read_bytes = Some(max);
    self
  }
  pub fn max_read_bytes(&self) -> Option<u64> {
    self.max_read_bytes
  }
  fn merge_root(ctx_root: Option<&Arc<Path>>, fixed: &Arc<Path>) -> Arc<Path> {
    match ctx_root {
      Some(cr) if cr.strip_prefix(fixed.as_ref()).is_ok_and(|rel| !rel.components().any(|c| matches!(c, std::path::Component::ParentDir))) => Arc::clone(cr),
      _ => Arc::clone(fixed),
    }
  }
  fn watch_confinement_root(&self, url: &Url, policy: Option<&FsPolicy>) -> FsResult<Option<Arc<Path>>> {
    let pol_root = policy.map(|p| p.check_and_confinement_path(url, crate::FsPermissionSet::WATCH).map_err(|()| denied(url, format!("policy denied watch() for {url}")))).transpose()?.flatten();
    Ok(match (&self.confined_root, pol_root) {
      (Some(fixed), cr) => Some(Self::merge_root(cr.as_ref(), fixed)),
      (None, cr) => cr,
    })
  }
  fn effective_ctx(&self, ctx: &OpContext) -> OpContext {
    let Some(ref fixed) = self.confined_root else { return ctx.clone() };
    let (primary, secondary) = ctx.roots_arc();
    OpContext::from_arcs(Some(Self::merge_root(primary, fixed)), Some(Self::merge_root(secondary, fixed)))
  }
  fn spawn_with<T: Send + 'static>(&self, ctx: &OpContext, f: impl FnOnce(OpContext, Arc<RootCache>) -> FsResult<T> + Send + 'static) -> BoxFuture<'static, FsResult<T>> {
    let (roots, ctx) = (Arc::clone(&self.roots), self.effective_ctx(ctx));
    Box::pin(async move { spawn_fs(move || f(ctx, roots)).await })
  }
  fn run<T: Send + 'static>(
    &self, url: Url, ctx: &OpContext, file_only: bool, f: impl FnOnce(PathBuf, bool, OpContext, Arc<RootCache>, Url) -> FsResult<T> + Send + 'static,
  ) -> BoxFuture<'static, FsResult<T>> {
    let (roots, ctx) = (Arc::clone(&self.roots), self.effective_ctx(ctx));
    Box::pin(async move {
      let (p, t) = to_path(&url)?;
      file_only.then(|| assert_file(t, &url)).transpose()?;
      spawn_fs(move || f(to_entry_owned(p), t, ctx, roots, url)).await
    })
  }
  fn run_pair<T: Send + 'static>(
    &self, src: Url, dest: Url, ctx: &OpContext, file_only: bool, f: impl FnOnce(PathBuf, PathBuf, bool, OpContext, Arc<RootCache>, Url, Url) -> FsResult<T> + Send + 'static,
  ) -> BoxFuture<'static, FsResult<T>> {
    let (roots, ctx) = (Arc::clone(&self.roots), self.effective_ctx(ctx));
    Box::pin(async move {
      let ((fp, ft), (tp, tt)) = (to_path(&src)?, to_path(&dest)?);
      file_only.then(|| assert_file(ft, &src).and_then(|()| assert_file(tt, &dest))).transpose()?;
      spawn_fs(move || f(to_entry_owned(fp), to_entry_owned(tp), ft || tt, ctx, roots, src, dest)).await
    })
  }
  fn run_batch<T: Send + 'static>(
    &self, urls: &[Url], opts: StatOptions, ctx: &OpContext, inline_ok: bool,
    f: impl Fn(&Url, Option<(&Path, Result<&ConfinedRoot, &FsError>)>, bool, &mut Option<(PathBuf, CapDir)>) -> FsResult<T> + Send + 'static,
  ) -> BoxFuture<'_, Vec<FsResult<T>>> {
    if urls.is_empty() {
      return Box::pin(std::future::ready(Vec::new()));
    }
    let ctx = self.effective_ctx(ctx);
    let follow = opts.follow;
    if inline_ok && urls.len() <= INLINE_BATCH_MAX {
      let opened = ctx.primary_root().map(|rp| (rp, ConfinedRoot::open(rp, Some(&self.roots), &urls[0], Op::Other, false)));
      let mut batch_parent = None;
      return inline_fut(urls.iter().map(|u| f(u, opened.as_ref().map(|(rp, r)| (*rp, r.as_ref())), follow, &mut batch_parent)).collect());
    }
    let (urls, roots, len) = (urls.to_vec(), Arc::clone(&self.roots), urls.len());
    Box::pin(async move {
      spawn_fs(move || {
        let opened = ctx.primary_root().map(|rp| (rp, ConfinedRoot::open(rp, Some(&roots), &urls[0], Op::Other, false)));
        let mut batch_parent = None;
        Ok(urls.iter().map(|u| f(u, opened.as_ref().map(|(rp, r)| (*rp, r.as_ref())), follow, &mut batch_parent)).collect())
      })
      .await
      .unwrap_or_else(|e| (0..len).map(|_| Err(e.clone())).collect())
    })
  }
}

fn remove_local_sync(e: &Path, t: bool, ctx: &OpContext, r: &RootCache, u: &Url, recursive: bool) -> FsResult<()> {
  let mut target = Target::open(e, ctx.primary_root(), Some(r), u, Op::DirMut, true, false)?;
  let st = target.run_io(false, false, u, Op::DirMut, false, |tg| tg.stat_raw(false))?;
  ensure_dir_stats(&st, t, u)?;
  target.run_io(false, false, u, Op::DirMut, false, |tg| tg.remove(st.entry_type == EntryType::Directory, recursive))?;
  r.invalidate_path(e);
  Ok(())
}

impl FsProvider for LocalFs {
  fn capabilities(&self) -> Capabilities {
    Capabilities {
      range: Some(RangeCapability::Unsigned),
      atomic: true,
      exclusive: true,
      conditional: ConditionalCapabilities { stat: true, read: true, write: true },
      append: true,
      local_confinement: true,
    }
  }
  fn supported_ops(&self) -> SupportedOps {
    SupportedOps { statfs: cfg!(unix), ..SupportedOps::ALL }
  }
  fn is_confined(&self) -> bool {
    self.confined_root.is_some()
  }
  fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
    let url = watcher.url();
    let conf_root = self.watch_confinement_root(url, watcher.policy().map(Arc::as_ref))?;
    let path = to_entry_owned(to_path(url)?.0);
    let mut slot = if let Some(max) = self.max_watchers {
      self
        .active_watchers
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| (cur < max).then_some(cur + 1))
        .map_err(|_| fserr(FsErrorCode::Busy, url, format!("local watcher limit of {max} reached")))?;
      WatcherSlotGuard { slot: Some(Arc::new(WatcherQuotaSlot::new(Arc::clone(&self.active_watchers)))) }
    } else {
      WatcherSlotGuard { slot: None }
    };
    let disposer = watch_path_with_root(watcher, path, conf_root.as_deref(), Some(&self.roots), slot.slot.as_ref().map(Arc::clone))?;
    if let Some(quota_slot) = slot.disarm() {
      Ok(Box::new(move || {
        disposer();
        quota_slot.release();
      }))
    } else {
      Ok(disposer)
    }
  }
  fn resolve_watch_url_with_policy(&self, url: &Url, policy: Option<&FsPolicy>) -> Option<FsResult<Url>> {
    Some((|| {
      let root = self.watch_confinement_root(url, policy)?;
      let (p, t) = to_path(url)?;
      resolve_realpath_sync(&p, t, root.as_deref(), Some(&self.roots), url, true)
    })())
  }
  fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
    self.resolve_watch_url_with_policy(url, None)
  }
  fn resolve_policy_url(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, Option<FsResult<Url>>> {
    let fut = self.run(url, ctx, false, |p, t, ctx, r, u| resolve_realpath_sync(&p, t, ctx.primary_root(), Some(&r), &u, true));
    Box::pin(async move { Some(fut.await) })
  }
  fn read_bytes(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<u8>>> {
    let max_read_bytes = self.max_read_bytes;
    let ctx = self.effective_ctx(ctx);
    let opened = (|| {
      let (p, t) = to_path_cow(&url)?;
      assert_file(t, &url)?;
      open_local(&to_entry(&p), ctx.primary_root(), Some(&self.roots), &url, Op::Read, SafeOpenOptions::read_only(), None)
    })();
    let (mut sf, meta) = match opened {
      Ok(pair) => pair,
      Err(e) => return ready_fut(Err(e)),
    };
    let size_hint = meta.len();
    if let Err(e) = check_read_limit(size_hint, max_read_bytes, &url) {
      return ready_fut(Err(e));
    }
    if size_hint <= INLINE_READ_MAX {
      return inline_fut(read_to_eof_std(&mut sf, size_hint, max_read_bytes, &url));
    }
    Box::pin(async move { spawn_fs(move || read_to_eof_std(&mut sf, size_hint, max_read_bytes, &url)).await })
  }
  fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    let (ctx, max_read_bytes) = (self.effective_ctx(ctx), self.max_read_bytes);
    let (start, end, im) = (opts.start.unwrap_or(0).max(0) as u64, opts.end.map(|e| e.max(0) as u64), opts.if_match);
    let opened = (|| {
      let (p, t) = to_path_cow(&url)?;
      assert_file(t, &url)?;
      open_local(&to_entry(&p), ctx.primary_root(), Some(&self.roots), &url, Op::Read, SafeOpenOptions::read_only(), im.as_deref())
    })();
    let (mut sf, meta) = match opened {
      Ok(pair) => pair,
      Err(e) => return ready_fut(Err(e)),
    };
    let (ver, rem) = (Some(to_version(&meta)), end.map(|e| e.saturating_sub(start)));
    if rem == Some(0) {
      return ready_fut(Ok(ReadResult { stream: crate::bytes_stream(Vec::new()), version: ver }));
    }
    let avail = meta.len().saturating_sub(start);
    let effective = rem.map_or(avail, |r| r.min(avail));
    if let Err(e) = check_read_limit(effective, max_read_bytes, &url) {
      return ready_fut(Err(e));
    }
    let meta_len = meta.len();
    if effective <= INLINE_READ_MAX {
      let res = (|| -> FsResult<ReadResult> {
        (start > 0).then(|| sf.seek(SeekFrom::Start(start))).transpose().map_err(|e| io_err(e, &url, Op::Read))?;
        let to_read = initial_read_len(meta_len, start, rem).min(max_probe_for(max_read_bytes));
        let buf = read_chunk_std(&mut sf, to_read, &url)?;
        check_read_limit(buf.len() as u64, max_read_bytes, &url)?;
        let (n, rem_after) = (buf.len(), rem.map(|r| r.saturating_sub(buf.len() as u64)));
        if n == to_read && rem_after != Some(0) {
          let read_so_far = n as u64;
          Ok(ReadResult { stream: stream_from_file(sf, Some(buf), rem_after, max_read_bytes.map(|m| (read_so_far, m)), url), version: ver })
        } else {
          Ok(ReadResult { stream: crate::bytes_stream(buf), version: ver })
        }
      })();
      return inline_fut(res);
    }
    Box::pin(async move {
      let (first, cont, url) = spawn_fs(move || {
        (start > 0).then(|| sf.seek(SeekFrom::Start(start))).transpose().map_err(|e| io_err(e, &url, Op::Read))?;
        let to_read = initial_read_len(meta_len, start, rem).min(max_probe_for(max_read_bytes));
        let buf = read_chunk_std(&mut sf, to_read, &url)?;
        check_read_limit(buf.len() as u64, max_read_bytes, &url)?;
        let (n, rem_after) = (buf.len(), rem.map(|r| r.saturating_sub(buf.len() as u64)));
        Ok((buf, (n == to_read && rem_after != Some(0)).then_some((sf, rem_after)), url))
      })
      .await?;
      let Some((sf, rem)) = cont else { return Ok(ReadResult { stream: crate::bytes_stream(first), version: ver }) };
      let read_so_far = first.len() as u64;
      Ok(ReadResult { stream: stream_from_file(sf, Some(first), rem, max_read_bytes.map(|m| (read_so_far, m)), url), version: ver })
    })
  }
  fn write_bytes(&self, url: Url, data: Vec<u8>, opts: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    if let Err(e) = validate_write_opts(&opts, &url) {
      return ready_fut(Err(e));
    }
    self.spawn_with(ctx, move |ctx, roots| {
      let (p, t) = to_path_cow(&url)?;
      assert_file(t, &url)?;
      if opts.atomic {
        let (gf, target) = open_atomic_temp(&p, ctx.primary_root(), Some(&roots), &url, &opts)?;
        commit_atomic_temp(gf, &data, target, &url, &opts)?;
        return Ok(WriteResult::default());
      }
      let (mut file, created, orig_len) = open_for_write(&p, ctx.primary_root(), Some(&roots), &url, &opts, false)?;
      let res = (|| -> std::io::Result<()> {
        (!data.is_empty()).then(|| file.write_all(&data)).transpose()?;
        (!opts.append && (data.len() as u64) < orig_len).then(|| file.set_len(data.len() as u64)).transpose()?;
        opts.sync.then(|| file.sync_all()).transpose()?;
        Ok(())
      })()
      .map_err(|e| io_err(e, &url, Op::Mut));
      if let Err(e) = res {
        drop(file);
        if let Some(di) = created {
          unlink_if_inode(&p, ctx.primary_root(), Some(&roots), di, &url);
        }
        return Err(e);
      }
      Ok(WriteResult::default())
    })
  }
  fn write(&self, url: Url, body: ByteStream, opts: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    if let Err(e) = validate_write_opts(&opts, &url) {
      return ready_fut(Err(e));
    }
    let (roots, ctx) = (Arc::clone(&self.roots), self.effective_ctx(ctx));
    Box::pin(async move {
      let (p, t) = to_path(&url)?;
      assert_file(t, &url)?;
      let u_arc = Arc::new(url);
      if opts.atomic {
        let (op_u, o_opts) = (Arc::clone(&u_arc), opts.clone());
        let (gf, target) = spawn_fs(move || open_atomic_temp(&p, ctx.primary_root(), Some(&roots), &op_u, &o_opts)).await?;
        let (gf, pending) = stream_write_chunks(gf, body, &u_arc, target.is_conf(), false, |f, b| f.file.write_all(b)).await?;
        return spawn_fs(move || commit_atomic_temp(gf, &pending, target, &u_arc, &opts)).await.map(|()| WriteResult::default());
      }
      let (op_p, op_u, o_ctx, o_rs, o_opts) = (p.clone(), Arc::clone(&u_arc), ctx.clone(), Arc::clone(&roots), opts.clone());
      let (sf, created, _) = spawn_fs(move || open_for_write(&op_p, o_ctx.primary_root(), Some(&o_rs), &op_u, &o_opts, true)).await?;
      let res = match stream_write_chunks(sf, body, &u_arc, false, opts.exclusive, |f, b| f.write_all(b)).await {
        Ok((mut f, pending)) => {
          let (u, sync) = (Arc::clone(&u_arc), opts.sync);
          spawn_fs(move || flush_file(&mut f, &pending, sync).map_err(|e| io_err(e, &u, Op::Mut))).await
        }
        Err(e) => Err(e),
      };
      if let Err(err) = res {
        if let Some(di) = created {
          let _ = tokio::task::spawn_blocking(move || unlink_if_inode(&p, ctx.primary_root(), Some(&roots), di, &u_arc)).await;
        }
        return Err(err);
      }
      Ok(WriteResult::default())
    })
  }
  fn set_permissions(&self, url: Url, mode: u32, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.run(url, ctx, false, move |e, t, ctx, r, u| {
      let mut target = Target::open(&e, ctx.primary_root(), Some(&r), &u, Op::Mut, false, false)?;
      target.require_dir_if(t, &u, Op::Mut)?;
      target.run_io(true, t, &u, Op::Mut, false, |tg| tg.set_permissions(mode))
    })
  }
  fn truncate(&self, url: Url, len: u64, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.run(url, ctx, true, move |e, _, ctx, r, u| {
      open_local(&e, ctx.primary_root(), Some(&r), &u, Op::Mut, SafeOpenOptions { write: true, ..Default::default() }, None)?.0.set_len(len).map_err(|er| io_err(er, &u, Op::Mut))
    })
  }
  fn set_times(&self, url: Url, times: FileTimes, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.run(url, ctx, false, move |e, t, ctx, r, u| {
      let st = to_std_file_times(times, &u)?;
      let mut target = Target::open(&e, ctx.primary_root(), Some(&r), &u, Op::Mut, false, false)?;
      let spec = if cfg!(windows) { SafeOpenOptions::for_set_times() } else { SafeOpenOptions::read_only() };
      let file = target.run_io(true, t, &u, Op::Mut, false, |tg| tg.handle.open_with(&tg.rel, &spec.to_cap_options(false)).map(cap_std::fs::File::into_std))?;
      let me = |er| err_for(target.confined, er, &u, Op::Mut);
      let meta = file.metadata().map_err(me)?;
      ensure(!(t && !meta.is_dir()), || not_dir(&u))?;
      ensure(meta.is_file() || meta.is_dir(), || fserr(FsErrorCode::NotSupported, &u, "non-regular file"))?;
      file.set_times(st).map_err(me)
    })
  }
  fn copy(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    self.copy_with(src, dest, CopyOptions::default(), ctx)
  }
  fn copy_with(&self, src: Url, dest: Url, opts: CopyOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    self.run_pair(src, dest, ctx, true, move |fp, tp, _, ctx, roots, src, dest| copy_sync((&fp, ctx.primary_root(), &src), (&tp, ctx.secondary_root(), &dest), Some(&roots), opts))
  }
  fn symlink(&self, target: String, link: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.run(link, ctx, true, move |e, _, ctx, r, u| symlink_sync(&target, &e, ctx.primary_root(), Some(&r), &u))
  }
  fn read_link(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
    self.run(url, ctx, true, move |e, _, ctx, r, u| read_link_sync(&e, ctx.primary_root(), Some(&r), &u))
  }
  fn hard_link(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.run_pair(src, dest, ctx, true, |fp, tp, _, ctx, roots, src, dest| hard_link_sync((&fp, ctx.primary_root(), &src), (&tp, ctx.secondary_root(), &dest), Some(&roots)))
  }
  fn rename(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.run_pair(src, dest, ctx, false, |s, d, req_dir, ctx, roots, src, dest| rename_sync((&s, ctx.primary_root(), &src), (&d, ctx.secondary_root(), &dest), Some(&roots), req_dir))
  }
  fn remove(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.run(url, ctx, false, move |e, t, ctx, r, u| remove_local_sync(&e, t, &ctx, &r, &u, recursive))
  }
  fn remove_sync(&self, url: &Url, recursive: bool, ctx: &OpContext) -> Option<FsResult<()>> {
    if tokio::runtime::Handle::try_current().is_ok() {
      return None;
    }
    let ctx = self.effective_ctx(ctx);
    Some((|| {
      let (p, t) = to_path_cow(url)?;
      remove_local_sync(&to_entry(&p), t, &ctx, &self.roots, url, recursive)
    })())
  }
  fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    let ctx = self.effective_ctx(ctx);
    inline_fut((|| {
      let (p, t) = to_path_cow(&url)?;
      stat_sync(&to_entry(&p), ctx.primary_root(), Some(&self.roots), follow, t, &url)
    })())
  }
  fn statfs(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<StatFs>> {
    self.run(url, ctx, false, |e, t, ctx, r, u| statfs_sync(&e, ctx.primary_root(), Some(&r), t, &u))
  }
  fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
    let (roots, ctx) = (Arc::clone(&self.roots), self.effective_ctx(ctx));
    Box::pin(async move {
      let (first, cont, url) = spawn_fs(move || {
        let (p, _) = to_path_cow(&url)?;
        let entry = to_entry(&p);
        let fast =
          fast_confined_root(ctx.primary_root(), &entry, Some(&roots), &url, Op::Other, true).map(|(vd, rel)| if rel.as_os_str().is_empty() { vd.dir.entries() } else { vd.dir.read_dir(&*rel) });
        let (mut iter, is_conf) = match fast {
          Some(Ok(iter)) => (iter, true),
          Some(Err(e)) if !is_escape_err(&e) => return Err(err_for(true, e, &url, Op::Other)),
          _ => {
            let mut target = Target::open(&entry, ctx.primary_root(), Some(&roots), &url, Op::Other, false, false)?;
            (target.run_io(true, true, &url, Op::Other, false, Target::read_dir)?, target.confined)
          }
        };
        let (first, done) = read_dir_batch(&mut iter, is_conf, &url, READDIR_BATCH);
        Ok((first, (!done).then_some((iter, is_conf)), url))
      })
      .await?;
      let Some((iter, is_conf)) = cont else { return Ok(Box::pin(stream::iter(first)) as DirEntryStream) };
      Ok(batched_stream((iter, is_conf), first, url, |(mut iter, is_conf), u| {
        let (batch, done) = read_dir_batch(&mut iter, is_conf, u, READDIR_BATCH);
        Ok((batch, (!done).then_some((iter, is_conf))))
      }))
    })
  }
  fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.mkdir_with_mode(url, recursive, None, ctx)
  }
  fn mkdir_with_mode(&self, url: Url, recursive: bool, mode: Option<u32>, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.run(url, ctx, false, move |e, _, ctx, r, u| mkdir_sync(&e, ctx.primary_root(), Some(&r), recursive, mode, &u))
  }
  fn sync_parent_dir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.run(url, ctx, false, move |e, _, ctx, r, u| sync_parent_dir_sync(&e, ctx.primary_root(), Some(&r), &u))
  }
  fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
    self.run(url, ctx, false, |p, t, ctx, r, u| resolve_realpath_sync(&p, t, ctx.primary_root(), Some(&r), &u, false).map(|url| RealpathResult { url }))
  }
  fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
    let ctx = self.effective_ctx(ctx);
    let opened = ctx.primary_root().map(|rp| (rp, ConfinedRoot::open(rp, Some(&self.roots), &url, Op::Other, false)));
    inline_fut(resolve_with_root(&url, opened.as_ref().map(|(rp, r)| (*rp, r.as_ref())), follow, None, None, None).map(|r| ResolveAndStatResult { url: r.url, stats: r.stats }))
  }
  fn open(&self, url: Url, opts: OpenOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<Box<dyn FileHandle>>> {
    if let Err(e) = validate_open_opts(&opts, &url) {
      return ready_fut(Err(e));
    }
    let max_read_bytes = self.max_read_bytes;
    self.spawn_with(ctx, move |ctx, roots| {
      let (p, t) = to_path_cow(&url)?;
      assert_file(t, &url)?;
      let e = to_entry(&p);
      let (op, no_im) = (if opts.wants_write() { Op::Mut } else { Op::Read }, opts.if_match.is_none());
      let spec = SafeOpenOptions {
        read: opts.read,
        write: opts.write,
        append: opts.append,
        create: no_im && !opts.create_new && opts.create,
        create_new: no_im && opts.create_new,
        truncate: opts.truncate && no_im,
        mode: no_im.then_some(opts.mode).flatten(),
        ..Default::default()
      };
      let (file, meta) = open_local(&e, ctx.primary_root(), Some(&roots), &url, op, spec, opts.if_match.as_deref())?;
      (!no_im && opts.truncate).then(|| file.set_len(0)).transpose().map_err(|er| io_err(er, &url, Op::Mut))?;
      Ok(Box::new(LocalFileHandle::new(file, &meta, url, opts.read, opts.write || opts.append, opts.append, max_read_bytes)) as Box<dyn FileHandle>)
    })
  }
  fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
    self.run_batch(urls, opts, ctx, true, |u, opened, follow, bp| resolve_with_root(u, opened, follow, None, None, Some(bp)).map(|r| ResolveAndStatResult { url: r.url, stats: r.stats }))
  }
  fn resolve_and_open_batch(&self, urls: &[Url], opts: StatOptions, inline_limit: usize, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndOpenResult>>> {
    let max_read_bytes = self.max_read_bytes;
    let inline_ok = (inline_limit as u64) <= INLINE_READ_MAX;
    self.run_batch(urls, opts, ctx, inline_ok, move |u, opened, follow, bp| resolve_with_root(u, opened, follow, Some(inline_limit), max_read_bytes, Some(bp)))
  }
  fn walk(
    &self, root: Url, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>, ctx: &OpContext,
  ) -> Option<BoxStream<'static, FsResult<WalkEntry>>> {
    let ctx = self.effective_ctx(ctx);
    let state = LocalWalkState::new(root.clone(), ctx.primary_root().map(PathBuf::from), Arc::clone(&self.roots), opts, exclude, matcher, policy);
    Some(batched_stream(state, VecDeque::new(), root, walk_next_batch))
  }
}
