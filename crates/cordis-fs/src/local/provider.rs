use super::{
  atomic::{commit_atomic_temp, flush_file, open_atomic_temp},
  confinement::{ConfinedRoot, RootCache, Target, clean_rel_cow, get_or_open_root, resolve_realpath_sync},
  io_util::{Op, assert_file, denied, err_for, io_err, is_escape_err, ms_to_system_time, not_dir, to_entry, to_entry_owned, to_path, to_path_cow, to_version},
  ops::{
    LocalFileHandle, LocalWalkState, READDIR_BATCH, batched_stream, copy_sync, ensure_dir_stats, hard_link_sync, initial_read_len, mkdir_sync, open_for_write, open_local, read_chunk_std,
    read_dir_batch, read_link_sync, read_to_eof_std, rename_sync, resolve_and_open_with_root, resolve_and_stat_with_root, spawn_fs, stat_sync, statfs_sync, stream_from_file, stream_write_chunks,
    symlink_sync, unlink_if_inode, walk_next_batch,
  },
  safe_open::{CapDir, SafeOpenOptions},
  watcher::watch_path_with_root,
};
use crate::{
  BoxFuture, ByteStream, Capabilities, ConditionalCapabilities, CopyOptions, DirEntryStream, EntryType, FileHandle, FileTimes, FsError, FsErrorCode, FsPolicy, FsProvider, FsResult, GlobMatcher,
  OpContext, OpenOptions, RangeCapability, ReadOptions, ReadResult, RealpathResult, ResolveAndOpenResult, ResolveAndStatResult, StatFs, StatOptions, Stats, SupportedOps, WalkEntry, WalkOptions,
  WatchDisposer, Watcher, WriteOptions, WriteResult,
  entry::{validate_open_opts, validate_write_opts},
  error::{ensure, fserr},
};
use futures_util::stream::{self, BoxStream};
use std::{
  collections::VecDeque,
  io::{Seek, SeekFrom, Write},
  path::{Path, PathBuf},
  sync::Arc,
};
use url::Url;

#[derive(Clone)]
pub struct LocalFs {
  roots: Arc<RootCache>,
  confined_root: Option<Arc<Path>>,
}
impl std::fmt::Debug for LocalFs {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let mut ds = f.debug_struct("LocalFs");
    ds.field("cached_roots", &self.roots.len());
    if let Some(ref root) = self.confined_root {
      ds.field("confined_root", root);
    }
    ds.finish()
  }
}
impl Default for LocalFs {
  fn default() -> Self {
    Self { roots: Arc::new(RootCache::new()), confined_root: None }
  }
}
impl LocalFs {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn confined(root: impl Into<PathBuf>) -> Self {
    Self { roots: Arc::new(RootCache::new()), confined_root: Some(Arc::from(root.into().into_boxed_path())) }
  }
  fn merge_root(ctx_root: Option<&Arc<Path>>, fixed: &Arc<Path>) -> Arc<Path> {
    match ctx_root {
      Some(cr) if cr.strip_prefix(fixed.as_ref()).is_ok_and(|rel| !rel.components().any(|c| matches!(c, std::path::Component::ParentDir))) => Arc::clone(cr),
      _ => Arc::clone(fixed),
    }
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
      if file_only {
        assert_file(t, &url)?;
      }
      spawn_fs(move || f(to_entry_owned(p), t, ctx, roots, url)).await
    })
  }
  fn run_pair<T: Send + 'static>(
    &self, src: Url, dest: Url, ctx: &OpContext, file_only: bool, f: impl FnOnce(PathBuf, PathBuf, bool, OpContext, Arc<RootCache>, Url, Url) -> FsResult<T> + Send + 'static,
  ) -> BoxFuture<'static, FsResult<T>> {
    let (roots, ctx) = (Arc::clone(&self.roots), self.effective_ctx(ctx));
    Box::pin(async move {
      let ((fp, ft), (tp, tt)) = (to_path(&src)?, to_path(&dest)?);
      if file_only {
        assert_file(ft, &src)?;
        assert_file(tt, &dest)?;
      }
      spawn_fs(move || f(to_entry_owned(fp), to_entry_owned(tp), ft || tt, ctx, roots, src, dest)).await
    })
  }
  fn run_batch<T: Send + 'static>(
    &self, urls: &[Url], opts: StatOptions, ctx: &OpContext, f: impl Fn(&Url, Option<(&Path, Result<&ConfinedRoot, &FsError>)>, bool, &mut Option<(PathBuf, CapDir)>) -> FsResult<T> + Send + 'static,
  ) -> BoxFuture<'_, Vec<FsResult<T>>> {
    let (urls, roots, ctx) = (urls.to_vec(), Arc::clone(&self.roots), self.effective_ctx(ctx));
    Box::pin(async move {
      if urls.is_empty() {
        return Vec::new();
      }
      let (len, follow) = (urls.len(), opts.follow);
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
    let path = to_entry_owned(to_path(url)?.0);
    let pol_root = watcher
      .policy()
      .and_then(|p| p.confinement_root(url, crate::FsPermissionSet::WATCH))
      .map(|ru| ru.to_file_path().map(|p| Arc::from(p.into_boxed_path())).map_err(|()| denied(url, format!("policy denied watch() for {url}"))))
      .transpose()?;
    let conf_root = match (&self.confined_root, pol_root) {
      (Some(fixed), cr) => Some(Self::merge_root(cr.as_ref(), fixed)),
      (None, cr) => cr,
    };
    watch_path_with_root(watcher, path, conf_root.as_deref(), Some(&self.roots))
  }
  fn resolve_watch_url_with_policy(&self, url: &Url, policy: Option<&FsPolicy>) -> Option<FsResult<Url>> {
    Some((|| {
      let (p, t) = to_path(url)?;
      let root = policy
        .map(|pol| -> FsResult<_> {
          let deny = || denied(url, format!("policy denied watch() for {url}"));
          ensure(pol.permits(url, crate::FsPermissionSet::WATCH), deny)?;
          pol.confinement_root(url, crate::FsPermissionSet::WATCH).map(|ru| ru.to_file_path().map_err(|()| deny())).transpose()
        })
        .transpose()?
        .flatten();
      let root = match (&self.confined_root, root) {
        (Some(fixed), cr) => Some(Self::merge_root(cr.map(|p| Arc::from(p.into_boxed_path())).as_ref(), fixed)),
        (None, cr) => cr.map(|p| Arc::from(p.into_boxed_path())),
      };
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
    self.spawn_with(ctx, move |ctx, roots| {
      let (p, t) = to_path_cow(&url)?;
      assert_file(t, &url)?;
      let (mut sf, meta) = open_local(&to_entry(&p), ctx.primary_root(), Some(&roots), &url, Op::Read, SafeOpenOptions::read_only(), None)?;
      read_to_eof_std(&mut sf, meta.len(), &url)
    })
  }
  fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    let (roots, ctx) = (Arc::clone(&self.roots), self.effective_ctx(ctx));
    Box::pin(async move {
      let (p, t) = to_path(&url)?;
      assert_file(t, &url)?;
      let (start, end, im) = (opts.start.unwrap_or(0).max(0) as u64, opts.end.map(|e| e.max(0) as u64), opts.if_match);
      let (ver, first, cont, url) = spawn_fs(move || {
        let (mut sf, meta) = open_local(&p, ctx.primary_root(), Some(&roots), &url, Op::Read, SafeOpenOptions::read_only(), im.as_deref())?;
        let (ver, rem) = (Some(to_version(&meta)), end.map(|e| e.saturating_sub(start)));
        if rem == Some(0) {
          return Ok((ver, Vec::new(), None, url));
        }
        if start > 0 {
          sf.seek(SeekFrom::Start(start)).map_err(|e| io_err(e, &url, Op::Read))?;
        }
        let to_read = initial_read_len(meta.len(), start, rem);
        let buf = read_chunk_std(&mut sf, to_read, &url)?;
        let (n, rem_after) = (buf.len(), rem.map(|r| r.saturating_sub(buf.len() as u64)));
        Ok((ver, buf, (n == to_read && rem_after != Some(0)).then_some((sf, rem_after)), url))
      })
      .await?;
      let Some((sf, rem)) = cont else { return Ok(ReadResult { stream: crate::bytes_stream(first), version: ver }) };
      Ok(ReadResult { stream: stream_from_file(sf, Some(first), rem, url), version: ver })
    })
  }
  fn write_bytes(&self, url: Url, data: Vec<u8>, opts: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    if opts.atomic
      && let Err(e) = validate_write_opts(&opts, &url)
    {
      return Box::pin(std::future::ready(Err(e)));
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
        if !data.is_empty() {
          file.write_all(&data)?;
        }
        if !opts.append && (data.len() as u64) < orig_len {
          file.set_len(data.len() as u64)?;
        }
        if opts.sync {
          file.sync_all()?;
        }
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
    let (roots, ctx) = (Arc::clone(&self.roots), self.effective_ctx(ctx));
    Box::pin(async move {
      let (p, t) = to_path(&url)?;
      assert_file(t, &url)?;
      if opts.atomic {
        validate_write_opts(&opts, &url)?;
      }
      let u_arc = Arc::new(url);
      if opts.atomic {
        let (op_u, o_opts) = (Arc::clone(&u_arc), opts.clone());
        let (gf, target) = spawn_fs(move || open_atomic_temp(&p, ctx.primary_root(), Some(&roots), &op_u, &o_opts)).await?;
        let (gf, pending) = stream_write_chunks(gf, body, &u_arc, target.is_conf(), false, |f, b| f.file.write_all(b)).await?;
        spawn_fs(move || commit_atomic_temp(gf, &pending, target, &u_arc, &opts)).await?;
        return Ok(WriteResult::default());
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
      let mut st = std::fs::FileTimes::new();
      if let Some(a) = times.accessed_ms {
        st = st.set_accessed(ms_to_system_time(a, &u)?);
      }
      if let Some(m) = times.modified_ms {
        st = st.set_modified(ms_to_system_time(m, &u)?);
      }
      let mut target = Target::open(&e, ctx.primary_root(), Some(&r), &u, Op::Mut, false, false)?;
      let spec = if cfg!(windows) { SafeOpenOptions::for_set_times() } else { SafeOpenOptions::read_only() };
      let file = target.run_io(true, t, &u, Op::Mut, false, |tg| tg.open_file(spec))?;
      let meta = file.metadata().map_err(|er| target.map_err(er, &u, Op::Mut))?;
      ensure(!(t && !meta.is_dir()), || not_dir(&u))?;
      ensure(meta.is_file() || meta.is_dir(), || fserr(FsErrorCode::NotSupported, &u, "non-regular file"))?;
      file.set_times(st).map_err(|er| target.map_err(er, &u, Op::Mut))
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
    self.run(url, ctx, false, move |e, t, ctx, r, u| {
      let mut target = Target::open(&e, ctx.primary_root(), Some(&r), &u, Op::DirMut, true, false)?;
      let st = target.run_io(false, false, &u, Op::DirMut, false, |tg| tg.stat_raw(false))?;
      ensure_dir_stats(&st, t, &u)?;
      let is_dir = st.entry_type == EntryType::Directory;
      target.run_io(false, false, &u, Op::DirMut, false, |tg| tg.remove(is_dir, recursive))?;
      if let Some(rp) = ctx.primary_root()
        && e == rp
      {
        r.remove(rp);
      }
      Ok(())
    })
  }
  fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    self.spawn_with(ctx, move |ctx, roots| {
      let (p, t) = to_path_cow(&url)?;
      stat_sync(&to_entry(&p), ctx.primary_root(), Some(&roots), follow, t, &url)
    })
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
        if let Some(rp) = ctx.primary_root()
          && let Ok(rel) = clean_rel_cow(rp, &entry, &url)
          && let Ok(vd) = get_or_open_root(Some(&roots), rp, &url, Op::Other)
        {
          match if rel.as_os_str().is_empty() { vd.dir.entries() } else { vd.dir.read_dir(&*rel) } {
            Ok(mut iter) => {
              let (first, done) = read_dir_batch(&mut iter, true, &url, READDIR_BATCH);
              return Ok((first, (!done).then_some((iter, true)), url));
            }
            Err(e) if !is_escape_err(&e) => return Err(err_for(true, e, &url, Op::Other)),
            Err(_) => {}
          }
        }
        let mut target = Target::open(&entry, ctx.primary_root(), Some(&roots), &url, Op::Other, false, false)?;
        let is_conf = target.confined;
        let mut iter = target.run_io(true, true, &url, Op::Other, false, Target::read_dir)?;
        let (first, done) = read_dir_batch(&mut iter, is_conf, &url, READDIR_BATCH);
        Ok((first, (!done).then_some((iter, is_conf)), url))
      })
      .await?;
      let Some((iter, is_conf)) = cont else {
        return Ok(Box::pin(stream::iter(first)) as DirEntryStream);
      };
      Ok(batched_stream((iter, is_conf), first, url, |(mut iter, is_conf), u| {
        let (batch, done) = read_dir_batch(&mut iter, is_conf, u, READDIR_BATCH);
        Ok((batch, (!done).then_some((iter, is_conf))))
      }))
    })
  }
  fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.run(url, ctx, false, move |e, _, ctx, r, u| mkdir_sync(&e, ctx.primary_root(), Some(&r), recursive, &u))
  }
  fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
    self.run(url, ctx, false, |p, t, ctx, r, u| resolve_realpath_sync(&p, t, ctx.primary_root(), Some(&r), &u, false).map(|url| RealpathResult { url }))
  }
  fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
    self.spawn_with(ctx, move |ctx, roots| {
      let opened = ctx.primary_root().map(|rp| (rp, ConfinedRoot::open(rp, Some(&roots), &url, Op::Other, false)));
      resolve_and_stat_with_root(&url, opened.as_ref().map(|(rp, r)| (*rp, r.as_ref())), follow, None)
    })
  }
  fn open(&self, url: Url, opts: OpenOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<Box<dyn FileHandle>>> {
    if let Err(e) = validate_open_opts(&opts, &url) {
      return Box::pin(std::future::ready(Err(e)));
    }
    self.spawn_with(ctx, move |ctx, roots| {
      let (p, t) = to_path_cow(&url)?;
      assert_file(t, &url)?;
      let e = to_entry(&p);
      let op = if opts.wants_write() { Op::Mut } else { Op::Read };
      let no_im = opts.if_match.is_none();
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
      if !no_im && opts.truncate {
        file.set_len(0).map_err(|er| io_err(er, &url, Op::Mut))?;
      }
      Ok(Box::new(LocalFileHandle::new(file, &meta, url, opts.read, opts.write || opts.append, opts.append)) as Box<dyn FileHandle>)
    })
  }
  fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
    self.run_batch(urls, opts, ctx, |u, opened, follow, bp| resolve_and_stat_with_root(u, opened, follow, Some(bp)))
  }
  fn resolve_and_open_batch(&self, urls: &[Url], opts: StatOptions, inline_limit: usize, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndOpenResult>>> {
    self.run_batch(urls, opts, ctx, move |u, opened, follow, bp| resolve_and_open_with_root(u, opened, follow, inline_limit, Some(bp)))
  }
  fn walk(
    &self, root: Url, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>, ctx: &OpContext,
  ) -> Option<BoxStream<'static, FsResult<WalkEntry>>> {
    let ctx = self.effective_ctx(ctx);
    let state = LocalWalkState::new(root.clone(), ctx.primary_root().map(PathBuf::from), Arc::clone(&self.roots), opts, exclude, matcher, policy);
    Some(batched_stream(state, VecDeque::new(), root, walk_next_batch))
  }
}
