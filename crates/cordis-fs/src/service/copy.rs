use super::{Fs, WriteSource, conf_root, mount::Mount, op_ctx, redact_err_any, resolve_parent_popping, resolve_policy_url_with, resolve_target_with};
use crate::{
  ByteStream, CopyOptions, EntryType, FileTimes, FsError, FsErrorCode, FsPermissionSet, FsResult, GlobMatcher, OpContext, PathInput, RemoveOptions, Stats, WriteOptions,
  error::{ensure, fserr, inv_path},
  path::{ensure_trailing_slash, join_child_url, strip_trailing_slash},
};
use futures_util::StreamExt;
use std::{
  collections::HashSet,
  sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  },
};
use url::Url;

const MAX_COPY_DEPTH: usize = 64;

enum CopyTask {
  Visit { src: Url, dst: Url, dst_canon: Option<Url>, rel: String, depth: usize },
  LeaveDir { canon: Option<Url>, dst_times: Option<(Url, FileTimes)> },
}

impl Fs {
  pub(super) async fn lstat_dest(&self, dm: &Mount, url: &Url, op: &str) -> FsResult<Stats> {
    let canon = resolve_policy_url_with(self.policy.as_deref(), dm, url, FsPermissionSet::WRITE, op, false).await?;
    let root = conf_root(self.policy.as_deref(), &canon, url, FsPermissionSet::WRITE, op)?;
    dm.provider.stat(canon, false, &op_ctx(root)).await.map_err(|e| self.redact_err(e, url, FsPermissionSet::WRITE, op))
  }
  pub(super) async fn clear_dir_children(&self, dir: &Url) {
    let mut d = dir.clone();
    ensure_trailing_slash(&mut d);
    if let Ok(entries) = self.readdir(&d).await {
      for ent in entries {
        if let Ok(child) = join_child_url(&d, &ent.name()) {
          let _ = self.remove_with(&child, RemoveOptions { recursive: ent.entry_type() == EntryType::Directory, force: true }).await;
        }
      }
    }
  }
  pub(super) async fn target_is_absent(&self, m: &Mount, url: &Url, op: &str) -> bool {
    m.provider.supported_ops().stat && matches!(self.lstat_dest(m, url, op).await, Err(e) if e.code == FsErrorCode::NotFound)
  }
  pub(super) async fn prep_pair(&self, src: (&Mount, &Url, FsPermissionSet), dst: (&Mount, &Url, FsPermissionSet), op: &str, fl: (bool, bool)) -> FsResult<(Url, Url, OpContext)> {
    let cf = resolve_policy_url_with(self.policy.as_deref(), src.0, src.1, src.2, op, fl.0).await?;
    let ct = resolve_policy_url_with(self.policy.as_deref(), dst.0, dst.1, dst.2, op, fl.1).await?;
    let ctx = OpContext::from_arcs(conf_root(self.policy.as_deref(), &cf, src.1, src.2, op)?, conf_root(self.policy.as_deref(), &ct, dst.1, dst.2, op)?);
    Ok((cf, ct, ctx))
  }
  async fn handle_copy_exist(&self, dm: &Mount, to: &Url, err: FsError, error_on_exist: bool) -> FsResult<u64> {
    if dm.provider.supported_ops().stat {
      match self.lstat_dest(dm, &strip_trailing_slash(to), "copy").await {
        Ok(st) if st.entry_type == EntryType::Directory => return Err(fserr(FsErrorCode::IsADirectory, to, "is a directory")),
        Err(se) if se.code == FsErrorCode::InterceptDenied => return Err(se),
        _ => {}
      }
    }
    if error_on_exist { Err(err) } else { Ok(0) }
  }
  async fn copy_single(&self, from: &Url, to: &Url, sm: &Mount, dm: &Mount, opts: &CopyOptions) -> FsResult<u64> {
    if sm.id == dm.id && sm.provider.supported_ops().copy {
      let (cf, ct, ctx) = self.prep_pair((sm, from, FsPermissionSet::READ), (dm, to, FsPermissionSet::WRITE), "copy", (true, opts.force)).await?;
      let single_opts = CopyOptions {
        recursive: opts.recursive,
        force: opts.force,
        error_on_exist: opts.error_on_exist,
        dereference: opts.dereference,
        preserve_timestamps: opts.preserve_timestamps,
        exclude: Vec::new(),
      };
      match sm.provider.copy_with(cf, ct, single_opts, &ctx).await {
        Ok(n) => return Ok(n),
        Err(e) if !opts.force && e.code == FsErrorCode::NotSupported => {}
        Err(e) => return Err(redact_err_any(self.policy.as_deref(), e, &[(from, FsPermissionSet::READ), (to, FsPermissionSet::WRITE)], "copy")),
      }
    }
    let (sops, dops) = (sm.provider.supported_ops(), dm.provider.supported_ops());
    if opts.force
      && sops.read
      && dops.write
      && sops.stat
      && dops.stat
      && let Ok((sf, sctx)) = resolve_target_with(self.policy.as_deref(), sm, from, FsPermissionSet::READ, "copy", true).await
      && let Ok((dt, dctx)) = resolve_target_with(self.policy.as_deref(), dm, to, FsPermissionSet::WRITE, "copy", true).await
      && let Ok(sr) = sm.provider.resolve_and_stat(sf, true, &sctx).await
      && let Ok(dr) = dm.provider.resolve_and_stat(dt, true, &dctx).await
      && self.policy.as_deref().is_none_or(|pol| pol.permits(&sr.url, FsPermissionSet::READ) && pol.permits(&dr.url, FsPermissionSet::WRITE))
      && sr.stats.entry_type == EntryType::File
      && dr.stats.entry_type == EntryType::File
      && (sr.url == dr.url || matches!((sr.stats.dev, sr.stats.ino, dr.stats.dev, dr.stats.ino), (Some(sd), Some(si), Some(dd), Some(di)) if sd == dd && si == di))
    {
      return Ok(sr.stats.size);
    }
    let src_times = if opts.preserve_timestamps && sops.stat && dops.set_times {
      let st = self.stat(from).await?;
      Some(FileTimes { accessed_ms: st.atime_ms, modified_ms: Some(st.mtime_ms) })
    } else {
      None
    };
    let rd = self.open_read(from, None, None)?.await?;
    let use_exclusive = !opts.force && dm.provider.capabilities().exclusive;
    if !opts.force && !use_exclusive && dops.stat {
      match self.lstat_dest(dm, &strip_trailing_slash(to), "copy").await {
        Ok(st) if st.entry_type == EntryType::Directory => return Err(fserr(FsErrorCode::IsADirectory, to, "is a directory")),
        Ok(_) => return if opts.error_on_exist { Err(fserr(FsErrorCode::AlreadyExists, to, "already exists")) } else { Ok(0) },
        Err(e) if e.code == FsErrorCode::NotFound => {}
        Err(e) => return Err(e),
      }
    }
    let cleanup = !opts.force && !dm.provider.capabilities().local_confinement && !dm.provider.capabilities().atomic && self.target_is_absent(dm, to, "copy").await;
    let total = Arc::new(AtomicU64::new(0));
    let cnt = Arc::clone(&total);
    let counted: ByteStream = Box::pin(rd.stream.map(move |item| {
      if let Ok(ref c) = item {
        cnt.fetch_add(c.len() as u64, Ordering::Relaxed);
      }
      item
    }));
    let write_opts = WriteOptions { exclusive: use_exclusive, ..Default::default() };
    if let Err(err) = self.write_source(to.clone(), WriteSource::Stream(counted), write_opts).await {
      if !opts.force && err.code == FsErrorCode::AlreadyExists {
        return self.handle_copy_exist(dm, to, err, opts.error_on_exist).await;
      }
      if cleanup && !matches!(err.code, FsErrorCode::AlreadyExists | FsErrorCode::IsADirectory | FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied) {
        let _ = self.remove_with(to, RemoveOptions { recursive: false, force: true }).await;
      }
      return Err(err);
    }
    if let Some(times) = src_times {
      self.set_times(to, times).await?;
    }
    Ok(total.load(Ordering::Relaxed))
  }
  pub(super) fn is_same_or_descendant(src_dir: &Url, dst: &Url) -> bool {
    let (mut s, mut d) = (src_dir.clone(), dst.clone());
    ensure_trailing_slash(&mut s);
    ensure_trailing_slash(&mut d);
    d.as_str().starts_with(s.as_str())
  }
  pub(super) async fn resolve_for_containment(&self, url: &Url) -> Url {
    resolve_parent_popping(url, |_| true, |u| async move { self.realpath(u).await }).await.unwrap_or_else(|_| url.clone())
  }
  pub async fn copy(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>) -> FsResult<u64> {
    self.copy_with(src, dest, CopyOptions::default()).await
  }
  pub async fn copy_with(&self, src: impl Into<PathInput>, dest: impl Into<PathInput>, opts: CopyOptions) -> FsResult<u64> {
    let (from, to) = (self.resolve(src)?, self.resolve(dest)?);
    let (sm, dm) = self.route_pair(&from, FsPermissionSet::READ, &to, FsPermissionSet::WRITE, "copy")?;
    if opts.recursive {
      if sm.provider.supported_ops().stat {
        let st = if opts.dereference { self.stat(&from).await? } else { self.lstat(&from).await? };
        if st.entry_type == EntryType::Directory {
          ensure(!Self::is_same_or_descendant(&from, &to), || inv_path(&to, format!("cannot copy {from} into {to}")))?;
          if sm.provider.supported_ops().realpath || dm.provider.supported_ops().realpath {
            let (sc, dc) = (self.resolve_for_containment(&from).await, self.resolve_for_containment(&to).await);
            ensure(!Self::is_same_or_descendant(&sc, &dc), || inv_path(&to, format!("cannot copy {from} into {to}")))?;
          }
        }
      }
      return self.copy_tree_tracked(from, to, opts).await.0;
    }
    self.copy_single(&from, &to, &sm, &dm, &opts).await
  }
  pub(super) async fn copy_tree_tracked(&self, from: Url, to: Url, opts: CopyOptions) -> (FsResult<u64>, bool) {
    let mut created_root = false;
    let res = self.copy_tree_inner(from, to, opts, &mut created_root).await;
    (res, created_root)
  }
  async fn copy_tree_inner(&self, from: Url, to: Url, opts: CopyOptions, created_root: &mut bool) -> FsResult<u64> {
    let exclude = (!opts.exclude.is_empty()).then(|| GlobMatcher::try_new(&opts.exclude)).transpose()?;
    let dst_canon = if opts.dereference { Some(self.resolve_for_containment(&to).await) } else { None };
    let (mut stack, mut ancestors, mut total, mut rel_buf) = (vec![CopyTask::Visit { src: from, dst: to, dst_canon, rel: String::new(), depth: 0 }], HashSet::new(), 0u64, String::new());
    while let Some(task) = stack.pop() {
      let (src, dst, dst_canon, rel, depth) = match task {
        CopyTask::LeaveDir { canon, dst_times } => {
          if let Some(c) = canon {
            ancestors.remove(&c);
          }
          if let Some((dir_dst, times)) = dst_times {
            self.set_times(&dir_dst, times).await?;
          }
          continue;
        }
        CopyTask::Visit { src, dst, dst_canon, rel, depth } => (src, dst, dst_canon, rel, depth),
      };
      ensure(depth <= MAX_COPY_DEPTH, || inv_path(&src, format!("copy tree depth exceeds {MAX_COPY_DEPTH}")))?;
      let (sm, dm) = self.route_pair(&src, FsPermissionSet::READ, &dst, FsPermissionSet::WRITE, "copy")?;
      let st = if sm.provider.supported_ops().stat { Some(if opts.dereference { self.stat(&src).await? } else { self.lstat(&src).await? }) } else { None };
      let et = st.as_ref().map_or(EntryType::File, |s| s.entry_type);
      match et {
        EntryType::Directory => {
          if !rel.is_empty() && exclude.as_ref().is_some_and(|ex| ex.is_match_dir(&rel)) {
            continue;
          }
          let canon = if opts.dereference && sm.provider.supported_ops().realpath {
            let mut c = self.realpath(&src).await?;
            ensure_trailing_slash(&mut c);
            ensure(!Self::is_same_or_descendant(&c, &dst) && !dst_canon.as_ref().is_some_and(|dc| Self::is_same_or_descendant(&c, dc)), || inv_path(&dst, format!("cannot copy {src} into {dst}")))?;
            ensure(ancestors.insert(c.clone()), || inv_path(&src, format!("symlink cycle detected at {src}")))?;
            Some(c)
          } else {
            None
          };
          if opts.recursive && dm.provider.supported_ops().stat {
            match self.lstat_dest(&dm, &strip_trailing_slash(&dst), "copy").await {
              Ok(st) if st.entry_type == EntryType::Directory => {}
              Ok(_) => return Err(fserr(FsErrorCode::AlreadyExists, &dst, "already exists")),
              Err(e) if e.code == FsErrorCode::NotFound => match self.mkdir(&dst).await {
                Ok(()) => *created_root |= depth == 0,
                Err(me) if me.code == FsErrorCode::AlreadyExists => {
                  ensure(self.lstat_dest(&dm, &strip_trailing_slash(&dst), "copy").await?.entry_type == EntryType::Directory, || me)?;
                }
                Err(me) => return Err(me),
              },
              Err(e) => return Err(e),
            }
          } else {
            self.mkdir(&dst).await?;
            *created_root |= depth == 0;
          }
          let dst_times = (opts.preserve_timestamps && dm.provider.supported_ops().set_times)
            .then(|| st.as_ref().map(|s| (dst.clone(), FileTimes { accessed_ms: s.atime_ms, modified_ms: Some(s.mtime_ms) })))
            .flatten();
          let (mut sd, mut dd, mut dc) = (src, dst, dst_canon);
          ensure_trailing_slash(&mut sd);
          ensure_trailing_slash(&mut dd);
          if let Some(ref mut d) = dc {
            ensure_trailing_slash(d);
          }
          let mut entries = self.readdir_stream(&sd).await?;
          let mut children = Vec::new();
          while let Some(ent) = entries.next().await.transpose()? {
            let child_rel: &str = if rel.is_empty() {
              &ent.name
            } else {
              rel_buf.clear();
              rel_buf.reserve(rel.len() + 1 + ent.name.len());
              rel_buf.push_str(&rel);
              rel_buf.push('/');
              rel_buf.push_str(&ent.name);
              &rel_buf
            };
            if let Some(ref ex) = exclude {
              let is_dir = ent.entry_type == EntryType::Directory;
              if if is_dir { ex.is_match_dir(child_rel) } else { ex.is_match(child_rel) } {
                continue;
              }
            }
            children.push(CopyTask::Visit {
              src: join_child_url(&sd, &ent.name)?,
              dst: join_child_url(&dd, &ent.name)?,
              dst_canon: dc.as_ref().map(|d| join_child_url(d, &ent.name)).transpose()?,
              rel: child_rel.to_owned(),
              depth: depth + 1,
            });
          }
          if canon.is_some() || dst_times.is_some() {
            stack.push(CopyTask::LeaveDir { canon, dst_times });
          }
          stack.extend(children.into_iter().rev());
        }
        EntryType::Symlink if sm.provider.supported_ops().read_link && dm.provider.supported_ops().symlink => {
          let target = self.read_link(&src).await?;
          match self.symlink(target.clone(), &dst).await {
            Ok(()) => {}
            Err(e) if e.code == FsErrorCode::AlreadyExists => {
              if dm.provider.supported_ops().stat && self.lstat_dest(&dm, &strip_trailing_slash(&dst), "copy").await?.entry_type == EntryType::Directory {
                return Err(fserr(FsErrorCode::IsADirectory, &dst, "is a directory"));
              }
              if opts.force {
                self.remove_with(&dst, RemoveOptions { recursive: false, force: false }).await?;
                self.symlink(target, &dst).await?;
              } else if opts.error_on_exist {
                return Err(e);
              }
            }
            Err(e) => return Err(e),
          }
        }
        _ => total += self.copy_single(&src, &dst, &sm, &dm, &opts).await?,
      }
    }
    Ok(total)
  }
}
