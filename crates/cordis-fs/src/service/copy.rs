use super::{
  ATOMIC_TEMP_ATTEMPTS, Fs, Mount, WriteSource, conf_root, decoded_leaf, fast_parent_prefix, join_child_url, join_sibling_url, op_ctx, redact_err_any, resolve_parent_popping, resolve_policy_url_with,
  resolve_target_with, strip_trailing_slash,
};
use crate::{
  ByteStream, CopyFilter, CopyFilterEntry, CopyOptions, EntryType, FileTimes, FsError, FsErrorCode, FsPermissionSet, FsResult, GlobMatcher, OpContext, PathInput, RemoveOptions, Stats, WriteOptions,
  error::{ensure, fserr, inv_path, not_sup},
  path::{ensure_trailing_slash, next_temp_name},
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
  collections::HashSet,
  sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  },
};
use url::Url;

const MAX_COPY_DEPTH: usize = 64;
const COPY_CONCURRENCY: usize = 8;

#[inline]
fn allows_copy_entry(filter: Option<&CopyFilter>, src: &Url, dest: &Url, relative_path: &str, entry_type: EntryType, depth: usize) -> bool {
  filter.is_none_or(|f| f(&CopyFilterEntry { src, dest, relative_path, entry_type, depth }))
}

enum CopyTask {
  Visit { src: Url, dst: Url, dst_canon: Option<Url>, rel: String, depth: usize, known_type: Option<EntryType>, mounts: Option<(Mount, Mount)> },
  LeaveDir { canon: Option<Url>, dst_times: Option<(Url, FileTimes)> },
}

impl Fs {
  pub(super) async fn lstat_dest(&self, dm: &Mount, url: &Url, op: &str) -> FsResult<Stats> {
    let canon = resolve_policy_url_with(self.policy.as_deref(), dm, url, FsPermissionSet::WRITE, op, false).await?;
    let root = conf_root(self.policy.as_deref(), &canon, url, FsPermissionSet::WRITE, op)?;
    dm.provider.stat(canon, false, &op_ctx(root)).await.map_err(|e| self.redact_err(e, url, FsPermissionSet::WRITE, op))
  }
  async fn lstat_copy_dest(&self, dm: &Mount, dst: &Url) -> FsResult<Stats> {
    self.lstat_dest(dm, &strip_trailing_slash(dst), "copy").await
  }
  pub(super) async fn clear_dir_children(&self, dir: &Url) {
    let mut d = dir.clone();
    ensure_trailing_slash(&mut d);
    for ent in self.readdir(&d).await.unwrap_or_default() {
      if let Ok(child) = join_child_url(&d, &ent.name()) {
        let _ = self.remove_with(&child, RemoveOptions { recursive: ent.entry_type() == EntryType::Directory, force: true }).await;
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
  async fn check_dest_not_dir(&self, dm: &Mount, to: &Url, on_exists: Option<FsError>, error_on_exist: bool) -> FsResult<Option<u64>> {
    if dm.provider.supported_ops().stat {
      match self.lstat_copy_dest(dm, to).await {
        Ok(st) if st.entry_type == EntryType::Directory => return Err(fserr(FsErrorCode::IsADirectory, to, "is a directory")),
        Ok(_) if on_exists.is_none() => return if error_on_exist { Err(fserr(FsErrorCode::AlreadyExists, to, "already exists")) } else { Ok(Some(0)) },
        Err(se) if se.code == FsErrorCode::InterceptDenied || (on_exists.is_none() && se.code != FsErrorCode::NotFound) => return Err(se),
        _ => {}
      }
    }
    match on_exists {
      Some(err) if error_on_exist => Err(err),
      Some(_) => Ok(Some(0)),
      None => Ok(None),
    }
  }
  async fn copy_symlink(&self, src: &Url, dst: &Url, sm: &Mount, dm: &Mount, opts: &CopyOptions) -> FsResult<u64> {
    let target = self.read_link(src).await?;
    match self.symlink(target.clone(), dst).await {
      Ok(()) => Ok(0),
      Err(e) if e.code == FsErrorCode::AlreadyExists => {
        if dm.provider.supported_ops().stat && self.lstat_copy_dest(dm, dst).await?.entry_type == EntryType::Directory {
          return Err(fserr(FsErrorCode::IsADirectory, dst, "is a directory"));
        }
        if opts.is_no_clobber() {
          return if opts.is_error_on_exist() { Err(e) } else { Ok(0) };
        }
        if sm.provider.supported_ops().stat
          && dm.provider.supported_ops().stat
          && let Ok((sf, sctx)) = resolve_target_with(self.policy.as_deref(), sm, src, FsPermissionSet::READ, "copy", false).await
          && let Ok((dt, dctx)) = resolve_target_with(self.policy.as_deref(), dm, dst, FsPermissionSet::WRITE, "copy", false).await
          && let Ok(sr) = sm.provider.resolve_and_stat(sf, false, &sctx).await
          && let Ok(dr) = dm.provider.resolve_and_stat(dt, false, &dctx).await
          && self.policy.as_deref().is_none_or(|pol| pol.permits(&sr.url, FsPermissionSet::READ) && pol.permits(&dr.url, FsPermissionSet::WRITE))
          && sr.stats.entry_type == EntryType::Symlink
          && dr.stats.entry_type == EntryType::Symlink
          && (sr.url == dr.url || matches!((sr.stats.dev, sr.stats.ino, dr.stats.dev, dr.stats.ino), (Some(sd), Some(si), Some(dd), Some(di)) if sd == dd && si == di))
        {
          return Ok(0);
        }
        if dm.provider.supported_ops().rename {
          let dst_clean = strip_trailing_slash(dst);
          let leaf = decoded_leaf(&dst_clean, false);
          let fast_par = fast_parent_prefix(&dst_clean);
          let mut tmp_url = None;
          for _ in 0..ATOMIC_TEMP_ATTEMPTS {
            let candidate = join_sibling_url(&dst_clean, fast_par, &next_temp_name(&leaf))?;
            match self.symlink(target.clone(), &candidate).await {
              Ok(()) => {
                tmp_url = Some(candidate);
                break;
              }
              Err(te) if te.code == FsErrorCode::AlreadyExists => continue,
              Err(te) => return Err(self.redact_err(te, dst, FsPermissionSet::WRITE, "copy")),
            }
          }
          let tmp = tmp_url.ok_or_else(|| fserr(FsErrorCode::AlreadyExists, dst, "failed to allocate temporary symlink"))?;
          if let Err(re) = self.run_same_mount_pair(dm, (&tmp, FsPermissionSet::WRITE), (&dst_clean, FsPermissionSet::WRITE), |o| o.rename, "rename", |p, cf, ct, ctx| p.rename(cf, ct, ctx)).await {
            let _ = self.remove_with(&tmp, RemoveOptions { recursive: false, force: true }).await;
            return Err(self.redact_err(re, dst, FsPermissionSet::WRITE, "copy"));
          }
          return Ok(0);
        }
        self.remove_with(dst, RemoveOptions { recursive: false, force: false }).await?;
        self.symlink(target, dst).await?;
        Ok(0)
      }
      Err(e) => Err(e),
    }
  }
  async fn copy_single(&self, from: &Url, to: &Url, sm: &Mount, dm: &Mount, opts: &CopyOptions) -> FsResult<u64> {
    let no_clobber = opts.is_no_clobber();
    let err_on_exist = opts.is_error_on_exist();
    if !opts.atomic && sm.id == dm.id && sm.provider.supported_ops().copy {
      let follow = if sm.provider.capabilities().local_confinement { (opts.dereference, !no_clobber && opts.dereference) } else { (true, !no_clobber) };
      let (cf, ct, ctx) = self.prep_pair((sm, from, FsPermissionSet::READ), (dm, to, FsPermissionSet::WRITE), "copy", follow).await?;
      match sm.provider.copy_with(cf, ct, CopyOptions { exclude: Vec::new(), filter: None, ..opts.clone() }, &ctx).await {
        Ok(n) => return Ok(n),
        Err(e) if no_clobber && e.code == FsErrorCode::NotSupported => {}
        Err(e) => return Err(redact_err_any(self.policy.as_deref(), e, &[(from, FsPermissionSet::READ), (to, FsPermissionSet::WRITE)], "copy")),
      }
    }
    let (sops, dops) = (sm.provider.supported_ops(), dm.provider.supported_ops());
    if !no_clobber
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
    let src_stat = if sops.stat && ((opts.preserve_timestamps && dops.set_times) || opts.atomic) { Some(self.stat(from).await?) } else { None };
    let src_times = src_stat.as_ref().filter(|_| opts.preserve_timestamps && dops.set_times).map(|st| FileTimes { accessed_ms: st.atime_ms, modified_ms: Some(st.mtime_ms) });
    let src_mode = src_stat.as_ref().and_then(|st| st.mode);
    let rd = self.open_read(from, Vec::new(), None)?.await?;
    let use_exclusive = no_clobber && dm.provider.capabilities().exclusive;
    if no_clobber
      && !use_exclusive
      && let Some(v) = self.check_dest_not_dir(dm, to, None, err_on_exist).await?
    {
      return Ok(v);
    }
    let cleanup = no_clobber && !opts.atomic && !dm.provider.capabilities().local_confinement && !dm.provider.capabilities().atomic && self.target_is_absent(dm, to, "copy").await;
    let total = Arc::new(AtomicU64::new(0));
    let cnt = Arc::clone(&total);
    let counted: ByteStream = Box::pin(rd.stream.map(move |item| {
      if let Ok(ref c) = item {
        cnt.fetch_add(c.len() as u64, Ordering::Relaxed);
      }
      item
    }));
    let write_opts = WriteOptions { exclusive: use_exclusive, atomic: opts.atomic, mode: src_mode, ..Default::default() };
    if let Err(err) = self.write_source(to.clone(), WriteSource::Stream(counted), write_opts).await {
      if no_clobber && err.code == FsErrorCode::AlreadyExists {
        return Ok(self.check_dest_not_dir(dm, to, Some(err), err_on_exist).await?.unwrap_or(0));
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
          ensure(!opts.atomic, || not_sup(&from, "atomic copy is not supported for directories"))?;
          self.check_containment(&from, &to, &sm, &dm, "copy").await?;
        } else if opts.atomic && !opts.dereference && st.entry_type == EntryType::Symlink {
          return Err(not_sup(&from, "atomic copy is not supported for symlinks"));
        }
      }
      return self.copy_tree_tracked(from, to, opts).await.0;
    }
    let native_same_mount =
      !opts.atomic && !opts.dereference && opts.filter.is_none() && sm.id == dm.id && sm.provider.supported_ops().copy && (self.policy.is_none() || sm.provider.capabilities().local_confinement);
    let src_type = if !native_same_mount && sm.provider.supported_ops().stat && (!opts.dereference || opts.filter.is_some() || opts.atomic) {
      Some((if opts.dereference { self.stat(&from).await? } else { self.lstat(&from).await? }).entry_type)
    } else {
      None
    };
    if opts.atomic {
      if src_type == Some(EntryType::Directory) {
        return Err(not_sup(&from, "atomic copy is not supported for directories"));
      }
      if !opts.dereference && src_type == Some(EntryType::Symlink) {
        return Err(not_sup(&from, "atomic copy is not supported for symlinks"));
      }
    }
    if !allows_copy_entry(opts.filter.as_ref(), &from, &to, "", src_type.unwrap_or(EntryType::File), 0) {
      return Ok(0);
    }
    if !opts.dereference && src_type == Some(EntryType::Symlink) && sm.provider.supported_ops().read_link && dm.provider.supported_ops().symlink {
      return self.copy_symlink(&from, &to, &sm, &dm, &opts).await;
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
    let mut stack = vec![CopyTask::Visit { src: from, dst: to, dst_canon, rel: String::new(), depth: 0, known_type: None, mounts: None }];
    let (mut ancestors, mut total, mut rel_buf) = (HashSet::new(), 0u64, String::new());
    let mut in_flight = FuturesUnordered::new();
    while let Some(task) = stack.pop() {
      let (src, dst, dst_canon, rel, depth, known_type, cached_mounts) = match task {
        CopyTask::LeaveDir { canon, dst_times } => {
          canon.map(|c| ancestors.remove(&c));
          if let Some((dir_dst, times)) = dst_times {
            while let Some(res) = in_flight.next().await {
              total += res?;
            }
            self.set_times(&dir_dst, times).await?;
          }
          continue;
        }
        CopyTask::Visit { src, dst, dst_canon, rel, depth, known_type, mounts } => (src, dst, dst_canon, rel, depth, known_type, mounts),
      };
      ensure(depth <= MAX_COPY_DEPTH, || inv_path(&src, format!("copy tree depth exceeds {MAX_COPY_DEPTH}")))?;
      let (sm, dm) = match cached_mounts {
        Some(pair) => pair,
        None => self.route_pair(&src, FsPermissionSet::READ, &dst, FsPermissionSet::WRITE, "copy")?,
      };
      let need_stat = sm.provider.supported_ops().stat
        && match known_type {
          Some(EntryType::File) => false,
          Some(EntryType::Symlink) => opts.dereference,
          Some(EntryType::Directory) => opts.preserve_timestamps && dm.provider.supported_ops().set_times,
          Some(EntryType::Other) | None => true,
        };
      let st = if need_stat { Some(if opts.dereference { self.stat(&src).await? } else { self.lstat(&src).await? }) } else { None };
      let et = st.as_ref().map(|s| s.entry_type).or(known_type).unwrap_or(EntryType::File);
      if et == EntryType::Directory && !rel.is_empty() && exclude.as_ref().is_some_and(|ex| ex.is_match_dir(&rel)) {
        continue;
      }
      if !allows_copy_entry(opts.filter.as_ref(), &src, &dst, &rel, et, depth) {
        continue;
      }
      match et {
        EntryType::Directory => {
          let canon = if opts.dereference && sm.provider.supported_ops().realpath {
            let mut c = self.realpath(&src).await?;
            ensure_trailing_slash(&mut c);
            ensure(!Self::is_same_or_descendant(&c, &dst) && !dst_canon.as_ref().is_some_and(|dc| Self::is_same_or_descendant(&c, dc)), || inv_path(&dst, format!("cannot copy {src} into {dst}")))?;
            ensure(ancestors.insert(c.clone()), || inv_path(&src, format!("symlink cycle detected at {src}")))?;
            Some(c)
          } else {
            None
          };
          match self.mkdir(&dst).await {
            Ok(()) => *created_root |= depth == 0,
            Err(me) if opts.recursive && dm.provider.supported_ops().stat && me.code == FsErrorCode::AlreadyExists => {
              ensure(self.lstat_copy_dest(&dm, &dst).await?.entry_type == EntryType::Directory, || fserr(FsErrorCode::NotADirectory, &dst, "not a directory"))?
            }
            Err(me) if opts.recursive && dm.provider.supported_ops().stat && me.code == FsErrorCode::InterceptDenied => {
              if let Ok(st) = self.lstat_copy_dest(&dm, &dst).await
                && st.entry_type != EntryType::Directory
              {
                return Err(fserr(FsErrorCode::NotADirectory, &dst, "not a directory"));
              }
              return Err(me);
            }
            Err(me) => return Err(me),
          }
          let dst_times = (opts.preserve_timestamps && dm.provider.supported_ops().set_times)
            .then(|| st.as_ref().map(|s| (dst.clone(), FileTimes { accessed_ms: s.atime_ms, modified_ms: Some(s.mtime_ms) })))
            .flatten();
          let (mut sd, mut dd, mut dc) = (src, dst, dst_canon);
          ensure_trailing_slash(&mut sd);
          ensure_trailing_slash(&mut dd);
          if let Some(d) = dc.as_mut() {
            ensure_trailing_slash(d);
          }
          let child_mounts = (self.policy.is_none() && !self.has_nested_mount(&sd) && !self.has_nested_mount(&dd)).then_some((sm, dm));
          let mut entries = self.readdir_stream(&sd).await?;
          let mut children = Vec::new();
          while let Some(ent) = entries.next().await.transpose()? {
            let child_rel: &str = if rel.is_empty() { &ent.name } else { (rel_buf.clear(), rel_buf.push_str(&rel), rel_buf.push('/'), rel_buf.push_str(&ent.name), rel_buf.as_str()).4 };
            if exclude.as_ref().is_some_and(|ex| if ent.entry_type == EntryType::Directory { ex.is_match_dir(child_rel) } else { ex.is_match(child_rel) }) {
              continue;
            }
            children.push(CopyTask::Visit {
              src: join_child_url(&sd, &ent.name)?,
              dst: join_child_url(&dd, &ent.name)?,
              dst_canon: dc.as_ref().map(|d| join_child_url(d, &ent.name)).transpose()?,
              rel: child_rel.to_owned(),
              depth: depth + 1,
              known_type: Some(ent.entry_type),
              mounts: child_mounts.clone(),
            });
          }
          if canon.is_some() || dst_times.is_some() {
            stack.push(CopyTask::LeaveDir { canon, dst_times });
          }
          stack.extend(children.into_iter().rev());
        }
        EntryType::Symlink if sm.provider.supported_ops().read_link && dm.provider.supported_ops().symlink => {
          self.copy_symlink(&src, &dst, &sm, &dm, &opts).await?;
        }
        _ => {
          let opts_ref = &opts;
          in_flight.push(async move { self.copy_single(&src, &dst, &sm, &dm, opts_ref).await });
          if in_flight.len() >= COPY_CONCURRENCY
            && let Some(res) = in_flight.next().await
          {
            total += res?;
          }
        }
      }
    }
    while let Some(res) = in_flight.next().await {
      total += res?;
    }
    Ok(total)
  }
}
