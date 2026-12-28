use crate::bridges::encode_rpc_bounded;
use crate::wire::fs::{
  DirEntry as FsDirEntry, MkdirRequest as FsMkdirRequest, ReadDirRequest as FsReadDirRequest, ReadDirResponse as FsReadDirResponse, ReadFileRangeRequest as FsReadFileRangeRequest,
  ReadFileRangeResponse as FsReadFileRangeResponse, ReadFileRequest as FsReadFileRequest, ReadFileResponse as FsReadFileResponse, RemoveRequest as FsRemoveRequest, RenameRequest as FsRenameRequest,
  StatRequest as FsStatRequest, WriteFileRequest as FsWriteFileRequest, WriteStreamAbortRequest as FsWriteStreamAbortRequest, WriteStreamAbortResponse as FsWriteStreamAbortResponse,
  WriteStreamChunkRequest as FsWriteStreamChunkRequest, WriteStreamChunkResponse as FsWriteStreamChunkResponse, WriteStreamFinishRequest as FsWriteStreamFinishRequest,
  WriteStreamOpenRequest as FsWriteStreamOpenRequest, WriteStreamOpenResponse as FsWriteStreamOpenResponse,
};
use crate::{
  wire::services::SERVICE_FS,
  {WasmHostError, WasmRpcService, format_capability_denial_with_source},
};
use cordis_core::lock::{lock, read, write};
use cordis_fs::{
  {ConfineError, canonicalize_under_canon_root},
  {Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsResult, MkdirOptions, ReaddirEntry, RemoveOptions, WriteOptions, WriteSource, assert_location, resolve_path},
};
use futures_util::StreamExt;
use std::{
  collections::HashMap,
  path::{Path, PathBuf},
  sync::atomic::{AtomicBool, AtomicU64, Ordering},
  sync::{Arc, Mutex, RwLock},
};
use tokio::sync::{OnceCell, mpsc};
use url::Url;
const MAX_CACHED_SUB_SCOPES: usize = 1_024;
pub const DEFAULT_MAX_READ_DIR_ENTRIES: usize = 10_000;
const DEFAULT_MAX_OPEN_FS_WRITE_STREAMS: usize = 16;
const FS_WRITE_CHANNEL_CAPACITY: usize = 4;
const MAX_FS_WRITE_STREAM_MULTIPLIER: usize = 64;
const DEFAULT_FS_WRITE_STREAM_TIMEOUT_MS: u64 = 30_000;
fn max_range_data_bytes(max_bytes: usize) -> usize {
  if max_bytes <= 2 {
    return 0;
  }
  let mut cap = max_bytes - 2;
  while super::postcard_varint_len(cap).saturating_add(cap).saturating_add(1) > max_bytes {
    cap = cap.saturating_sub(1);
  }
  cap
}
struct FsWriteStreamState {
  tx: Option<mpsc::Sender<FsResult<Vec<u8>>>>,
  task: Option<tokio::task::JoinHandle<Result<(), String>>>,
  bytes_written: usize,
  max_total_bytes: usize,
}
struct FsWriteStreamHandle {
  state: tokio::sync::Mutex<FsWriteStreamState>,
  cancel_tx: Mutex<Option<mpsc::Sender<FsResult<Vec<u8>>>>>,
  abort_handle: tokio::task::AbortHandle,
  deadline: tokio::time::Instant,
  timeout_ms: u64,
  finished: Arc<AtomicBool>,
}
#[derive(Default)]
struct FsWriteStreamRegistry {
  streams: super::OwnedBridgeTable<Arc<FsWriteStreamHandle>>,
}
impl FsWriteStreamHandle {
  fn cancel(&self) {
    drop(lock(&self.cancel_tx).take());
    if let Ok(mut guard) = self.state.try_lock() {
      drop(guard.tx.take());
    }
    self.abort_handle.abort();
  }
  async fn finish_task(&self, mark_finished: bool) -> Option<Result<Result<(), String>, Option<tokio::task::JoinError>>> {
    let task = {
      let mut state = self.state.lock().await;
      if mark_finished {
        self.finished.store(true, Ordering::Release);
      }
      drop(lock(&self.cancel_tx).take());
      drop(state.tx.take());
      state.task.take()?
    };
    let mut abort_guard = super::TaskAbortGuard::new(task.abort_handle(), || {});
    match tokio::time::timeout_at(self.deadline, task).await {
      Ok(Ok(res)) => {
        abort_guard.disarm();
        Some(Ok(res))
      }
      Ok(Err(e)) => {
        abort_guard.disarm();
        Some(Err(Some(e)))
      }
      Err(_) => Some(Err(None)),
    }
  }
}
impl Drop for FsWriteStreamHandle {
  fn drop(&mut self) {
    drop(lock(&self.cancel_tx).take());
    if !self.finished.load(Ordering::Acquire) {
      self.abort_handle.abort();
    }
  }
}
fn escapes_err(vp: &str) -> String {
  format!("access denied: virtual path {vp:?} escapes sandbox root")
}
fn take_write_stream(registry: &Arc<RwLock<FsWriteStreamRegistry>>, id: u64, caller: &crate::WasmRpcCallerContext) -> Option<Arc<FsWriteStreamHandle>> {
  let mut handle = None;
  super::remove_owned_entry(registry, id, caller, |g| &g.streams, |g, i| g.streams.remove(i), |h| handle = Some(h));
  handle
}
fn url_within(boundary: &Url, target: &Url) -> bool {
  let (r, t) = (boundary.as_str(), target.as_str());
  if r.ends_with('/') { t == r.trim_end_matches('/') || t.starts_with(r) } else { t == r || (t.starts_with(r) && t.as_bytes().get(r.len()) == Some(&b'/')) }
}
fn ensure_dir_url(url: Url) -> Result<Url, WasmHostError> {
  assert_location(&url).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
  if url.as_str().ends_with('/') {
    return Ok(url);
  }
  Url::parse(&format!("{}/", url.as_str())).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))
}
fn path_to_target_url(path: &Path, trailing_slash: bool) -> Result<Url, String> {
  (if trailing_slash { Url::from_directory_path(path) } else { Url::from_file_path(path) }).map_err(|()| "failed to construct canonical target url".to_owned())
}
fn map_confine_err(sub_root: &str, err: ConfineError) -> WasmHostError {
  match err {
    ConfineError::Escapes => WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root:?} symlink escapes workspace root")),
    other => WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root:?}: {other:?}")),
  }
}
fn split_url_parent_leaf(url: &Url) -> Option<(Url, String)> {
  let trimmed = url.as_str().trim_end_matches('/');
  let slash = trimmed.rfind('/')?;
  if slash <= url.scheme().len() + 2 {
    return None;
  }
  Some((Url::parse(&trimmed[..slash]).ok()?, trimmed[slash + 1..].to_owned()))
}
fn append_url_segments(base: &Url, segments: &[String], trailing_slash: bool) -> Result<Url, String> {
  let mut out = base.as_str().trim_end_matches('/').to_owned();
  for seg in segments {
    out.push('/');
    out.push_str(seg);
  }
  if trailing_slash && !out.ends_with('/') {
    out.push('/');
  }
  Url::parse(&out).map_err(|e| format!("failed to construct canonical target url: {e}"))
}
fn verify_child_path_confined(canon_parent: &Path, child_path: &Path) -> Result<Option<PathBuf>, ConfineError> {
  let (_, missing) = walk_confined_path(canon_parent, child_path)?;
  if missing.is_empty() { canonicalize_under_canon_root(canon_parent, child_path, true).map(Some) } else { Ok(None) }
}
fn resolve_write_path_confined(canon_root: &Path, target_path: &Path) -> Result<PathBuf, ConfineError> {
  let (deepest, tail) = walk_confined_path(canon_root, target_path)?;
  let mut canon = canonicalize_under_canon_root(canon_root, &deepest, true)?;
  canon.extend(tail);
  Ok(canon)
}
fn fail_write_stream<T>(
  mut state: tokio::sync::MutexGuard<'_, FsWriteStreamState>, registry: &Arc<RwLock<FsWriteStreamRegistry>>, handle: &FsWriteStreamHandle, id: u64, msg: String,
) -> Result<T, String> {
  drop(state.tx.take());
  drop(state);
  match write(registry).streams.remove(id) {
    Some(entry) => entry.into_value_and_detach().cancel(),
    None => handle.cancel(),
  }
  Err(msg)
}
fn canonicalize_file_root_sync(root_url: &Url) -> Result<(Url, Option<Url>), WasmHostError> {
  if root_url.scheme() != "file" {
    return Ok((root_url.clone(), None));
  }
  let Ok(path) = root_url.to_file_path() else {
    return Ok((root_url.clone(), None));
  };
  if let Ok(canon) = std::fs::canonicalize(&path)
    && let Ok(url) = Url::from_directory_path(&canon)
  {
    return Ok((url.clone(), Some(url)));
  }
  let (mut cur, mut missing) = (path.as_path(), Vec::new());
  while let Some(name) = cur.file_name() {
    missing.push(name.to_os_string());
    let Some(par) = cur.parent() else {
      break;
    };
    cur = par;
    if let Ok(mut canon) = std::fs::canonicalize(cur) {
      canon.extend(missing.into_iter().rev());
      if let Ok(url) = Url::from_directory_path(&canon) {
        return Ok((url, None));
      }
      break;
    }
  }
  Ok((root_url.clone(), None))
}
fn walk_confined_path(canon_root: &Path, target_path: &Path) -> Result<(PathBuf, Vec<std::ffi::OsString>), ConfineError> {
  let Ok(rel) = target_path.strip_prefix(canon_root) else {
    return Err(ConfineError::Escapes);
  };
  let (mut cur, mut deepest_existing, mut missing_tail) = (canon_root.to_path_buf(), canon_root.to_path_buf(), Vec::new());
  for comp in rel.components() {
    let seg = match comp {
      std::path::Component::CurDir => continue,
      std::path::Component::Normal(s) => s,
      _ => return Err(ConfineError::Escapes),
    };
    if !missing_tail.is_empty() {
      missing_tail.push(seg.to_os_string());
      continue;
    }
    cur.push(seg);
    match std::fs::symlink_metadata(&cur) {
      Ok(meta) => {
        if meta.file_type().is_symlink() {
          return Err(ConfineError::Escapes);
        }
        deepest_existing.push(seg);
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing_tail.push(seg.to_os_string()),
      Err(e) => return Err(ConfineError::TargetIo(e)),
    }
  }
  Ok((deepest_existing, missing_tail))
}
#[derive(Clone)]
pub struct WasmFsScope {
  fs: Fs,
  root_url: Url,
  canonical_root: Arc<OnceCell<Url>>,
  parent_boundary: Option<Arc<Url>>,
}
impl WasmFsScope {
  pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
    Self::new_with_boundary(fs, root_url, None)
  }
  fn new_confined(fs: Fs, root_url: Url, pre_canon: Option<Url>, parent_boundary: Option<Arc<Url>>) -> Result<Self, WasmHostError> {
    let root_url = ensure_dir_url(root_url)?;
    let mut confined = fs;
    if let Some(ref boundary) = parent_boundary {
      confined = confined.with_intercept(FsIntercept::allow(boundary.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    }
    confined = confined.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    Ok(Self { fs: confined, root_url, canonical_root: Arc::new(OnceCell::new_with(pre_canon)), parent_boundary })
  }
  fn new_with_boundary(fs: Fs, root_url: Url, parent_boundary: Option<Arc<Url>>) -> Result<Self, WasmHostError> {
    let (norm_root, pre_canon) = canonicalize_file_root_sync(&ensure_dir_url(root_url)?)?;
    Self::new_confined(fs, norm_root, pre_canon, parent_boundary)
  }
  pub fn resolve_sandboxed(&self, vp: &str) -> Result<Url, String> {
    let resolved = resolve_path(vp.trim_start_matches('/'), Some(&self.root_url)).map_err(|e| format!("invalid virtual path {vp:?}: {e}"))?;
    assert_location(&resolved).map_err(|e| format!("invalid virtual location {vp:?}: {e}"))?;
    if !resolved.as_str().starts_with(self.root_url.as_str()) {
      return Err(escapes_err(vp));
    }
    Ok(resolved)
  }
  fn is_within_bounds(&self, canon_root: &Url, target: &Url) -> bool {
    url_within(canon_root, target) && self.parent_boundary.as_ref().is_none_or(|b| url_within(b, target))
  }
  fn validate_sub_root(&self, sub_root: &str) -> Result<(String, Url), WasmHostError> {
    let (valid, deny) = (crate::loader::validate_fs_root(sub_root)?, WasmHostError::CapabilityDenied);
    let resolved = resolve_path(valid.as_str(), Some(&self.root_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
    assert_location(&resolved).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
    if !resolved.as_str().starts_with(self.root_url.as_str()) {
      return Err(deny(format!("access denied: fs_root {sub_root:?} escapes workspace root")));
    }
    Ok((valid, resolved))
  }
  pub fn is_canonicalized(&self) -> bool {
    self.root_url.scheme() != "file" || self.canonical_root.initialized()
  }
  pub fn fs(&self) -> &Fs {
    &self.fs
  }
  pub async fn canonical_root_url(&self) -> Result<&Url, String> {
    self
      .canonical_root
      .get_or_try_init(|| async {
        let resolved = if self.root_url.scheme() == "file" {
          let path = self.root_url.to_file_path().map_err(|()| "access denied: invalid sandbox root path".to_owned())?;
          let canon = tokio::task::spawn_blocking(move || std::fs::canonicalize(&path))
            .await
            .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?
            .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
          Url::from_directory_path(&canon).map_err(|()| "access denied: invalid canonical sandbox root".to_owned())?
        } else {
          self.fs.realpath(self.root_url.clone()).await.map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?
        };
        if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &resolved)) {
          return Err("access denied: sandbox root escapes parent workspace boundary".to_owned());
        }
        Ok(resolved)
      })
      .await
  }
  pub async fn resolve_canonical(&self, vp: &str) -> Result<Url, String> {
    let (lexical, canon_root) = (self.resolve_sandboxed(vp)?, self.canonical_root_url().await.map_err(|_| escapes_err(vp))?);
    let canon_target = self.fs.realpath(lexical).await.map_err(|e| format!("access denied: failed to resolve virtual path {vp:?}: {}", e.code))?;
    if !self.is_within_bounds(canon_root, &canon_target) {
      return Err(escapes_err(vp));
    }
    Ok(canon_target)
  }
  async fn resolve_parent_canonical_checked(&self, vp: &str, action: &str) -> Result<Url, (Option<FsErrorCode>, String)> {
    let (lexical, root_trimmed) = (self.resolve_sandboxed(vp).map_err(|e| (None, e))?, self.root_url.as_str().trim_end_matches('/'));
    if lexical.as_str().trim_end_matches('/') == root_trimmed {
      return Err((None, format!("access denied: cannot {action} sandbox root")));
    }
    let Some((parent, leaf)) = split_url_parent_leaf(&lexical) else {
      return Err((None, escapes_err(vp)));
    };
    if leaf.is_empty() || !url_within(&self.root_url, &parent) {
      return Err((None, escapes_err(vp)));
    }
    let canon_root = self.canonical_root_url().await.map_err(|_| (None, escapes_err(vp)))?;
    let canon_parent = self.fs.realpath(parent).await.map_err(|e| (Some(e.code), format!("access denied: failed to resolve parent of virtual path {vp:?}: {}", e.code)))?;
    if !self.is_within_bounds(canon_root, &canon_parent) {
      return Err((None, escapes_err(vp)));
    }
    let target = append_url_segments(&canon_parent, &[leaf], false).map_err(|e| (None, e))?;
    if !self.is_within_bounds(canon_root, &target) {
      return Err((None, escapes_err(vp)));
    }
    if target.as_str().trim_end_matches('/') == canon_root.as_str().trim_end_matches('/') {
      return Err((None, format!("access denied: cannot {action} sandbox root")));
    }
    Ok(target)
  }
  async fn check_non_symlink(&self, url: Url, vp: &str, symlink_msg: &str) -> Result<(), String> {
    match self.fs.lstat(url).await {
      Ok(st) if st.entry_type == cordis_fs::EntryType::Symlink => Err(format!("access denied: {symlink_msg} for {vp:?}")),
      Ok(_) => Ok(()),
      Err(e) if e.code == FsErrorCode::NotFound => Ok(()),
      Err(e) => Err(format!("access denied: failed to inspect virtual path {vp:?}: {}", e.code)),
    }
  }
  pub async fn resolve_canonical_for_write(&self, vp: &str) -> Result<Url, String> {
    let lexical = self.resolve_sandboxed(vp)?;
    let trailing_slash = lexical.as_str().ends_with('/');
    if self.root_url.scheme() != "file" {
      if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &lexical)) {
        return Err(escapes_err(vp));
      }
      self.check_non_symlink(lexical.clone(), vp, "symlink leaf").await?;
      let (bound_root, stop_url, require_under_self_root) = match self.canonical_root_url().await {
        Ok(canon_root) => (canon_root.clone(), self.root_url.clone(), false),
        Err(_) => {
          let Some(ref boundary) = self.parent_boundary else {
            return Err(escapes_err(vp));
          };
          let canon_boundary = self.fs.realpath(boundary.as_ref().clone()).await.map_err(|_| escapes_err(vp))?;
          if !url_within(boundary, &canon_boundary) {
            return Err(escapes_err(vp));
          }
          (canon_boundary, boundary.as_ref().clone(), true)
        }
      };
      let (mut cur, mut tail) = (lexical.clone(), Vec::new());
      loop {
        match self.fs.realpath(cur.clone()).await {
          Ok(canon_ancestor) => {
            self.check_non_symlink(cur.clone(), vp, "symlink in write path").await?;
            if !self.is_within_bounds(&bound_root, &canon_ancestor) {
              return Err(escapes_err(vp));
            }
            tail.reverse();
            let target = append_url_segments(&canon_ancestor, &tail, trailing_slash)?;
            if !self.is_within_bounds(&bound_root, &target) || (require_under_self_root && !url_within(&self.root_url, &target)) {
              return Err(escapes_err(vp));
            }
            return Ok(target);
          }
          Err(e) if e.code == FsErrorCode::NotFound => {
            if cur.as_str().trim_end_matches('/') == stop_url.as_str().trim_end_matches('/') {
              return Err(escapes_err(vp));
            }
            let Some((parent, leaf)) = split_url_parent_leaf(&cur) else {
              return Err(escapes_err(vp));
            };
            tail.push(leaf);
            cur = parent;
          }
          Err(e) => return Err(format!("access denied: failed to resolve virtual path {vp:?}: {}", e.code)),
        }
      }
    }
    match self.canonical_root_url().await {
      Ok(canon_root) => {
        let rel = lexical.as_str().strip_prefix(self.root_url.as_str()).unwrap_or("");
        let rewritten = if rel.is_empty() { canon_root.clone() } else { canon_root.join(rel).map_err(|e| format!("failed to construct canonical target url: {e}"))? };
        if !self.is_within_bounds(canon_root, &rewritten) {
          return Err(escapes_err(vp));
        }
        let (Ok(canon_root_path), Ok(target_path)) = (canon_root.to_file_path(), rewritten.to_file_path()) else {
          return Err(format!("access denied: invalid sandbox path for {vp:?}"));
        };
        let vp_owned = vp.to_owned();
        let canon_target = tokio::task::spawn_blocking(move || resolve_write_path_confined(&canon_root_path, &target_path))
          .await
          .map_err(|_| format!("access denied: failed to verify write path for {vp_owned:?}"))?
          .map_err(|_| escapes_err(vp))?;
        let target_url = path_to_target_url(&canon_target, trailing_slash)?;
        if !self.is_within_bounds(canon_root, &target_url) {
          return Err(escapes_err(vp));
        }
        Ok(target_url)
      }
      Err(_) => {
        let Some(ref boundary) = self.parent_boundary else {
          return Err(format!("access denied: uncanonicalized sandbox root for {vp:?}"));
        };
        if !url_within(boundary, &lexical) {
          return Err(escapes_err(vp));
        }
        let (Ok(boundary_path), Ok(root_path), Ok(target_path)) = (boundary.to_file_path(), self.root_url.to_file_path(), lexical.to_file_path()) else {
          return Err(format!("access denied: invalid sandbox root path for {vp:?}"));
        };
        let vp_owned = vp.to_owned();
        let canon_target = tokio::task::spawn_blocking(move || {
          let canon_boundary = std::fs::canonicalize(&boundary_path).map_err(|_| format!("access denied: uncanonicalized ancestor root for {vp_owned:?}"))?;
          if canon_boundary != boundary_path {
            return Err(format!("access denied: uncanonicalized ancestor root for {vp_owned:?}"));
          }
          verify_child_path_confined(&canon_boundary, &root_path).map_err(|_| escapes_err(&vp_owned))?;
          resolve_write_path_confined(&canon_boundary, &target_path).map_err(|_| escapes_err(&vp_owned))
        })
        .await
        .map_err(|_| format!("access denied: failed to verify sandbox root for {vp:?}"))??;
        let target_url = path_to_target_url(&canon_target, trailing_slash)?;
        if !url_within(boundary, &target_url) || !url_within(&self.root_url, &target_url) {
          return Err(escapes_err(vp));
        }
        Ok(target_url)
      }
    }
  }
  pub async fn sub_scope_async(&self, sub_root: &str) -> Result<Self, WasmHostError> {
    let (valid, _resolved) = self.validate_sub_root(sub_root)?;
    let deny = WasmHostError::CapabilityDenied;
    if self.root_url.scheme() != "file" {
      let canon_parent_url = ensure_dir_url(self.canonical_root_url().await.map_err(deny)?.clone())?;
      let resolved_under_canon = ensure_dir_url(resolve_path(valid.as_str(), Some(&canon_parent_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?)?;
      let parent_boundary = Some(self.parent_boundary.clone().unwrap_or_else(|| Arc::new(canon_parent_url)));
      self.check_non_symlink(resolved_under_canon.clone(), sub_root, "symlink in fs_root").await.map_err(deny)?;
      return match self.fs.realpath(resolved_under_canon.clone()).await {
        Ok(canon_child) => {
          let canon_child_url = ensure_dir_url(canon_child)?;
          if parent_boundary.as_ref().is_some_and(|b| !url_within(b, &canon_child_url)) {
            return Err(deny(format!("access denied: fs_root {sub_root:?} escapes workspace root")));
          }
          Self::new_confined(self.fs.clone(), canon_child_url.clone(), Some(canon_child_url), parent_boundary)
        }
        Err(e) if e.code == FsErrorCode::NotFound => Self::new_confined(self.fs.clone(), resolved_under_canon, None, parent_boundary),
        Err(e) => Err(deny(format!("access denied: failed to resolve fs_root {sub_root:?}: {}", e.code))),
      };
    }
    let canon_parent_url = ensure_dir_url(self.canonical_root_url().await.map_err(deny)?.clone())?;
    let canon_parent = canon_parent_url.to_file_path().map_err(|()| deny(format!("invalid workspace file path for fs_root {sub_root:?}")))?;
    let resolved_under_canon = ensure_dir_url(resolve_path(valid.as_str(), Some(&canon_parent_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?)?;
    let child_path = resolved_under_canon.to_file_path().map_err(|()| deny(format!("invalid target file path for fs_root {sub_root:?}")))?;
    let canon_child = tokio::task::spawn_blocking(move || verify_child_path_confined(&canon_parent, &child_path))
      .await
      .map_err(|e| deny(format!("failed to resolve fs_root {sub_root:?}: {e}")))?
      .map_err(|e| map_confine_err(sub_root, e))?;
    let parent_boundary = Some(self.parent_boundary.clone().unwrap_or_else(|| Arc::new(canon_parent_url)));
    if let Some(canon_child_path) = canon_child {
      let canon_child_url = Url::from_directory_path(&canon_child_path).map_err(|()| deny("failed to encode canonical fs_root".into()))?;
      Self::new_confined(self.fs.clone(), canon_child_url.clone(), Some(canon_child_url), parent_boundary)
    } else {
      Self::new_confined(self.fs.clone(), resolved_under_canon, None, parent_boundary)
    }
  }
}
fn map_entry(e: ReaddirEntry) -> FsDirEntry {
  FsDirEntry { name: e.name(), entry_type: e.entry_type() }
}
pub fn fs_rpc_service(base_scope: WasmFsScope) -> WasmRpcService {
  fs_rpc_service_with_max_dir_entries(base_scope, DEFAULT_MAX_READ_DIR_ENTRIES)
}
pub fn fs_rpc_service_with_max_dir_entries(base_scope: WasmFsScope, max_dir_entries: usize) -> WasmRpcService {
  let base_scope = Arc::new(base_scope);
  let scope_cache: Arc<RwLock<HashMap<String, Arc<WasmFsScope>>>> = Arc::new(RwLock::new(HashMap::new()));
  let write_streams: Arc<RwLock<FsWriteStreamRegistry>> = Arc::new(RwLock::new(FsWriteStreamRegistry::default()));
  let next_stream_id = Arc::new(AtomicU64::new(1));
  WasmRpcService::new_with_context(SERVICE_FS, move |caller, method, payload| {
    let is_host = caller.is_host();
    let denial = (caller.fs_root().is_none() && !is_host).then(|| format_capability_denial_with_source(caller.plugin_name(), "filesystem", method, "fs_root", caller.capability_source()));
    let (max_bytes, caller, method, base_scope, scope_cache) = (caller.max_payload_bytes(), caller.clone(), method.to_owned(), Arc::clone(&base_scope), Arc::clone(&scope_cache));
    let (write_streams, next_stream_id) = (Arc::clone(&write_streams), Arc::clone(&next_stream_id));
    Box::pin(async move {
      let scope: Arc<WasmFsScope> = match caller.fs_root() {
        Some(sub) => {
          if let Some(cached) = read(&scope_cache).get(sub).cloned() {
            cached
          } else {
            let valid = crate::loader::validate_fs_root(sub).map_err(|e| e.to_string())?;
            if let Some(cached) = read(&scope_cache).get(&valid).cloned() {
              cached
            } else {
              let resolved = Arc::new(base_scope.sub_scope_async(&valid).await.map_err(|e| e.to_string())?);
              if resolved.is_canonicalized() {
                let mut guard = write(&scope_cache);
                if guard.len() < MAX_CACHED_SUB_SCOPES { Arc::clone(guard.entry(valid).or_insert_with(|| Arc::clone(&resolved))) } else { resolved }
              } else {
                resolved
              }
            }
          }
        }
        None if is_host => base_scope,
        None => return Err(denial.unwrap_or_else(|| "access denied: missing fs_root capability".to_owned())),
      };
      rpc_dispatch! {
        "fs", method.as_str(), payload, max_bytes;
        "read_file" (req: FsReadFileRequest) => {
          let url = scope.resolve_canonical(&req.path).await?;
          let (mut stream, mut buf) = (scope.fs().file(url).map_err(|e| e.to_string())?.stream().map_err(|e| e.to_string())?, Vec::new());
          while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            if buf.len().saturating_add(chunk.len()) > max_bytes { return Err(format!("file exceeds maximum allowed payload size ({max_bytes} bytes)")); }
            buf.extend_from_slice(&chunk);
          }
          encode_rpc_bounded(&FsReadFileResponse { data: buf }, max_bytes)
        },
        "read_file_range" (req: FsReadFileRangeRequest) => {
          let requested = usize::try_from(req.length).map_err(|_| "requested range length exceeds platform usize".to_owned())?;
          if requested > max_bytes { return Err(format!("requested range length ({requested} bytes) exceeds maximum allowed ({max_bytes} bytes)")); }
          let url = scope.resolve_canonical(&req.path).await?;
          if requested == 0 {
            let st = scope.fs().stat(url).await.map_err(|e| e.to_string())?;
            return encode_rpc_bounded(&FsReadFileRangeResponse { data: Vec::new(), eof: req.offset >= st.size }, max_bytes);
          }
          let max_data = max_range_data_bytes(max_bytes);
          if max_data == 0 { return Err(format!("maximum allowed payload size ({max_bytes} bytes) is too small for range response framing")); }
          let (effective_len, start) = (requested.min(max_data), i64::try_from(req.offset).map_err(|_| "range offset exceeds i64::MAX".to_owned())?);
          let probe_end = req.offset.checked_add(effective_len as u64).and_then(|v| v.checked_add(1)).and_then(|v| i64::try_from(v).ok());
          let mut stream = scope.fs().file(url).map_err(|e| e.to_string())?.slice(Some(start), probe_end).stream().map_err(|e| e.to_string())?;
          let (mut buf, mut saw_extra) = (Vec::with_capacity(effective_len.min(64 * 1024)), false);
          while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            if buf.len().saturating_add(chunk.len()) > effective_len {
              let take = effective_len.saturating_sub(buf.len());
              buf.extend_from_slice(&chunk[..take]);
              saw_extra = true;
              break;
            }
            buf.extend_from_slice(&chunk);
          }
          encode_rpc_bounded(&FsReadFileRangeResponse { data: buf, eof: !saw_extra }, max_bytes)
        },
        "write_file" (req: FsWriteFileRequest) -> {
          if req.data.len() > max_bytes { return Err(format!("write payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.data.len())); }
          let url = scope.resolve_canonical_for_write(&req.path).await?;
          scope.fs().write_file(url, WriteSource::Bytes(req.data)).await.map_err(|e| e.to_string())
        },
        "write_stream_open" (req: FsWriteStreamOpenRequest) => {
          let max_open = caller.max_open_http_streams().clamp(1, DEFAULT_MAX_OPEN_FS_WRITE_STREAMS);
          let reservation = super::BridgeQuotaReservation::acquire(&write_streams, caller.owner_id(), max_open, |g: &mut FsWriteStreamRegistry| &mut g.streams, || {
            format!("open fs write stream limit exceeded (max {max_open})")
          })?;
          let url = scope.resolve_canonical_for_write(&req.path).await?;
          let max_total_bytes = max_bytes.saturating_mul(MAX_FS_WRITE_STREAM_MULTIPLIER);
          let (tx, rx) = mpsc::channel::<FsResult<Vec<u8>>>(FS_WRITE_CHANNEL_CAPACITY);
          let finished = Arc::new(AtomicBool::new(false));
          let (finished_rx, err_url) = (Arc::clone(&finished), url.clone());
          let byte_stream: cordis_fs::ByteStream = Box::pin(futures_util::stream::unfold((rx, false), move |(mut rx, done)| {
            let (finished_rx, err_url) = (Arc::clone(&finished_rx), err_url.clone());
            async move {
              if done { return None; }
              match rx.recv().await {
                Some(item) => Some((item, (rx, false))),
                None if finished_rx.load(Ordering::Acquire) => None,
                None => Some((Err(FsError::new(FsErrorCode::Unknown, Some(err_url), "fs write stream aborted before finish")), (rx, true))),
              }
            }
          }));
          let stream_id = next_stream_id.fetch_add(1, Ordering::Relaxed);
          let (encoded, fs_clone, write_url) = (encode_rpc_bounded(&FsWriteStreamOpenResponse { stream_id }, max_bytes)?, scope.fs().clone(), url.clone());
          let task = tokio::spawn(async move {
            let file = fs_clone.file(write_url).map_err(|e| e.to_string())?;
            file.write_with(WriteSource::Stream(byte_stream), WriteOptions { atomic: true, ..Default::default() }).await.map(|_| ()).map_err(|e| e.to_string())
          });
          let (abort_handle, timeout_ms) = (task.abort_handle(), DEFAULT_FS_WRITE_STREAM_TIMEOUT_MS);
          let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
          let handle = Arc::new(FsWriteStreamHandle {
            state: tokio::sync::Mutex::new(FsWriteStreamState { tx: Some(tx.clone()), task: Some(task), bytes_written: 0, max_total_bytes }),
            cancel_tx: Mutex::new(Some(tx)),
            abort_handle,
            deadline,
            timeout_ms,
            finished
          });
          reservation.commit(stream_id, Arc::clone(&handle));
          if let Err(err) = super::register_bridge_cleanup(
            super::BridgeCleanupTarget { ctx: caller.ctx(), state: &write_streams, id: stream_id, label: "fs:write-stream", kind: "fs write stream" },
            |g| &mut g.streams,
            |g, id| g.streams.remove(id),
            |h| h.cancel(),
          ) {
            handle.cancel();
            return Err(err);
          }
          Ok(encoded)
        },
        "write_stream_chunk" (req: FsWriteStreamChunkRequest) => {
          if req.chunk.len() > max_bytes { return Err(format!("write stream chunk ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.chunk.len())); }
          let handle = read(&write_streams).streams.get_owned(req.stream_id, &caller, "fs write stream")?;
          let len = req.chunk.len();
          let mut state = handle.state.lock().await;
          let limit = state.max_total_bytes;
          let s = &mut *state;
          let Some(tx) = s.tx.as_ref() else { return Err(format!("fs write stream {} is already closed", req.stream_id)); };
          match super::send_bounded_stream_chunk(tx, &mut s.bytes_written, limit, handle.deadline, len, || req.chunk, "write stream chunk").await? {
            super::StreamWriteOutcome::Written(written) => encode_rpc_bounded(&FsWriteStreamChunkResponse { written }, max_bytes),
            super::StreamWriteOutcome::Overflow => fail_write_stream(state, &write_streams, &handle, req.stream_id, format!("fs write stream {} exceeds maximum cumulative write size ({limit} bytes)", req.stream_id)),
            super::StreamWriteOutcome::Closed => fail_write_stream(state, &write_streams, &handle, req.stream_id, format!("fs write stream {} writer closed unexpectedly", req.stream_id)),
            super::StreamWriteOutcome::Timeout => fail_write_stream(state, &write_streams, &handle, req.stream_id, format!("fs write stream {} timed out after {}ms", req.stream_id, handle.timeout_ms)),
          }
        },
        "write_stream_finish" (req: FsWriteStreamFinishRequest) -> {
          let handle = take_write_stream(&write_streams, req.stream_id, &caller).ok_or_else(|| format!("fs write stream {} not found", req.stream_id))?;
          match handle.finish_task(true).await {
            None => Err(format!("fs write stream {} already finished", req.stream_id)),
            Some(Ok(res)) => res,
            Some(Err(Some(e))) => Err(format!("fs write stream task failed: {e}")),
            Some(Err(None)) => Err(format!("fs write stream {} finish timed out after {}ms", req.stream_id, handle.timeout_ms)),
          }
        },
        "write_stream_abort" (req: FsWriteStreamAbortRequest) -> {
          let handle = take_write_stream(&write_streams, req.stream_id, &caller);
          let aborted = handle.is_some();
          if let Some(handle) = handle { let _ = handle.finish_task(false).await; }
          Ok::<_, String>(FsWriteStreamAbortResponse { aborted })
        },
        "stat" (req: FsStatRequest) -> {
          let url = scope.resolve_canonical(&req.path).await?;
          scope.fs().stat(url).await.map_err(|e| e.to_string())
        },
        "read_dir" (req: FsReadDirRequest) => {
          let url = scope.resolve_canonical(&req.path).await?;
          let raw_entries = scope.fs().readdir(url).await.map_err(|e| e.to_string())?;
          if raw_entries.len() > max_dir_entries { return Err(format!("directory listing ({} entries) exceeds maximum allowed ({max_dir_entries} entries)", raw_entries.len())); }
          let (mut entries, mut used_bytes) = (Vec::with_capacity(raw_entries.len()), 0usize);
          for entry in raw_entries {
            let mapped = map_entry(entry);
            let entry_bytes = mapped.name.len().saturating_add(4);
            used_bytes = used_bytes.checked_add(entry_bytes).ok_or_else(|| format!("directory listing payload exceeds maximum allowed ({max_bytes} bytes)"))?;
            if used_bytes > max_bytes { return Err(format!("directory listing payload ({used_bytes} bytes) exceeds maximum allowed ({max_bytes} bytes)")); }
            entries.push(mapped);
          }
          encode_rpc_bounded(&FsReadDirResponse { entries }, max_bytes)
        },
        "mkdir" (req: FsMkdirRequest) -> {
          let url = scope.resolve_canonical_for_write(&req.path).await?;
          scope.fs().mkdir_with(url, MkdirOptions { recursive: req.recursive }).await.map_err(|e| e.to_string())
        },
        "remove" (req: FsRemoveRequest) -> {
          let url = match scope.resolve_parent_canonical_checked(&req.path, "remove").await {
            Ok(u) => u,
            Err((Some(FsErrorCode::NotFound | FsErrorCode::NotADirectory), _)) if req.force => return encode_rpc_bounded(&(), max_bytes),
            Err((_, e)) => return Err(e),
          };
          match scope.fs().remove_with(url, RemoveOptions { recursive: req.recursive, force: req.force }).await {
            Ok(()) => Ok(()),
            Err(e) if req.force && matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => Ok(()),
            Err(e) => Err(e.to_string()),
          }
        },
        "rename" (req: FsRenameRequest) -> {
          let from = scope.resolve_parent_canonical_checked(&req.from, "rename").await.map_err(|(_, e)| e)?;
          let to = scope.resolve_parent_canonical_checked(&req.to, "rename").await.map_err(|(_, e)| e)?;
          scope.fs().rename(from, to).await.map_err(|e| e.to_string())
        }
      }
    })
  })
}
