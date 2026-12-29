use crate::bridges::encode_rpc_bounded;
use crate::runtime::stream_core::{SharedSendOutcome, send_bounded_mpsc_chunk};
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
  ByteStream, EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider as _, FsResult, LocalFs, MkdirOptions, OpContext, ReadOptions, ReaddirEntry, RemoveOptions, WriteOptions,
  WriteSource, assert_location, normalize_confined_rel_path, resolve_path,
  safe_open::{CapDir, is_symlink_io_error, open_dir_nofollow, open_dir_step},
};
use futures_util::StreamExt;
use std::{
  collections::{HashMap, VecDeque},
  ffi::OsStr,
  io::{self, ErrorKind},
  path::{Component, Path},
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
const MAX_EXPIRED_FS_TOMBSTONES: usize = 256;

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

fn validate_read_range(req: &FsReadFileRangeRequest, max_bytes: usize) -> Result<(usize, usize), String> {
  let requested = usize::try_from(req.length).map_err(|_| "requested range length exceeds platform usize".to_owned())?;
  if requested > max_bytes {
    return Err(format!("requested range length ({requested} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
  }
  if requested == 0 {
    return Ok((0, 0));
  }
  let max_data = max_range_data_bytes(max_bytes);
  if max_data == 0 {
    return Err(format!("maximum allowed payload size ({max_bytes} bytes) is too small for range response framing"));
  }
  Ok((requested, requested.min(max_data)))
}

async fn collect_bounded_stream(mut stream: ByteStream, max_bytes: usize, map_err: impl Fn(FsError) -> String) -> Result<Vec<u8>, String> {
  let mut buf = Vec::new();
  while let Some(chunk) = stream.next().await {
    let chunk = chunk.map_err(&map_err)?;
    if buf.len().saturating_add(chunk.len()) > max_bytes {
      return Err(format!("file exceeds maximum allowed payload size ({max_bytes} bytes)"));
    }
    if buf.is_empty() {
      buf = chunk;
    } else {
      buf.extend_from_slice(&chunk);
    }
  }
  Ok(buf)
}

async fn collect_range_stream(mut stream: ByteStream, effective_len: usize, map_err: impl Fn(FsError) -> String) -> Result<FsReadFileRangeResponse, String> {
  let (mut buf, mut saw_extra) = (Vec::new(), false);
  while let Some(chunk) = stream.next().await {
    let mut chunk = chunk.map_err(&map_err)?;
    if buf.is_empty() {
      if chunk.len() > effective_len {
        chunk.truncate(effective_len);
        buf = chunk;
        saw_extra = true;
        break;
      }
      buf = chunk;
    } else if buf.len().saturating_add(chunk.len()) > effective_len {
      let take = effective_len.saturating_sub(buf.len());
      buf.extend_from_slice(&chunk[..take]);
      saw_extra = true;
      break;
    } else {
      buf.extend_from_slice(&chunk);
    }
  }
  Ok(FsReadFileRangeResponse { data: buf, eof: !saw_extra })
}

fn push_dir_entry_bounded(entries: &mut Vec<FsDirEntry>, used_bytes: &mut usize, entry: FsDirEntry, max_dir_entries: usize, max_bytes: usize) -> Result<(), String> {
  if entries.len() >= max_dir_entries {
    return Err(format!("directory listing exceeds maximum allowed ({max_dir_entries} entries)"));
  }
  let entry_bytes = entry.name.len().saturating_add(4);
  *used_bytes = used_bytes.checked_add(entry_bytes).ok_or_else(|| format!("directory listing payload exceeds maximum allowed ({max_bytes} bytes)"))?;
  if *used_bytes > max_bytes {
    return Err(format!("directory listing payload ({used_bytes} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
  }
  entries.push(entry);
  Ok(())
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
  abort_handle: Mutex<Option<tokio::task::AbortHandle>>,
  deadline: tokio::time::Instant,
  timeout_ms: u64,
  finished: Arc<AtomicBool>,
}
#[derive(Default)]
struct FsWriteStreamRegistry {
  streams: super::DeadlineBridgeTable<Arc<FsWriteStreamHandle>>,
  expired_errors: cordis_integrity::fxhash::FxHashMap<u64, (Option<u64>, String)>,
  expired_order: VecDeque<u64>,
}
impl FsWriteStreamRegistry {
  fn record_expired_error(&mut self, id: u64, owner: Option<u64>, timeout_ms: u64) {
    let msg = format!("fs write stream {id} timed out after {timeout_ms}ms");
    if self.expired_errors.insert(id, (owner, msg)).is_none() {
      self.expired_order.push_back(id);
      while self.expired_errors.len() > MAX_EXPIRED_FS_TOMBSTONES {
        let Some(oldest) = self.expired_order.pop_front() else {
          break;
        };
        let _ = self.expired_errors.remove(&oldest);
      }
    }
  }
  fn take_expired_error(&mut self, id: u64, caller: &crate::WasmRpcCallerContext) -> Option<String> {
    let belongs = self.expired_errors.get(&id).is_some_and(|(owner, _)| caller.is_host() || *owner == caller.owner_id());
    if belongs { self.expired_errors.remove(&id).map(|(_, msg)| msg) } else { None }
  }
  fn clear_expired_error(&mut self, id: u64, caller: &crate::WasmRpcCallerContext) {
    let _ = self.take_expired_error(id, caller);
  }
}
impl FsWriteStreamHandle {
  fn cancel(&self) {
    drop(lock(&self.cancel_tx).take());
    if let Ok(mut guard) = self.state.try_lock() {
      drop(guard.tx.take());
    }
    if let Some(abort_handle) = lock(&self.abort_handle).as_ref() {
      abort_handle.abort();
    }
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
    if !self.finished.load(Ordering::Acquire)
      && let Some(abort_handle) = lock(&self.abort_handle).as_ref()
    {
      abort_handle.abort();
    }
  }
}

fn escapes_err(vp: &str) -> String {
  format!("access denied: virtual path {vp:?} escapes sandbox root")
}
fn is_local_escape(e: &FsError) -> bool {
  matches!(e.code, FsErrorCode::InterceptDenied | FsErrorCode::CrossesDevices)
}
fn map_local_fs_err(e: FsError, vp: &str) -> String {
  if is_local_escape(&e) { escapes_err(vp) } else { e.to_string() }
}
fn is_escape_io_err(e: &io::Error, dir: &CapDir, name: &OsStr) -> bool {
  e.kind() == ErrorKind::CrossesDevices || (e.kind() == ErrorKind::PermissionDenied && e.raw_os_error().is_none()) || is_symlink_io_error(e, dir, Path::new(name))
}
fn take_write_stream(registry: &Arc<RwLock<FsWriteStreamRegistry>>, id: u64, caller: &crate::WasmRpcCallerContext) -> Option<Arc<FsWriteStreamHandle>> {
  let mut handle = None;
  super::remove_owned_entry(registry, id, caller, |g| g.streams.table(), |g, i| g.streams.remove(i), |h| handle = Some(h));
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

#[derive(Clone)]
pub struct WasmFsScope {
  fs: Fs,
  root_url: Url,
  canonical_root: Arc<OnceCell<Url>>,
  parent_boundary: Option<Arc<Url>>,
  local_fs: Option<LocalFs>,
}
impl WasmFsScope {
  pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
    let root_url = ensure_dir_url(root_url)?;
    let (pre_canon, local_fs) = if root_url.scheme() == "file" {
      if let Ok(path) = root_url.to_file_path()
        && open_dir_nofollow(&path).is_ok()
      {
        (Some(root_url.clone()), Some(LocalFs::confined(path)))
      } else {
        (None, None)
      }
    } else {
      (None, None)
    };
    Self::new_confined(fs, root_url, pre_canon, None, local_fs)
  }
  fn new_confined(fs: Fs, root_url: Url, pre_canon: Option<Url>, parent_boundary: Option<Arc<Url>>, local_fs: Option<LocalFs>) -> Result<Self, WasmHostError> {
    let root_url = ensure_dir_url(root_url)?;
    let mut confined = fs;
    if let Some(ref boundary) = parent_boundary {
      confined = confined.with_intercept(FsIntercept::allow(boundary.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    }
    confined = confined.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    Ok(Self { fs: confined, root_url, canonical_root: Arc::new(OnceCell::new_with(pre_canon)), parent_boundary, local_fs })
  }
  pub fn resolve_sandboxed(&self, vp: &str) -> Result<Url, String> {
    let resolved = resolve_path(vp.trim_start_matches('/'), Some(&self.root_url)).map_err(|e| format!("invalid virtual path {vp:?}: {e}"))?;
    assert_location(&resolved).map_err(|e| format!("invalid virtual location {vp:?}: {e}"))?;
    if !resolved.as_str().starts_with(self.root_url.as_str()) {
      return Err(escapes_err(vp));
    }
    Ok(resolved)
  }
  fn is_root_url(&self, url: &Url) -> bool {
    url.as_str().trim_end_matches('/') == self.root_url.as_str().trim_end_matches('/')
  }
  fn local_sandbox(&self, vp: &str, uncanon_msg: bool) -> Result<(&LocalFs, Url), String> {
    let local = self.local_fs.as_ref().ok_or_else(|| if uncanon_msg { format!("access denied: uncanonicalized sandbox root for {vp:?}") } else { escapes_err(vp) })?;
    Ok((local, self.resolve_sandboxed(vp)?))
  }
  fn local_file_target(&self, vp: &str, action: &str, uncanon_msg: bool) -> Result<(&LocalFs, Url), String> {
    let (local, url) = self.local_sandbox(vp, uncanon_msg)?;
    if self.is_root_url(&url) || url.as_str().ends_with('/') {
      return Err(format!("cannot {action} directory {vp:?}"));
    }
    Ok((local, url))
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
          if let Some(ref local) = self.local_fs {
            local.realpath(self.root_url.clone(), &OpContext::unconfined()).await.map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
          } else {
            let path = self.root_url.to_file_path().map_err(|()| "access denied: invalid sandbox root path".to_owned())?;
            tokio::task::spawn_blocking(move || open_dir_nofollow(&path).map(|_| ()))
              .await
              .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?
              .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
          }
          self.root_url.clone()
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
    let lexical = self.resolve_sandboxed(vp)?;
    if self.root_url.scheme() == "file" {
      let local = self.local_fs.as_ref().ok_or_else(|| escapes_err(vp))?;
      match local.stat(lexical.clone(), false, &OpContext::unconfined()).await {
        Ok(st) if st.entry_type == EntryType::Symlink => return Err(escapes_err(vp)),
        Ok(_) => return Ok(lexical),
        Err(e) if is_local_escape(&e) => return Err(escapes_err(vp)),
        Err(e) => return Err(format!("access denied: failed to resolve virtual path {vp:?}: {}", e.code)),
      }
    }
    let canon_root = self.canonical_root_url().await.map_err(|_| escapes_err(vp))?;
    let canon_target = self.fs.realpath(lexical).await.map_err(|e| format!("access denied: failed to resolve virtual path {vp:?}: {}", e.code))?;
    if !self.is_within_bounds(canon_root, &canon_target) {
      return Err(escapes_err(vp));
    }
    Ok(canon_target)
  }
  async fn resolve_parent_canonical_checked(&self, vp: &str, action: &str) -> Result<Url, (Option<FsErrorCode>, String)> {
    let lexical = self.resolve_sandboxed(vp).map_err(|e| (None, e))?;
    if self.is_root_url(&lexical) {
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
      Ok(st) if st.entry_type == EntryType::Symlink => Err(format!("access denied: {symlink_msg} for {vp:?}")),
      Ok(_) => Ok(()),
      Err(e) if e.code == FsErrorCode::NotFound => Ok(()),
      Err(e) => Err(format!("access denied: failed to inspect virtual path {vp:?}: {}", e.code)),
    }
  }
  pub async fn resolve_canonical_for_write(&self, vp: &str) -> Result<Url, String> {
    let lexical = self.resolve_sandboxed(vp)?;
    let trailing_slash = lexical.as_str().ends_with('/');
    if self.root_url.scheme() == "file" {
      let local = self.local_fs.as_ref().ok_or_else(|| format!("access denied: uncanonicalized sandbox root for {vp:?}"))?;
      return match local.stat(lexical.clone(), false, &OpContext::unconfined()).await {
        Ok(st) if st.entry_type == EntryType::Symlink => Err(escapes_err(vp)),
        Ok(_) => Ok(lexical),
        Err(e) if e.code == FsErrorCode::NotFound => Ok(lexical),
        Err(e) if is_local_escape(&e) => Err(escapes_err(vp)),
        Err(e) => Err(format!("access denied: failed to resolve virtual path {vp:?}: {}", e.code)),
      };
    }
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
    let (mut cur, mut tail) = (lexical, Vec::new());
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
  pub async fn sub_scope_async(&self, sub_root: &str) -> Result<Self, WasmHostError> {
    let (valid, resolved) = self.validate_sub_root(sub_root)?;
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
          Self::new_confined(self.fs.clone(), canon_child_url.clone(), Some(canon_child_url), parent_boundary, None)
        }
        Err(e) if e.code == FsErrorCode::NotFound => Self::new_confined(self.fs.clone(), resolved_under_canon, None, parent_boundary, None),
        Err(e) => Err(deny(format!("access denied: failed to resolve fs_root {sub_root:?}: {}", e.code))),
      };
    }
    if self.local_fs.is_none() {
      return Err(deny(format!("access denied: uncanonicalized workspace root for fs_root {sub_root:?}")));
    }
    let sub_rel = normalize_confined_rel_path(Path::new(&valid)).ok_or_else(|| deny(format!("access denied: fs_root {sub_root:?} escapes workspace root")))?;
    let child_url = ensure_dir_url(resolved)?;
    let (Ok(parent_path), Ok(child_path)) = (self.root_url.to_file_path(), child_url.to_file_path()) else {
      return Err(deny(format!("access denied: invalid workspace path for fs_root {sub_root:?}")));
    };
    let parent_boundary = Some(self.parent_boundary.clone().unwrap_or_else(|| Arc::new(self.root_url.clone())));
    let sub_root_owned = sub_root.to_owned();
    let exists = tokio::task::spawn_blocking(move || {
      let base = match open_dir_nofollow(&parent_path) {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root_owned:?}: {e}"))),
      };
      let mut owned_cur: Option<CapDir> = None;
      for comp in sub_rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None }) {
        let dir = owned_cur.as_ref().unwrap_or(&base);
        match open_dir_step(dir, comp, false) {
          Ok(next) => owned_cur = Some(next),
          Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
          Err(e) if is_escape_io_err(&e, dir, comp) => {
            return Err(WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root_owned:?} symlink escapes workspace root")));
          }
          Err(e) => return Err(WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root_owned:?}: {e}"))),
        }
      }
      Ok(true)
    })
    .await
    .map_err(|e| deny(format!("failed to resolve fs_root {sub_root:?}: {e}")))??;
    let pre_canon = exists.then(|| child_url.clone());
    Self::new_confined(self.fs.clone(), child_url, pre_canon, parent_boundary, Some(LocalFs::confined(child_path)))
  }
}

fn map_entry(e: ReaddirEntry) -> FsDirEntry {
  FsDirEntry { name: e.name(), entry_type: e.entry_type() }
}
pub fn fs_rpc_service(base_scope: WasmFsScope) -> WasmRpcService {
  fs_rpc_service_with_max_dir_entries(base_scope, DEFAULT_MAX_READ_DIR_ENTRIES)
}

async fn stat_local_non_symlink(local: &LocalFs, url: Url, vp: &str, allow_not_found: bool) -> Result<Option<cordis_fs::Stats>, String> {
  match local.stat(url, false, &OpContext::unconfined()).await {
    Ok(st) if st.entry_type == EntryType::Symlink => Err(escapes_err(vp)),
    Ok(st) => Ok(Some(st)),
    Err(e) if allow_not_found && e.code == FsErrorCode::NotFound => Ok(None),
    Err(e) => Err(map_local_fs_err(e, vp)),
  }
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
      let is_local = scope.root_url.scheme() == "file";
      let ctx = OpContext::unconfined();
      rpc_dispatch! {
        "fs", method.as_str(), payload, max_bytes;
        "read_file" (req: FsReadFileRequest) => {
          let buf = if is_local {
            let (local, url) = scope.local_file_target(&req.path, "read", false)?;
            let stream = local.read(url, ReadOptions::default(), &ctx).await.map_err(|e| map_local_fs_err(e, &req.path))?.stream;
            collect_bounded_stream(stream, max_bytes, |e| map_local_fs_err(e, &req.path)).await?
          } else {
            let url = scope.resolve_canonical(&req.path).await?;
            let stream = scope.fs().file(url).map_err(|e| e.to_string())?.stream().map_err(|e| e.to_string())?;
            collect_bounded_stream(stream, max_bytes, |e| e.to_string()).await?
          };
          encode_rpc_bounded(&FsReadFileResponse { data: buf }, max_bytes)
        },
        "read_file_range" (req: FsReadFileRangeRequest) => {
          let (requested, effective_len) = validate_read_range(&req, max_bytes)?;
          let start = i64::try_from(req.offset).map_err(|_| "range offset exceeds i64::MAX".to_owned())?;
          let probe_end = req.offset.checked_add(effective_len as u64).and_then(|v| v.checked_add(1)).and_then(|v| i64::try_from(v).ok());
          let resp = if is_local {
            let (local, url) = scope.local_file_target(&req.path, "read", false)?;
            if requested == 0 {
              let st = stat_local_non_symlink(local, url, &req.path, false).await?.ok_or_else(|| escapes_err(&req.path))?;
              FsReadFileRangeResponse { data: Vec::new(), eof: req.offset >= st.size }
            } else {
              let opts = ReadOptions { start: Some(start), end: probe_end, ..Default::default() };
              let stream = local.read(url, opts, &ctx).await.map_err(|e| map_local_fs_err(e, &req.path))?.stream;
              collect_range_stream(stream, effective_len, |e| map_local_fs_err(e, &req.path)).await?
            }
          } else {
            let url = scope.resolve_canonical(&req.path).await?;
            if requested == 0 {
              let st = scope.fs().stat(url).await.map_err(|e| e.to_string())?;
              FsReadFileRangeResponse { data: Vec::new(), eof: req.offset >= st.size }
            } else {
              let stream = scope.fs().file(url).map_err(|e| e.to_string())?.slice(Some(start), probe_end).stream().map_err(|e| e.to_string())?;
              collect_range_stream(stream, effective_len, |e| e.to_string()).await?
            }
          };
          encode_rpc_bounded(&resp, max_bytes)
        },
        "write_file" (req: FsWriteFileRequest) -> {
          if req.data.len() > max_bytes { return Err(format!("write payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.data.len())); }
          if is_local {
            let (local, url) = scope.local_file_target(&req.path, "write", true)?;
            local.write_bytes(url, req.data, WriteOptions { atomic: true, ..Default::default() }, &ctx).await.map_err(|e| map_local_fs_err(e, &req.path))
          } else {
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().write_file(url, WriteSource::Bytes(req.data)).await.map_err(|e| e.to_string())
          }
        },
        "write_stream_open" (req: FsWriteStreamOpenRequest) => {
          let max_open = caller.max_open_http_streams().clamp(1, DEFAULT_MAX_OPEN_FS_WRITE_STREAMS);
          let reservation = super::BridgeQuotaReservation::acquire(
            &write_streams,
            caller.owner_id(),
            max_open,
            |g: &mut FsWriteStreamRegistry| &mut g.streams,
            |g, id, entry| g.record_expired_error(id, entry.owner, entry.value.timeout_ms),
            |h| h.cancel(),
            || format!("open fs write stream limit exceeded (max {max_open})"),
          )?;
          let url = if is_local {
            let (local, url) = scope.local_file_target(&req.path, "write", true)?;
            if let Some(st) = stat_local_non_symlink(local, url.clone(), &req.path, true).await?
              && st.entry_type == EntryType::Directory
            {
              return Err(format!("is a directory: {:?}", req.path));
            }
            url
          } else {
            scope.resolve_canonical_for_write(&req.path).await?
          };
          let max_total_bytes = max_bytes.saturating_mul(MAX_FS_WRITE_STREAM_MULTIPLIER);
          let (tx, rx) = mpsc::channel::<FsResult<Vec<u8>>>(FS_WRITE_CHANNEL_CAPACITY);
          let finished = Arc::new(AtomicBool::new(false));
          let stream_id = next_stream_id.fetch_add(1, Ordering::Relaxed);
          let encoded = encode_rpc_bounded(&FsWriteStreamOpenResponse { stream_id }, max_bytes)?;
          let timeout_ms = DEFAULT_FS_WRITE_STREAM_TIMEOUT_MS;
          let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
          let (finished_rx, err_url) = (Arc::clone(&finished), url.clone());
          let byte_stream: ByteStream = Box::pin(futures_util::stream::unfold((rx, false, finished_rx, Some(err_url)), move |(mut rx, done, finished_rx, mut err_url)| async move {
            if done {
              return None;
            }
            match tokio::time::timeout_at(deadline, rx.recv()).await {
              Ok(Some(item)) => Some((item, (rx, false, finished_rx, err_url))),
              Ok(None) if finished_rx.load(Ordering::Acquire) => None,
              Ok(None) => Some((Err(FsError::new(FsErrorCode::Unknown, err_url.take(), "fs write stream aborted before finish")), (rx, true, finished_rx, None))),
              Err(_) => Some((Err(FsError::new(FsErrorCode::Unknown, err_url.take(), format!("fs write stream {stream_id} timed out after {timeout_ms}ms"))), (rx, true, finished_rx, None))),
            }
          }));
          let handle = Arc::new(FsWriteStreamHandle {
            state: tokio::sync::Mutex::new(FsWriteStreamState { tx: Some(tx.clone()), task: None, bytes_written: 0, max_total_bytes }),
            cancel_tx: Mutex::new(Some(tx)),
            abort_handle: Mutex::new(None),
            deadline,
            timeout_ms,
            finished,
          });
          {
            let mut state = handle.state.lock().await;
            reservation.commit_with_deadline(
              stream_id,
              Arc::clone(&handle),
              deadline,
              |g, id, entry| g.record_expired_error(id, entry.owner, entry.value.timeout_ms),
              |h| h.cancel(),
            );
            let (local_fs_opt, fs_clone, vp_owned) = (scope.local_fs.clone(), scope.fs().clone(), req.path);
            let task = tokio::spawn(async move {
              let write_opts = WriteOptions { atomic: true, ..Default::default() };
              if let Some(local) = local_fs_opt {
                local.write(url, byte_stream, write_opts, &OpContext::unconfined()).await.map(|_| ()).map_err(|e| map_local_fs_err(e, &vp_owned))
              } else {
                match fs_clone.file(url) {
                  Ok(file) => file.write_with(WriteSource::Stream(byte_stream), write_opts).await.map(|_| ()).map_err(|e| e.to_string()),
                  Err(e) => Err(e.to_string()),
                }
              }
            });
            *lock(&handle.abort_handle) = Some(task.abort_handle());
            state.task = Some(task);
          }
          if let Err(err) = super::register_bridge_cleanup(
            super::BridgeCleanupTarget { ctx: caller.ctx(), state: &write_streams, id: stream_id, label: "fs:write-stream", kind: "fs write stream" },
            |g| g.streams.table_mut(),
            |g, id| g.streams.remove(id),
            |h| h.cancel(),
          ) {
            if let Some(entry) = write(&write_streams).streams.remove(stream_id) {
              entry.into_value_and_detach().cancel();
            } else {
              handle.cancel();
            }
            return Err(err);
          }
          Ok(encoded)
        },
        "write_stream_chunk" (req: FsWriteStreamChunkRequest) => {
          if req.chunk.len() > max_bytes { return Err(format!("write stream chunk ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.chunk.len())); }
          let lookup = read(&write_streams).streams.get_owned(req.stream_id, &caller, "fs write stream");
          let handle = match lookup {
            Ok(h) => h,
            Err(err) => {
              if let Some(expired) = write(&write_streams).take_expired_error(req.stream_id, &caller) {
                return Err(expired);
              }
              return Err(err);
            }
          };
          let len = req.chunk.len();
          let mut state = handle.state.lock().await;
          let limit = state.max_total_bytes;
          let s = &mut *state;
          let Some(tx) = s.tx.as_ref() else { return Err(format!("fs write stream {} is already closed", req.stream_id)); };
          match send_bounded_mpsc_chunk(tx, &mut s.bytes_written, limit, handle.deadline, len, || req.chunk, "write stream chunk").await? {
            SharedSendOutcome::Written(written) => encode_rpc_bounded(&FsWriteStreamChunkResponse { written }, max_bytes),
            SharedSendOutcome::Overflow => {
              let msg = format!("fs write stream {} exceeds maximum cumulative write size ({limit} bytes)", req.stream_id);
              fail_write_stream(state, &write_streams, &handle, req.stream_id, msg)
            }
            SharedSendOutcome::Closed => {
              drop(state);
              let removed = write(&write_streams).streams.remove(req.stream_id).map(|entry| entry.into_value_and_detach());
              let h = removed.as_ref().unwrap_or(&handle);
              match h.finish_task(false).await {
                Some(Ok(Err(err))) => Err(err),
                Some(Err(Some(e))) => Err(format!("fs write stream task failed: {e}")),
                Some(Err(None)) => Err(format!("fs write stream {} timed out after {}ms", req.stream_id, h.timeout_ms)),
                _ => Err(format!("fs write stream {} writer closed unexpectedly", req.stream_id)),
              }
            }
            SharedSendOutcome::Timeout => {
              let msg = format!("fs write stream {} timed out after {}ms", req.stream_id, handle.timeout_ms);
              fail_write_stream(state, &write_streams, &handle, req.stream_id, msg)
            }
          }
        },
        "write_stream_finish" (req: FsWriteStreamFinishRequest) -> {
          let Some(handle) = take_write_stream(&write_streams, req.stream_id, &caller) else {
            if let Some(expired) = write(&write_streams).take_expired_error(req.stream_id, &caller) {
              return Err(expired);
            }
            return Err(format!("fs write stream {} not found", req.stream_id));
          };
          match handle.finish_task(true).await {
            None => Err(format!("fs write stream {} already finished", req.stream_id)),
            Some(Ok(res)) => res,
            Some(Err(Some(e))) => Err(format!("fs write stream task failed: {e}")),
            Some(Err(None)) => Err(format!("fs write stream {} finish timed out after {}ms", req.stream_id, handle.timeout_ms)),
          }
        },
        "write_stream_abort" (req: FsWriteStreamAbortRequest) -> {
          let handle = take_write_stream(&write_streams, req.stream_id, &caller);
          write(&write_streams).clear_expired_error(req.stream_id, &caller);
          let aborted = handle.is_some();
          if let Some(handle) = handle { let _ = handle.finish_task(false).await; }
          Ok::<_, String>(FsWriteStreamAbortResponse { aborted })
        },
        "stat" (req: FsStatRequest) -> {
          if is_local {
            let (local, url) = scope.local_sandbox(&req.path, false)?;
            stat_local_non_symlink(local, url, &req.path, false).await?.ok_or_else(|| escapes_err(&req.path))
          } else {
            let url = scope.resolve_canonical(&req.path).await?;
            scope.fs().stat(url).await.map_err(|e| e.to_string())
          }
        },
        "read_dir" (req: FsReadDirRequest) => {
          let (mut entries, mut used_bytes) = (Vec::new(), 0usize);
          if is_local {
            let (local, url) = scope.local_sandbox(&req.path, false)?;
            let mut stream = local.readdir(url, &ctx).await.map_err(|e| map_local_fs_err(e, &req.path))?;
            while let Some(item) = stream.next().await {
              let item = item.map_err(|e| map_local_fs_err(e, &req.path))?;
              push_dir_entry_bounded(&mut entries, &mut used_bytes, FsDirEntry { name: item.name, entry_type: item.entry_type }, max_dir_entries, max_bytes)?;
            }
          } else {
            let url = scope.resolve_canonical(&req.path).await?;
            let raw_entries = scope.fs().readdir(url).await.map_err(|e| e.to_string())?;
            if raw_entries.len() > max_dir_entries { return Err(format!("directory listing ({} entries) exceeds maximum allowed ({max_dir_entries} entries)", raw_entries.len())); }
            entries.reserve(raw_entries.len());
            for entry in raw_entries {
              push_dir_entry_bounded(&mut entries, &mut used_bytes, map_entry(entry), max_dir_entries, max_bytes)?;
            }
          }
          encode_rpc_bounded(&FsReadDirResponse { entries }, max_bytes)
        },
        "mkdir" (req: FsMkdirRequest) -> {
          if is_local {
            let (local, url) = scope.local_sandbox(&req.path, true)?;
            local.mkdir(url, req.recursive, &ctx).await.map_err(|e| map_local_fs_err(e, &req.path))
          } else {
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().mkdir_with(url, MkdirOptions { recursive: req.recursive }).await.map_err(|e| e.to_string())
          }
        },
        "remove" (req: FsRemoveRequest) -> {
          if is_local {
            let (local, url) = scope.local_sandbox(&req.path, false)?;
            if scope.is_root_url(&url) {
              return Err("access denied: cannot remove sandbox root".to_owned());
            }
            match local.remove(url, req.recursive, &ctx).await {
              Ok(()) => Ok(()),
              Err(e) if req.force && matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => Ok(()),
              Err(e) => Err(map_local_fs_err(e, &req.path)),
            }
          } else {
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
          }
        },
        "rename" (req: FsRenameRequest) -> {
          if is_local {
            let (local, from_url) = scope.local_sandbox(&req.from, false)?;
            let to_url = scope.resolve_sandboxed(&req.to)?;
            if scope.is_root_url(&from_url) || scope.is_root_url(&to_url) {
              return Err("access denied: cannot rename sandbox root".to_owned());
            }
            stat_local_non_symlink(local, from_url.clone(), &req.from, true).await?;
            stat_local_non_symlink(local, to_url.clone(), &req.to, true).await?;
            local.rename(from_url, to_url, &ctx).await.map_err(|e| map_local_fs_err(e, &req.to))
          } else {
            let from = scope.resolve_parent_canonical_checked(&req.from, "rename").await.map_err(|(_, e)| e)?;
            let to = scope.resolve_parent_canonical_checked(&req.to, "rename").await.map_err(|(_, e)| e)?;
            scope.fs().rename(from, to).await.map_err(|e| e.to_string())
          }
        }
      }
    })
  })
}
