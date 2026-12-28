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
#[cfg(unix)]
use cordis_fs::safe_open::CapMetadataExt as _;
use cordis_fs::{
  EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsResult, MkdirOptions, ReaddirEntry, RemoveOptions, Stats, WriteOptions, WriteResult, WriteSource, assert_location,
  normalize_confined_rel_path, resolve_path,
  safe_open::{BoundedReadError, CapDir, SafeOpenOptions, is_symlink_io_error, open_dir_nofollow, open_dir_step, open_leaf_nofollow_in_dir, read_bounded_file_into},
};
use futures_util::StreamExt;
use std::{
  collections::HashMap,
  ffi::OsStr,
  io::{self, ErrorKind, Read as _, Seek as _, SeekFrom, Write as _},
  path::{Component, Path, PathBuf},
  sync::atomic::{AtomicBool, AtomicU64, Ordering},
  sync::{Arc, Mutex, RwLock},
  time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::{OnceCell, mpsc, oneshot};
use url::Url;

const MAX_CACHED_SUB_SCOPES: usize = 1_024;
pub const DEFAULT_MAX_READ_DIR_ENTRIES: usize = 10_000;
const DEFAULT_MAX_OPEN_FS_WRITE_STREAMS: usize = 16;
const FS_WRITE_CHANNEL_CAPACITY: usize = 4;
const MAX_FS_WRITE_STREAM_MULTIPLIER: usize = 64;
const DEFAULT_FS_WRITE_STREAM_TIMEOUT_MS: u64 = 30_000;
const ATOMIC_TEMP_ATTEMPTS: usize = 16;
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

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

fn path_comps(rel: &Path) -> Vec<&OsStr> {
  rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None }).collect()
}
fn is_escape_io_err(e: &io::Error, dir: &CapDir, name: &OsStr) -> bool {
  e.kind() == ErrorKind::CrossesDevices || (e.kind() == ErrorKind::PermissionDenied && e.raw_os_error().is_none()) || is_symlink_io_error(e, dir, Path::new(name))
}
fn map_step_err(e: io::Error, dir: &CapDir, name: &OsStr, vp: &str) -> String {
  if is_escape_io_err(&e, dir, name) { escapes_err(vp) } else { e.to_string() }
}
fn walk_from_cap(root: &CapDir, comps: &[&OsStr], create: bool, vp: &str) -> Result<Option<CapDir>, String> {
  let mut owned_cur: Option<CapDir> = None;
  for &comp in comps {
    let dir = owned_cur.as_ref().unwrap_or(root);
    let next = if create {
      match open_dir_step(dir, comp, false) {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => {
          dir.create_dir(comp).or_else(|ce| if ce.kind() == ErrorKind::AlreadyExists { Ok(()) } else { Err(ce) }).map_err(|ce| map_step_err(ce, dir, comp, vp))?;
          open_dir_step(dir, comp, false).map_err(|e| map_step_err(e, dir, comp, vp))?
        }
        Err(e) => return Err(map_step_err(e, dir, comp, vp)),
      }
    } else {
      open_dir_step(dir, comp, false).map_err(|e| map_step_err(e, dir, comp, vp))?
    };
    owned_cur = Some(next);
  }
  Ok(owned_cur)
}
fn system_time_to_ms(t: SystemTime) -> i64 {
  match t.duration_since(UNIX_EPOCH) {
    Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
    Err(e) => i64::try_from(e.duration().as_millis()).map_or(i64::MIN, |v| -v),
  }
}
#[cfg(unix)]
fn unix_ts_to_ms(sec: i64, nsec: i64) -> i64 {
  if sec >= 0 {
    sec.saturating_mul(1000).saturating_add(nsec / 1_000_000)
  } else {
    let neg_secs = sec.unsigned_abs();
    let ns = nsec.clamp(0, 999_999_999) as u64;
    let total_ms = if ns == 0 { neg_secs.saturating_mul(1000) } else { neg_secs.saturating_sub(1).saturating_mul(1000).saturating_add((1_000_000_000 - ns) / 1_000_000) };
    i64::try_from(total_ms).map_or(i64::MIN, |v| -v)
  }
}
fn entry_type_of(f: bool, d: bool, s: bool) -> EntryType {
  match (f, d, s) {
    (true, _, _) => EntryType::File,
    (_, true, _) => EntryType::Directory,
    (_, _, true) => EntryType::Symlink,
    _ => EntryType::Other,
  }
}
fn cap_dir_meta_to_stats(dir: &CapDir, leaf: Option<&OsStr>, trailing_slash: bool, vp: &str) -> Result<Stats, String> {
  let m = match leaf {
    None => dir.dir_metadata().map_err(|e| e.to_string())?,
    Some(name) => dir.symlink_metadata(name).map_err(|e| map_step_err(e, dir, name, vp))?,
  };
  let ft = m.file_type();
  if ft.is_symlink() {
    return Err(escapes_err(vp));
  }
  if trailing_slash && !ft.is_dir() {
    return Err(format!("not a directory: {vp:?}"));
  }
  let et = entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink());
  let size = if et == EntryType::File { m.len() } else { 0 };
  let birthtime_ms = m.created().ok().map(|t| system_time_to_ms(t.into_std()));
  #[cfg(unix)]
  {
    let (dev, ino, mode) = (m.dev(), m.ino(), m.mode() & 0o7777);
    let mtime_ms = unix_ts_to_ms(m.mtime(), m.mtime_nsec());
    let atime_ms = Some(unix_ts_to_ms(m.atime(), m.atime_nsec()));
    let mt_nanos = if m.mtime() >= 0 { (m.mtime() as u128) * 1_000_000_000 + (m.mtime_nsec().clamp(0, 999_999_999) as u128) } else { 0 };
    let version = (et == EntryType::File).then(|| format!("{dev:x}:{ino:x}:{size:x}:{mt_nanos:x}"));
    Ok(Stats { entry_type: et, size, mtime_ms, atime_ms, birthtime_ms, mode: Some(mode), version, dev: Some(dev), ino: Some(ino) })
  }
  #[cfg(not(unix))]
  {
    let modified = m.modified().ok().map(|t| t.into_std());
    let mtime_ms = modified.map_or(0, system_time_to_ms);
    let atime_ms = m.accessed().ok().map(|t| system_time_to_ms(t.into_std()));
    let mt_nanos = modified.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    let version = (et == EntryType::File).then(|| format!("{size:x}:{mt_nanos:x}"));
    let mode = Some(if m.permissions().readonly() { 0o444 } else { 0o666 });
    Ok(Stats { entry_type: et, size, mtime_ms, atime_ms, birthtime_ms, mode, version, dev: None, ino: None })
  }
}

struct CapTempFileGuard {
  parent: Arc<CapDir>,
  temp_name: String,
  committed: bool,
}
impl CapTempFileGuard {
  fn create(parent: Arc<CapDir>, leaf: &OsStr, vp: &str) -> Result<(std::fs::File, Self), String> {
    let opts = SafeOpenOptions::write_create_new();
    let pid = std::process::id();
    for _ in 0..ATOMIC_TEMP_ATTEMPTS {
      let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
      let temp_name = format!(".cordis-tmp-{pid}-{seq}-{}", leaf.to_string_lossy().chars().take(24).collect::<String>());
      match open_leaf_nofollow_in_dir(&parent, OsStr::new(&temp_name), opts) {
        Ok(file) => return Ok((file, Self { parent, temp_name, committed: false })),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
        Err(e) => return Err(map_step_err(e, &parent, OsStr::new(&temp_name), vp)),
      }
    }
    Err(format!("failed to allocate temporary file for {vp:?}"))
  }
  fn commit(mut self, leaf: &OsStr, vp: &str) -> Result<(), String> {
    if self.parent.symlink_metadata(leaf).is_ok_and(|m| m.file_type().is_symlink()) {
      return Err(escapes_err(vp));
    }
    self.parent.rename(&self.temp_name, &self.parent, leaf).map_err(|e| map_step_err(e, &self.parent, leaf, vp))?;
    self.committed = true;
    Ok(())
  }
}
impl Drop for CapTempFileGuard {
  fn drop(&mut self) {
    if !self.committed {
      let _ = self.parent.remove_file(&self.temp_name);
    }
  }
}

#[derive(Clone)]
enum LocalAnchor {
  Dir(Arc<CapDir>),
  Lazy { parent: Arc<CapDir>, rel: PathBuf },
}
impl LocalAnchor {
  fn open_root(&self, create_missing: bool, vp: &str) -> Result<Arc<CapDir>, String> {
    match self {
      Self::Dir(d) => Ok(Arc::clone(d)),
      Self::Lazy { parent, rel } => {
        let comps = path_comps(rel);
        Ok(walk_from_cap(parent, &comps, create_missing, vp)?.map(Arc::new).unwrap_or_else(|| Arc::clone(parent)))
      }
    }
  }
  fn open_parent_and_leaf<'a>(&self, rel: &'a Path, create_parents: bool, vp: &str) -> Result<(Arc<CapDir>, &'a OsStr), String> {
    let comps = path_comps(rel);
    let (&leaf, parents) = comps.split_last().ok_or_else(|| format!("invalid file path {vp:?}"))?;
    let root = self.open_root(create_parents, vp)?;
    let parent_dir = walk_from_cap(&root, parents, create_parents, vp)?.map(Arc::new).unwrap_or(root);
    Ok((parent_dir, leaf))
  }
}

#[derive(Clone)]
pub struct WasmFsScope {
  fs: Fs,
  root_url: Url,
  canonical_root: Arc<OnceCell<Url>>,
  parent_boundary: Option<Arc<Url>>,
  local_anchor: Option<LocalAnchor>,
}
impl WasmFsScope {
  pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
    let root_url = ensure_dir_url(root_url)?;
    let (pre_canon, local_anchor) = if root_url.scheme() == "file" {
      if let Ok(path) = root_url.to_file_path()
        && let Ok(dir) = open_dir_nofollow(&path)
      {
        (Some(root_url.clone()), Some(LocalAnchor::Dir(Arc::new(dir))))
      } else {
        (None, None)
      }
    } else {
      (None, None)
    };
    Self::new_confined(fs, root_url, pre_canon, None, local_anchor)
  }
  fn new_confined(fs: Fs, root_url: Url, pre_canon: Option<Url>, parent_boundary: Option<Arc<Url>>, local_anchor: Option<LocalAnchor>) -> Result<Self, WasmHostError> {
    let root_url = ensure_dir_url(root_url)?;
    let mut confined = fs;
    if let Some(ref boundary) = parent_boundary {
      confined = confined.with_intercept(FsIntercept::allow(boundary.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    }
    confined = confined.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    Ok(Self { fs: confined, root_url, canonical_root: Arc::new(OnceCell::new_with(pre_canon)), parent_boundary, local_anchor })
  }
  pub fn resolve_sandboxed(&self, vp: &str) -> Result<Url, String> {
    let resolved = resolve_path(vp.trim_start_matches('/'), Some(&self.root_url)).map_err(|e| format!("invalid virtual path {vp:?}: {e}"))?;
    assert_location(&resolved).map_err(|e| format!("invalid virtual location {vp:?}: {e}"))?;
    if !resolved.as_str().starts_with(self.root_url.as_str()) {
      return Err(escapes_err(vp));
    }
    Ok(resolved)
  }
  fn resolve_local_rel(&self, vp: &str) -> Result<(PathBuf, bool), String> {
    let lexical = self.resolve_sandboxed(vp)?;
    let trailing_slash = lexical.as_str().ends_with('/');
    let (Ok(root_path), Ok(target_path)) = (self.root_url.to_file_path(), lexical.to_file_path()) else {
      return Err(format!("access denied: invalid sandbox path for {vp:?}"));
    };
    let raw_rel = target_path.strip_prefix(&root_path).map_err(|_| escapes_err(vp))?;
    let rel = normalize_confined_rel_path(raw_rel).ok_or_else(|| escapes_err(vp))?;
    Ok((rel, trailing_slash))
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
    self.root_url.scheme() != "file" || matches!(self.local_anchor, Some(LocalAnchor::Dir(_)))
  }
  pub fn fs(&self) -> &Fs {
    &self.fs
  }
  pub async fn canonical_root_url(&self) -> Result<&Url, String> {
    self
      .canonical_root
      .get_or_try_init(|| async {
        let resolved = if self.root_url.scheme() == "file" {
          match &self.local_anchor {
            Some(LocalAnchor::Dir(_)) => self.root_url.clone(),
            Some(LocalAnchor::Lazy { parent, rel }) => {
              let (parent, rel) = (Arc::clone(parent), rel.clone());
              tokio::task::spawn_blocking(move || {
                let comps = path_comps(&rel);
                walk_from_cap(&parent, &comps, false, "").map(|_| ())
              })
              .await
              .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?
              .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
              self.root_url.clone()
            }
            None => {
              let path = self.root_url.to_file_path().map_err(|()| "access denied: invalid sandbox root path".to_owned())?;
              tokio::task::spawn_blocking(move || open_dir_nofollow(&path).map(|_| ()))
                .await
                .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?
                .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
              self.root_url.clone()
            }
          }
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
      let Some(anchor) = self.local_anchor.clone() else {
        return Err(escapes_err(vp));
      };
      let (rel, _) = self.resolve_local_rel(vp)?;
      let vp_owned = vp.to_owned();
      tokio::task::spawn_blocking(move || {
        let root = anchor.open_root(false, &vp_owned)?;
        let comps = path_comps(&rel);
        if let Some((&leaf, parents)) = comps.split_last() {
          let parent_dir = walk_from_cap(&root, parents, false, &vp_owned)?;
          let dir = parent_dir.as_ref().unwrap_or(&root);
          let meta = dir.symlink_metadata(leaf).map_err(|e| format!("access denied: failed to resolve virtual path {vp_owned:?}: {e}"))?;
          if meta.file_type().is_symlink() {
            return Err(escapes_err(&vp_owned));
          }
        }
        Ok::<(), String>(())
      })
      .await
      .map_err(|_| escapes_err(vp))??;
      return Ok(lexical);
    }
    let canon_root = self.canonical_root_url().await.map_err(|_| escapes_err(vp))?;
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
    let Some(anchor) = self.local_anchor.clone() else {
      return Err(format!("access denied: uncanonicalized sandbox root for {vp:?}"));
    };
    let (rel, _) = self.resolve_local_rel(vp)?;
    let vp_owned = vp.to_owned();
    tokio::task::spawn_blocking(move || {
      let (base, full_rel) = match anchor {
        LocalAnchor::Dir(d) => (d, rel),
        LocalAnchor::Lazy { parent, rel: sub } => (parent, sub.join(rel)),
      };
      let comps = path_comps(&full_rel);
      let mut owned_cur: Option<CapDir> = None;
      for (idx, &comp) in comps.iter().enumerate() {
        let dir = owned_cur.as_ref().unwrap_or(&base);
        match dir.symlink_metadata(comp) {
          Ok(meta) if meta.file_type().is_symlink() => return Err(escapes_err(&vp_owned)),
          Ok(_) if idx + 1 < comps.len() => {
            owned_cur = Some(open_dir_step(dir, comp, false).map_err(|e| map_step_err(e, dir, comp, &vp_owned))?);
          }
          Ok(_) => break,
          Err(e) if e.kind() == ErrorKind::NotFound => break,
          Err(e) => return Err(map_step_err(e, dir, comp, &vp_owned)),
        }
      }
      Ok::<(), String>(())
    })
    .await
    .map_err(|_| format!("access denied: failed to verify write path for {vp:?}"))??;
    Ok(lexical)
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
    let Some(parent_anchor) = self.local_anchor.clone() else {
      return Err(deny(format!("access denied: uncanonicalized workspace root for fs_root {sub_root:?}")));
    };
    let sub_rel = normalize_confined_rel_path(Path::new(&valid)).ok_or_else(|| deny(format!("access denied: fs_root {sub_root:?} escapes workspace root")))?;
    let child_url = ensure_dir_url(resolved)?;
    let parent_boundary = Some(self.parent_boundary.clone().unwrap_or_else(|| Arc::new(self.root_url.clone())));
    let sub_root_owned = sub_root.to_owned();
    let child_anchor = tokio::task::spawn_blocking(move || {
      let (base, full_rel) = match parent_anchor {
        LocalAnchor::Dir(d) => (d, sub_rel),
        LocalAnchor::Lazy { parent, rel } => (parent, rel.join(sub_rel)),
      };
      let comps = path_comps(&full_rel);
      let mut owned_cur: Option<CapDir> = None;
      for &comp in &comps {
        let dir = owned_cur.as_ref().unwrap_or(&base);
        match open_dir_step(dir, comp, false) {
          Ok(next) => owned_cur = Some(next),
          Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(LocalAnchor::Lazy { parent: base, rel: full_rel });
          }
          Err(e) if is_escape_io_err(&e, dir, comp) => {
            return Err(WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root_owned:?} symlink escapes workspace root")));
          }
          Err(e) => {
            return Err(WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root_owned:?}: {e}")));
          }
        }
      }
      Ok(LocalAnchor::Dir(owned_cur.map(Arc::new).unwrap_or(base)))
    })
    .await
    .map_err(|e| deny(format!("failed to resolve fs_root {sub_root:?}: {e}")))??;
    let pre_canon = matches!(child_anchor, LocalAnchor::Dir(_)).then(|| child_url.clone());
    Self::new_confined(self.fs.clone(), child_url, pre_canon, parent_boundary, Some(child_anchor))
  }
}

fn map_entry(e: ReaddirEntry) -> FsDirEntry {
  FsDirEntry { name: e.name(), entry_type: e.entry_type() }
}
pub fn fs_rpc_service(base_scope: WasmFsScope) -> WasmRpcService {
  fs_rpc_service_with_max_dir_entries(base_scope, DEFAULT_MAX_READ_DIR_ENTRIES)
}

async fn local_read_file(scope: &WasmFsScope, vp: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
  let Some(anchor) = scope.local_anchor.clone() else {
    return Err(escapes_err(vp));
  };
  let (rel, trailing_slash) = scope.resolve_local_rel(vp)?;
  if rel.as_os_str().is_empty() || trailing_slash {
    return Err(format!("cannot read directory {vp:?}"));
  }
  let vp_owned = vp.to_owned();
  tokio::task::spawn_blocking(move || {
    let (parent_dir, leaf) = anchor.open_parent_and_leaf(&rel, false, &vp_owned)?;
    let file = open_leaf_nofollow_in_dir(&parent_dir, leaf, SafeOpenOptions::read_only()).map_err(|e| map_step_err(e, &parent_dir, leaf, &vp_owned))?;
    let mut buf = Vec::new();
    match read_bounded_file_into(file, max_bytes, &mut buf) {
      Ok(()) => Ok(buf),
      Err(BoundedReadError::TooLarge(_)) => Err(format!("file exceeds maximum allowed payload size ({max_bytes} bytes)")),
      Err(BoundedReadError::Io(e)) => Err(e.to_string()),
    }
  })
  .await
  .map_err(|e| format!("fs read_file task failed: {e}"))?
}

async fn local_read_file_range(scope: &WasmFsScope, req: &FsReadFileRangeRequest, max_bytes: usize) -> Result<FsReadFileRangeResponse, String> {
  let requested = usize::try_from(req.length).map_err(|_| "requested range length exceeds platform usize".to_owned())?;
  if requested > max_bytes {
    return Err(format!("requested range length ({requested} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
  }
  let Some(anchor) = scope.local_anchor.clone() else {
    return Err(escapes_err(&req.path));
  };
  let (rel, trailing_slash) = scope.resolve_local_rel(&req.path)?;
  if rel.as_os_str().is_empty() || trailing_slash {
    return Err(format!("cannot read directory {:?}", req.path));
  }
  let effective_len = if requested == 0 {
    0
  } else {
    let max_data = max_range_data_bytes(max_bytes);
    if max_data == 0 {
      return Err(format!("maximum allowed payload size ({max_bytes} bytes) is too small for range response framing"));
    }
    requested.min(max_data)
  };
  let (offset, vp_owned) = (req.offset, req.path.clone());
  tokio::task::spawn_blocking(move || {
    let (parent_dir, leaf) = anchor.open_parent_and_leaf(&rel, false, &vp_owned)?;
    let mut file = open_leaf_nofollow_in_dir(&parent_dir, leaf, SafeOpenOptions::read_only()).map_err(|e| map_step_err(e, &parent_dir, leaf, &vp_owned))?;
    if effective_len == 0 {
      let size = file.metadata().map_err(|e| e.to_string())?.len();
      return Ok(FsReadFileRangeResponse { data: Vec::new(), eof: offset >= size });
    }
    file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(effective_len.min(64 * 1024));
    file.take((effective_len as u64).saturating_add(1)).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let saw_extra = buf.len() > effective_len;
    if saw_extra {
      buf.truncate(effective_len);
    }
    Ok(FsReadFileRangeResponse { data: buf, eof: !saw_extra })
  })
  .await
  .map_err(|e| format!("fs read_file_range task failed: {e}"))?
}

async fn local_write_file(scope: &WasmFsScope, vp: &str, data: Vec<u8>) -> Result<WriteResult, String> {
  let Some(anchor) = scope.local_anchor.clone() else {
    return Err(format!("access denied: uncanonicalized sandbox root for {vp:?}"));
  };
  let (rel, trailing_slash) = scope.resolve_local_rel(vp)?;
  if rel.as_os_str().is_empty() || trailing_slash {
    return Err(format!("cannot write directory {vp:?}"));
  }
  let vp_owned = vp.to_owned();
  tokio::task::spawn_blocking(move || {
    let (parent_dir, leaf) = anchor.open_parent_and_leaf(&rel, false, &vp_owned)?;
    match parent_dir.symlink_metadata(leaf) {
      Ok(m) if m.file_type().is_symlink() => return Err(escapes_err(&vp_owned)),
      Ok(m) if m.is_dir() => return Err(format!("is a directory: {vp_owned:?}")),
      Ok(_) => {}
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(map_step_err(e, &parent_dir, leaf, &vp_owned)),
    }
    let (mut file, guard) = CapTempFileGuard::create(Arc::clone(&parent_dir), leaf, &vp_owned)?;
    if !data.is_empty() {
      file.write_all(&data).map_err(|e| e.to_string())?;
    }
    file.flush().map_err(|e| e.to_string())?;
    drop(file);
    guard.commit(leaf, &vp_owned)?;
    let version = cap_dir_meta_to_stats(&parent_dir, Some(leaf), false, &vp_owned).ok().and_then(|s| s.version);
    Ok(WriteResult { version })
  })
  .await
  .map_err(|e| format!("fs write_file task failed: {e}"))?
}

async fn local_stat(scope: &WasmFsScope, vp: &str) -> Result<Stats, String> {
  let Some(anchor) = scope.local_anchor.clone() else {
    return Err(escapes_err(vp));
  };
  let (rel, trailing_slash) = scope.resolve_local_rel(vp)?;
  let vp_owned = vp.to_owned();
  tokio::task::spawn_blocking(move || {
    let root = anchor.open_root(false, &vp_owned)?;
    let comps = path_comps(&rel);
    match comps.split_last() {
      None => cap_dir_meta_to_stats(&root, None, trailing_slash, &vp_owned),
      Some((&leaf, parents)) => {
        let parent_dir = walk_from_cap(&root, parents, false, &vp_owned)?;
        cap_dir_meta_to_stats(parent_dir.as_ref().unwrap_or(&root), Some(leaf), trailing_slash, &vp_owned)
      }
    }
  })
  .await
  .map_err(|e| format!("fs stat task failed: {e}"))?
}

async fn local_read_dir(scope: &WasmFsScope, vp: &str, max_dir_entries: usize, max_bytes: usize) -> Result<Vec<FsDirEntry>, String> {
  let Some(anchor) = scope.local_anchor.clone() else {
    return Err(escapes_err(vp));
  };
  let (rel, _) = scope.resolve_local_rel(vp)?;
  let vp_owned = vp.to_owned();
  tokio::task::spawn_blocking(move || {
    let root = anchor.open_root(false, &vp_owned)?;
    let comps = path_comps(&rel);
    let target = walk_from_cap(&root, &comps, false, &vp_owned)?;
    let dir = target.as_ref().unwrap_or(&root);
    let (mut entries, mut used_bytes) = (Vec::new(), 0usize);
    for item in dir.entries().map_err(|e| e.to_string())? {
      let item = item.map_err(|e| e.to_string())?;
      if entries.len() >= max_dir_entries {
        return Err(format!("directory listing exceeds maximum allowed ({max_dir_entries} entries)"));
      }
      let name = item.file_name().into_string().map_err(|_| "non-UTF-8 directory entry".to_owned())?;
      let ft = item.file_type().map_err(|e| e.to_string())?;
      let entry_type = entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink());
      let entry_bytes = name.len().saturating_add(4);
      used_bytes = used_bytes.checked_add(entry_bytes).ok_or_else(|| format!("directory listing payload exceeds maximum allowed ({max_bytes} bytes)"))?;
      if used_bytes > max_bytes {
        return Err(format!("directory listing payload ({used_bytes} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
      }
      entries.push(FsDirEntry { name, entry_type });
    }
    Ok(entries)
  })
  .await
  .map_err(|e| format!("fs read_dir task failed: {e}"))?
}

async fn local_mkdir(scope: &WasmFsScope, vp: &str, recursive: bool) -> Result<(), String> {
  let Some(anchor) = scope.local_anchor.clone() else {
    return Err(format!("access denied: uncanonicalized sandbox root for {vp:?}"));
  };
  let (rel, _) = scope.resolve_local_rel(vp)?;
  let vp_owned = vp.to_owned();
  tokio::task::spawn_blocking(move || {
    if recursive {
      let (base, full_rel) = match anchor {
        LocalAnchor::Dir(d) => (d, rel),
        LocalAnchor::Lazy { parent, rel: sub } => (parent, sub.join(rel)),
      };
      let comps = path_comps(&full_rel);
      let _ = walk_from_cap(&base, &comps, true, &vp_owned)?;
      return Ok(());
    }
    if rel.as_os_str().is_empty() {
      return Err(format!("already exists: {vp_owned:?}"));
    }
    let (parent_dir, leaf) = anchor.open_parent_and_leaf(&rel, false, &vp_owned)?;
    if parent_dir.symlink_metadata(leaf).is_ok_and(|m| m.file_type().is_symlink()) {
      return Err(escapes_err(&vp_owned));
    }
    parent_dir.create_dir(leaf).map_err(|e| map_step_err(e, &parent_dir, leaf, &vp_owned))
  })
  .await
  .map_err(|e| format!("fs mkdir task failed: {e}"))?
}

async fn local_remove(scope: &WasmFsScope, vp: &str, recursive: bool, force: bool) -> Result<(), String> {
  let Some(anchor) = scope.local_anchor.clone() else {
    return Err(escapes_err(vp));
  };
  let (rel, _) = scope.resolve_local_rel(vp)?;
  if rel.as_os_str().is_empty() {
    return Err("access denied: cannot remove sandbox root".to_owned());
  }
  let vp_owned = vp.to_owned();
  tokio::task::spawn_blocking(move || {
    let (base, full_rel) = match anchor {
      LocalAnchor::Dir(d) => (d, rel),
      LocalAnchor::Lazy { parent, rel: sub } => (parent, sub.join(rel)),
    };
    let comps = path_comps(&full_rel);
    let (&leaf, parents) = comps.split_last().ok_or_else(|| "access denied: cannot remove sandbox root".to_owned())?;
    let mut owned_cur: Option<CapDir> = None;
    for &comp in parents {
      let dir = owned_cur.as_ref().unwrap_or(&base);
      match open_dir_step(dir, comp, false) {
        Ok(next) => owned_cur = Some(next),
        Err(e) if force && matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return Ok(()),
        Err(e) => return Err(map_step_err(e, dir, comp, &vp_owned)),
      }
    }
    let parent_dir = owned_cur.as_ref().unwrap_or(&base);
    let meta = match parent_dir.symlink_metadata(leaf) {
      Ok(m) => m,
      Err(e) if force && matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return Ok(()),
      Err(e) => return Err(map_step_err(e, parent_dir, leaf, &vp_owned)),
    };
    let res = if meta.is_dir() { if recursive { parent_dir.remove_dir_all(leaf) } else { parent_dir.remove_dir(leaf) } } else { parent_dir.remove_file(leaf) };
    match res {
      Ok(()) => Ok(()),
      Err(e) if force && matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(()),
      Err(e) => Err(map_step_err(e, parent_dir, leaf, &vp_owned)),
    }
  })
  .await
  .map_err(|e| format!("fs remove task failed: {e}"))?
}

async fn local_rename(scope: &WasmFsScope, from: &str, to: &str) -> Result<(), String> {
  let Some(anchor) = scope.local_anchor.clone() else {
    return Err(escapes_err(from));
  };
  let (from_rel, _) = scope.resolve_local_rel(from)?;
  if from_rel.as_os_str().is_empty() {
    return Err("access denied: cannot rename sandbox root".to_owned());
  }
  let (to_rel, _) = scope.resolve_local_rel(to)?;
  if to_rel.as_os_str().is_empty() {
    return Err("access denied: cannot rename sandbox root".to_owned());
  }
  let (from_owned, to_owned) = (from.to_owned(), to.to_owned());
  tokio::task::spawn_blocking(move || {
    let (from_dir, from_leaf) = anchor.open_parent_and_leaf(&from_rel, false, &from_owned)?;
    let (to_dir, to_leaf) = anchor.open_parent_and_leaf(&to_rel, false, &to_owned)?;
    if from_dir.symlink_metadata(from_leaf).is_ok_and(|m| m.file_type().is_symlink()) {
      return Err(escapes_err(&from_owned));
    }
    if to_dir.symlink_metadata(to_leaf).is_ok_and(|m| m.file_type().is_symlink()) {
      return Err(escapes_err(&to_owned));
    }
    from_dir.rename(from_leaf, &to_dir, to_leaf).map_err(|e| map_step_err(e, &to_dir, to_leaf, &to_owned))
  })
  .await
  .map_err(|e| format!("fs rename task failed: {e}"))?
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
      rpc_dispatch! {
        "fs", method.as_str(), payload, max_bytes;
        "read_file" (req: FsReadFileRequest) => {
          let buf = if is_local {
            local_read_file(&scope, &req.path, max_bytes).await?
          } else {
            let url = scope.resolve_canonical(&req.path).await?;
            let (mut stream, mut buf) = (scope.fs().file(url).map_err(|e| e.to_string())?.stream().map_err(|e| e.to_string())?, Vec::new());
            while let Some(chunk) = stream.next().await {
              let chunk = chunk.map_err(|e| e.to_string())?;
              if buf.len().saturating_add(chunk.len()) > max_bytes { return Err(format!("file exceeds maximum allowed payload size ({max_bytes} bytes)")); }
              buf.extend_from_slice(&chunk);
            }
            buf
          };
          encode_rpc_bounded(&FsReadFileResponse { data: buf }, max_bytes)
        },
        "read_file_range" (req: FsReadFileRangeRequest) => {
          if is_local {
            let resp = local_read_file_range(&scope, &req, max_bytes).await?;
            return encode_rpc_bounded(&resp, max_bytes);
          }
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
          if is_local {
            local_write_file(&scope, &req.path, req.data).await
          } else {
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().write_file(url, WriteSource::Bytes(req.data)).await.map_err(|e| e.to_string())
          }
        },
        "write_stream_open" (req: FsWriteStreamOpenRequest) => {
          let max_open = caller.max_open_http_streams().clamp(1, DEFAULT_MAX_OPEN_FS_WRITE_STREAMS);
          let reservation = super::BridgeQuotaReservation::acquire(&write_streams, caller.owner_id(), max_open, |g: &mut FsWriteStreamRegistry| &mut g.streams, || {
            format!("open fs write stream limit exceeded (max {max_open})")
          })?;
          let max_total_bytes = max_bytes.saturating_mul(MAX_FS_WRITE_STREAM_MULTIPLIER);
          let (tx, mut rx) = mpsc::channel::<FsResult<Vec<u8>>>(FS_WRITE_CHANNEL_CAPACITY);
          let finished = Arc::new(AtomicBool::new(false));
          let stream_id = next_stream_id.fetch_add(1, Ordering::Relaxed);
          let encoded = encode_rpc_bounded(&FsWriteStreamOpenResponse { stream_id }, max_bytes)?;
          let task = if is_local {
            let Some(anchor) = scope.local_anchor.clone() else {
              return Err(format!("access denied: uncanonicalized sandbox root for {:?}", req.path));
            };
            let (rel, trailing_slash) = scope.resolve_local_rel(&req.path)?;
            if rel.as_os_str().is_empty() || trailing_slash {
              return Err(format!("cannot write directory {:?}", req.path));
            }
            let (open_tx, open_rx) = oneshot::channel::<Result<(), String>>();
            let (finished_rx, vp_owned) = (Arc::clone(&finished), req.path.clone());
            let task = tokio::task::spawn_blocking(move || {
              let (parent_dir, leaf) = match anchor.open_parent_and_leaf(&rel, false, &vp_owned) {
                Ok(v) => v,
                Err(e) => {
                  let _ = open_tx.send(Err(e.clone()));
                  return Err(e);
                }
              };
              match parent_dir.symlink_metadata(leaf) {
                Ok(m) if m.file_type().is_symlink() => {
                  let e = escapes_err(&vp_owned);
                  let _ = open_tx.send(Err(e.clone()));
                  return Err(e);
                }
                Ok(m) if m.is_dir() => {
                  let e = format!("is a directory: {vp_owned:?}");
                  let _ = open_tx.send(Err(e.clone()));
                  return Err(e);
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                  let msg = map_step_err(e, &parent_dir, leaf, &vp_owned);
                  let _ = open_tx.send(Err(msg.clone()));
                  return Err(msg);
                }
              }
              let (mut file, guard) = match CapTempFileGuard::create(parent_dir, leaf, &vp_owned) {
                Ok(v) => v,
                Err(e) => {
                  let _ = open_tx.send(Err(e.clone()));
                  return Err(e);
                }
              };
              let _ = open_tx.send(Ok(()));
              while let Some(item) = rx.blocking_recv() {
                let chunk = item.map_err(|e| e.to_string())?;
                if !chunk.is_empty() {
                  file.write_all(&chunk).map_err(|e| e.to_string())?;
                }
              }
              if !finished_rx.load(Ordering::Acquire) {
                return Err("fs write stream aborted before finish".to_owned());
              }
              file.flush().map_err(|e| e.to_string())?;
              drop(file);
              guard.commit(leaf, &vp_owned)
            });
            open_rx.await.map_err(|_| "fs write stream open task failed".to_owned())??;
            task
          } else {
            let url = scope.resolve_canonical_for_write(&req.path).await?;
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
            let (fs_clone, write_url) = (scope.fs().clone(), url);
            tokio::spawn(async move {
              let file = fs_clone.file(write_url).map_err(|e| e.to_string())?;
              file.write_with(WriteSource::Stream(byte_stream), WriteOptions { atomic: true, ..Default::default() }).await.map(|_| ()).map_err(|e| e.to_string())
            })
          };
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
            super::StreamWriteOutcome::Overflow => {
              let msg = format!("fs write stream {} exceeds maximum cumulative write size ({limit} bytes)", req.stream_id);
              fail_write_stream(state, &write_streams, &handle, req.stream_id, msg)
            }
            super::StreamWriteOutcome::Closed => fail_write_stream(state, &write_streams, &handle, req.stream_id, format!("fs write stream {} writer closed unexpectedly", req.stream_id)),
            super::StreamWriteOutcome::Timeout => {
              let msg = format!("fs write stream {} timed out after {}ms", req.stream_id, handle.timeout_ms);
              fail_write_stream(state, &write_streams, &handle, req.stream_id, msg)
            }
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
          if is_local {
            local_stat(&scope, &req.path).await
          } else {
            let url = scope.resolve_canonical(&req.path).await?;
            scope.fs().stat(url).await.map_err(|e| e.to_string())
          }
        },
        "read_dir" (req: FsReadDirRequest) => {
          let entries = if is_local {
            local_read_dir(&scope, &req.path, max_dir_entries, max_bytes).await?
          } else {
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
            entries
          };
          encode_rpc_bounded(&FsReadDirResponse { entries }, max_bytes)
        },
        "mkdir" (req: FsMkdirRequest) -> {
          if is_local {
            local_mkdir(&scope, &req.path, req.recursive).await
          } else {
            let url = scope.resolve_canonical_for_write(&req.path).await?;
            scope.fs().mkdir_with(url, MkdirOptions { recursive: req.recursive }).await.map_err(|e| e.to_string())
          }
        },
        "remove" (req: FsRemoveRequest) -> {
          if is_local {
            local_remove(&scope, &req.path, req.recursive, req.force).await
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
            local_rename(&scope, &req.from, &req.to).await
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
