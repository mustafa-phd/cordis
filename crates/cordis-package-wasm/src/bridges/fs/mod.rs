mod write_stream;

use crate::bridges::encode_rpc_bounded;
use crate::wire::fs::{
  DirEntry as FsDirEntry, MkdirRequest as FsMkdirRequest, ReadDirRequest as FsReadDirRequest, ReadDirResponse as FsReadDirResponse, ReadFileRangeRequest as FsReadFileRangeRequest,
  ReadFileRangeResponse as FsReadFileRangeResponse, ReadFileRequest as FsReadFileRequest, ReadFileResponse as FsReadFileResponse, RemoveRequest as FsRemoveRequest, RenameRequest as FsRenameRequest,
  StatRequest as FsStatRequest, WriteFileRequest as FsWriteFileRequest, WriteStreamAbortRequest as FsWriteStreamAbortRequest, WriteStreamChunkRequest as FsWriteStreamChunkRequest,
  WriteStreamFinishRequest as FsWriteStreamFinishRequest, WriteStreamOpenRequest as FsWriteStreamOpenRequest,
};
use crate::{
  wire::services::SERVICE_FS,
  {WasmHostError, WasmRpcService, format_capability_denial_with_source},
};
use cordis_core::lock::{read, write};
use cordis_fs::{ByteStream, EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, MkdirOptions, RemoveOptions, Stats, WriteOptions, WriteSource, assert_location, resolve_path};
use cordis_integrity::fxhash::FxHashMap;
use futures_util::StreamExt;
use std::sync::{Arc, RwLock, atomic::AtomicU64};
use tokio::sync::OnceCell;
use url::Url;
use write_stream::{FsWriteStreamRegistry, handle_write_stream_abort, handle_write_stream_chunk, handle_write_stream_finish, handle_write_stream_open};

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
  while cordis_integrity::postcard_varint_len(cap).saturating_add(cap).saturating_add(1) > max_bytes {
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

fn escapes_err(vp: &str) -> String {
  format!("access denied: virtual path {vp:?} escapes sandbox root")
}
fn is_local_escape(e: &FsError) -> bool {
  matches!(e.code, FsErrorCode::InterceptDenied | FsErrorCode::CrossesDevices)
}
pub(super) fn map_fs_err(e: &FsError, vp: &str) -> String {
  if is_local_escape(e) { escapes_err(vp) } else { e.to_string() }
}
fn url_within(boundary: &Url, target: &Url) -> bool {
  let (r, t) = (boundary.as_str(), target.as_str());
  if r.ends_with('/') { t == r.trim_end_matches('/') || t.starts_with(r) } else { t == r || (t.starts_with(r) && t.as_bytes().get(r.len()) == Some(&b'/')) }
}
fn ensure_dir_url(mut url: Url) -> Result<Url, WasmHostError> {
  assert_location(&url).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
  if !url.path().ends_with('/') {
    url.path_segments_mut().map_err(|()| WasmHostError::CapabilityDenied("cannot-be-a-base url".to_owned()))?.push("");
  }
  Ok(url)
}
fn strip_trailing_slash(url: &Url) -> Url {
  let mut out = url.clone();
  let path = out.path();
  if path.ends_with('/') && path != "/" {
    let trailing = path.len() - path.trim_end_matches('/').len();
    if let Ok(mut segs) = out.path_segments_mut() {
      for _ in 0..trailing {
        segs.pop_if_empty();
      }
    }
  }
  out
}
fn split_url_parent_leaf(url: &Url) -> Option<(Url, String)> {
  let trimmed = url.path().trim_end_matches('/');
  let slash = trimmed.rfind('/')?;
  let leaf = trimmed[slash + 1..].to_owned();
  let trailing = url.path().len() - trimmed.len();
  let mut parent = url.clone();
  let mut segs = parent.path_segments_mut().ok()?;
  for _ in 0..trailing {
    segs.pop_if_empty();
  }
  segs.pop();
  drop(segs);
  Some((parent, leaf))
}
fn append_url_segments(base: &Url, segments: &[String], trailing_slash: bool) -> Result<Url, String> {
  if base.cannot_be_a_base() {
    return Err("failed to construct canonical target url: cannot-be-a-base url".to_owned());
  }
  if segments.is_empty() {
    return if trailing_slash {
      let mut out = base.clone();
      if !out.path().ends_with('/') {
        out.path_segments_mut().map_err(|()| "failed to construct canonical target url: cannot-be-a-base url".to_owned())?.push("");
      }
      Ok(out)
    } else {
      Ok(strip_trailing_slash(base))
    };
  }
  let base_path = base.path().trim_end_matches('/');
  let extra: usize = segments.iter().map(|s| s.len() + 1).sum();
  let mut new_path = String::with_capacity(base_path.len() + extra + usize::from(trailing_slash));
  new_path.push_str(base_path);
  for seg in segments {
    new_path.push('/');
    new_path.push_str(seg);
  }
  if trailing_slash && !new_path.ends_with('/') {
    new_path.push('/');
  }
  let mut out = base.clone();
  out.set_path(&new_path);
  Ok(out)
}

#[derive(Clone)]
pub struct WasmFsScope {
  fs: Fs,
  parent_fs: Option<Fs>,
  root_url: Url,
  canonical_root: Arc<OnceCell<Url>>,
  parent_boundary: Option<Arc<Url>>,
}

impl WasmFsScope {
  pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
    Self::new_confined(fs, root_url, None, None)
  }
  pub fn new_canonical(fs: Fs, canonical_root_url: Url) -> Result<Self, WasmHostError> {
    let canonical_root_url = ensure_dir_url(canonical_root_url)?;
    Self::new_confined(fs, canonical_root_url.clone(), Some(canonical_root_url), None)
  }
  pub async fn new_async(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
    Self::new_confined_async(fs, root_url, None).await
  }
  async fn new_confined_async(fs: Fs, root_url: Url, parent_boundary: Option<Arc<Url>>) -> Result<Self, WasmHostError> {
    let deny = WasmHostError::CapabilityDenied;
    let root_url = ensure_dir_url(root_url)?;
    match fs.lstat(strip_trailing_slash(&root_url)).await {
      Ok(st) if st.entry_type == EntryType::Symlink => return Err(deny("access denied: symlink in sandbox root".to_owned())),
      Ok(_) => {}
      Err(e) if e.code == FsErrorCode::NotFound => return Self::new_confined(fs, root_url, None, parent_boundary),
      Err(e) if is_local_escape(&e) => return Err(deny("access denied: sandbox root escapes workspace boundary".to_owned())),
      Err(e) => return Err(deny(format!("access denied: failed to inspect sandbox root: {}", e.code))),
    }
    match fs.realpath(root_url.clone()).await {
      Ok(canon) => {
        let canon_url = ensure_dir_url(canon)?;
        if parent_boundary.as_ref().is_some_and(|b| !url_within(b, &canon_url)) {
          return Err(deny("access denied: sandbox root escapes parent workspace boundary".to_owned()));
        }
        Self::new_confined(fs, canon_url.clone(), Some(canon_url), parent_boundary)
      }
      Err(e) if e.code == FsErrorCode::NotFound => Self::new_confined(fs, root_url, None, parent_boundary),
      Err(e) if is_local_escape(&e) => Err(deny("access denied: sandbox root escapes workspace boundary".to_owned())),
      Err(e) => Err(deny(format!("access denied: failed to resolve sandbox root: {}", e.code))),
    }
  }
  fn new_confined(fs: Fs, root_url: Url, pre_canon: Option<Url>, parent_boundary: Option<Arc<Url>>) -> Result<Self, WasmHostError> {
    let root_url = ensure_dir_url(root_url)?;
    let mut parent_confined = fs;
    if let Some(ref boundary) = parent_boundary {
      parent_confined = parent_confined.with_intercept(FsIntercept::allow(boundary.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    }
    let parent_fs = parent_boundary.as_ref().map(|_| parent_confined.clone());
    let confined = parent_confined.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::ALL)).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    Ok(Self { fs: confined, parent_fs, root_url, canonical_root: Arc::new(OnceCell::new_with(pre_canon)), parent_boundary })
  }
  pub fn resolve_sandboxed(&self, vp: &str) -> Result<Url, String> {
    let resolved = resolve_path(vp.trim_start_matches('/'), Some(&self.root_url)).map_err(|e| format!("invalid virtual path {vp:?}: {e}"))?;
    assert_location(&resolved).map_err(|e| format!("invalid virtual location {vp:?}: {e}"))?;
    if !resolved.as_str().starts_with(self.root_url.as_str()) {
      return Err(escapes_err(vp));
    }
    Ok(resolved)
  }
  pub(super) fn is_root_url(&self, url: &Url) -> bool {
    url.as_str().trim_end_matches('/') == self.root_url.as_str().trim_end_matches('/')
  }
  fn is_within_bounds(&self, canon_root: &Url, target: &Url) -> bool {
    url_within(canon_root, target) && self.parent_boundary.as_ref().is_none_or(|b| url_within(b, target))
  }
  fn validate_sub_root<'a>(&self, sub_root: &'a str) -> Result<(&'a str, Url), WasmHostError> {
    let (valid, deny) = (crate::runtime::validate_fs_root_str(sub_root)?, WasmHostError::CapabilityDenied);
    let resolved = resolve_path(valid, Some(&self.root_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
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
        match self.fs.lstat(strip_trailing_slash(&self.root_url)).await {
          Ok(st) if st.entry_type == EntryType::Symlink => return Err("access denied: symlink in sandbox root".to_owned()),
          Ok(_) => {}
          Err(e) if e.code == FsErrorCode::NotFound => return Err("not found: sandbox root does not exist".to_owned()),
          Err(e) if is_local_escape(&e) => return Err("access denied: sandbox root escapes workspace boundary".to_owned()),
          Err(_) => return Err("access denied: failed to resolve sandbox root".to_owned()),
        }
        let resolved = match self.fs.realpath(self.root_url.clone()).await {
          Ok(u) => u,
          Err(e) if is_local_escape(&e) => return Err("access denied: sandbox root escapes workspace boundary".to_owned()),
          Err(_) => return Err("access denied: failed to resolve sandbox root".to_owned()),
        };
        if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &resolved)) {
          return Err("access denied: sandbox root escapes parent workspace boundary".to_owned());
        }
        Ok(resolved)
      })
      .await
  }
  pub async fn resolve_canonical(&self, vp: &str) -> Result<Url, String> {
    Ok(self.resolve_canonical_with_stat(vp).await?.0)
  }
  async fn resolve_canonical_with_stat(&self, vp: &str) -> Result<(Url, Option<Stats>), String> {
    let lexical = self.resolve_sandboxed(vp)?;
    let inspected_stat = self.check_non_symlink(lexical.clone(), vp, "symlink").await?;
    let canon_root = self.canonical_root_url().await?;
    let canon_target =
      self.fs.realpath(lexical.clone()).await.map_err(|e| if is_local_escape(&e) { escapes_err(vp) } else { format!("access denied: failed to resolve virtual path {vp:?}: {}", e.code) })?;
    if !self.is_within_bounds(canon_root, &canon_target) {
      return Err(escapes_err(vp));
    }
    let reusable_stat = (canon_target.as_str().trim_end_matches('/') == lexical.as_str().trim_end_matches('/')).then_some(inspected_stat).flatten();
    Ok((canon_target, reusable_stat))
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
    let canon_parent = self
      .fs
      .realpath(parent)
      .await
      .map_err(|e| if is_local_escape(&e) { (Some(e.code), escapes_err(vp)) } else { (Some(e.code), format!("access denied: failed to resolve parent of virtual path {vp:?}: {}", e.code)) })?;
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
  async fn check_non_symlink(&self, url: Url, vp: &str, symlink_msg: &str) -> Result<Option<Stats>, String> {
    self.check_non_symlink_with(&self.fs, url, vp, symlink_msg).await
  }
  async fn check_non_symlink_with(&self, fs: &Fs, url: Url, vp: &str, symlink_msg: &str) -> Result<Option<Stats>, String> {
    let inspect_url = if !self.is_root_url(&url) { strip_trailing_slash(&url) } else { url };
    match fs.lstat(inspect_url).await {
      Ok(st) if st.entry_type == EntryType::Symlink => Err(format!("access denied: {symlink_msg} for {vp:?} escapes sandbox root")),
      Ok(st) => Ok(Some(st)),
      Err(e) if e.code == FsErrorCode::NotFound => Ok(None),
      Err(e) if is_local_escape(&e) => Err(escapes_err(vp)),
      Err(e) => Err(format!("access denied: failed to inspect virtual path {vp:?}: {}", e.code)),
    }
  }
  pub async fn resolve_canonical_for_write(&self, vp: &str) -> Result<Url, String> {
    let lexical = self.resolve_sandboxed(vp)?;
    let trailing_slash = lexical.as_str().ends_with('/');
    if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &lexical)) {
      return Err(escapes_err(vp));
    }
    let leaf_stat = self.check_non_symlink(lexical.clone(), vp, "symlink leaf").await?;
    let (bound_root, stop_url, require_under_self_root) = if let Ok(canon_root) = self.canonical_root_url().await {
      (canon_root.clone(), self.root_url.clone(), false)
    } else {
      let Some(ref boundary) = self.parent_boundary else {
        return Err(format!("access denied: uncanonicalized sandbox root for {vp:?}"));
      };
      (boundary.as_ref().clone(), boundary.as_ref().clone(), true)
    };
    let finish_target = |base: &Url, tail: &mut Vec<String>| -> Result<Url, String> {
      tail.reverse();
      let target = append_url_segments(base, tail, trailing_slash)?;
      if !self.is_within_bounds(&bound_root, &target) || (require_under_self_root && !url_within(&self.root_url, &target)) {
        return Err(escapes_err(vp));
      }
      Ok(target)
    };
    let (mut cur, mut tail) = (lexical, Vec::new());
    if leaf_stat.is_none() && cur.as_str().trim_end_matches('/') != stop_url.as_str().trim_end_matches('/') {
      let Some((parent, leaf)) = split_url_parent_leaf(&cur) else {
        return Err(escapes_err(vp));
      };
      tail.push(leaf);
      cur = parent;
    }
    loop {
      if require_under_self_root && cur.as_str().trim_end_matches('/') == stop_url.as_str().trim_end_matches('/') {
        return finish_target(&bound_root, &mut tail);
      }
      let inspect_fs = if require_under_self_root && !url_within(&self.root_url, &cur) { self.parent_fs.as_ref().unwrap_or(&self.fs) } else { &self.fs };
      match inspect_fs.realpath(cur.clone()).await {
        Ok(canon_ancestor) => {
          if leaf_stat.is_none() || !tail.is_empty() {
            self.check_non_symlink_with(inspect_fs, cur.clone(), vp, "symlink in write path").await?;
          }
          if !self.is_within_bounds(&bound_root, &canon_ancestor) {
            return Err(escapes_err(vp));
          }
          return finish_target(&canon_ancestor, &mut tail);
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
        Err(e) if is_local_escape(&e) => return Err(escapes_err(vp)),
        Err(e) => return Err(format!("access denied: failed to resolve virtual path {vp:?}: {}", e.code)),
      }
    }
  }
  pub async fn sub_scope_async(&self, sub_root: &str) -> Result<Self, WasmHostError> {
    let (valid, _resolved) = self.validate_sub_root(sub_root)?;
    let deny = WasmHostError::CapabilityDenied;
    let canon_parent_url = ensure_dir_url(self.canonical_root_url().await.map_err(deny)?.clone())?;
    let resolved_under_canon = ensure_dir_url(resolve_path(valid, Some(&canon_parent_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?)?;
    let parent_boundary = Some(self.parent_boundary.clone().unwrap_or_else(|| Arc::new(canon_parent_url)));
    match self.fs.lstat(strip_trailing_slash(&resolved_under_canon)).await {
      Ok(st) if st.entry_type == EntryType::Symlink => return Err(deny(format!("access denied: symlink in fs_root {sub_root:?} escapes sandbox root"))),
      Ok(_) => {}
      Err(e) if e.code == FsErrorCode::NotFound => return Self::new_confined(self.fs.clone(), resolved_under_canon, None, parent_boundary),
      Err(e) if is_local_escape(&e) => return Err(deny(format!("access denied: fs_root {sub_root:?} escapes workspace root"))),
      Err(e) => return Err(deny(format!("access denied: failed to inspect fs_root {sub_root:?}: {}", e.code))),
    }
    match self.fs.realpath(resolved_under_canon.clone()).await {
      Ok(canon_child) => {
        let canon_child_url = ensure_dir_url(canon_child)?;
        if parent_boundary.as_ref().is_some_and(|b| !url_within(b, &canon_child_url)) {
          return Err(deny(format!("access denied: fs_root {sub_root:?} escapes workspace root")));
        }
        Self::new_confined(self.fs.clone(), canon_child_url.clone(), Some(canon_child_url), parent_boundary)
      }
      Err(e) if e.code == FsErrorCode::NotFound => Self::new_confined(self.fs.clone(), resolved_under_canon, None, parent_boundary),
      Err(e) if is_local_escape(&e) => Err(deny(format!("access denied: fs_root {sub_root:?} escapes workspace root"))),
      Err(e) => Err(deny(format!("access denied: failed to resolve fs_root {sub_root:?}: {}", e.code))),
    }
  }
}

pub fn fs_rpc_service(base_scope: WasmFsScope) -> WasmRpcService {
  fs_rpc_service_with_max_dir_entries(base_scope, DEFAULT_MAX_READ_DIR_ENTRIES)
}

pub fn fs_rpc_service_with_max_dir_entries(base_scope: WasmFsScope, max_dir_entries: usize) -> WasmRpcService {
  let base_scope = Arc::new(base_scope);
  let scope_cache: Arc<RwLock<FxHashMap<String, Arc<WasmFsScope>>>> = Arc::new(RwLock::new(FxHashMap::default()));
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
          let key = sub.trim();
          if let Some(cached) = read(&scope_cache).get(key).cloned() {
            cached
          } else {
            let valid = crate::runtime::validate_fs_root_str(sub).map_err(|e| e.to_string())?;
            let resolved = Arc::new(base_scope.sub_scope_async(valid).await.map_err(|e| e.to_string())?);
            if resolved.is_canonicalized() {
              let mut guard = write(&scope_cache);
              if guard.len() < MAX_CACHED_SUB_SCOPES { Arc::clone(guard.entry(valid.to_owned()).or_insert_with(|| Arc::clone(&resolved))) } else { resolved }
            } else {
              resolved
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
          if scope.is_root_url(&url) || url.as_str().ends_with('/') {
            return Err(format!("cannot read directory {:?}", req.path));
          }
          let stream = scope.fs().file(url).map_err(|e| map_fs_err(&e, &req.path))?.stream().map_err(|e| map_fs_err(&e, &req.path))?;
          let buf = collect_bounded_stream(stream, max_bytes, |e| map_fs_err(&e, &req.path)).await?;
          encode_rpc_bounded(&FsReadFileResponse { data: buf }, max_bytes)
        },
        "read_file_range" (req: FsReadFileRangeRequest) => {
          let (requested, effective_len) = validate_read_range(&req, max_bytes)?;
          let start = i64::try_from(req.offset).map_err(|_| "range offset exceeds i64::MAX".to_owned())?;
          let probe_end = req.offset.checked_add(effective_len as u64).and_then(|v| v.checked_add(1)).and_then(|v| i64::try_from(v).ok());
          let (url, cached_stat) = scope.resolve_canonical_with_stat(&req.path).await?;
          if scope.is_root_url(&url) || url.as_str().ends_with('/') {
            return Err(format!("cannot read directory {:?}", req.path));
          }
          let resp = if requested == 0 {
            let st = match cached_stat {
              Some(st) => st,
              None => scope.fs().lstat(url).await.map_err(|e| map_fs_err(&e, &req.path))?,
            };
            match st.entry_type {
              EntryType::Symlink => return Err(escapes_err(&req.path)),
              EntryType::Directory => return Err(format!("cannot read directory {:?}", req.path)),
              EntryType::Other => return Err(format!("cannot read non-file {:?}", req.path)),
              EntryType::File => {}
            }
            FsReadFileRangeResponse { data: Vec::new(), eof: req.offset >= st.size }
          } else {
            let stream = scope.fs().file(url).map_err(|e| map_fs_err(&e, &req.path))?.slice(Some(start), probe_end).stream().map_err(|e| map_fs_err(&e, &req.path))?;
            collect_range_stream(stream, effective_len, |e| map_fs_err(&e, &req.path)).await?
          };
          encode_rpc_bounded(&resp, max_bytes)
        },
        "write_file" (req: FsWriteFileRequest) -> {
          if req.data.len() > max_bytes { return Err(format!("write payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.data.len())); }
          let url = scope.resolve_canonical_for_write(&req.path).await?;
          if scope.is_root_url(&url) || url.as_str().ends_with('/') {
            return Err(format!("cannot write directory {:?}", req.path));
          }
          scope.fs().write_file_with(url, WriteSource::Bytes(req.data), WriteOptions { atomic: true, ..Default::default() }).await.map(|_| ()).map_err(|e| map_fs_err(&e, &req.path))
        },
        "write_stream_open" (req: FsWriteStreamOpenRequest) => {
          handle_write_stream_open(&scope, &write_streams, &next_stream_id, &caller, max_bytes, DEFAULT_MAX_OPEN_FS_WRITE_STREAMS, req).await
        },
        "write_stream_chunk" (req: FsWriteStreamChunkRequest) => {
          handle_write_stream_chunk(&write_streams, &caller, max_bytes, req).await
        },
        "write_stream_finish" (req: FsWriteStreamFinishRequest) -> {
          handle_write_stream_finish(&write_streams, &caller, req).await
        },
        "write_stream_abort" (req: FsWriteStreamAbortRequest) -> {
          handle_write_stream_abort(&write_streams, &caller, req).await
        },
        "stat" (req: FsStatRequest) -> {
          let (url, cached_stat) = scope.resolve_canonical_with_stat(&req.path).await?;
          let st = match cached_stat {
            Some(st) => st,
            None => scope.fs().lstat(url).await.map_err(|e| map_fs_err(&e, &req.path))?,
          };
          if st.entry_type == EntryType::Symlink {
            return Err(escapes_err(&req.path));
          }
          Ok::<_, String>(st)
        },
        "read_dir" (req: FsReadDirRequest) => {
          let (mut entries, mut used_bytes) = (Vec::new(), 0usize);
          let url = scope.resolve_canonical(&req.path).await?;
          let mut stream = scope.fs().readdir_stream(url).await.map_err(|e| map_fs_err(&e, &req.path))?;
          while let Some(item) = stream.next().await {
            let item = item.map_err(|e| map_fs_err(&e, &req.path))?;
            push_dir_entry_bounded(&mut entries, &mut used_bytes, FsDirEntry { name: item.name, entry_type: item.entry_type }, max_dir_entries, max_bytes)?;
          }
          encode_rpc_bounded(&FsReadDirResponse { entries }, max_bytes)
        },
        "mkdir" (req: FsMkdirRequest) -> {
          let url = scope.resolve_canonical_for_write(&req.path).await?;
          scope.fs().mkdir_with(url, MkdirOptions { recursive: req.recursive, mode: None }).await.map_err(|e| map_fs_err(&e, &req.path))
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
            Err(e) => Err(map_fs_err(&e, &req.path)),
          }
        },
        "rename" (req: FsRenameRequest) -> {
          let from = scope.resolve_parent_canonical_checked(&req.from, "rename").await.map_err(|(_, e)| e)?;
          let to = scope.resolve_parent_canonical_checked(&req.to, "rename").await.map_err(|(_, e)| e)?;
          scope.check_non_symlink(from.clone(), &req.from, "symlink source").await?;
          scope.check_non_symlink(to.clone(), &req.to, "symlink target").await?;
          scope.fs().rename(from, to).await.map_err(|e| map_fs_err(&e, &req.to))
        }
      }
    })
  })
}
