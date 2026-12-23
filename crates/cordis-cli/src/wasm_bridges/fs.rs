//! Sandboxed filesystem `postcard` RPC adapter delegating path confinement to `cordis-fs`.

use crate::env::{ConfineError, canonicalize_under_canon_root};
use crate::wasm_bridges::{decode_rpc, encode_rpc};
use cordis_core::lock::{read, write};
use cordis_fs::{Fs, FsErrorCode, FsIntercept, FsPermissionSet, MkdirOptions, ReaddirEntry, RemoveOptions, StatOptions, WriteOptions, WriteSource, assert_location, resolve_path};
use cordis_package_wasm::{
  FsDirEntry, FsMkdirRequest, FsReadDirRequest, FsReadDirResponse, FsReadFileRequest, FsReadFileResponse, FsRemoveRequest, FsRenameRequest, FsStatRequest, FsWriteFileRequest, SERVICE_FS,
  WasmHostError, WasmRpcService, format_capability_denial_with_source,
};
use futures_util::StreamExt;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio::sync::OnceCell;
use url::Url;

const MAX_CACHED_SUB_SCOPES: usize = 1_024;

fn url_within(boundary: &Url, target: &Url) -> bool {
  let (r, t) = (boundary.as_str(), target.as_str());
  if r.ends_with('/') { t == r.trim_end_matches('/') || t.starts_with(r) } else { t == r || (t.starts_with(r) && t.as_bytes().get(r.len()) == Some(&b'/')) }
}

fn ensure_dir_url(url: Url) -> Result<Url, WasmHostError> {
  assert_location(&url).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
  if url.as_str().ends_with('/') {
    return Ok(url);
  }
  let mut norm = url.as_str().to_owned();
  norm.push('/');
  Url::parse(&norm).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))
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
  let mut cur = path.as_path();
  let mut missing = Vec::new();
  while let Some(name) = cur.file_name() {
    missing.push(name.to_os_string());
    let Some(par) = cur.parent() else {
      break;
    };
    cur = par;
    if let Ok(mut canon) = std::fs::canonicalize(cur) {
      for seg in missing.into_iter().rev() {
        canon.push(seg);
      }
      if let Ok(url) = Url::from_directory_path(&canon) {
        return Ok((url, None));
      }
      break;
    }
  }
  Ok((root_url.clone(), None))
}

fn verify_child_path_confined(canon_parent: &Path, child_path: &Path) -> Result<Option<PathBuf>, ConfineError> {
  if child_path.exists() {
    return canonicalize_under_canon_root(canon_parent, child_path, true).map(Some);
  }
  let mut cur = child_path.parent();
  while let Some(anc) = cur {
    if anc.exists() {
      canonicalize_under_canon_root(canon_parent, anc, true)?;
      return Ok(None);
    }
    if anc == canon_parent {
      return Ok(None);
    }
    cur = anc.parent();
  }
  Ok(None)
}

fn map_confine_err(sub_root: &str, err: ConfineError) -> WasmHostError {
  match err {
    ConfineError::Escapes { .. } => WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root:?} symlink escapes workspace root")),
    other => WasmHostError::CapabilityDenied(format!("access denied: fs_root {sub_root:?}: {other:?}")),
  }
}

fn split_url_parent_leaf(url: &Url) -> Option<(Url, String)> {
  let trimmed = url.as_str().trim_end_matches('/');
  let slash = trimmed.rfind('/')?;
  if slash <= url.scheme().len() + 2 {
    return None;
  }
  let leaf = trimmed[slash + 1..].to_owned();
  let parent = Url::parse(&trimmed[..slash]).ok()?;
  Some((parent, leaf))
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
    let canonical_root = Arc::new(OnceCell::new_with(pre_canon));
    Ok(Self { fs: confined, root_url, canonical_root, parent_boundary })
  }

  fn new_with_boundary(fs: Fs, root_url: Url, parent_boundary: Option<Arc<Url>>) -> Result<Self, WasmHostError> {
    let root_url = ensure_dir_url(root_url)?;
    let (norm_root, pre_canon) = canonicalize_file_root_sync(&root_url)?;
    Self::new_confined(fs, norm_root, pre_canon, parent_boundary)
  }

  pub fn resolve_sandboxed(&self, vp: &str) -> Result<Url, String> {
    let resolved = resolve_path(vp.trim_start_matches('/'), Some(&self.root_url)).map_err(|e| format!("invalid virtual path {vp:?}: {e}"))?;
    assert_location(&resolved).map_err(|e| format!("invalid virtual location {vp:?}: {e}"))?;
    if !resolved.as_str().starts_with(self.root_url.as_str()) {
      return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
    }
    Ok(resolved)
  }

  pub async fn canonical_root_url(&self) -> Result<&Url, String> {
    self
      .canonical_root
      .get_or_try_init(|| async {
        let resolved = self.fs.realpath(self.root_url.clone()).await.map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
        if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &resolved)) {
          return Err("access denied: sandbox root escapes parent workspace boundary".to_owned());
        }
        Ok(resolved)
      })
      .await
  }

  pub async fn resolve_canonical(&self, vp: &str) -> Result<Url, String> {
    let lexical = self.resolve_sandboxed(vp)?;
    let canon_root = self.canonical_root_url().await.map_err(|_| format!("access denied: virtual path {vp:?} escapes sandbox root"))?;
    let canon_target = self.fs.realpath(lexical).await.map_err(|e| format!("access denied: failed to resolve virtual path {vp:?}: {}", e.code))?;
    if !url_within(canon_root, &canon_target) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &canon_target)) {
      return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
    }
    Ok(canon_target)
  }

  pub async fn resolve_canonical_for_write(&self, vp: &str) -> Result<Url, String> {
    let lexical = self.resolve_sandboxed(vp)?;
    if self.root_url.scheme() != "file" {
      if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &lexical)) {
        return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
      }
      return Ok(lexical);
    }
    let canon_root = match self.canonical_root_url().await {
      Ok(r) => r.clone(),
      Err(_) => match self.fs.realpath(self.root_url.clone()).await {
        Err(e) if e.code == FsErrorCode::NotFound => {
          if self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &lexical)) {
            return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
          }
          return Ok(lexical);
        }
        _ => return Err(format!("access denied: virtual path {vp:?} escapes sandbox root")),
      },
    };
    let trailing = lexical.as_str().ends_with('/');
    let root_trimmed = self.root_url.as_str().trim_end_matches('/');
    let mut cur = lexical;
    let mut suffix = Vec::new();
    loop {
      match self.fs.realpath(cur.clone()).await {
        Ok(resolved) => {
          if !url_within(&canon_root, &resolved) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &resolved)) {
            return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
          }
          suffix.reverse();
          let target = if suffix.is_empty() { resolved } else { append_url_segments(&resolved, &suffix, trailing)? };
          if !url_within(&canon_root, &target) || self.parent_boundary.as_ref().is_some_and(|b| !url_within(b, &target)) {
            return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
          }
          return Ok(target);
        }
        Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory) => {
          if cur.as_str().trim_end_matches('/') == root_trimmed {
            suffix.reverse();
            return if suffix.is_empty() { Ok(canon_root) } else { append_url_segments(&canon_root, &suffix, trailing) };
          }
          let Some((parent, leaf)) = split_url_parent_leaf(&cur) else {
            return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
          };
          if !url_within(&self.root_url, &parent) {
            return Err(format!("access denied: virtual path {vp:?} escapes sandbox root"));
          }
          suffix.push(leaf);
          cur = parent;
        }
        Err(e) => return Err(format!("access denied: virtual path {vp:?} escapes sandbox root ({})", e.code)),
      }
    }
  }

  fn validate_sub_root(&self, sub_root: &str) -> Result<Option<(String, Url)>, WasmHostError> {
    let valid = cordis_package_wasm::loader::validate_fs_root(sub_root)?;
    if valid == "." || valid == "./" {
      return Ok(None);
    }
    let deny = WasmHostError::CapabilityDenied;
    let resolved = resolve_path(valid.as_str(), Some(&self.root_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
    assert_location(&resolved).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
    if !resolved.as_str().starts_with(self.root_url.as_str()) {
      return Err(deny(format!("access denied: fs_root {sub_root:?} escapes workspace root")));
    }
    Ok(Some((valid, resolved)))
  }

  pub fn sub_scope(&self, sub_root: &str) -> Result<Self, WasmHostError> {
    let Some((valid, resolved)) = self.validate_sub_root(sub_root)? else {
      return Ok(self.clone());
    };
    let deny = WasmHostError::CapabilityDenied;
    if self.root_url.scheme() != "file" {
      return Self::new_confined(self.fs.clone(), resolved, None, self.parent_boundary.clone());
    }
    let canon_parent_url = if let Some(u) = self.canonical_root.get() {
      u.clone()
    } else {
      let parent_path = self.root_url.to_file_path().map_err(|()| deny(format!("invalid workspace file path for fs_root {sub_root:?}")))?;
      let canon_parent = std::fs::canonicalize(&parent_path).map_err(|e| deny(format!("failed to canonicalize workspace root: {e}")))?;
      Url::from_directory_path(&canon_parent).map_err(|()| deny("failed to encode canonical workspace root".into()))?
    };
    let canon_parent = canon_parent_url.to_file_path().map_err(|()| deny(format!("invalid workspace file path for fs_root {sub_root:?}")))?;
    let resolved_under_canon = ensure_dir_url(resolve_path(valid.as_str(), Some(&canon_parent_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?)?;
    let child_path = resolved_under_canon.to_file_path().map_err(|()| deny(format!("invalid target file path for fs_root {sub_root:?}")))?;
    let canon_child = verify_child_path_confined(&canon_parent, &child_path).map_err(|e| map_confine_err(sub_root, e))?;
    let parent_boundary = Some(self.parent_boundary.clone().unwrap_or_else(|| Arc::new(canon_parent_url)));
    if let Some(canon_child_path) = canon_child {
      let canon_child_url = Url::from_directory_path(&canon_child_path).map_err(|()| deny("failed to encode canonical fs_root".into()))?;
      Self::new_confined(self.fs.clone(), canon_child_url.clone(), Some(canon_child_url), parent_boundary)
    } else {
      Self::new_confined(self.fs.clone(), resolved_under_canon, None, parent_boundary)
    }
  }

  pub async fn sub_scope_async(&self, sub_root: &str) -> Result<Self, WasmHostError> {
    let Some((valid, resolved)) = self.validate_sub_root(sub_root)? else {
      return Ok(self.clone());
    };
    let deny = WasmHostError::CapabilityDenied;
    if self.root_url.scheme() != "file" {
      return Self::new_confined(self.fs.clone(), resolved, None, self.parent_boundary.clone());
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

  pub fn fs(&self) -> &Fs {
    &self.fs
  }
}

fn map_entry(e: ReaddirEntry) -> FsDirEntry {
  FsDirEntry { name: e.name(), entry_type: e.entry_type() }
}

pub fn fs_rpc_service(base_scope: WasmFsScope) -> WasmRpcService {
  let base_scope = Arc::new(base_scope);
  let scope_cache: Arc<RwLock<HashMap<String, Arc<WasmFsScope>>>> = Arc::new(RwLock::new(HashMap::new()));
  WasmRpcService::new_with_context(SERVICE_FS, move |caller, method, payload| {
    let fs_root = caller.fs_root().map(str::to_owned);
    let is_host = caller.is_host();
    let denial = (fs_root.is_none() && !is_host).then(|| format_capability_denial_with_source(caller.plugin_name(), "filesystem", method, "fs_root", caller.capability_source()));
    let max_bytes = caller.max_payload_bytes();
    let method = method.to_owned();
    let base_scope = Arc::clone(&base_scope);
    let scope_cache = Arc::clone(&scope_cache);
    Box::pin(async move {
      let scope: Arc<WasmFsScope> = match fs_root {
        Some(sub) => {
          let valid = cordis_package_wasm::loader::validate_fs_root(&sub).map_err(|e| e.to_string())?;
          if valid == "." || valid == "./" {
            base_scope
          } else if let Some(cached) = read(&scope_cache).get(&valid).cloned() {
            cached
          } else {
            let resolved = Arc::new(base_scope.sub_scope_async(&sub).await.map_err(|e| e.to_string())?);
            let mut guard = write(&scope_cache);
            if guard.len() < MAX_CACHED_SUB_SCOPES { Arc::clone(guard.entry(valid).or_insert_with(|| Arc::clone(&resolved))) } else { resolved }
          }
        }
        None if is_host => base_scope,
        None => return Err(denial.unwrap_or_else(|| "access denied: missing fs_root capability".to_owned())),
      };
      match method.as_str() {
        "read_file" => {
          let req: FsReadFileRequest = decode_rpc(&payload)?;
          let url = scope.resolve_canonical(&req.path).await?;
          let mut stream = scope.fs().file(url).map_err(|e| e.to_string())?.stream(None).map_err(|e| e.to_string())?;
          let mut buf = Vec::new();
          while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            if buf.len().saturating_add(chunk.len()) > max_bytes {
              return Err(format!("file exceeds maximum allowed payload size ({max_bytes} bytes)"));
            }
            buf.extend_from_slice(&chunk);
          }
          encode_rpc(&FsReadFileResponse { data: buf })
        }
        "write_file" => {
          let req: FsWriteFileRequest = decode_rpc(&payload)?;
          if req.data.len() > max_bytes {
            return Err(format!("write payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.data.len()));
          }
          let url = scope.resolve_canonical_for_write(&req.path).await?;
          scope.fs().write_file(url, WriteSource::Bytes(req.data), WriteOptions::default()).await.map_err(|e| e.to_string())?;
          encode_rpc(&())
        }
        "stat" => {
          let req: FsStatRequest = decode_rpc(&payload)?;
          let url = scope.resolve_canonical(&req.path).await?;
          let st = scope.fs().stat(url, StatOptions::default()).await.map_err(|e| e.to_string())?;
          encode_rpc(&st)
        }
        "read_dir" => {
          let req: FsReadDirRequest = decode_rpc(&payload)?;
          let url = scope.resolve_canonical(&req.path).await?;
          let entries: Vec<FsDirEntry> = scope.fs().readdir(url).await.map_err(|e| e.to_string())?.into_iter().map(map_entry).collect();
          encode_rpc(&FsReadDirResponse { entries })
        }
        "mkdir" => {
          let req: FsMkdirRequest = decode_rpc(&payload)?;
          let url = scope.resolve_canonical_for_write(&req.path).await?;
          scope.fs().mkdir(url, MkdirOptions { recursive: req.recursive }).await.map_err(|e| e.to_string())?;
          encode_rpc(&())
        }
        "remove" => {
          let req: FsRemoveRequest = decode_rpc(&payload)?;
          let url = scope.resolve_canonical(&req.path).await?;
          let canon_root = scope.canonical_root_url().await?;
          if url.as_str().trim_end_matches('/') == canon_root.as_str().trim_end_matches('/') {
            return Err("access denied: cannot remove sandbox root".into());
          }
          scope.fs().remove(url, RemoveOptions { recursive: req.recursive, force: req.force }).await.map_err(|e| e.to_string())?;
          encode_rpc(&())
        }
        "rename" => {
          let req: FsRenameRequest = decode_rpc(&payload)?;
          let from = scope.resolve_canonical(&req.from).await?;
          let canon_root = scope.canonical_root_url().await?;
          if from.as_str().trim_end_matches('/') == canon_root.as_str().trim_end_matches('/') {
            return Err("access denied: cannot rename sandbox root".into());
          }
          let to = scope.resolve_canonical_for_write(&req.to).await?;
          scope.fs().rename(from, to).await.map_err(|e| e.to_string())?;
          encode_rpc(&())
        }
        other => Err(format!("unknown fs method \"{other}\"")),
      }
    })
  })
}
