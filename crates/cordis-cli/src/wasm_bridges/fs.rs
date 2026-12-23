//! Sandboxed filesystem `postcard` RPC adapter delegating path confinement to `cordis-fs`.

use crate::env::{ConfineError, canonicalize_confined};
use crate::wasm_bridges::{decode_rpc, encode_rpc};
use cordis_fs::{Fs, MkdirOptions, ReaddirEntry, RemoveOptions, StatOptions, WriteOptions, WriteSource, assert_location, resolve_path};
use cordis_package_wasm::{
  FsDirEntry, FsMkdirRequest, FsReadDirRequest, FsReadDirResponse, FsReadFileRequest, FsReadFileResponse, FsRemoveRequest, FsRenameRequest, FsStatRequest, FsWriteFileRequest, SERVICE_FS,
  WasmHostError, WasmRpcService, format_capability_denial_with_source,
};
use std::sync::Arc;
use tokio::sync::OnceCell;
use url::Url;

fn url_within(boundary: &Url, target: &Url) -> bool {
  let (r, t) = (boundary.as_str(), target.as_str());
  if r.ends_with('/') { t == r.trim_end_matches('/') || t.starts_with(r) } else { t == r || (t.starts_with(r) && t.as_bytes().get(r.len()) == Some(&b'/')) }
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

  fn new_with_boundary(fs: Fs, root_url: Url, parent_boundary: Option<Arc<Url>>) -> Result<Self, WasmHostError> {
    assert_location(&root_url).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    let mut norm = root_url.as_str().to_owned();
    if !norm.ends_with('/') {
      norm.push('/');
    }
    let root_url = Url::parse(&norm).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
    Ok(Self { fs, root_url, canonical_root: Arc::new(OnceCell::new()), parent_boundary })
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

  pub fn sub_scope(&self, sub_root: &str) -> Result<Self, WasmHostError> {
    let valid = cordis_package_wasm::loader::validate_fs_root(sub_root)?;
    if valid == "." || valid == "./" {
      return Ok(self.clone());
    }
    let deny = WasmHostError::CapabilityDenied;
    let resolved = resolve_path(valid.as_str(), Some(&self.root_url)).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
    assert_location(&resolved).map_err(|e| deny(format!("invalid fs_root {sub_root:?}: {e}")))?;
    if !resolved.as_str().starts_with(self.root_url.as_str()) {
      return Err(deny(format!("access denied: fs_root {sub_root:?} escapes workspace root")));
    }
    let parent_boundary = if self.root_url.scheme() == "file" {
      let parent_path = self.root_url.to_file_path().map_err(|()| deny(format!("invalid workspace file path for fs_root {sub_root:?}")))?;
      let child_path = resolved.to_file_path().map_err(|()| deny(format!("invalid target file path for fs_root {sub_root:?}")))?;
      let canon_parent = std::fs::canonicalize(&parent_path).map_err(|e| deny(format!("failed to canonicalize workspace root: {e}")))?;
      let canon_url = Url::from_directory_path(&canon_parent).map_err(|()| deny("failed to encode canonical workspace root".into()))?;
      if child_path.exists() {
        canonicalize_confined(&canon_parent, &child_path, true).map_err(|e| match e {
          ConfineError::Escapes { .. } => deny(format!("access denied: fs_root {sub_root:?} symlink escapes workspace root")),
          other => deny(format!("access denied: fs_root {sub_root:?}: {other:?}")),
        })?;
      }
      Some(self.parent_boundary.clone().unwrap_or_else(|| Arc::new(canon_url)))
    } else {
      self.parent_boundary.clone()
    };
    Self::new_with_boundary(self.fs.clone(), resolved, parent_boundary)
  }

  pub fn fs(&self) -> &Fs {
    &self.fs
  }
}

fn map_entry(e: ReaddirEntry) -> FsDirEntry {
  FsDirEntry { name: e.name(), entry_type: e.entry_type() }
}

pub fn fs_rpc_service(base_scope: WasmFsScope) -> WasmRpcService {
  WasmRpcService::new_with_context(SERVICE_FS, move |caller, method, payload| {
    let scope_res = match caller.fs_root() {
      Some(sub) => base_scope.sub_scope(sub).map_err(|e| e.to_string()),
      None if caller.is_host() => Ok(base_scope.clone()),
      None => Err(format_capability_denial_with_source(caller.plugin_name(), "filesystem", method, "fs_root", caller.capability_source())),
    };
    let max_bytes = caller.max_payload_bytes();
    let method = method.to_owned();
    Box::pin(async move {
      let scope = scope_res?;
      match method.as_str() {
        "read_file" => {
          let req: FsReadFileRequest = decode_rpc(&payload)?;
          let url = scope.resolve_canonical(&req.path).await?;
          let buf = scope.fs().read_bytes(url, None).await.map_err(|e| e.to_string())?;
          if buf.len() > max_bytes {
            return Err(format!("file exceeds maximum allowed payload size ({max_bytes} bytes)"));
          }
          encode_rpc(&FsReadFileResponse { data: buf })
        }
        "write_file" => {
          let req: FsWriteFileRequest = decode_rpc(&payload)?;
          if req.data.len() > max_bytes {
            return Err(format!("write payload ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", req.data.len()));
          }
          let url = scope.resolve_sandboxed(&req.path)?;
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
          let url = scope.resolve_sandboxed(&req.path)?;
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
          let to = scope.resolve_sandboxed(&req.to)?;
          scope.fs().rename(from, to).await.map_err(|e| e.to_string())?;
          encode_rpc(&())
        }
        other => Err(format!("unknown fs method \"{other}\"")),
      }
    })
  })
}
