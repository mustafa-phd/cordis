use super::{
  DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, WASM_MANIFEST_SIDECAR_EXT, WasmPluginManifest, inv,
  signature::{MAX_TUF_METADATA_BYTES, TUF_SNAPSHOT_FILENAME, TUF_TARGETS_FILENAME, TUF_TIMESTAMP_FILENAME, TufMetadataBundle, WasmSignedEnvelope, decode_wasm_envelope},
};
use crate::{
  abi::decode_postcard,
  error::WasmHostError,
  safe_open::{CapDir, SafeOpenOptions, is_symlink_io_error, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow_in_dir},
};
use std::{
  io,
  path::{Component, Path, PathBuf},
};
fn sidecar_candidates(p: &Path) -> (PathBuf, Option<PathBuf>) {
  let mut os = p.as_os_str().to_os_string();
  os.push(".");
  os.push(WASM_MANIFEST_SIDECAR_EXT);
  (PathBuf::from(os), p.file_stem().and_then(|s| s.to_str()).map(|s| p.with_file_name(format!("{s}.manifest.{WASM_MANIFEST_SIDECAR_EXT}"))))
}
pub fn find_wasm_sidecar_manifest(p: &Path) -> Option<PathBuf> {
  let ok = |x: &Path| x.is_file() || std::fs::symlink_metadata(x).is_ok_and(|m| !m.is_dir());
  let (direct, alt) = sidecar_candidates(p);
  if ok(&direct) { Some(direct) } else { alt.filter(|x| ok(x)) }
}
fn read_open_regular_file_bounded(file: std::fs::File, path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
  let mut buf = Vec::new();
  cordis_fs::local::safe_open::read_bounded_file_into(file, max_bytes, &mut buf).map_err(|e| match e {
    cordis_fs::local::safe_open::BoundedReadError::Io(source) => WasmHostError::Io { path: path.to_path_buf(), source },
    cordis_fs::local::safe_open::BoundedReadError::TooLarge(actual) => WasmHostError::FileTooLarge { path: path.to_path_buf(), actual_bytes: actual as u64, max_bytes },
  })?;
  Ok(buf)
}
pub fn read_regular_file_relative_bounded_io(anchor: &CapDir, rel: &Path, display_path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
  read_open_regular_file_bounded(
    open_file_nofollow_in_dir(anchor, rel, SafeOpenOptions::read_only()).map_err(|source| WasmHostError::Io { path: display_path.to_path_buf(), source })?,
    display_path,
    max_bytes,
  )
}
pub fn read_regular_file_bounded_io(path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
  read_open_regular_file_bounded(open_file_leaf_nofollow(path, SafeOpenOptions::read_only()).map_err(|source| WasmHostError::Io { path: path.to_path_buf(), source })?, path, max_bytes)
}
pub fn decode_and_validate_sidecar(bytes: &[u8], path: &Path) -> Result<WasmPluginManifest, WasmHostError> {
  let manifest: WasmPluginManifest = decode_postcard(bytes).map_err(|e| inv(format!("failed to decode postcard wasm sidecar manifest {}: {e}", path.display())))?;
  manifest.validate().map_err(|e| inv(format!("invalid wasm sidecar manifest {}: {e}", path.display())))?;
  Ok(manifest)
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
/// Bounded raw bytes read from a WASM artifact and its optional `.wasm.sig` and sidecar manifest
/// under a single `CapDir` confinement anchor (or leaf-nofollow when unconfined).
#[derive(Debug, Clone)]
pub struct ConfinedWasmBundle {
  pub wasm_path: PathBuf,
  pub wasm_bytes: Vec<u8>,
  pub sig_path: Option<PathBuf>,
  pub sig_bytes: Option<Vec<u8>>,
  pub manifest_path: Option<PathBuf>,
  pub manifest_bytes: Option<Vec<u8>>,
}
/// Bounded raw bytes read from a WASM artifact's optional `.wasm.sig` and sidecar manifest
/// under a single `CapDir` confinement anchor (or leaf-nofollow when unconfined), without opening
/// or reading the `.wasm` artifact itself.
#[derive(Debug, Clone)]
pub struct ConfinedWasmSidecars {
  pub wasm_path: PathBuf,
  pub sig_path: Option<PathBuf>,
  pub sig_bytes: Option<Vec<u8>>,
  pub manifest_path: Option<PathBuf>,
  pub manifest_bytes: Option<Vec<u8>>,
}
enum WasmIoAnchor<'a> {
  Confined { anchor: CapDir, rel_wasm: PathBuf, base: &'a Path },
  Unconfined(&'a Path),
}
impl<'a> WasmIoAnchor<'a> {
  fn open(wasm_path: &'a Path, base_dir: Option<&'a Path>, kind: &str, base_label: &str) -> Result<Self, WasmHostError> {
    let Some(base) = base_dir else {
      return Ok(Self::Unconfined(wasm_path));
    };
    let anchor = open_dir_nofollow(base).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open {base_label} {}: {e}", base.display())))?;
    let raw_rel = if !wasm_path.is_absolute() {
      wasm_path
    } else {
      wasm_path.strip_prefix(base).map_err(|_| WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes base directory {}", wasm_path.display(), base.display())))?
    };
    Ok(Self::Confined { anchor, rel_wasm: crate::normalize_confined_rel(raw_rel, wasm_path, base, kind, "base directory")?, base })
  }
  fn target_path(&self) -> &Path {
    match self {
      Self::Confined { rel_wasm, .. } => rel_wasm,
      Self::Unconfined(p) => p,
    }
  }
  fn display_for(&self, rel_or_abs: &Path) -> PathBuf {
    match self {
      Self::Confined { base, .. } => base.join(rel_or_abs),
      Self::Unconfined(_) => rel_or_abs.to_path_buf(),
    }
  }
  fn read_file(&self, target: &Path, max_bytes: usize, kind: &str) -> Result<(PathBuf, Vec<u8>), WasmHostError> {
    let display = self.display_for(target);
    match self {
      Self::Confined { anchor, base, .. } => read_regular_file_relative_bounded_io(anchor, target, &display, max_bytes).map_err(|err| match err {
        WasmHostError::Io { source, .. } if is_symlink_io_error(&source, anchor, target) => {
          WasmHostError::CapabilityDenied(format!("symlink rejected for wasm {kind} {} within base directory {}: {source}", display.display(), base.display()))
        }
        other => other,
      }),
      Self::Unconfined(_) => read_regular_file_bounded_io(target, max_bytes),
    }
    .map(|bytes| (display, bytes))
  }
  fn read_optional_file(&self, cand: &Path, max_bytes: usize, kind: &str) -> Result<Option<(PathBuf, Vec<u8>)>, WasmHostError> {
    match self.read_file(cand, max_bytes, kind) {
      Ok(found) => Ok(Some(found)),
      Err(WasmHostError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
      Err(other) => Err(other),
    }
  }
  fn read_first_sidecar(&self, max_bytes: usize) -> Result<Option<(PathBuf, Vec<u8>)>, WasmHostError> {
    let (direct, alt) = sidecar_candidates(self.target_path());
    for cand in std::iter::once(direct).chain(alt) {
      match self.read_optional_file(&cand, max_bytes, "sidecar manifest") {
        Ok(Some(found)) => return Ok(Some(found)),
        Ok(None) => {}
        Err(WasmHostError::Io { path, source }) => return Err(inv(format!("failed to read wasm sidecar manifest {}: {source}", path.display()))),
        Err(other) => return Err(other),
      }
    }
    Ok(None)
  }
  #[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
  fn read_sidecars_struct(&self, max_sig_bytes: usize, max_manifest_bytes: usize, read_manifest: bool) -> Result<ConfinedWasmSidecars, WasmHostError> {
    let (sig_path, sig_bytes) = self.read_optional_file(&crate::signature::wasm_signature_sidecar_path(self.target_path()), max_sig_bytes, "signature")?.unzip();
    let (manifest_path, manifest_bytes) = if read_manifest { self.read_first_sidecar(max_manifest_bytes)?.unzip() } else { (None, None) };
    Ok(ConfinedWasmSidecars { wasm_path: self.display_for(self.target_path()), sig_path, sig_bytes, manifest_path, manifest_bytes })
  }
  #[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
  fn into_bundle(s: ConfinedWasmSidecars, wasm_bytes: Vec<u8>) -> ConfinedWasmBundle {
    ConfinedWasmBundle { wasm_path: s.wasm_path, wasm_bytes, sig_path: s.sig_path, sig_bytes: s.sig_bytes, manifest_path: s.manifest_path, manifest_bytes: s.manifest_bytes }
  }
}
/// Reads optional `.wasm.intoto.json` provenance sidecar bytes for `wasm_path` under a single
/// `CapDir` anchor when `base_dir` is provided (or leaf-nofollow when unconfined).
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_provenance(wasm_path: &Path, base_dir: Option<&Path>, max_bytes: usize) -> Result<Option<(PathBuf, Vec<u8>)>, WasmHostError> {
  let io = WasmIoAnchor::open(wasm_path, base_dir, "provenance", "wasm base directory")?;
  io.read_optional_file(&crate::signature::wasm_provenance_sidecar_path(io.target_path()), max_bytes, "provenance")
}
/// Reads optional `timestamp.postcard`, `snapshot.postcard`, and `targets.postcard` TUF sidecar
/// files adjacent to `wasm_path` using a symlink-confined `CapDir` anchor.
///
/// Returns `Ok(None)` when none of the three files exist, or `Err(WasmHostError::IntegrityMismatch)`
/// on partial, symlinked, non-regular, oversized, or unreadable sidecars.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_tuf_bundle(wasm_path: &Path) -> Result<Option<TufMetadataBundle>, WasmHostError> {
  let dir = cordis_fs::parent_dir_or_dot(wasm_path);
  let anchor = match open_dir_nofollow(dir) {
    Ok(d) => d,
    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
    Err(e) => {
      return Err(WasmHostError::IntegrityMismatch { plugin_name: dir.display().to_string(), reason: format!("failed to open TUF metadata directory {}: {e}", dir.display()) });
    }
  };
  let read_sidecar = |filename: &str| -> Result<Option<Vec<u8>>, WasmHostError> {
    let rel = Path::new(filename);
    let display = dir.join(filename);
    match open_file_nofollow_in_dir(&anchor, rel, SafeOpenOptions::read_only()) {
      Ok(file) => {
        let meta =
          file.metadata().map_err(|e| WasmHostError::IntegrityMismatch { plugin_name: display.display().to_string(), reason: format!("failed to inspect TUF metadata {}: {e}", display.display()) })?;
        if !meta.is_file() {
          return Err(WasmHostError::IntegrityMismatch { plugin_name: display.display().to_string(), reason: format!("TUF metadata path {} is not a regular file", display.display()) });
        }
        read_open_regular_file_bounded(file, &display, MAX_TUF_METADATA_BYTES)
          .map(Some)
          .map_err(|e| WasmHostError::IntegrityMismatch { plugin_name: display.display().to_string(), reason: format!("failed to read TUF metadata {}: {e}", display.display()) })
      }
      Err(e) if is_symlink_io_error(&e, &anchor, rel) => {
        Err(WasmHostError::IntegrityMismatch { plugin_name: display.display().to_string(), reason: format!("refusing symlinked TUF metadata file {}", display.display()) })
      }
      Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
      Err(e) => Err(WasmHostError::IntegrityMismatch { plugin_name: display.display().to_string(), reason: format!("failed to read TUF metadata {}: {e}", display.display()) }),
    }
  };
  let ts = read_sidecar(TUF_TIMESTAMP_FILENAME)?;
  let snap = read_sidecar(TUF_SNAPSHOT_FILENAME)?;
  let tgt = read_sidecar(TUF_TARGETS_FILENAME)?;
  match (ts, snap, tgt) {
    (None, None, None) => Ok(None),
    (Some(ts), Some(snap), Some(tgt)) => {
      let mut bundle = TufMetadataBundle::new(ts, snap, tgt);
      if let Some(fname) = wasm_path.file_name().and_then(|n| n.to_str()).filter(|s| !s.is_empty()) {
        bundle = bundle.with_target_path(fname);
      }
      Ok(Some(bundle))
    }
    _ => Err(WasmHostError::IntegrityMismatch {
      plugin_name: dir.display().to_string(),
      reason: format!("incomplete TUF metadata bundle in {}: expected {TUF_TIMESTAMP_FILENAME}, {TUF_SNAPSHOT_FILENAME}, and {TUF_TARGETS_FILENAME}", dir.display()),
    }),
  }
}
/// Reads optional `.wasm.sig` and sidecar manifest bytes for `wasm_path` under a single `CapDir`
/// anchor when `base_dir` is provided (or leaf-nofollow when unconfined), without opening or
/// reading the `.wasm` artifact itself.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_sidecars(wasm_path: &Path, base_dir: Option<&Path>, max_sig_bytes: usize, max_manifest_bytes: usize) -> Result<ConfinedWasmSidecars, WasmHostError> {
  WasmIoAnchor::open(wasm_path, base_dir, "module", "wasm base directory")?.read_sidecars_struct(max_sig_bytes, max_manifest_bytes, true)
}
/// Reads a WASM module together with its optional `.wasm.sig` and sidecar manifest under a single
/// `CapDir` anchor when `base_dir` is provided, enforcing bounded reads and rejecting symlinks and
/// path escapes.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_bundle(wasm_path: &Path, base_dir: Option<&Path>, max_wasm_bytes: usize, max_sig_bytes: usize, max_manifest_bytes: usize) -> Result<ConfinedWasmBundle, WasmHostError> {
  let io = WasmIoAnchor::open(wasm_path, base_dir, "module", "wasm base directory")?;
  let (_, wasm_bytes) = io.read_file(io.target_path(), max_wasm_bytes, "module")?;
  let sidecars = io.read_sidecars_struct(max_sig_bytes, max_manifest_bytes, true)?;
  Ok(WasmIoAnchor::into_bundle(sidecars, wasm_bytes))
}
/// Checks for a detached `.wasm.sig`, an embedded signature in a sidecar manifest, or a
/// caller-supplied preloaded signature under a single `CapDir` anchor before opening `.wasm`.
///
/// Returns `Ok(None)` without opening or reading `.wasm` when no signature is present, while
/// still enforcing base-directory confinement and symlink rejection on the path and sidecars.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_bundle_if_signed(
  wasm_path: &Path, base_dir: Option<&Path>, max_wasm_bytes: usize, max_sig_bytes: usize, max_manifest_bytes: usize, has_preloaded_sig: bool,
) -> Result<Option<ConfinedWasmBundle>, WasmHostError> {
  let io = WasmIoAnchor::open(wasm_path, base_dir, "module", "wasm base directory")?;
  let sidecars = io.read_sidecars_struct(max_sig_bytes, max_manifest_bytes, true)?;
  let has_sig =
    has_preloaded_sig || sidecars.sig_bytes.is_some() || matches!((&sidecars.manifest_path, &sidecars.manifest_bytes), (Some(p), Some(b)) if decode_and_validate_sidecar(b, p)?.signature.is_some());
  if !has_sig {
    return Ok(None);
  }
  let (_, wasm_bytes) = io.read_file(io.target_path(), max_wasm_bytes, "module")?;
  Ok(Some(WasmIoAnchor::into_bundle(sidecars, wasm_bytes)))
}
/// Checks for a detached `.wasm.sig` or a caller-supplied preloaded signature under a single
/// `CapDir` anchor before opening `.wasm`, skipping any adjacent sidecar manifest files.
///
/// Returns `Ok(None)` without opening or reading `.wasm` when no signature is present, while
/// still enforcing base-directory confinement and symlink rejection on the path and `.wasm.sig`.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_sig_bundle_if_signed(
  wasm_path: &Path, base_dir: Option<&Path>, max_wasm_bytes: usize, max_sig_bytes: usize, has_preloaded_sig: bool,
) -> Result<Option<ConfinedWasmBundle>, WasmHostError> {
  let io = WasmIoAnchor::open(wasm_path, base_dir, "module", "wasm base directory")?;
  let sidecars = io.read_sidecars_struct(max_sig_bytes, 0, false)?;
  if !has_preloaded_sig && sidecars.sig_bytes.is_none() {
    return Ok(None);
  }
  let (_, wasm_bytes) = io.read_file(io.target_path(), max_wasm_bytes, "module")?;
  Ok(Some(WasmIoAnchor::into_bundle(sidecars, wasm_bytes)))
}
pub fn load_wasm_sidecar_manifest_confined(wasm_path: &Path, base_dir: Option<&Path>, max_bytes: usize) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
  WasmIoAnchor::open(wasm_path, base_dir, "sidecar", "wasm sidecar base directory")?.read_first_sidecar(max_bytes)?.map(|(d, b)| Ok((d.clone(), decode_and_validate_sidecar(&b, &d)?))).transpose()
}
pub fn load_wasm_sidecar_manifest(wasm_path: &Path) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
  load_wasm_sidecar_manifest_confined(wasm_path, None, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES)
}
pub fn normalize_wasm_specifier(spec: &str) -> &str {
  crate::wasm_policy::strip_query_and_fragment(spec).trim()
}
fn strip_under_base<'a>(wasm_path: &'a Path, canon: &Path, raw_base: Option<&Path>) -> &'a Path {
  if wasm_path.is_absolute() { wasm_path.strip_prefix(canon).or_else(|_| raw_base.map_or(Err(()), |b| wasm_path.strip_prefix(b).map_err(|_| ()))).unwrap_or(wasm_path) } else { wasm_path }
}
pub fn confine_sidecar_with_canon<'a>(wasm_path: &'a Path, base_dir: Option<&Path>, canon_base: Option<&Path>, fallback_parent: bool) -> Result<(Option<PathBuf>, &'a Path), String> {
  match (canon_base, base_dir) {
    (Some(c), _) => Ok((Some(c.to_path_buf()), strip_under_base(wasm_path, c, base_dir))),
    (None, Some(b)) => {
      let c = std::fs::canonicalize(b).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", b.display()))?;
      Ok((Some(c.clone()), strip_under_base(wasm_path, &c, Some(b))))
    }
    (None, None) if fallback_parent => {
      let parent = cordis_fs::parent_dir_or_dot(wasm_path);
      let c = std::fs::canonicalize(parent).map_err(|e| format!("failed to canonicalize wasm sidecar directory {}: {e}", parent.display()))?;
      Ok((Some(c), Path::new(wasm_path.file_name().ok_or_else(|| format!("wasm path {} has no file name", wasm_path.display()))?)))
    }
    (None, None) => Ok((None, wasm_path)),
  }
}
pub fn confine_sidecar_target<'a>(wasm_path: &'a Path, base_dir: Option<&Path>, fallback_parent: bool) -> Result<(Option<PathBuf>, &'a Path), String> {
  confine_sidecar_with_canon(wasm_path, base_dir, None, fallback_parent)
}
pub fn decode_optional_sidecar(manifest_path: Option<&Path>, manifest_bytes: Option<&[u8]>) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
  manifest_path.zip(manifest_bytes).map(|(p, b)| Ok((p.to_path_buf(), decode_and_validate_sidecar(b, p).map_err(|e| e.to_string())?))).transpose()
}
pub fn decode_bundle_envelope(sig_bytes: Option<&[u8]>, manifest: Option<&WasmPluginManifest>) -> Result<Option<WasmSignedEnvelope>, WasmHostError> {
  Ok(sig_bytes.map(decode_wasm_envelope).transpose()?.or_else(|| manifest.and_then(|m| m.signature.clone())))
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_bundle_with_canon(
  wasm_path: &Path, base_dir: Option<&Path>, canon_base: Option<&Path>, fallback_parent: bool, max_wasm_bytes: usize, max_sig_bytes: usize, max_manifest_bytes: usize,
) -> Result<ConfinedWasmBundle, WasmHostError> {
  let (canon_base, target) = confine_sidecar_with_canon(wasm_path, base_dir, canon_base, fallback_parent).map_err(WasmHostError::CapabilityDenied)?;
  read_confined_wasm_bundle(target, canon_base.as_deref(), max_wasm_bytes, max_sig_bytes, max_manifest_bytes)
}
pub fn load_confined_sidecar_manifest_with_max(wasm_path: &Path, base_dir: Option<&Path>, max_bytes: usize) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
  let (base, target) = confine_sidecar_target(wasm_path, base_dir, true)?;
  load_wasm_sidecar_manifest_confined(target, base.as_deref(), max_bytes).map_err(|e| e.to_string())
}
pub fn validate_confined_wasm_specifier_with_canon<'a>(base: &Path, canon_base: Option<&Path>, spec: &'a str) -> Result<(&'a str, PathBuf), String> {
  let clean = normalize_wasm_specifier(spec);
  let p = Path::new(clean);
  let esc = || format!("wasm `{spec}` escapes {}", base.display());
  if clean.is_empty() || clean.contains('\0') || clean.as_bytes().get(..5).is_some_and(|b| b.eq_ignore_ascii_case(b"file:")) {
    return Err(format!("wasm `{spec}` must be relative to {}", base.display()));
  }
  let rel_candidate = if p.is_absolute() {
    p.strip_prefix(base)
      .ok()
      .or_else(|| canon_base.and_then(|cb| p.strip_prefix(cb).ok()))
      .map(Path::to_path_buf)
      .or_else(|| canon_base.is_none().then(|| std::fs::canonicalize(base).ok().and_then(|cb| p.strip_prefix(&cb).ok().map(Path::to_path_buf))).flatten())
      .ok_or_else(esc)?
  } else {
    if cordis_fs::has_traversal_or_abs(p) {
      return Err(esc());
    }
    p.to_path_buf()
  };
  let rel = cordis_fs::normalize_confined_rel_path(&rel_candidate).filter(|r| !r.as_os_str().is_empty()).ok_or_else(esc)?;
  if !rel.components().any(|c| matches!(c, Component::Normal(_))) {
    return Err(format!("wasm `{spec}` has no file component"));
  }
  Ok((clean, rel))
}
pub fn check_confined_wasm_file(base: &Path, spec: &str) -> Result<(), (&'static str, String)> {
  let canon_base = std::fs::canonicalize(base).map_err(|e| ("wasm_confinement", format!("canonicalize {}: {e}", base.display())))?;
  let (_, rel) = validate_confined_wasm_specifier_with_canon(base, Some(&canon_base), spec).map_err(|m| ("wasm_confinement", m))?;
  let anchor = open_dir_nofollow(&canon_base).map_err(|e| ("wasm_confinement", format!("failed to open wasm base directory {}: {e}", canon_base.display())))?;
  let display = canon_base.join(&rel);
  let missing = || Err(("missing_file", format!("extra WASM plugin not found: {}", display.display())));
  match open_file_nofollow_in_dir(&anchor, &rel, SafeOpenOptions::read_only()) {
    Ok(file) if file.metadata().is_ok_and(|m| m.is_file()) => Ok(()),
    Ok(_) => missing(),
    Err(e) if is_symlink_io_error(&e, &anchor, &rel) => {
      Err(("wasm_confinement", format!("symlink rejected for wasm module {} within base directory {}: {e}", display.display(), canon_base.display())))
    }
    Err(e) if e.kind() == io::ErrorKind::NotFound => missing(),
    Err(e) => Err(("wasm_confinement", format!("failed to access wasm `{spec}`: {e}"))),
  }
}
