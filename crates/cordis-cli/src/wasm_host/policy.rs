use super::{
  WasmManifestRegistry, decl_name,
  manifest::{
    config_value_to_wire, load_wasm_manifest_file, parse_decl_wasi_http_routes, parse_decl_wasi_messaging_topics, parse_decl_wasm_manifest, resolve_decl_wasm_manifest_with_sidecar,
    validate_decl_wasi_messaging_topics, validate_decl_wasm_config, walk_wasm_decls,
  },
  wasm_stem,
};
use crate::{MAX_MANIFEST_FILE_BYTES, ensure};
use cordis_fs::{ConfineError, canonicalize_confined};
use cordis_package_wasm::manifest::sidecar_io::{
  confine_sidecar_with_canon, decode_bundle_envelope, decode_optional_sidecar, normalize_wasm_specifier, read_confined_wasm_bundle, read_confined_wasm_provenance, read_confined_wasm_tuf_bundle,
  validate_confined_wasm_specifier_with_canon,
};
use cordis_package_wasm::{
  VerifiedWasmBundle, WasmComponentDependency, WasmHostError, WasmManifestDependency, WasmPluginLoader, WasmPluginManifest, WasmResourceProfile, WasmSignedEnvelope, is_wasm_path, parse_blake3_hex,
  read_confined_wasm_bundle_if_signed, read_confined_wasm_sidecars, verify_wasm_envelope,
};
use cordis_spec::value::ConfigValue;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use url::Url;
fn herr(c: &'static str, m: impl std::fmt::Display) -> (&'static str, String) {
  (c, m.to_string())
}
type DiskSidecarAndSig = (Option<(PathBuf, WasmPluginManifest)>, Option<PathBuf>);
fn probe_confined_sidecars(wasm_path: &Path, base_dir: Option<&Path>, canon_base: Option<&Path>) -> Result<DiskSidecarAndSig, String> {
  let (base, target) = confine_sidecar_with_canon(wasm_path, base_dir, canon_base, true)?;
  let sidecars = read_confined_wasm_sidecars(target, base.as_deref(), crate::MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES).map_err(|e| e.to_string())?;
  Ok((decode_optional_sidecar(sidecars.manifest_path.as_deref(), sidecars.manifest_bytes.as_deref())?, sidecars.sig_path))
}
#[derive(Clone, Copy)]
struct WorkerCapCliGrants<'a> {
  wasm_inject: &'a [String],
  env_allow_list: &'a [String],
  sql_databases: &'a [String],
  secret_keys: &'a [String],
}
pub fn resolve_worker_wasm_capabilities(
  wasm_inject: &[String], env_allow_list: &[String], effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
) -> Result<cordis_package_wasm::WasmCapabilityCeilingPolicy, String> {
  let grants = WorkerCapCliGrants { wasm_inject, env_allow_list, sql_databases: &[], secret_keys: &[] };
  resolve_worker_wasm_capabilities_with_signed(grants, effective_tree, wasm_manifests, verified_sidecars, &HashSet::new())
}
fn resolve_worker_wasm_capabilities_with_signed(
  grants: WorkerCapCliGrants<'_>, effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
  signed_keys: &HashSet<String>,
) -> Result<cordis_package_wasm::WasmCapabilityCeilingPolicy, String> {
  let cli_inject: Vec<String> = grants.wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect();
  let cli_sql_dbs: Vec<String> = grants.sql_databases.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect();
  let cli_secrets: Vec<String> = grants.secret_keys.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect();
  let cli_extra_caps = (!cli_inject.is_empty() || !cli_sql_dbs.is_empty() || !cli_secrets.is_empty()).then(|| {
    let mut set = cordis_package_wasm::WasmCapabilitySet::deny_all();
    if !cli_inject.is_empty() {
      set = set.with_allowed_inject(cli_inject);
    }
    if !cli_sql_dbs.is_empty() {
      set = set.with_allowed_sql_databases(cli_sql_dbs);
    }
    if !cli_secrets.is_empty() {
      set = set.with_allowed_secrets(cli_secrets.clone()).with_allowed_secret_reveals(cli_secrets);
    }
    set
  });
  let env_allow: HashSet<&str> = grants.env_allow_list.iter().map(String::as_str).map(str::trim).filter(|s| !s.is_empty()).collect();
  let verified_keys: HashSet<&str> = verified_sidecars.iter().flat_map(|(dk, sc)| [Some(sc.name.trim()), dk.as_deref().map(str::trim)]).flatten().filter(|k| !k.is_empty()).collect();
  let mut per_plugin: HashMap<String, cordis_package_wasm::WasmCapabilitySet> = HashMap::new();
  let mut merge_for_key = |k: &str, m: &WasmPluginManifest, add_cli: bool| -> Result<(), String> {
    let false = k.is_empty() else { return Ok(()) };
    let mut filtered = m.clone();
    filtered.allowed_env.retain(|e| env_allow.contains(e.as_str()));
    let mut caps = cordis_package_wasm::WasmCapabilitySet::from_manifest(&filtered).map_err(|e| e.to_string())?;
    if add_cli
      && m.signature.is_none()
      && !signed_keys.contains(k)
      && let Some(ref cli_caps) = cli_extra_caps
    {
      caps = caps.merge(cli_caps);
    }
    per_plugin.entry(k.to_owned()).and_modify(|existing| *existing = existing.merge(&caps)).or_insert(caps);
    Ok(())
  };
  walk_wasm_decls(effective_tree, |decl, _| -> Result<(), String> {
    let stem = is_wasm_path(decl_name(decl)).then(|| wasm_stem(decl_name(decl))).flatten();
    if let Ok(m) = parse_decl_wasm_manifest(decl)
      && !verified_keys.contains(m.name.trim())
    {
      let key = m.name.trim();
      merge_for_key(key, &m, true)?;
      if let Some(s) = stem.filter(|&s| s != key && !verified_keys.contains(s)) {
        merge_for_key(s, &m, true)?;
      }
    }
    if let Some(spec_id) = decl.spec_id().map(str::trim).filter(|s| !s.is_empty())
      && let Some(m) = wasm_manifests.get(spec_id)
      && m.name.trim().is_empty()
      && !verified_keys.contains(spec_id)
      && let Some(s) = stem.filter(|&s| !verified_keys.contains(s))
    {
      merge_for_key(s, m, true)?;
    }
    Ok(())
  })?;
  for (ik, m) in wasm_manifests {
    let (mn, ik) = (m.name.trim(), ik.trim());
    if !verified_keys.contains(mn) && !verified_keys.contains(ik) {
      merge_for_key(mn, m, true)?;
      if ik != mn {
        merge_for_key(ik, m, true)?;
      }
    }
  }
  for (dk, sc) in verified_sidecars {
    let sn = sc.name.trim();
    merge_for_key(sn, sc, false)?;
    if let Some(dk) = dk.as_deref().map(str::trim).filter(|k| !k.is_empty() && *k != sn) {
      merge_for_key(dk, sc, false)?;
    }
  }
  Ok(cordis_package_wasm::WasmCapabilityCeilingPolicy::per_plugin(per_plugin))
}
#[cfg(feature = "hmr")]
pub(crate) fn resolve_wasm_manifest_from_preread(
  (name, decl): (&str, &ConfigValue), loader: &WasmPluginLoader, preloaded: Option<&WasmPluginManifest>, disk_sidecar: Option<(PathBuf, WasmPluginManifest)>, detached_sig: Option<&Path>,
  cli_inject: &[String], ignore_decl_id: bool,
) -> Result<WasmPluginManifest, (&'static str, String)> {
  finalize_wasm_manifest((name, decl), Some(loader), preloaded, disk_sidecar, cli_inject, detached_sig.map(Path::to_path_buf), (false, ignore_decl_id))
}
pub(crate) fn validate_manifest_policy(loader: &WasmPluginLoader, manifest: &WasmPluginManifest) -> Result<cordis_package_wasm::WasmResourceLimits, WasmHostError> {
  let limits = loader.resolve_manifest_limits(manifest)?;
  loader.resolve_manifest_wasi_policy(manifest)?;
  loader.resolve_manifest_fs_root(manifest)?;
  Ok(limits)
}
pub(crate) fn load_cli_wasm_dependencies(raw_deps: &[String], base_dir: &Path, max_wasm_bytes: usize, load_provenance: bool, load_tuf: bool) -> Result<Vec<WasmComponentDependency>, String> {
  if raw_deps.is_empty() {
    return Ok(Vec::new());
  }
  let mut out = Vec::with_capacity(raw_deps.len());
  for raw in raw_deps {
    let clean = normalize_wasm_specifier(raw);
    ensure(!clean.is_empty() && !clean.contains('\0') && is_wasm_path(clean), || format!("invalid `--dep` path `{raw}`: expected a .wasm file"))?;
    let dep_path = cordis_fs::resolve_relative_path(base_dir, clean);
    let dep_name = dep_path.file_stem().and_then(|s| s.to_str()).map(str::trim).filter(|s| !s.is_empty()).unwrap_or("wasm-dep").to_owned();
    out.push(load_wasm_dependency_from_path(dep_name, &dep_path, None, None, max_wasm_bytes, load_provenance, load_tuf)?);
  }
  Ok(out)
}
pub(crate) fn load_manifest_wasm_dependencies(
  deps: &[WasmManifestDependency], manifest_dir: &Path, max_wasm_bytes: usize, load_provenance: bool, load_tuf: bool,
) -> Result<Vec<WasmComponentDependency>, String> {
  if deps.is_empty() {
    return Ok(Vec::new());
  }
  let canon_dir = std::fs::canonicalize(manifest_dir).map_err(|e| format!("failed to canonicalize wasm manifest dependency directory {}: {e}", manifest_dir.display()))?;
  let mut out = Vec::with_capacity(deps.len());
  for entry in deps {
    entry.validate().map_err(|e| e.to_string())?;
    let clean = normalize_wasm_specifier(&entry.path);
    ensure(!clean.is_empty() && !clean.contains('\0'), || format!("wasm dependency `{}` path `{}` is invalid", entry.name, entry.path))?;
    ensure(!clean.as_bytes().get(..5).is_some_and(|b| b.eq_ignore_ascii_case(b"file:")), || {
      format!("wasm dependency `{}` path `{}` must be relative to {}", entry.name, entry.path, manifest_dir.display())
    })?;
    let rel = Path::new(clean);
    ensure(!cordis_fs::has_traversal_or_abs(rel), || format!("wasm dependency `{}` path `{}` escapes manifest directory {}", entry.name, entry.path, manifest_dir.display()))?;
    ensure(is_wasm_path(clean), || format!("wasm dependency `{}` path `{}` must be a .wasm file", entry.name, entry.path))?;
    out.push(load_wasm_dependency_from_path(entry.name.trim().to_owned(), rel, Some(&canon_dir), entry.expected_blake3.clone(), max_wasm_bytes, load_provenance, load_tuf)?);
  }
  Ok(out)
}
fn load_wasm_dependency_from_path(
  name: String, target_path: &Path, confined_base: Option<&Path>, expected_blake3: Option<String>, max_wasm_bytes: usize, load_provenance: bool, load_tuf: bool,
) -> Result<WasmComponentDependency, String> {
  let bundle = read_confined_wasm_bundle(target_path, confined_base, max_wasm_bytes, crate::MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES)
    .map_err(|e| format!("failed to load wasm dependency `{name}`: {e}"))?;
  let sidecar = decode_optional_sidecar(bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref())?;
  let sidecar_manifest = sidecar.as_ref().map(|(_, m)| m);
  let envelope = decode_bundle_envelope(bundle.sig_bytes.as_deref(), sidecar_manifest).map_err(|e| format!("failed to decode wasm dependency signature for `{name}`: {e}"))?;
  let provenance = if load_provenance {
    match read_confined_wasm_provenance(target_path, confined_base, cordis_package_wasm::MAX_DSSE_ENVELOPE_BYTES) {
      Ok(Some((p, prov_bytes))) => {
        let json = std::str::from_utf8(&prov_bytes).map_err(|e| format!("invalid provenance UTF-8 {}: {e}", p.display()))?;
        let env = cordis_package_wasm::DsseEnvelope::from_json(json).map_err(|e| format!("invalid provenance envelope {}: {e}", p.display()))?;
        Some(env)
      }
      Ok(None) => None,
      Err(e) => return Err(format!("failed to read wasm dependency provenance for `{name}`: {e}")),
    }
  } else {
    None
  };
  let tuf_metadata = if load_tuf { read_confined_wasm_tuf_bundle(&bundle.wasm_path).map_err(|e| format!("failed to read wasm dependency TUF metadata for `{name}`: {e}"))? } else { None };
  if let Some(m) = sidecar_manifest {
    let sidecar_name = m.name.trim();
    if !sidecar_name.is_empty() && sidecar_name != name {
      return Err(format!("wasm dependency `{name}` sidecar manifest declares mismatched name `{sidecar_name}`"));
    }
  }
  let expected_blake3 = expected_blake3.or_else(|| sidecar_manifest.and_then(|m| m.expected_blake3.clone()));
  let mut dep = WasmComponentDependency::new(name, bundle.wasm_bytes);
  if let Some(m) = sidecar_manifest {
    dep = dep.with_manifest_digest(cordis_package_wasm::manifest_canonical_digest(m));
  }
  if let Some(env) = envelope {
    dep = dep.with_envelope(env);
  }
  if let Some(prov) = provenance {
    dep = dep.with_provenance(prov);
  }
  if let Some(tuf) = tuf_metadata {
    dep = dep.with_tuf_metadata(tuf);
  }
  if let Some(hex) = expected_blake3 {
    dep = dep.with_expected_blake3(hex);
  }
  Ok(dep)
}
pub(crate) async fn read_confined_provenance_async(wasm_path: PathBuf, base_dir: Option<PathBuf>) -> Result<Option<cordis_package_wasm::DsseEnvelope>, String> {
  crate::blocking(
    move || match read_confined_wasm_provenance(&wasm_path, base_dir.as_deref(), cordis_package_wasm::MAX_DSSE_ENVELOPE_BYTES) {
      Ok(Some((p, prov_bytes))) => {
        let json = std::str::from_utf8(&prov_bytes).map_err(|e| format!("invalid provenance UTF-8 {}: {e}", p.display()))?;
        let prov_env = cordis_package_wasm::DsseEnvelope::from_json(json).map_err(|e| format!("invalid provenance envelope {}: {e}", p.display()))?;
        Ok(Some(prov_env))
      }
      Ok(None) => Ok(None),
      Err(e) => Err(e.to_string()),
    },
    |e| format!("provenance read task failed: {e}"),
  )
  .await
}
pub(crate) async fn read_confined_tuf_bundle_async(wasm_path: PathBuf) -> Result<Option<cordis_package_wasm::TufMetadataBundle>, String> {
  crate::blocking(move || read_confined_wasm_tuf_bundle(&wasm_path).map_err(|e| e.to_string()), |e| format!("TUF metadata read task failed: {e}")).await
}
fn resolve_confined_wasm_path(spec: &str, base_dir: Option<&Path>, canon_base: Option<&Path>) -> Result<PathBuf, String> {
  let clean = normalize_wasm_specifier(spec);
  let Some(base) = base_dir else {
    return if clean.starts_with("file://") {
      Url::parse(clean).map_err(|e| format!("INVALID_WASM_URL: `{spec}`: {e}"))?.to_file_path().map_err(|()| format!("INVALID_WASM_URL: `{spec}`"))
    } else {
      Ok(PathBuf::from(clean))
    };
  };
  let (_, rel) = validate_confined_wasm_specifier_with_canon(base, canon_base, spec)?;
  let res = canon_base.map_or_else(|| canonicalize_confined(base, &base.join(&rel), false), |cb| cordis_fs::canonicalize_under_canon_root(cb, &cb.join(&rel), false));
  res.map_err(|e| match e {
    ConfineError::BaseIo(io) => format!("canonicalize {}: {io}", base.display()),
    ConfineError::TargetIo(io) => format!("canonicalize `{spec}`: {io}"),
    ConfineError::Escapes => format!("`{spec}` escapes {}", base.display()),
  })
}
fn resolve_wasm_manifest_with_sidecar_override(
  (path, name, decl): (&Path, &str, &ConfigValue), (base_dir, canon_base): (Option<&Path>, Option<&Path>), loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>,
  verified_sidecar: Option<Option<&WasmPluginManifest>>, cli_inject: &[String], ignore_decl_id: bool,
) -> Result<WasmPluginManifest, (&'static str, String)> {
  let (disk, detached_sig) = match verified_sidecar {
    Some(Some(vs)) => (Some((path.to_path_buf(), vs.clone())), vs.signature.is_none().then(|| cordis_package_wasm::wasm_signature_sidecar_path(path))),
    Some(None) => (None, Some(cordis_package_wasm::wasm_signature_sidecar_path(path))),
    None => probe_confined_sidecars(path, base_dir, canon_base).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?,
  };
  finalize_wasm_manifest((name, decl), loader, preloaded, disk, cli_inject, detached_sig, (verified_sidecar.is_some(), ignore_decl_id))
}
pub(crate) fn prepare_wasm_decl_with_verified(
  decl: &ConfigValue, name: &str, base: (Option<&Path>, Option<&Path>), loader: Option<&WasmPluginLoader>, manifest_registry: &WasmManifestRegistry,
  verified_manifests: &HashMap<PathBuf, Option<WasmPluginManifest>>, cli_inject: &[String],
) -> Result<(PathBuf, WasmPluginManifest), (&'static str, String)> {
  parse_decl_wasi_http_routes(decl).map_err(|e| herr("WASI_HTTP_ROUTE_INVALID", e))?;
  let messaging_topics = parse_decl_wasi_messaging_topics(decl).map_err(|e| herr("WASI_MESSAGING_TOPIC_INVALID", e))?;
  decl.get("config").map_or(Ok(()), |cfg| config_value_to_wire(cfg).map(|_| ()).map_err(|e| herr("WASM_CONFIG_ENCODE_FAILED", e)))?;
  let path = resolve_confined_wasm_path(name, base.0, base.1).map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
  let (preloaded, verified) = (manifest_registry.resolve(decl.spec_id(), name), verified_manifests.get(&path).map(Option::as_ref));
  let ignore_decl_id = decl.spec_id().is_some_and(|id| manifest_registry.is_synthetic_cli_id(id));
  let manifest = resolve_wasm_manifest_with_sidecar_override((&path, name, decl), base, loader, preloaded, verified, cli_inject, ignore_decl_id)?;
  validate_decl_wasi_messaging_topics(&messaging_topics, &manifest).map_err(|e| herr("WASI_MESSAGING_TOPIC_DENIED", e))?;
  Ok((path, manifest))
}
fn resolve_worker_wasm_profile(
  explicit: Option<WasmResourceProfile>, effective_tree: &[ConfigValue], wasm_manifests: &WasmManifestRegistry, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
) -> WasmResourceProfile {
  use WasmResourceProfile as P;
  let None = explicit else { return explicit.unwrap_or(P::Minimal) };
  let rank = |p| match p {
    P::Minimal => 0u8,
    P::Standard => 1,
    P::Polyglot => 2,
  };
  let verified_keys: HashSet<&str> = verified_sidecars.iter().flat_map(|(dk, sc)| [Some(sc.name.trim()), dk.as_deref().map(str::trim)]).flatten().filter(|k| !k.is_empty()).collect();
  let mut hi = verified_sidecars
    .iter()
    .map(|(_, m)| m)
    .chain(wasm_manifests.all_manifests().filter(|(ik, m)| !verified_keys.contains(m.name.trim()) && !verified_keys.contains(ik.trim())).map(|(_, m)| m))
    .filter_map(|m| m.profile)
    .max_by_key(|&p| rank(p))
    .unwrap_or(P::Minimal);
  _ = walk_wasm_decls(effective_tree, |decl, es| -> Result<(), ()> {
    let name = decl_name(decl);
    let spec_id = decl.spec_id().map(str::trim).filter(|s| !s.is_empty());
    let stem = is_wasm_path(name).then(|| wasm_stem(name)).flatten();
    if !spec_id.is_some_and(|id| verified_keys.contains(id)) && !stem.is_some_and(|s| verified_keys.contains(s)) {
      es.get("profile").and_then(ConfigValue::as_str).and_then(P::parse).filter(|&p| rank(p) > rank(hi)).into_iter().for_each(|p| hi = p);
    }
    Ok(())
  });
  hi
}
fn detached_sig_suffix(det: Option<&Path>) -> String {
  det.map_or_else(String::new, |p| format!(" (detached signature {})", p.display()))
}
fn finalize_wasm_manifest(
  (name, decl): (&str, &ConfigValue), loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>, disk_sidecar: Option<(PathBuf, WasmPluginManifest)>, cli_inject: &[String],
  detached_sig: Option<PathBuf>, (disk_verified, ignore_decl_id): (bool, bool),
) -> Result<WasmPluginManifest, (&'static str, String)> {
  let sig_for = |m: &WasmPluginManifest, is_disk: bool| {
    if m.signature.is_some() { (true, None) } else { detached_sig.as_ref().map_or((is_disk && disk_verified, None), |p| (true, Some(p.clone()))) }
  };
  let (effective_sidecar, (is_signed, det_path)) = match (disk_sidecar, preloaded) {
    (Some((sp, sc)), Some(pm)) => match sig_for(&sc, true) {
      (true, det) => {
        ensure(*pm == sc, || herr("INVALID_WASM_MANIFEST", format!("manifest for `{name}` cannot alter signed sidecar {}{}", sp.display(), detached_sig_suffix(det.as_deref()))))?;
        (Some((sp, sc)), (true, det))
      }
      (false, _) => (Some((PathBuf::from("<cli-manifest>"), pm.clone())), sig_for(pm, false)),
    },
    (Some((sp, sc)), None) => {
      let sig = sig_for(&sc, true);
      (Some((sp, sc)), sig)
    }
    (None, Some(pm)) => (Some((PathBuf::from("<cli-manifest>"), pm.clone())), sig_for(pm, false)),
    (None, None) => (None, (detached_sig.is_some(), detached_sig)),
  };
  let mut manifest = resolve_decl_wasm_manifest_with_sidecar(decl, effective_sidecar, is_signed, det_path.as_deref(), ignore_decl_id).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
  if !is_signed && manifest.signature.is_none() && !cli_inject.is_empty() {
    manifest.inject.extend(cli_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned));
    manifest.validate().map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
  }
  manifest.config_schema.as_ref().map_or(Ok(()), |s| validate_decl_wasm_config(name, decl.get("config"), s).map_err(|e| herr("INVALID_WASM_CONFIG", e)))?;
  loader.map_or(Ok(()), |l| validate_manifest_policy(l, &manifest).map(|_| ()).map_err(|e| herr("WASM_POLICY_DENIED", e)))?;
  Ok(manifest)
}
#[derive(Clone, Copy)]
pub(crate) enum ManifestCheckMode {
  Strict,
  Explicit,
  WithFallback,
}
pub(crate) fn verify_wasm_bundle_envelope(
  store: &cordis_package_wasm::TrustStore, wp: &Path, wasm_bytes: &[u8], envelope: &WasmSignedEnvelope, manifest: Option<&WasmPluginManifest>, expected_name: Option<&str>, mode: ManifestCheckMode,
) -> Result<cordis_package_wasm::VerifiedWasmArtifact, WasmHostError> {
  if let Some(hex) = manifest.and_then(|m| m.expected_blake3.as_ref()) {
    let (expected, actual) = (parse_blake3_hex(hex)?, cordis_integrity::blake3_hash(wasm_bytes));
    let true = actual == expected else { return Err(WasmHostError::DigestMismatch { expected, actual }) };
  }
  let false = (envelope.body.manifest_digest.is_none() && manifest.is_some_and(WasmPluginManifest::has_policy_overrides)) else {
    return Err(WasmHostError::InvalidManifest(format!("signed wasm plugin {} has sidecar manifest policy overrides not bound by manifest_digest", wp.display())));
  };
  let fallback = (matches!(mode, ManifestCheckMode::WithFallback) && manifest.is_none() && envelope.body.manifest_digest.is_some()).then(|| WasmPluginManifest::new(expected_name.unwrap_or_default()));
  let check = (matches!(mode, ManifestCheckMode::Explicit) || envelope.body.manifest_digest.is_some()).then_some(manifest.or(fallback.as_ref())).flatten();
  verify_wasm_envelope(store, wasm_bytes, envelope, expected_name, check)
}
pub(crate) struct BootWasmPolicy {
  pub effective_profile: WasmResourceProfile,
  pub capabilities: cordis_package_wasm::WasmCapabilityCeilingPolicy,
  pub sidecar_manifests: Vec<(Option<String>, WasmPluginManifest)>,
  pub verified_boot: HashMap<PathBuf, VerifiedWasmBundle>,
}
struct BootSidecarLoader<'a> {
  cfg_dir: &'a Path,
  canon_cfg: Option<PathBuf>,
  trust_store: &'a cordis_package_wasm::TrustStore,
  max_wasm_bytes: usize,
  verified_boot: HashMap<PathBuf, VerifiedWasmBundle>,
  unsigned_paths: HashSet<PathBuf>,
}
impl BootSidecarLoader<'_> {
  fn load(&mut self, raw: &str, explicit_id: Option<&str>, preloaded: Option<&WasmPluginManifest>) -> Result<Option<PathBuf>, String> {
    let canon_cfg = match &self.canon_cfg {
      Some(c) => c.as_path(),
      None => self.canon_cfg.insert(std::fs::canonicalize(self.cfg_dir).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", self.cfg_dir.display()))?).as_path(),
    };
    let wp = cordis_fs::resolve_relative_path(self.cfg_dir, normalize_wasm_specifier(raw));
    let (canon_dir, target) = confine_sidecar_with_canon(&wp, Some(self.cfg_dir), Some(canon_cfg), false)?;
    let expected_canon = canon_dir.as_deref().and_then(|cb| cordis_fs::normalize_confined_rel_path(target).map(|r| cb.join(r)));
    let has_preloaded_sig = preloaded.is_some_and(|m| m.signature.is_some());
    let verify_err = |msg: &dyn std::fmt::Display| format!("wasm signature verification failed for {}: {msg}", wp.display());
    let conflict_err = |sp: &Path, det: Option<&Path>| verify_err(&format!("preloaded manifest conflicts with signed sidecar {}{}", sp.display(), detached_sig_suffix(det)));
    if let Some(ref key_path) = expected_canon {
      if let Some(existing) = self.verified_boot.get(key_path) {
        let baseline = if let Some(ref sp) = existing.manifest_path {
          if preloaded.is_some_and(|pm| existing.manifest.as_ref() != Some(pm)) {
            let det = existing.manifest.as_ref().is_some_and(|m| m.signature.is_none()).then(|| cordis_package_wasm::wasm_signature_sidecar_path(&wp));
            return Err(conflict_err(sp, det.as_deref()));
          }
          existing.manifest.as_ref()
        } else {
          preloaded
        };
        let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&wp, None, baseline, explicit_id);
        if let Some(exp) = expected_name.as_deref().filter(|&n| existing.envelope.body.plugin_name.as_deref() != Some(n)) {
          return Err(verify_err(&WasmHostError::PluginNameMismatch { expected: exp.to_owned(), actual: existing.envelope.body.plugin_name.clone() }));
        }
        if existing.manifest_path.is_none() && baseline != existing.manifest.as_ref() {
          verify_wasm_bundle_envelope(self.trust_store, &wp, &existing.wasm_bytes, &existing.envelope, baseline, expected_name.as_deref(), ManifestCheckMode::WithFallback)
            .map_err(|e| verify_err(&e))?;
        }
        return Ok(Some(key_path.clone()));
      }
      let false = (!has_preloaded_sig && self.unsigned_paths.contains(key_path)) else { return Ok(None) };
    }
    let Some(bundle) =
      read_confined_wasm_bundle_if_signed(target, canon_dir.as_deref(), self.max_wasm_bytes, crate::MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, has_preloaded_sig).map_err(|e| e.to_string())?
    else {
      expected_canon.filter(|_| !has_preloaded_sig).into_iter().for_each(|kp| _ = self.unsigned_paths.insert(kp));
      return Ok(None);
    };
    let disk_sidecar = decode_optional_sidecar(bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref())?;
    let baseline = disk_sidecar.as_ref().map(|(_, m)| m.clone()).or_else(|| preloaded.cloned());
    let Some(envelope) =
      decode_bundle_envelope(bundle.sig_bytes.as_deref(), baseline.as_ref()).map_err(|e| format!("failed to decode wasm signature {}: {e}", bundle.sig_path.as_deref().unwrap_or(&wp).display()))?
    else {
      return Ok(None);
    };
    if let Some((sp, sc)) = &disk_sidecar
      && preloaded.is_some_and(|pm| pm != sc)
    {
      return Err(conflict_err(sp, bundle.sig_path.as_deref()));
    }
    let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&wp, None, baseline.as_ref(), explicit_id);
    let v =
      verify_wasm_bundle_envelope(self.trust_store, &wp, &bundle.wasm_bytes, &envelope, baseline.as_ref(), expected_name.as_deref(), ManifestCheckMode::WithFallback).map_err(|e| verify_err(&e))?;
    let (manifest_digest, signer_key_id) = (baseline.as_ref().map(cordis_package_wasm::manifest_canonical_digest), v.signer_key_id.unwrap_or(envelope.key_id));
    let wasm_path = if canon_dir.is_some() { bundle.wasm_path } else { std::fs::canonicalize(&bundle.wasm_path).unwrap_or(bundle.wasm_path) };
    let b = VerifiedWasmBundle {
      wasm_path: wasm_path.clone(),
      wasm_bytes: bundle.wasm_bytes,
      digest: v.digest,
      signer_key_id,
      envelope,
      manifest_path: bundle.manifest_path,
      manifest: baseline,
      manifest_digest,
    };
    self.verified_boot.insert(wasm_path.clone(), b);
    Ok(Some(wasm_path))
  }
}
pub(crate) fn prepare_boot_wasm_policy(
  cfg: &crate::config::WorkerConfig, wasm_manifests: &WasmManifestRegistry, cfg_dir: &Path, effective_tree: &[ConfigValue], trust_store: Option<&cordis_package_wasm::TrustStore>,
  max_wasm_bytes: usize,
) -> Result<BootWasmPolicy, String> {
  let (mut sidecar_manifests, mut signed_no_sidecar_keys, mut verified_boot) = (Vec::new(), HashSet::new(), HashMap::new());
  if let Some(store) = trust_store {
    let mut loader = BootSidecarLoader { cfg_dir, canon_cfg: None, trust_store: store, max_wasm_bytes, verified_boot: HashMap::new(), unsigned_paths: HashSet::new() };
    let mut record = |raw: &str, explicit_id: Option<&str>, preloaded: Option<&WasmPluginManifest>, decl_key: Option<String>| -> Result<(), String> {
      if let Some(path) = loader.load(raw, explicit_id, preloaded)?
        && let Some(bundle) = loader.verified_boot.get(&path)
      {
        if let Some(m) = &bundle.manifest {
          sidecar_manifests.push((decl_key, m.clone()));
        } else {
          signed_no_sidecar_keys.extend([decl_key.as_deref(), bundle.envelope.body.plugin_name.as_deref()].into_iter().flatten().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned));
        }
      }
      Ok(())
    };
    walk_wasm_decls(effective_tree, |decl, es| -> Result<(), String> {
      if let Some(name) = es.get("name").and_then(ConfigValue::as_str).filter(|n| is_wasm_path(n)) {
        let (spec_id, stem) = (decl.spec_id().map(str::trim).filter(|s| !s.is_empty()), wasm_stem(name).map(str::to_owned));
        let explicit_id = spec_id.filter(|id| !wasm_manifests.is_synthetic_cli_id(id));
        let preloaded = wasm_manifests.resolve(spec_id, name);
        record(name, explicit_id, preloaded, explicit_id.map(str::to_owned).or(stem))?;
      }
      Ok(())
    })?;
    verified_boot = loader.verified_boot;
  }
  let effective_profile = resolve_worker_wasm_profile(cfg.wasm_profile, effective_tree, wasm_manifests, &sidecar_manifests);
  let flat_manifests = wasm_manifests.to_flat_map();
  let secret_keys: Vec<String> = cfg.secrets.iter().map(|(k, _)| k.clone()).collect();
  let grants = WorkerCapCliGrants { wasm_inject: &cfg.wasm_inject, env_allow_list: &cfg.env_allow, sql_databases: &cfg.sql_databases, secret_keys: &secret_keys };
  let capabilities = resolve_worker_wasm_capabilities_with_signed(grants, effective_tree, &flat_manifests, &sidecar_manifests, &signed_no_sidecar_keys)?;
  Ok(BootWasmPolicy { effective_profile, capabilities, sidecar_manifests, verified_boot })
}
pub(crate) fn build_cli_wasm_inserts(
  wasm_plugins: &[String], wasm_manifests: &[String], wasm_inject: &[String], wasm_preopened_dirs: &[cordis_package_wasm::WasmWasiPreopenDir], base_dir: &Path, cfg_dir: &Path,
) -> Result<(Vec<ConfigValue>, WasmManifestRegistry), String> {
  let (mut manifests, mut manifest_dirs, mut manifests_by_name) = (Vec::with_capacity(wasm_manifests.len()), Vec::with_capacity(wasm_manifests.len()), HashMap::with_capacity(wasm_manifests.len()));
  for raw in wasm_manifests {
    let resolved_path = cordis_fs::resolve_relative_path(base_dir, raw);
    let manifest = load_wasm_manifest_file(&resolved_path)?;
    ensure(manifest.name.is_empty() || manifests_by_name.insert(manifest.name.clone(), manifests.len()).is_none(), || format!("duplicate --wasm-manifest name {:?}", manifest.name))?;
    manifest_dirs.push(resolved_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(base_dir).to_path_buf());
    manifests.push(manifest);
  }
  let trimmed_inject: Vec<&str> = wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
  let mut registry = WasmManifestRegistry::default();
  if wasm_plugins.is_empty() {
    for (i, (m, dir)) in manifests.into_iter().zip(manifest_dirs).enumerate() {
      let name = m.name.trim();
      ensure(!name.is_empty(), || format!("unnamed --wasm-manifest {:?} cannot match any cordis.yml plugin without a non-empty `name`", wasm_manifests.get(i).map_or("<unnamed>", String::as_str)))?;
      registry.manifest_dirs.insert(name.to_owned(), dir);
      registry.by_stem.insert(name.to_owned(), m);
    }
    return Ok((Vec::new(), registry));
  }
  let (mut used, mut matched_indices) = (vec![false; manifests.len()], vec![None; wasm_plugins.len()]);
  for (idx, raw) in wasm_plugins.iter().enumerate() {
    if let Some(&m) = wasm_stem(raw).and_then(|st| manifests_by_name.get(st)).filter(|&&i| !used[i]) {
      (used[m], matched_indices[idx]) = (true, Some(m));
    }
  }
  if manifests.len() == wasm_plugins.len() {
    let mut rem = used.iter().enumerate().filter_map(|(i, &u)| (!u).then_some(i)).collect::<Vec<_>>().into_iter();
    matched_indices.iter_mut().filter(|s| s.is_none()).for_each(|slot| rem.next().into_iter().for_each(|m| (used[m], *slot) = (true, Some(m))));
  }
  if let Some(u) = used.iter().position(|&u| !u) {
    let label = if manifests[u].name.is_empty() { wasm_manifests.get(u).map_or("<unnamed>", String::as_str) } else { manifests[u].name.as_str() };
    return Err(format!("unmatched --wasm-manifest {label:?} does not match any --wasm plugin"));
  }
  let (canon_cfg_dir, mut inserts) = (std::fs::canonicalize(cfg_dir).ok(), Vec::with_capacity(wasm_plugins.len()));
  for (idx, raw) in wasm_plugins.iter().enumerate() {
    let p = Path::new(normalize_wasm_specifier(raw));
    let rel_if_abs = |cb: &Path| cordis_fs::canonicalize_under_canon_root(cb, p, true).ok().and_then(|cp| cp.strip_prefix(cb).ok().map(|r| r.to_string_lossy().replace('\\', "/")));
    let specifier = p.is_absolute().then(|| canon_cfg_dir.as_deref().and_then(rel_if_abs)).flatten().unwrap_or_else(|| raw.clone());
    let matched = matched_indices[idx].map(|m_idx| (&manifests[m_idx], &manifest_dirs[m_idx]));
    let (plugin_id, is_synthetic) = matched.filter(|(m, _)| !m.name.is_empty()).map_or_else(|| (format!("cli-wasm-{idx}"), true), |(m, _)| (m.name.clone(), false));
    if is_synthetic {
      registry.synthetic_cli_ids.insert(plugin_id.clone());
    }
    let mut fields = vec![("id".into(), ConfigValue::String(plugin_id.clone())), ("name".into(), ConfigValue::String(specifier.clone()))];
    let push_inject = |fields: &mut Vec<(String, ConfigValue)>, mut base: Vec<String>| {
      let mut seen: HashSet<String> = base.iter().cloned().collect();
      base.extend(trimmed_inject.iter().filter(|&&svc| seen.insert(svc.to_owned())).map(|&svc| svc.to_owned()));
      (!base.is_empty()).then(|| fields.push(("inject".into(), ConfigValue::Array(base.into_iter().map(ConfigValue::String).collect()))));
    };
    let probe_spec = |cc: Option<&Path>| -> Result<DiskSidecarAndSig, String> {
      if crate::signing::is_oci_plugin_ref(&specifier) {
        return Ok((None, None));
      }
      let (_, rel) = validate_confined_wasm_specifier_with_canon(cfg_dir, cc, &specifier)?;
      probe_confined_sidecars(&rel, Some(cfg_dir), cc)
    };
    if let Some((m, m_dir)) = matched {
      if !trimmed_inject.is_empty() && (m.signature.is_some() || canon_cfg_dir.as_deref().map_or(Ok::<_, String>(false), |cc| Ok(probe_spec(Some(cc))?.1.is_some()))?) {
        let mut base: Vec<String> = m.inject.iter().cloned().collect();
        _ = (base.sort(), push_inject(&mut fields, base));
      }
      registry.manifest_dirs.insert(plugin_id.clone(), m_dir.clone());
      registry.by_decl_id.insert(plugin_id, m.clone());
    } else {
      push_inject(&mut fields, Vec::new());
      if !wasm_preopened_dirs.is_empty() && matches!(probe_spec(canon_cfg_dir.as_deref())?, (None, None)) {
        let s = |v: &str| ConfigValue::String(v.into());
        let dirs = wasm_preopened_dirs
          .iter()
          .map(|d| {
            let mode = if matches!(d.mode, cordis_package_wasm::WasmWasiPreopenMode::ReadOnly) { "read_only" } else { "read_write" };
            ConfigValue::object(vec![("host_path".into(), s(&d.host_path)), ("guest_path".into(), s(&d.guest_path)), ("mode".into(), s(mode))])
          })
          .collect();
        let wasi = ConfigValue::object(vec![
          ("stdio_mode".into(), s("bounded_logger")),
          ("allow_stdout".into(), ConfigValue::Bool(true)),
          ("allow_stderr".into(), ConfigValue::Bool(true)),
          ("preopened_dirs".into(), ConfigValue::Array(dirs)),
        ]);
        fields.push(("wasi".into(), wasi));
      }
    }
    inserts.push(ConfigValue::object(fields));
  }
  Ok((inserts, registry))
}
