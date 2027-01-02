use super::transport::OciClient;
use super::{OciDescriptor, OciLoginOutput, OciLogoutOutput, OciManifest, OciPullOutput, OciPushOutput, PulledOciManifest};
use crate::cli::{OciLoginOptions, OciLogoutOptions, OciPullOptions, OciPushOptions};
use crate::oci::auth::{StoredCredentialTarget, erase_credentials, normalize_registry_server, resolve_stored_credentials, store_credentials};
use crate::oci::{
  OCI_EMPTY_CONFIG_BYTES, OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_MANIFEST_LAYER_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE, OCI_PROVENANCE_LAYER_MEDIA_TYPE, OCI_SIG_LAYER_MEDIA_TYPE,
  OCI_TUF_SNAPSHOT_LAYER_MEDIA_TYPE, OCI_TUF_TARGETS_LAYER_MEDIA_TYPE, OCI_TUF_TIMESTAMP_LAYER_MEDIA_TYPE, OCI_WASM_LAYER_MEDIA_TYPE, OciReference, RegistryCredentials, sha256_digest,
};
use crate::runtime::{build_runtime_trust_store, build_slsa_provenance_policy};
use crate::signing::write_file_atomic;
use crate::wasm_host::{ManifestCheckMode, load_wasm_manifest_file, verify_wasm_bundle_envelope};
use crate::{MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, encode_postcard};
use cordis_fs::{create_dir_all_nofollow, non_empty_parent, read_bounded_bytes, resolve_relative_path};
use cordis_http::{Bytes, RequestBody};
use cordis_package_wasm::manifest::sidecar_io::{decode_bundle_envelope, decode_optional_sidecar, find_wasm_sidecar_manifest};
use cordis_package_wasm::{
  DsseEnvelope, MAX_DSSE_ENVELOPE_BYTES, MAX_TUF_METADATA_BYTES, SlsaProvenancePolicy, TUF_SNAPSHOT_FILENAME, TUF_TARGETS_FILENAME, TUF_TIMESTAMP_FILENAME, TufMetadataBundle, update_tuf_state_locked,
  validate_wasm_component_header, verify_tuf_bundle_for_wasm_at, verify_wasm_slsa_provenance, wasm_provenance_sidecar_path, wasm_signature_sidecar_path,
};
use futures_util::future::try_join_all;
use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};

fn oci_manifest_sidecar_path(wasm_path: &Path) -> PathBuf {
  cordis_integrity::sidecar_path_for(wasm_path, "postcard")
}

fn oci_manifest_sidecar_candidates(wasm_path: &Path) -> [PathBuf; 3] {
  let primary = oci_manifest_sidecar_path(wasm_path);
  let stem_sidecar = wasm_path.with_extension("manifest.postcard");
  let legacy_bin = cordis_integrity::sidecar_path_for(wasm_path, "manifest.bin");
  [primary, stem_sidecar, legacy_bin]
}

fn remove_stale_sidecar(path: &Path, label: &str) -> Result<(), String> {
  match std::fs::remove_file(path) {
    Ok(()) => Ok(()),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(e) => Err(format!("failed to remove stale {label} `{}`: {e}", path.display())),
  }
}

fn resolve_cache_dir(explicit: Option<&str>, base_dir: &Path) -> Option<PathBuf> {
  if let Some(p) = explicit {
    return Some(resolve_relative_path(base_dir, p));
  }
  if let Ok(v) = std::env::var("CORDIS_CACHE_DIR")
    && !v.trim().is_empty()
  {
    return Some(PathBuf::from(v));
  }
  if let Ok(v) = std::env::var("XDG_CACHE_HOME")
    && !v.trim().is_empty()
  {
    return Some(PathBuf::from(v).join("cordis"));
  }
  std::env::var("HOME").ok().filter(|v| !v.trim().is_empty()).map(|h| PathBuf::from(h).join(".cache/cordis"))
}

fn read_password_from_stdin() -> Result<String, String> {
  let mut buf = String::new();
  std::io::stdin().lock().take(4096).read_to_string(&mut buf).map_err(|e| format!("failed to read password from stdin: {e}"))?;
  Ok(buf.trim_end_matches(['\r', '\n']).to_owned())
}

type ResolvedAuth = (Option<RegistryCredentials>, Option<String>);

async fn resolve_explicit_auth(username: Option<&str>, password_stdin: bool, token_env: Option<&str>) -> Result<Option<ResolvedAuth>, String> {
  if password_stdin && token_env.is_some() {
    return Err("cannot use `--password-stdin` and `--token-env` together".to_owned());
  }
  if let Some(var) = token_env {
    let val = std::env::var(var).map_err(|_| format!("environment variable `{var}` referenced by `--token-env` is not set"))?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
      return Err(format!("environment variable `{var}` referenced by `--token-env` is empty"));
    }
    if let Some(user) = username.map(str::trim).filter(|u| !u.is_empty()) {
      return Ok(Some((Some(RegistryCredentials { username: user.to_owned(), password: trimmed.to_owned() }), None)));
    }
    return Ok(Some((None, Some(trimmed.to_owned()))));
  }
  if password_stdin {
    let user = username.map(str::trim).filter(|u| !u.is_empty()).ok_or_else(|| "`--password-stdin` requires a non-empty `--username <user>`".to_owned())?;
    let pw = crate::blocking(read_password_from_stdin, |e| format!("stdin password read task failed: {e}")).await?;
    return Ok(Some((Some(RegistryCredentials { username: user.to_owned(), password: pw }), None)));
  }
  Ok(None)
}

async fn resolve_auth(registry: &str, username: Option<&str>, password_stdin: bool, token_env: Option<&str>) -> Result<ResolvedAuth, String> {
  if let Some(explicit) = resolve_explicit_auth(username, password_stdin, token_env).await? {
    return Ok(explicit);
  }
  if let Some(mut creds) = resolve_stored_credentials(registry, None).await? {
    if let Some(user) = username.map(str::trim).filter(|u| !u.is_empty()) {
      creds.username = user.to_owned();
      return Ok((Some(creds), None));
    }
    if creds.username.is_empty() && !creds.password.is_empty() {
      return Ok((None, Some(creds.password)));
    }
    return Ok((Some(creds), None));
  }
  Ok((None, None))
}

fn discover_optional_file(explicit: Option<&str>, base_dir: &Path, candidates: &[PathBuf]) -> Option<PathBuf> {
  if let Some(raw) = explicit {
    return Some(resolve_relative_path(base_dir, raw));
  }
  candidates.iter().find(|p| p.is_file()).cloned()
}

fn discover_manifest_sidecar(explicit: Option<&str>, base_dir: &Path, wasm_path: &Path) -> Option<PathBuf> {
  if let Some(raw) = explicit {
    return Some(resolve_relative_path(base_dir, raw));
  }
  if let Some(found) = find_wasm_sidecar_manifest(wasm_path) {
    return Some(found);
  }
  let legacy_path = cordis_integrity::sidecar_path_for(wasm_path, "manifest.bin");
  legacy_path.is_file().then_some(legacy_path)
}

pub async fn run_oci_push(opts: &OciPushOptions) -> Result<OciPushOutput, String> {
  let reference = OciReference::parse(&opts.reference)?;
  let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
  let (creds, static_token) = resolve_auth(&reference.registry, opts.username.as_deref(), opts.password_stdin, opts.token_env.as_deref()).await?;
  let ca_path = opts.ca_cert.as_deref().map(|p| resolve_relative_path(&base_dir, p));

  let wasm_path = resolve_relative_path(&base_dir, &opts.wasm_path);
  let sig_opt = opts.sig_path.clone();
  let manifest_opt = opts.manifest_path.clone();
  let prov_opt = opts.provenance_path.clone();
  let tuf_ts_opt = opts.tuf_timestamp_path.clone();
  let tuf_snap_opt = opts.tuf_snapshot_path.clone();
  let tuf_tgt_opt = opts.tuf_targets_path.clone();
  let base_for_read = base_dir.clone();
  struct PreparedLayer {
    media_type: &'static str,
    digest: String,
    body: RequestBody,
    len: usize,
  }
  struct PreparedPush {
    wasm_digest: String,
    wasm_len: usize,
    layers: Vec<PreparedLayer>,
    sidecars: Vec<String>,
  }
  let PreparedPush { wasm_digest, wasm_len, layers: layer_blobs, sidecars } = crate::blocking(
    move || -> Result<PreparedPush, String> {
      let wasm_bytes = read_bounded_bytes(&wasm_path, MAX_WASM_FILE_BYTES).map_err(|e| format!("failed to read `{}`: {e}", wasm_path.display()))?;
      validate_wasm_component_header(Some(&wasm_path), &wasm_bytes).map_err(|e| e.to_string())?;
      let wasm_digest = sha256_digest(&wasm_bytes);
      let wasm_len = wasm_bytes.len();

      let sig_path = discover_optional_file(sig_opt.as_deref(), &base_for_read, &[wasm_signature_sidecar_path(&wasm_path)]);
      let manifest_path = discover_manifest_sidecar(manifest_opt.as_deref(), &base_for_read, &wasm_path);
      let prov_path = discover_optional_file(prov_opt.as_deref(), &base_for_read, &[wasm_provenance_sidecar_path(&wasm_path), cordis_integrity::sidecar_path_for(&wasm_path, "provenance.json")]);

      let mut layers = vec![PreparedLayer { media_type: OCI_WASM_LAYER_MEDIA_TYPE, digest: wasm_digest.clone(), body: RequestBody::from(wasm_bytes), len: wasm_len }];
      let mut sidecars = Vec::new();
      let mut push_sidecar = |media_type: &'static str, label: &str, bytes: Vec<u8>| {
        let len = bytes.len();
        layers.push(PreparedLayer { media_type, digest: sha256_digest(&bytes), body: RequestBody::from(bytes), len });
        sidecars.push(label.to_owned());
      };
      if let Some(p) = sig_path {
        let b = read_bounded_bytes(&p, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("failed to read signature `{}`: {e}", p.display()))?;
        push_sidecar(OCI_SIG_LAYER_MEDIA_TYPE, "signature", b);
      }
      if let Some(p) = manifest_path {
        let manifest = load_wasm_manifest_file(&p)?;
        let b = encode_postcard(&manifest).map_err(|e| format!("failed to encode manifest `{}` as postcard: {e}", p.display()))?;
        if b.len() > MAX_MANIFEST_FILE_BYTES {
          return Err(format!("encoded manifest `{}` exceeds limit of {MAX_MANIFEST_FILE_BYTES} bytes", p.display()));
        }
        push_sidecar(OCI_MANIFEST_LAYER_MEDIA_TYPE, "manifest", b);
      }
      if let Some(p) = prov_path {
        let b = read_bounded_bytes(&p, MAX_DSSE_ENVELOPE_BYTES).map_err(|e| format!("failed to read provenance `{}`: {e}", p.display()))?;
        push_sidecar(OCI_PROVENANCE_LAYER_MEDIA_TYPE, "provenance", b);
      }
      for (explicit, media_type, label) in [
        (tuf_ts_opt.as_deref(), OCI_TUF_TIMESTAMP_LAYER_MEDIA_TYPE, "tuf-timestamp"),
        (tuf_snap_opt.as_deref(), OCI_TUF_SNAPSHOT_LAYER_MEDIA_TYPE, "tuf-snapshot"),
        (tuf_tgt_opt.as_deref(), OCI_TUF_TARGETS_LAYER_MEDIA_TYPE, "tuf-targets"),
      ] {
        if let Some(raw) = explicit {
          let p = resolve_relative_path(&base_for_read, raw);
          let b = read_bounded_bytes(&p, MAX_TUF_METADATA_BYTES).map_err(|e| format!("failed to read {label} `{}`: {e}", p.display()))?;
          push_sidecar(media_type, label, b);
        }
      }
      Ok(PreparedPush { wasm_digest, wasm_len, layers, sidecars })
    },
    |e| format!("OCI artifact read task failed: {e}"),
  )
  .await?;

  let client = OciClient::new_async(&reference.registry, opts.insecure_http, ca_path, creds, static_token).await?;
  let res = async {
    let config_digest = sha256_digest(OCI_EMPTY_CONFIG_BYTES);
    let descriptors: Vec<OciDescriptor> =
      layer_blobs.iter().map(|l| OciDescriptor { media_type: l.media_type.to_owned(), digest: l.digest.clone(), size: l.len as u64, annotations: BTreeMap::new() }).collect();

    let mut uploads = Vec::with_capacity(1 + layer_blobs.len());
    uploads.push((config_digest.clone(), RequestBody::from(Bytes::from_static(OCI_EMPTY_CONFIG_BYTES)), OCI_EMPTY_CONFIG_BYTES.len()));
    for l in layer_blobs {
      uploads.push((l.digest, l.body, l.len));
    }
    let uploaded_flags = try_join_all(uploads.into_iter().map(|(digest, body, len)| {
      let client = &client;
      let repo = reference.repository.as_str();
      async move { client.upload_blob(repo, &digest, body, len).await }
    }))
    .await?;
    let layers_uploaded = uploaded_flags.into_iter().filter(|&u| u).count();

    let mut annotations = BTreeMap::new();
    for (k, v) in &opts.annotations {
      annotations.insert(k.clone(), v.clone());
    }
    let manifest = OciManifest {
      schema_version: 2,
      media_type: Some(OCI_MANIFEST_MEDIA_TYPE.to_owned()),
      config: OciDescriptor { media_type: OCI_EMPTY_CONFIG_MEDIA_TYPE.to_owned(), digest: config_digest, size: OCI_EMPTY_CONFIG_BYTES.len() as u64, annotations: BTreeMap::new() },
      layers: descriptors,
      annotations,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(|e| format!("failed to serialize OCI manifest: {e}"))?;
    let manifest_len = manifest_bytes.len();
    let local_manifest_digest = sha256_digest(&manifest_bytes);
    let server_digest = client.put_manifest(&reference.repository, reference.manifest_ref(), RequestBody::from(manifest_bytes)).await?;
    if let Some(ref sd) = server_digest
      && sd != &local_manifest_digest
    {
      return Err(format!("registry returned mismatched manifest digest `{sd}` (expected `{local_manifest_digest}`)"));
    }
    Ok(OciPushOutput { reference: opts.reference.clone(), digest: local_manifest_digest, manifest_bytes: manifest_len, wasm_digest, wasm_bytes: wasm_len, layers_uploaded, sidecars })
  }
  .await;
  client.dispose().await;
  res
}

pub async fn run_oci_pull(opts: &OciPullOptions) -> Result<OciPullOutput, String> {
  run_oci_pull_with_extra_keys(opts, &[]).await
}

pub(crate) async fn run_oci_pull_with_extra_keys(opts: &OciPullOptions, extra_trust_keys: &[cordis_integrity::MlDsa65PublicKey]) -> Result<OciPullOutput, String> {
  let reference = OciReference::parse(&opts.reference)?;
  let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
  let out_path = opts.out_path.as_deref().map(|p| resolve_relative_path(&base_dir, p)).unwrap_or_else(|| base_dir.join(reference.default_wasm_filename()));
  let cache_root = resolve_cache_dir(opts.cache_dir.as_deref(), &base_dir);
  let (creds, static_token) = resolve_auth(&reference.registry, opts.username.as_deref(), opts.password_stdin, opts.token_env.as_deref()).await?;
  let trust_keys_b = opts.trust_keys.clone();
  let extra_keys_b = extra_trust_keys.to_vec();
  let base_dir_b = base_dir.clone();
  let trust_store = crate::blocking(move || build_runtime_trust_store(&trust_keys_b, &extra_keys_b, Some(&base_dir_b), None), |e| format!("trust store load task failed: {e}")).await?;
  let provenance_policy =
    build_slsa_provenance_policy(opts.require_provenance, &opts.provenance_builders, &opts.provenance_build_types, opts.provenance_max_age_secs, opts.provenance_min_finished_on_unix_secs)?;
  if provenance_policy.is_some() && trust_store.is_none() {
    return Err("SLSA provenance verification requires `--trust-key` or `--trust-store`".to_owned());
  }
  let tuf_requested = opts.require_tuf
    || opts.tuf_state.is_some()
    || opts.tuf_targets_threshold.is_some()
    || opts.tuf_timestamp_path.is_some()
    || opts.tuf_snapshot_path.is_some()
    || opts.tuf_targets_path.is_some()
    || opts.tuf_target_path.is_some();
  if tuf_requested && trust_store.is_none() {
    return Err("TUF freshness verification requires `--trust-key` or `--trust-store`".to_owned());
  }
  if opts.tuf_targets_threshold == Some(0) {
    return Err("`--tuf-targets-threshold` must be greater than zero".to_owned());
  }
  if trust_store.is_none() && !opts.allow_unsigned_wasm {
    return Err(format!("refusing to pull unverified OCI artifact `{}` without `--trust-key` / `--trust-store` (pass `--allow-unsigned-wasm` to allow unsigned pulls in local/dev)", opts.reference));
  }
  let ca_path = opts.ca_cert.as_deref().map(|p| resolve_relative_path(&base_dir, p));
  let client = OciClient::new_async(&reference.registry, opts.insecure_http, ca_path, creds, static_token).await?;

  let res = async {
    let (manifest_bytes, hdr_digest) = client.get_manifest(&reference.repository, reference.manifest_ref()).await?;
    let manifest_digest = sha256_digest(&manifest_bytes);
    if let Some(ref hd) = hdr_digest
      && hd.trim() != manifest_digest
    {
      return Err(format!("OCI manifest `Docker-Content-Digest` header mismatch: header `{hd}`, computed `{manifest_digest}`"));
    }
    if let Some(ref pinned) = reference.digest
      && pinned != &manifest_digest
    {
      return Err(format!("OCI manifest digest mismatch: expected `{pinned}`, got `{manifest_digest}`"));
    }
    let pulled: PulledOciManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| format!("invalid OCI manifest JSON: {e}"))?;
    let is_index = matches!(pulled.media_type.as_deref(), Some("application/vnd.oci.image.index.v1+json" | "application/vnd.docker.distribution.manifest.list.v2+json"))
      || (pulled.manifests.is_some() && pulled.layers.is_none());
    if is_index {
      return Err(format!("OCI Image Index / manifest list is not supported for `{}` (expected single-artifact OCI image manifest)", opts.reference));
    }
    if pulled.schema_version != 2 {
      return Err(format!("unsupported OCI manifest schemaVersion {} (expected 2)", pulled.schema_version));
    }
    let _config = pulled.config.ok_or_else(|| "invalid OCI manifest JSON: missing `config` descriptor".to_owned())?;
    let layers = pulled.layers.ok_or_else(|| "invalid OCI manifest JSON: missing `layers` array".to_owned())?;

    #[derive(Clone, Copy)]
    enum LayerKind {
      Wasm,
      Sig,
      Manifest,
      Provenance,
      TufTimestamp,
      TufSnapshot,
      TufTargets,
    }
    let mut wasm_layer: Option<&OciDescriptor> = None;
    let mut sig_layer: Option<&OciDescriptor> = None;
    let mut manifest_layer: Option<&OciDescriptor> = None;
    let mut prov_layer: Option<&OciDescriptor> = None;
    let mut tuf_ts_layer: Option<&OciDescriptor> = None;
    let mut tuf_snap_layer: Option<&OciDescriptor> = None;
    let mut tuf_tgt_layer: Option<&OciDescriptor> = None;
    for layer in &layers {
      let slot = match layer.media_type.as_str() {
        OCI_WASM_LAYER_MEDIA_TYPE => Some(&mut wasm_layer),
        OCI_SIG_LAYER_MEDIA_TYPE => Some(&mut sig_layer),
        OCI_MANIFEST_LAYER_MEDIA_TYPE => Some(&mut manifest_layer),
        OCI_PROVENANCE_LAYER_MEDIA_TYPE => Some(&mut prov_layer),
        OCI_TUF_TIMESTAMP_LAYER_MEDIA_TYPE => Some(&mut tuf_ts_layer),
        OCI_TUF_SNAPSHOT_LAYER_MEDIA_TYPE => Some(&mut tuf_snap_layer),
        OCI_TUF_TARGETS_LAYER_MEDIA_TYPE => Some(&mut tuf_tgt_layer),
        _ => None,
      };
      if let Some(slot) = slot {
        if slot.is_some() {
          return Err(format!("OCI manifest `{manifest_digest}` contains duplicate `{}` layer", layer.media_type));
        }
        *slot = Some(layer);
      }
    }
    let wasm_layer = wasm_layer.ok_or_else(|| format!("OCI manifest `{manifest_digest}` contains no `{OCI_WASM_LAYER_MEDIA_TYPE}` layer"))?;
    let mut fetch_plan: Vec<(LayerKind, &str, u64, usize)> = vec![(LayerKind::Wasm, wasm_layer.digest.as_str(), wasm_layer.size, MAX_WASM_FILE_BYTES)];
    for (kind, layer, max_bytes) in [
      (LayerKind::Sig, sig_layer, MAX_SIGNATURE_FILE_BYTES),
      (LayerKind::Manifest, manifest_layer, MAX_MANIFEST_FILE_BYTES),
      (LayerKind::Provenance, prov_layer, MAX_DSSE_ENVELOPE_BYTES),
      (LayerKind::TufTimestamp, tuf_ts_layer, MAX_TUF_METADATA_BYTES),
      (LayerKind::TufSnapshot, tuf_snap_layer, MAX_TUF_METADATA_BYTES),
      (LayerKind::TufTargets, tuf_tgt_layer, MAX_TUF_METADATA_BYTES),
    ] {
      if let Some(layer) = layer {
        fetch_plan.push((kind, layer.digest.as_str(), layer.size, max_bytes));
      }
    }

    let fetched = try_join_all(fetch_plan.into_iter().map(|(kind, digest, size, max_bytes)| {
      let client = &client;
      let repo = reference.repository.as_str();
      let cache = cache_root.as_deref();
      async move { client.fetch_blob_cached(repo, digest, size, max_bytes, cache).await.map(|(b, h)| (kind, b, h)) }
    }))
    .await?;

    let mut cache_hits = 0usize;
    let mut wasm_bytes = Bytes::new();
    let mut sig_bytes: Option<Bytes> = None;
    let mut sidecar_manifest_bytes: Option<Bytes> = None;
    let mut prov_bytes: Option<Bytes> = None;
    let mut tuf_ts_bytes: Option<Bytes> = None;
    let mut tuf_snap_bytes: Option<Bytes> = None;
    let mut tuf_tgt_bytes: Option<Bytes> = None;
    for (kind, bytes, hit) in fetched {
      cache_hits += usize::from(hit);
      match kind {
        LayerKind::Wasm => wasm_bytes = bytes,
        LayerKind::Sig => sig_bytes = Some(bytes),
        LayerKind::Manifest => sidecar_manifest_bytes = Some(bytes),
        LayerKind::Provenance => prov_bytes = Some(bytes),
        LayerKind::TufTimestamp => tuf_ts_bytes = Some(bytes),
        LayerKind::TufSnapshot => tuf_snap_bytes = Some(bytes),
        LayerKind::TufTargets => tuf_tgt_bytes = Some(bytes),
      }
    }
    let tuf_ts_path = opts.tuf_timestamp_path.clone();
    let tuf_snap_path = opts.tuf_snapshot_path.clone();
    let tuf_tgt_path = opts.tuf_targets_path.clone();
    let tuf_state_opt = opts.tuf_state.clone();
    let tuf_target_path_opt = opts.tuf_target_path.clone();
    let tuf_targets_threshold = opts.tuf_targets_threshold;
    let plugin_name_opt = opts.plugin_name.clone();
    let ref_label = opts.reference.clone();
    let ref_registry = reference.registry.clone();
    let ref_repo = reference.repository.clone();
    let ref_default_filename = reference.default_wasm_filename();
    let base_dir_verify = base_dir.clone();
    let out_path_verify = out_path.clone();
    let cache_root_verify = cache_root.clone();
    let (wasm_bytes, sig_bytes, sidecar_manifest_bytes, prov_bytes, tuf_ts_bytes, tuf_snap_bytes, tuf_tgt_bytes, verified, tuf_verified) = crate::blocking(
      move || -> Result<_, String> {
        if let Some(ref p) = tuf_ts_path {
          let full = resolve_relative_path(&base_dir_verify, p);
          tuf_ts_bytes = Some(Bytes::from(read_bounded_bytes(&full, MAX_TUF_METADATA_BYTES).map_err(|e| format!("failed to read TUF timestamp `{}`: {e}", full.display()))?));
        }
        if let Some(ref p) = tuf_snap_path {
          let full = resolve_relative_path(&base_dir_verify, p);
          tuf_snap_bytes = Some(Bytes::from(read_bounded_bytes(&full, MAX_TUF_METADATA_BYTES).map_err(|e| format!("failed to read TUF snapshot `{}`: {e}", full.display()))?));
        }
        if let Some(ref p) = tuf_tgt_path {
          let full = resolve_relative_path(&base_dir_verify, p);
          tuf_tgt_bytes = Some(Bytes::from(read_bounded_bytes(&full, MAX_TUF_METADATA_BYTES).map_err(|e| format!("failed to read TUF targets `{}`: {e}", full.display()))?));
        }
        validate_wasm_component_header(Some(&out_path_verify), &wasm_bytes).map_err(|e| e.to_string())?;

        let (verified, tuf_verified) = if let Some(ref store) = trust_store {
          let decoded_manifest = decode_optional_sidecar(Some(&oci_manifest_sidecar_path(&out_path_verify)), sidecar_manifest_bytes.as_deref())?.map(|(_, m)| m);
          let envelope = decode_bundle_envelope(sig_bytes.as_deref(), decoded_manifest.as_ref())
            .map_err(|e| format!("failed to decode ML-DSA-65 signature from OCI artifact: {e}"))?
            .ok_or_else(|| format!("OCI artifact `{ref_label}` is unsigned (missing ML-DSA-65 signature layer)"))?;
          let expected_name = plugin_name_opt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| ref_repo.rsplit('/').next().map(|leaf| leaf.strip_suffix(".wasm").unwrap_or(leaf)).filter(|s| !s.is_empty()));
          verify_wasm_bundle_envelope(store, &out_path_verify, &wasm_bytes, &envelope, decoded_manifest.as_ref(), expected_name, ManifestCheckMode::WithFallback)
            .map_err(|e| format!("ML-DSA-65 signature verification failed for OCI artifact `{ref_label}`: {e}"))?;
          if let Some(ref pb) = prov_bytes {
            let prov_json = std::str::from_utf8(pb).map_err(|e| format!("invalid SLSA provenance UTF-8 in OCI artifact `{ref_label}`: {e}"))?;
            let prov_env = DsseEnvelope::from_json(prov_json).map_err(|e| format!("invalid SLSA provenance DSSE envelope in OCI artifact `{ref_label}`: {e}"))?;
            let default_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type();
            let active_policy = provenance_policy.as_ref().unwrap_or(&default_policy);
            verify_wasm_slsa_provenance(store, &wasm_bytes, &prov_env, expected_name, active_policy).map_err(|e| format!("SLSA provenance verification failed for OCI artifact `{ref_label}`: {e}"))?;
          } else if provenance_policy.is_some() {
            return Err(format!("OCI artifact `{ref_label}` is missing required SLSA provenance layer (`{OCI_PROVENANCE_LAYER_MEDIA_TYPE}`)"));
          }
          let has_any_tuf = tuf_ts_bytes.is_some() || tuf_snap_bytes.is_some() || tuf_tgt_bytes.is_some();
          let tuf_ok = if tuf_requested || has_any_tuf {
            let (Some(ts), Some(snap), Some(tgt)) = (tuf_ts_bytes.as_deref(), tuf_snap_bytes.as_deref(), tuf_tgt_bytes.as_deref()) else {
              return Err(format!("OCI artifact `{ref_label}` is missing required TUF metadata layers (timestamp, snapshot, targets)"));
            };
            let state_path = tuf_state_opt
              .as_deref()
              .map(|p| resolve_relative_path(&base_dir_verify, p))
              .or_else(|| {
                cache_root_verify.as_deref().map(|root| {
                  let repo_key = cordis_integrity::blake3_hash(format!("{ref_registry}/{ref_repo}").as_bytes()).to_hex();
                  root.join("tuf").join(format!("{repo_key}.state.postcard"))
                })
              })
              .ok_or_else(|| {
                "TUF rollback protection requires a persistent state path: pass `--tuf-state <path>`, `--cache-dir <dir>`, or set `CORDIS_CACHE_DIR` / `XDG_CACHE_HOME` / `HOME`".to_owned()
              })?;
            let target_path = tuf_target_path_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).unwrap_or(ref_default_filename);
            let bundle = TufMetadataBundle::new(ts.to_vec(), snap.to_vec(), tgt.to_vec());
            let now = cordis_integrity::current_unix_secs("run_oci_pull").map_err(|e| e.to_string())?;
            let threshold = tuf_targets_threshold.unwrap_or(1);
            let mut tuf_state = cordis_integrity::TufMetadataState::new();
            update_tuf_state_locked(&state_path, &mut tuf_state, |state| verify_tuf_bundle_for_wasm_at(store, state, &bundle, &target_path, &wasm_bytes, threshold, now))
              .map_err(|e| format!("TUF freshness verification failed for OCI artifact `{ref_label}`: {e}"))?;
            true
          } else {
            false
          };
          (true, tuf_ok)
        } else {
          (false, false)
        };
        Ok((wasm_bytes, sig_bytes, sidecar_manifest_bytes, prov_bytes, tuf_ts_bytes, tuf_snap_bytes, tuf_tgt_bytes, verified, tuf_verified))
      },
      |e| format!("OCI artifact verification task failed: {e}"),
    )
    .await?;

    let wasm_len = wasm_bytes.len();
    let out_for_write = out_path.clone();
    let sidecars = crate::blocking(
      move || -> Result<Vec<PathBuf>, String> {
        if let Some(parent) = non_empty_parent(&out_for_write) {
          create_dir_all_nofollow(parent, None).map_err(|e| format!("failed to create output directory `{}`: {e}", parent.display()))?;
        }
        write_file_atomic(&out_for_write, &wasm_bytes, "pulled wasm component")?;
        let mut sidecars = Vec::new();
        let sig_path = wasm_signature_sidecar_path(&out_for_write);
        if let Some(bytes) = sig_bytes {
          write_file_atomic(&sig_path, &bytes, "pulled wasm signature")?;
          sidecars.push(sig_path);
        } else {
          remove_stale_sidecar(&sig_path, "wasm signature sidecar")?;
        }
        let manifest_candidates = oci_manifest_sidecar_candidates(&out_for_write);
        if let Some(bytes) = sidecar_manifest_bytes {
          let primary = &manifest_candidates[0];
          write_file_atomic(primary, &bytes, "pulled wasm manifest")?;
          sidecars.push(primary.clone());
          for stale in &manifest_candidates[1..] {
            if stale != primary {
              remove_stale_sidecar(stale, "wasm manifest sidecar")?;
            }
          }
        } else {
          for stale in &manifest_candidates {
            remove_stale_sidecar(stale, "wasm manifest sidecar")?;
          }
        }
        let prov_path = wasm_provenance_sidecar_path(&out_for_write);
        if let Some(bytes) = prov_bytes {
          write_file_atomic(&prov_path, &bytes, "pulled wasm provenance")?;
          sidecars.push(prov_path);
        } else {
          remove_stale_sidecar(&prov_path, "wasm provenance sidecar")?;
        }
        // Only write directory-scoped TUF sidecars when TUF verification succeeded,
        // and never delete sibling/unrelated TUF metadata files in shared directories.
        if tuf_verified {
          let parent_dir = non_empty_parent(&out_for_write).unwrap_or_else(|| Path::new("."));
          for (bytes, fname, label) in [
            (tuf_ts_bytes, TUF_TIMESTAMP_FILENAME, "pulled TUF timestamp"),
            (tuf_snap_bytes, TUF_SNAPSHOT_FILENAME, "pulled TUF snapshot"),
            (tuf_tgt_bytes, TUF_TARGETS_FILENAME, "pulled TUF targets"),
          ] {
            if let Some(bytes) = bytes {
              let p = parent_dir.join(fname);
              write_file_atomic(&p, &bytes, label)?;
              sidecars.push(p);
            }
          }
        }
        Ok(sidecars)
      },
      |e| format!("OCI output write task failed: {e}"),
    )
    .await?;

    Ok(OciPullOutput {
      reference: opts.reference.clone(),
      digest: manifest_digest,
      wasm_path: out_path,
      wasm_digest: wasm_layer.digest.clone(),
      wasm_bytes: wasm_len,
      cache_hits,
      verified,
      tuf_verified,
      sidecars,
    })
  }
  .await;
  client.dispose().await;
  res
}

pub async fn run_oci_login(opts: &OciLoginOptions) -> Result<OciLoginOutput, String> {
  let server = normalize_registry_server(opts.server.as_deref())?;
  let Some((creds, static_token)) = resolve_explicit_auth(opts.username.as_deref(), opts.password_stdin, opts.token_env.as_deref()).await? else {
    return Err("`cordis oci login` requires credentials via `--username <user> --password-stdin` or `--token-env <var>`".to_owned());
  };
  let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
  let ca_path = opts.ca_cert.as_deref().map(|p| resolve_relative_path(&base_dir, p));
  let client = OciClient::new_async(&server, opts.insecure_http, ca_path, creds.clone(), static_token.clone()).await?;
  let verify_res = client.verify_login(&server).await;
  client.dispose().await;
  verify_res?;

  let (store_user, store_secret, out_user) = match (creds, static_token) {
    (Some(c), _) => (c.username.clone(), c.password, Some(c.username)),
    (None, Some(tok)) => (String::new(), tok, None),
    (None, None) => unreachable!(),
  };
  match store_credentials(&server, &store_user, &store_secret, None).await? {
    StoredCredentialTarget::Helper(helper) => Ok(OciLoginOutput { server, username: out_user, storage: "helper".to_owned(), helper: Some(helper), config_path: None }),
    StoredCredentialTarget::ConfigFile(path) => {
      eprintln!("warning: storing unencrypted credentials in `{}` (configure a Docker credential helper to avoid plaintext storage)", path.display());
      Ok(OciLoginOutput { server, username: out_user, storage: "config".to_owned(), helper: None, config_path: Some(path) })
    }
  }
}

pub async fn run_oci_logout(opts: &OciLogoutOptions) -> Result<OciLogoutOutput, String> {
  let server = normalize_registry_server(opts.server.as_deref())?;
  let erased = erase_credentials(&server, None).await?;
  Ok(OciLogoutOutput { server, helper: erased.helper, removed_from_config: erased.removed_from_config })
}
