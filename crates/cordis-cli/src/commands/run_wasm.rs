use crate::cli::RunWasmOptions;
use crate::runtime::{build_runtime_trust_store, build_slsa_provenance_policy, load_kv_store_snapshot, resolve_host_wasi_preopened_dirs};
use crate::wasm_host::{
  ManifestCheckMode, load_cli_wasm_dependencies, load_confined_sidecar_manifest, load_manifest_wasm_dependencies, load_wasm_manifest_file, read_confined_provenance_async,
  read_confined_tuf_bundle_async, verify_wasm_bundle_envelope,
};
use cordis_core::{Context, Fiber, FiberOptions};
use cordis_fs::resolve_relative_path;
use cordis_package_wasm::bridges::{KvStore, VariablesStore};
use cordis_package_wasm::manifest::sidecar_io::{decode_bundle_envelope, decode_optional_sidecar};
use cordis_package_wasm::{
  BlobStore, CapabilitySource, CompileOptions, CompiledWasmPlugin, ComponentOptions, TrustStore, VerifiedWasmBundle, WasiCommandInput, WasiCommandOutput, WasmCapabilityCeilingPolicy,
  WasmCapabilitySet, WasmComponentWorld, WasmPluginConfig, WasmPluginHandle, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmResourceProfile, WasmSource,
  WasmTrustPolicy, WasmWasiPolicy, format_capability_denial_with_source, manifest_canonical_digest, read_confined_wasm_bundle_if_signed, read_confined_wasm_sig_bundle_if_signed,
};
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::io::{IsTerminal as _, Read as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct ResolvedStandaloneWasm {
  base_dir: PathBuf,
  wasm_path: PathBuf,
  trust_store: Option<TrustStore>,
  manifest: Option<WasmPluginManifest>,
  manifest_dir: Option<PathBuf>,
  manifest_trusted_for_ceiling: bool,
  verified_bundle: Option<VerifiedWasmBundle>,
  loader_limits: WasmResourceLimits,
  effective_limits: WasmResourceLimits,
}

struct StandaloneVerifyInput<'a> {
  wasm_path: &'a Path,
  wasm_bytes: Vec<u8>,
  sig_path: Option<&'a Path>,
  sig_bytes: Option<&'a [u8]>,
  manifest_path: Option<PathBuf>,
  manifest: Option<WasmPluginManifest>,
  mode: ManifestCheckMode,
  allow_unsigned: bool,
}

fn verify_standalone_bundle_bytes(store: &TrustStore, input: StandaloneVerifyInput<'_>) -> Result<Option<VerifiedWasmBundle>, String> {
  let StandaloneVerifyInput { wasm_path, wasm_bytes, sig_path, sig_bytes, manifest_path, manifest, mode, allow_unsigned } = input;
  let env_res = decode_bundle_envelope(sig_bytes, manifest.as_ref()).map_err(|e| format!("failed to decode wasm signature {}: {e}", sig_path.unwrap_or(wasm_path).display()));
  match env_res {
    Ok(Some(envelope)) => {
      let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(wasm_path, None, manifest.as_ref(), None);
      match verify_wasm_bundle_envelope(store, wasm_path, &wasm_bytes, &envelope, manifest.as_ref(), expected_name.as_deref(), mode) {
        Ok(v) => {
          let manifest_digest = manifest.as_ref().map(manifest_canonical_digest);
          let signer_key_id = v.signer_key_id.unwrap_or(envelope.key_id);
          Ok(Some(VerifiedWasmBundle { wasm_path: wasm_path.to_path_buf(), wasm_bytes, digest: v.digest, signer_key_id, envelope, manifest_path, manifest, manifest_digest }))
        }
        Err(e) if !allow_unsigned => Err(format!("wasm signature verification failed for {}: {e}", wasm_path.display())),
        Err(_) => Ok(None),
      }
    }
    Ok(None) => Ok(None),
    Err(e) if !allow_unsigned => Err(e),
    Err(_) => Ok(None),
  }
}

fn resolve_standalone_wasm(opts: &RunWasmOptions) -> Result<ResolvedStandaloneWasm, String> {
  let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
  let wasm_path = resolve_relative_path(&base_dir, &opts.wasm_path);
  let trust_store = build_runtime_trust_store(&opts.trust_keys, &[], Some(&base_dir), None)?;
  let (manifest, manifest_dir, manifest_trusted_for_ceiling, verified_bundle, promoted_profile) = match opts.wasm_manifest.as_deref() {
    Some(mp) => {
      let manifest_path = resolve_relative_path(&base_dir, mp);
      let m_dir = manifest_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(&base_dir).to_path_buf();
      let m = load_wasm_manifest_file(&manifest_path)?;
      let verified = if let Some(ref store) = trust_store {
        let pre_verify_max = WasmResourceLimits::from_profile(opts.wasm_profile.or(m.profile).unwrap_or_default()).max_wasm_module_bytes;
        match read_confined_wasm_sig_bundle_if_signed(&wasm_path, None, pre_verify_max, crate::MAX_SIGNATURE_FILE_BYTES, m.signature.is_some()) {
          Ok(Some(bundle)) => verify_standalone_bundle_bytes(
            store,
            StandaloneVerifyInput {
              wasm_path: &bundle.wasm_path,
              wasm_bytes: bundle.wasm_bytes,
              sig_path: bundle.sig_path.as_deref(),
              sig_bytes: bundle.sig_bytes.as_deref(),
              manifest_path: Some(manifest_path),
              manifest: Some(m.clone()),
              mode: ManifestCheckMode::Explicit,
              allow_unsigned: opts.allow_unsigned_wasm,
            },
          )?,
          Ok(None) => None,
          Err(e) if !opts.allow_unsigned_wasm => return Err(e.to_string()),
          Err(_) => None,
        }
      } else {
        None
      };
      let profile_trusted = verified.is_some() || (trust_store.is_none() && opts.allow_unsigned_wasm);
      let prof = profile_trusted.then_some(m.profile).flatten();
      (Some(m), Some(m_dir), verified.is_some(), verified, prof)
    }
    None => {
      let pre_verify_max = WasmResourceLimits::from_profile(opts.wasm_profile.unwrap_or(WasmResourceProfile::Polyglot)).max_wasm_module_bytes;
      let mut verified: Option<VerifiedWasmBundle> = None;
      let mut sidecar_dir: Option<PathBuf> = None;
      let disk_manifest: Option<WasmPluginManifest> = if let Some(ref store) = trust_store {
        match read_confined_wasm_bundle_if_signed(&wasm_path, None, pre_verify_max, crate::MAX_SIGNATURE_FILE_BYTES, crate::MAX_MANIFEST_FILE_BYTES, false) {
          Ok(Some(bundle)) => {
            let disk_sidecar = decode_optional_sidecar(bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref())?;
            sidecar_dir = disk_sidecar.as_ref().and_then(|(p, _)| p.parent().filter(|d| !d.as_os_str().is_empty()).map(Path::to_path_buf));
            let sidecar_manifest = disk_sidecar.as_ref().map(|(_, m)| m.clone());
            verified = verify_standalone_bundle_bytes(
              store,
              StandaloneVerifyInput {
                wasm_path: &bundle.wasm_path,
                wasm_bytes: bundle.wasm_bytes,
                sig_path: bundle.sig_path.as_deref(),
                sig_bytes: bundle.sig_bytes.as_deref(),
                manifest_path: bundle.manifest_path,
                manifest: sidecar_manifest.clone(),
                mode: ManifestCheckMode::WithFallback,
                allow_unsigned: opts.allow_unsigned_wasm,
              },
            )?;
            sidecar_manifest
          }
          Ok(None) => load_confined_sidecar_manifest(&wasm_path, None)?.map(|(p, m)| {
            sidecar_dir = p.parent().filter(|d| !d.as_os_str().is_empty()).map(Path::to_path_buf);
            m
          }),
          Err(e) if !opts.allow_unsigned_wasm => return Err(e.to_string()),
          Err(_) => load_confined_sidecar_manifest(&wasm_path, None)?.map(|(p, m)| {
            sidecar_dir = p.parent().filter(|d| !d.as_os_str().is_empty()).map(Path::to_path_buf);
            m
          }),
        }
      } else {
        load_confined_sidecar_manifest(&wasm_path, None)?.map(|(p, m)| {
          sidecar_dir = p.parent().filter(|d| !d.as_os_str().is_empty()).map(Path::to_path_buf);
          m
        })
      };
      let trusted = verified.is_some();
      let prof = verified.as_ref().and_then(|b| b.manifest.as_ref()).and_then(|m| m.profile);
      let m_dir = sidecar_dir.or_else(|| wasm_path.parent().filter(|d| !d.as_os_str().is_empty()).map(Path::to_path_buf));
      (disk_manifest, m_dir, trusted, verified, prof)
    }
  };
  let effective_profile = opts.wasm_profile.or(promoted_profile).unwrap_or_default();
  let mut loader_limits = WasmResourceLimits::from_profile(effective_profile);
  loader_limits.wasi_allow_stdin = true;
  loader_limits.wasi_allow_stdout = true;
  loader_limits.wasi_allow_stderr = true;
  loader_limits.wasi_allow_args = true;
  loader_limits.wasi_allow_env = true;
  let effective_limits = match manifest.as_ref() {
    Some(m) => loader_limits.apply_manifest_profile_and_limits(m.profile, m.limits.as_ref()).map_err(|e| e.to_string())?,
    None => loader_limits.clone(),
  };
  Ok(ResolvedStandaloneWasm { base_dir, wasm_path, trust_store, manifest, manifest_dir, manifest_trusted_for_ceiling, verified_bundle, loader_limits, effective_limits })
}

fn read_piped_stdin(max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
  let stdin = std::io::stdin();
  if stdin.is_terminal() {
    return Ok(None);
  }
  let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX).saturating_add(1);
  let mut buf = Vec::new();
  stdin.lock().take(limit).read_to_end(&mut buf).map_err(|e| format!("failed to read stdin: {e}"))?;
  if buf.len() > max_bytes {
    return Err(format!("piped stdin exceeds maximum allowed size ({max_bytes} bytes)"));
  }
  Ok(Some(buf))
}

#[cfg(feature = "server")]
fn resolve_standalone_listen_addr(opts: &RunWasmOptions) -> Result<(String, u16), String> {
  let (mut host, mut port) = ("127.0.0.1".to_owned(), 8080u16);
  if let Some(ref raw) = opts.listen {
    (host, port) = crate::cli::parse_listen_addr("run", raw).map_err(|e| e.to_string())?;
  }
  if let Some(ref h) = opts.host {
    host = crate::cli::normalize_host_str("run", h).map_err(|e| e.to_string())?;
  }
  if let Some(p) = opts.port {
    port = p;
  }
  Ok((host, port))
}

enum StdinSource {
  HostPiped,
  Explicit(Option<Vec<u8>>),
}

struct HttpServeHooks {
  on_ready: Option<Box<dyn FnOnce(SocketAddr) + Send>>,
  shutdown: Option<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>>,
}

async fn materialize_run_target(opts: &RunWasmOptions) -> Result<(RunWasmOptions, Option<crate::PrivateTempDir>), String> {
  let Some(raw_ref) = opts.wasm_path.trim().strip_prefix("oci://") else {
    return Ok((opts.clone(), None));
  };
  let raw_ref = raw_ref.trim();
  if raw_ref.is_empty() {
    return Err("empty OCI reference after `oci://`".to_owned());
  }
  #[cfg(all(feature = "http", feature = "json"))]
  {
    let parsed_ref = crate::oci::OciReference::parse(raw_ref)?;
    let guard = crate::PrivateTempDir::create("cordis-oci-run")?;
    let out_path = guard.0.join(parsed_ref.default_wasm_filename());
    let pull_opts = crate::cli::OciPullOptions {
      reference: raw_ref.to_owned(),
      out_path: Some(out_path.to_string_lossy().into_owned()),
      plugin_name: None,
      trust_keys: opts.trust_keys.clone(),
      allow_unsigned_wasm: opts.allow_unsigned_wasm,
      require_provenance: opts.require_provenance,
      provenance_builders: opts.provenance_builders.clone(),
      provenance_build_types: opts.provenance_build_types.clone(),
      provenance_max_age_secs: opts.provenance_max_age_secs,
      provenance_min_finished_on_unix_secs: opts.provenance_min_finished_on_unix_secs,
      require_tuf: opts.require_tuf,
      tuf_state: opts.tuf_state.clone(),
      tuf_targets_threshold: opts.tuf_targets_threshold,
      tuf_timestamp_path: None,
      tuf_snapshot_path: None,
      tuf_targets_path: None,
      tuf_target_path: None,
      username: opts.oci_username.clone(),
      password_stdin: opts.oci_password_stdin,
      token_env: opts.oci_token_env.clone(),
      ca_cert: opts.oci_ca_cert.clone(),
      insecure_http: opts.oci_insecure_http,
      cache_dir: opts.oci_cache_dir.clone(),
      json: false,
    };
    let pulled = crate::oci::run_oci_pull(&pull_opts).await?;
    let mut effective = opts.clone();
    effective.wasm_path = pulled.wasm_path.to_string_lossy().into_owned();
    Ok((effective, Some(guard)))
  }
  #[cfg(not(all(feature = "http", feature = "json")))]
  {
    Err("running `oci://` references directly requires the `http` and `json` features".to_owned())
  }
}

/// Runs a standalone `wasi:cli/run@0.2.x` component or auto-serves a standalone `wasi:http/proxy@0.2.x` component.
pub async fn run_wasm_command(opts: &RunWasmOptions) -> Result<WasiCommandOutput, String> {
  let (effective_opts, _oci_guard) = materialize_run_target(opts).await?;
  let resolved = resolve_standalone_wasm(&effective_opts)?;
  run_wasm_command_resolved(&effective_opts, resolved, StdinSource::HostPiped, None, HttpServeHooks { on_ready: None, shutdown: None }).await
}

/// Runs a standalone `wasi:cli/run@0.2.x` component with explicit stdin bytes and optional host env map.
pub async fn run_wasm_command_with_io(opts: &RunWasmOptions, stdin: Option<Vec<u8>>, host_env: Option<&BTreeMap<String, String>>) -> Result<WasiCommandOutput, String> {
  let (effective_opts, _oci_guard) = materialize_run_target(opts).await?;
  let resolved = resolve_standalone_wasm(&effective_opts)?;
  run_wasm_command_resolved(&effective_opts, resolved, StdinSource::Explicit(stdin), host_env, HttpServeHooks { on_ready: None, shutdown: None }).await
}

/// Runs a standalone `wasi:http/proxy` (or `wasi:cli/run`) component with custom ready callback and shutdown future.
pub async fn run_wasm_command_with_shutdown<F, Fut>(opts: &RunWasmOptions, on_ready: F, shutdown: Fut) -> Result<WasiCommandOutput, String>
where
  F: FnOnce(SocketAddr) + Send + 'static,
  Fut: Future<Output = ()> + Send + 'static,
{
  let (effective_opts, _oci_guard) = materialize_run_target(opts).await?;
  let resolved = resolve_standalone_wasm(&effective_opts)?;
  run_wasm_command_resolved(&effective_opts, resolved, StdinSource::Explicit(None), None, HttpServeHooks { on_ready: Some(Box::new(on_ready)), shutdown: Some(Box::pin(shutdown)) }).await
}

async fn run_wasm_command_resolved(
  opts: &RunWasmOptions, resolved: ResolvedStandaloneWasm, stdin_source: StdinSource, host_env: Option<&BTreeMap<String, String>>, http_hooks: HttpServeHooks,
) -> Result<WasiCommandOutput, String> {
  let ResolvedStandaloneWasm { base_dir, wasm_path, trust_store, manifest, manifest_dir, manifest_trusted_for_ceiling, verified_bundle, loader_limits, effective_limits } = resolved;
  let resolved_preopened_dirs = resolve_host_wasi_preopened_dirs(&opts.preopened_dirs, &base_dir)?;
  let provenance_policy =
    build_slsa_provenance_policy(opts.require_provenance, &opts.provenance_builders, &opts.provenance_build_types, opts.provenance_max_age_secs, opts.provenance_min_finished_on_unix_secs)?;

  let mut merged_env = BTreeMap::new();
  for key in &opts.env_allow {
    let trimmed = key.trim();
    if trimmed.is_empty() {
      continue;
    }
    let val = match host_env {
      Some(map) => map.get(trimmed).cloned(),
      None => std::env::var(trimmed).ok(),
    };
    if let Some(val) = val {
      merged_env.insert(trimmed.to_owned(), val);
    }
  }
  for (k, v) in &opts.env {
    merged_env.insert(k.clone(), v.clone());
  }
  if let Some(ref m) = manifest {
    let manifest_allowed: HashSet<&str> = m.allowed_env.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    let plugin_name = (!m.name.trim().is_empty()).then_some(m.name.trim());
    for k in merged_env.keys() {
      if !manifest_allowed.contains(k.as_str()) {
        return Err(format_capability_denial_with_source(plugin_name, "env key", k, "allowed_env", CapabilitySource::Manifest));
      }
    }
  }

  let kv_store = KvStore::new();
  let kv_store_path = opts.kv_store.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("memory")).map(|raw| resolve_relative_path(&base_dir, raw));
  if let Some(kv_path) = kv_store_path.clone() {
    load_kv_store_snapshot(&kv_store, kv_path).await?;
  }

  let blob_store_path = opts.blob_store.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("memory")).map(|raw| resolve_relative_path(&base_dir, raw));
  let blob_store = match blob_store_path {
    Some(path) => {
      crate::blocking(move || BlobStore::with_fs(&path).map_err(|e| format!("failed to open blob store `{}`: {e}", path.display())), |e| format!("blob store init task failed: {e}")).await?
    }
    None => BlobStore::new(),
  };

  let var_env = Arc::new(merged_env.clone());
  let variables_store = VariablesStore::new().with_provider(move |_, k| var_env.get(k).cloned());
  for (k, v) in &opts.variables {
    variables_store.set(k.clone(), v.clone());
  }
  let secrets_store = cordis_package_wasm::SecretsStore::new();
  for (k, v) in &opts.secrets {
    secrets_store.set(k.clone(), cordis_package_wasm::SecretValue::string(v.clone()));
  }

  let mut wasi_policy = WasmWasiPolicy::bounded_logger().with_stdin(true);
  wasi_policy.preopened_dirs = resolved_preopened_dirs;
  wasi_policy.env = merged_env.clone();

  let effective_allowed_env: Vec<String> =
    opts.env_allow.iter().map(String::as_str).chain(opts.env.iter().map(|(k, _)| k.as_str())).map(str::trim).filter(|k| !k.is_empty()).map(str::to_owned).collect();
  let mut loader = WasmPluginLoader::new(loader_limits)
    .map_err(|e| format!("failed to initialize WASM loader: {e}"))?
    .with_wasi_policy(wasi_policy)
    .with_kv_store(kv_store.clone())
    .with_blob_store(blob_store)
    .with_variables_store(variables_store)
    .with_messaging_broker(cordis_package_wasm::MessagingBroker::in_memory().0)
    .with_sql_store(crate::runtime::default_sql_store())
    .with_secrets_store(secrets_store)
    .with_trust_policy(if opts.allow_unsigned_wasm { WasmTrustPolicy::AllowUnsigned } else { WasmTrustPolicy::Strict });
  let mut caps = if manifest_trusted_for_ceiling && let Some(ref m) = manifest { WasmCapabilitySet::from_manifest(m).map_err(|e| e.to_string())? } else { WasmCapabilitySet::deny_all() };
  if !effective_allowed_env.is_empty() {
    caps = caps.with_allowed_env(effective_allowed_env.clone());
  }
  if !opts.variables.is_empty() || !effective_allowed_env.is_empty() {
    caps = caps.with_allowed_variables(opts.variables.iter().map(|(k, _)| k.clone()).chain(effective_allowed_env.iter().cloned()));
  }
  if !manifest_trusted_for_ceiling && !opts.secrets.is_empty() {
    let secret_keys: Vec<String> = opts.secrets.iter().map(|(k, _)| k.clone()).collect();
    caps = caps.with_allowed_secrets(secret_keys.clone()).with_allowed_secret_reveals(secret_keys);
  }
  if opts.kv_store.is_some() {
    caps = caps.with_allowed_kv_stores(["default"]);
  }
  if opts.blob_store.is_some() {
    caps = caps.with_allowed_blob_containers(["default"]);
  }
  if !opts.sql_databases.is_empty() {
    caps = caps.with_allowed_sql_databases(opts.sql_databases.iter().cloned());
  }
  loader = loader.with_capability_ceiling(WasmCapabilityCeilingPolicy::allowlist(caps));
  let otlp_exporter = crate::runtime::build_otlp_exporter_config(
    crate::runtime::OtlpCliOverrides {
      endpoint: opts.otlp_endpoint.as_deref(),
      traces_endpoint: opts.otlp_traces_endpoint.as_deref(),
      metrics_endpoint: opts.otlp_metrics_endpoint.as_deref(),
      logs_endpoint: opts.otlp_logs_endpoint.as_deref(),
      headers: &opts.otlp_headers,
      service_name: opts.otlp_service_name.as_deref(),
      allow_private_ips: opts.otlp_allow_private_ips,
      allow_loopback: opts.allow_loopback_http,
    },
    |k| match host_env {
      Some(map) => map.get(k).cloned(),
      None => std::env::var(k).ok(),
    },
  )
  .map(|cfg| cordis_package_wasm::OtlpExporterHandle::start(cfg).map_err(|e| format!("failed to start OTLP exporter: {e}")))
  .transpose()?;
  #[cfg(any(feature = "http", feature = "server"))]
  {
    loader = loader.with_allow_loopback_http(opts.allow_loopback_http);
  }
  if let Some(store) = trust_store {
    loader = loader.with_trust_store(store);
  }
  if let Some(policy) = provenance_policy {
    loader = loader.with_provenance_policy(policy);
  }
  if opts.require_tuf || opts.tuf_state.is_some() {
    let mut tuf_policy = cordis_package_wasm::TufFreshnessPolicy::new().with_targets_threshold(opts.tuf_targets_threshold.unwrap_or(1));
    if let Some(ref sp) = opts.tuf_state {
      tuf_policy = tuf_policy.with_state_path(resolve_relative_path(&base_dir, sp));
    }
    loader = loader.with_tuf_policy(tuf_policy).map_err(|e| e.to_string())?;
  }
  let has_manifest_deps = manifest.as_ref().is_some_and(|m| !m.dependencies.is_empty());
  if has_manifest_deps || !opts.deps.is_empty() {
    let manifest_deps_spec = manifest.as_ref().map(|m| m.dependencies.clone()).unwrap_or_default();
    let mdir = manifest_dir.unwrap_or_else(|| base_dir.clone());
    let cli_deps_spec = opts.deps.clone();
    let base_dir_b = base_dir.clone();
    let max_dep_bytes = effective_limits.max_wasm_module_bytes;
    let load_prov = loader.provenance_policy().is_some();
    let loaded_deps = crate::blocking(
      move || -> Result<Vec<cordis_package_wasm::WasmComponentDependency>, String> {
        let mut all = load_manifest_wasm_dependencies(&manifest_deps_spec, &mdir, max_dep_bytes, load_prov)?;
        all.extend(load_cli_wasm_dependencies(&cli_deps_spec, &base_dir_b, max_dep_bytes, load_prov)?);
        Ok(all)
      },
      |e| format!("wasm dependency load task failed: {e}"),
    )
    .await?;
    for dep in loaded_deps {
      loader = loader.with_dependency(dep);
    }
  }

  let res = async {
    let mut compile_opts = CompileOptions::new();
    if let Some(ref m) = manifest {
      compile_opts = compile_opts.with_manifest(m.clone());
    }
    let source = match verified_bundle {
      Some(bundle) => {
        compile_opts.envelope = Some(bundle.envelope);
        if loader.provenance_policy().is_some() {
          compile_opts.provenance = read_confined_provenance_async(wasm_path.clone(), None).await?;
        }
        if loader.tuf_policy().is_some() {
          compile_opts.tuf_metadata = read_confined_tuf_bundle_async(wasm_path.clone()).await?;
        }
        let source_name = manifest
          .as_ref()
          .map(|m| m.name.trim())
          .filter(|s| !s.is_empty())
          .map(str::to_owned)
          .or_else(|| crate::signing::resolve_wasm_plugin_name_with_manifest(&wasm_path, None, manifest.as_ref(), None))
          .unwrap_or_else(|| opts.wasm_path.clone());
        WasmSource::bytes(source_name, bundle.wasm_bytes)
      }
      None => WasmSource::file(&wasm_path),
    };
    let compiled = loader.compile(source, compile_opts).await.map_err(|e| e.to_string())?.ok_or_else(|| format!("failed to compile WASM component `{}`", opts.wasm_path))?;
    #[cfg(not(feature = "server"))]
    let _ = (http_hooks.on_ready, http_hooks.shutdown);
    match compiled.world() {
      WasmComponentWorld::WasiCliCommand => {
        let stdin = match stdin_source {
          StdinSource::HostPiped => {
            let max_stdin = effective_limits.max_payload_bytes;
            crate::blocking(move || read_piped_stdin(max_stdin), |e| format!("stdin read task failed: {e}")).await?
          }
          StdinSource::Explicit(b) => b,
        };
        let mut argv = Vec::with_capacity(1 + opts.guest_args.len());
        argv.push(opts.wasm_path.clone());
        argv.extend(opts.guest_args.iter().cloned());

        let mut input = WasiCommandInput::new().with_args(argv);
        if let Some(bytes) = stdin {
          input = input.with_stdin(bytes);
        }
        if !merged_env.is_empty() {
          input = input.with_env(merged_env);
        }

        let ctx = Context::new();
        let (fiber, handle) = mount_standalone_wasi_component(&ctx, &loader, compiled, manifest, &opts.wasm_path, "WASI", otlp_exporter.as_ref()).await?;
        let result = handle.run_wasi_command_with(input).await.map_err(|e| e.to_string());
        let _ = fiber.dispose().await;
        let flush_res = flush_kv_snapshot(&kv_store, kv_store_path).await;
        let output = result?;
        flush_res?;
        Ok(output)
      }
      #[cfg(any(feature = "server", feature = "http"))]
      WasmComponentWorld::WasiHttpProxy => {
        #[cfg(not(feature = "server"))]
        {
          let _ = (kv_store, kv_store_path, effective_limits);
          Err(format!("component `{}` exports `wasi:http/proxy`, which requires the `server` feature", opts.wasm_path))
        }
        #[cfg(feature = "server")]
        {
          let (bind_host, bind_port) = resolve_standalone_listen_addr(opts)?;
          let ctx = Context::new();
          let server_cfg = cordis_server::ServerConfig { host: bind_host.clone(), port: bind_port, workers: Some(1), ..cordis_server::ServerConfig::default() };
          let server = cordis_server::Server::start(&ctx, server_cfg).await.map_err(|e| format!("failed to start standalone HTTP server: {e}"))?;
          let bound_addr = server.local_addr().unwrap_or_else(|| {
            let bound_ip = bind_host.parse().unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            SocketAddr::new(bound_ip, server.port())
          });
          let bridge = cordis_package_wasm::bridges::WasmHttpBridge::new(server);
          let (fiber, handle) = match mount_standalone_wasi_component(&ctx, &loader, compiled, manifest, &opts.wasm_path, "WASI HTTP", otlp_exporter.as_ref()).await {
            Ok(pair) => pair,
            Err(e) => {
              let _ = ctx.fiber().dispose().await;
              return Err(e);
            }
          };
          let max_body = effective_limits.max_payload_bytes;
          if let Err(e) = bridge.mount_wasi_http_route(&ctx, "ALL", "/", handle.clone(), max_body).and_then(|_| bridge.mount_wasi_http_route(&ctx, "ALL", "/*", handle, max_body)) {
            let _ = fiber.dispose().await;
            let _ = ctx.fiber().dispose().await;
            return Err(format!("failed to mount standalone WASI HTTP routes: {e}"));
          }
          eprintln!("Listening on http://{bound_addr} (Ctrl+C to stop)");
          if let Some(on_ready) = http_hooks.on_ready {
            on_ready(bound_addr);
          }
          let shutdown_res = if let Some(shutdown) = http_hooks.shutdown {
            shutdown.await;
            Ok(())
          } else {
            match crate::ipc::ShutdownSignals::new() {
              Ok(mut signals) => {
                let _ = signals.recv().await;
                Ok(())
              }
              Err(e) => Err(format!("failed to register shutdown signals: {e}")),
            }
          };
          let _ = fiber.dispose().await;
          let _ = ctx.fiber().dispose().await;
          let flush_res = flush_kv_snapshot(&kv_store, kv_store_path).await;
          shutdown_res?;
          flush_res?;
          Ok(WasiCommandOutput { exit_code: 0, stdout: Vec::new(), stderr: Vec::new() })
        }
      }
      other => {
        Err(format!("component `{}` exports {other:?}, which cannot run standalone (expected `wasi:cli/run` or `wasi:http/proxy`; use a `cordis.yml` manifest for host plugins)", opts.wasm_path))
      }
    }
  }
  .await;
  if let Some(exporter) = otlp_exporter {
    exporter.shutdown().await;
  }
  res
}

async fn mount_standalone_wasi_component(
  ctx: &Context, loader: &WasmPluginLoader, compiled: CompiledWasmPlugin, manifest: Option<WasmPluginManifest>, wasm_path: &str, handle_label: &str,
  otlp_exporter: Option<&cordis_package_wasm::OtlpExporterHandle>,
) -> Result<(Fiber, WasmPluginHandle), String> {
  let mut observer = WasmPluginObserver::new();
  if let Some(exporter) = otlp_exporter {
    observer = observer.with_otlp_exporter(exporter);
  }
  let mut comp_opts = ComponentOptions::new().with_observer(observer.clone());
  if let Some(m) = manifest {
    comp_opts = comp_opts.with_manifest(m);
  }
  let component = loader.into_component(compiled, comp_opts).map_err(|e| e.to_string())?;
  let fiber = ctx.use_component_with(component, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).map_err(|e| e.to_string())?;
  if let Err(err) = fiber.await_active().await {
    let _ = fiber.dispose().await;
    return Err(err.to_string());
  }
  let Some(handle) = observer.latest_handle() else {
    let _ = fiber.dispose().await;
    return Err(format!("failed to acquire {handle_label} handle for `{wasm_path}`"));
  };
  Ok((fiber, handle))
}

async fn flush_kv_snapshot(kv_store: &KvStore, kv_store_path: Option<PathBuf>) -> Result<(), String> {
  if let Some(kv_path) = kv_store_path.filter(|p| !kv_store.is_empty() || p.exists()) {
    let bytes = kv_store.export_snapshot().map_err(|e| format!("failed to export kv store snapshot `{}`: {e}", kv_path.display()))?;
    crate::blocking(move || crate::signing::write_file_atomic(&kv_path, &bytes, "kv store snapshot"), |e| format!("kv store write task failed: {e}")).await?;
  }
  Ok(())
}
