use crate::cli::RunWasmOptions;
use crate::runtime::{build_runtime_trust_store, build_slsa_provenance_policy, resolve_host_wasi_preopened_dirs};
use crate::wasm_host::{ManifestCheckMode, load_confined_sidecar_manifest, load_wasm_manifest_file, verify_wasm_bundle_envelope};
use cordis_core::{Context, FiberOptions};
use cordis_fs::resolve_relative_path;
use cordis_package_wasm::manifest::sidecar_io::{decode_bundle_envelope, decode_optional_sidecar, read_confined_wasm_provenance};
use cordis_package_wasm::{
  CapabilitySource, CompileOptions, ComponentOptions, DsseEnvelope, MAX_DSSE_ENVELOPE_BYTES, TrustStore, VerifiedWasmBundle, WasiCommandInput, WasiCommandOutput, WasmComponentWorld, WasmPluginConfig,
  WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceLimits, WasmSource, WasmTrustPolicy, WasmWasiPolicy, format_capability_denial_with_source, manifest_canonical_digest,
  read_confined_wasm_bundle_if_signed,
};
use std::collections::{BTreeMap, HashSet};
use std::io::{IsTerminal as _, Read as _};
use std::path::PathBuf;
use std::sync::Arc;

struct ResolvedStandaloneWasm {
  base_dir: PathBuf,
  wasm_path: PathBuf,
  trust_store: Option<TrustStore>,
  manifest: Option<WasmPluginManifest>,
  verified_bundle: Option<VerifiedWasmBundle>,
  loader_limits: WasmResourceLimits,
  effective_limits: WasmResourceLimits,
}

fn resolve_standalone_wasm(opts: &RunWasmOptions) -> Result<ResolvedStandaloneWasm, String> {
  let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
  let wasm_path = resolve_relative_path(&base_dir, &opts.wasm_path);
  let trust_store = build_runtime_trust_store(&opts.trust_keys, &[], Some(&base_dir), None)?;
  let (manifest, verified_bundle, promoted_profile) = match opts.wasm_manifest.as_deref() {
    Some(mp) => {
      let m = load_wasm_manifest_file(&resolve_relative_path(&base_dir, mp))?;
      let prof = m.profile;
      (Some(m), None, prof)
    }
    None => {
      let pre_verify_max = WasmResourceLimits::from_profile(opts.wasm_profile.unwrap_or_default()).max_wasm_module_bytes;
      let mut verified: Option<VerifiedWasmBundle> = None;
      let disk_manifest: Option<WasmPluginManifest> = if let Some(ref store) = trust_store {
        match read_confined_wasm_bundle_if_signed(&wasm_path, None, pre_verify_max, crate::MAX_SIGNATURE_FILE_BYTES, crate::MAX_MANIFEST_FILE_BYTES, false) {
          Ok(Some(bundle)) => {
            let disk_sidecar = decode_optional_sidecar(bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref())?;
            let sidecar_manifest = disk_sidecar.as_ref().map(|(_, m)| m.clone());
            let env_res = decode_bundle_envelope(bundle.sig_bytes.as_deref(), sidecar_manifest.as_ref())
              .map_err(|e| format!("failed to decode wasm signature {}: {e}", bundle.sig_path.as_deref().unwrap_or(&wasm_path).display()));
            match env_res {
              Ok(Some(envelope)) => {
                let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&wasm_path, None, sidecar_manifest.as_ref(), None);
                match verify_wasm_bundle_envelope(store, &wasm_path, &bundle.wasm_bytes, &envelope, sidecar_manifest.as_ref(), expected_name.as_deref(), ManifestCheckMode::WithFallback) {
                  Ok(v) => {
                    let manifest_digest = sidecar_manifest.as_ref().map(manifest_canonical_digest);
                    let signer_key_id = v.signer_key_id.unwrap_or(envelope.key_id);
                    verified = Some(VerifiedWasmBundle {
                      wasm_path: bundle.wasm_path,
                      wasm_bytes: bundle.wasm_bytes,
                      digest: v.digest,
                      signer_key_id,
                      envelope,
                      manifest_path: bundle.manifest_path,
                      manifest: sidecar_manifest.clone(),
                      manifest_digest,
                    });
                    sidecar_manifest
                  }
                  Err(e) if !opts.allow_unsigned_wasm => {
                    return Err(format!("wasm signature verification failed for {}: {e}", wasm_path.display()));
                  }
                  Err(_) => sidecar_manifest,
                }
              }
              Ok(None) => sidecar_manifest,
              Err(e) if !opts.allow_unsigned_wasm => return Err(e),
              Err(_) => sidecar_manifest,
            }
          }
          Ok(None) => load_confined_sidecar_manifest(&wasm_path, None)?.map(|(_, m)| m),
          Err(e) if !opts.allow_unsigned_wasm => return Err(e.to_string()),
          Err(_) => load_confined_sidecar_manifest(&wasm_path, None)?.map(|(_, m)| m),
        }
      } else {
        load_confined_sidecar_manifest(&wasm_path, None)?.map(|(_, m)| m)
      };
      let prof = verified.as_ref().and_then(|b| b.manifest.as_ref()).and_then(|m| m.profile);
      (disk_manifest, verified, prof)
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
  Ok(ResolvedStandaloneWasm { base_dir, wasm_path, trust_store, manifest, verified_bundle, loader_limits, effective_limits })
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

/// Runs a standalone `wasi:cli/run@0.2.x` component using piped host stdin (when non-TTY) and host env.
pub async fn run_wasm_command(opts: &RunWasmOptions) -> Result<WasiCommandOutput, String> {
  let resolved = resolve_standalone_wasm(opts)?;
  let max_stdin = resolved.effective_limits.max_payload_bytes;
  let stdin = crate::blocking(move || read_piped_stdin(max_stdin), |e| format!("stdin read task failed: {e}")).await?;
  run_wasm_command_resolved(opts, resolved, stdin, None).await
}

/// Runs a standalone `wasi:cli/run@0.2.x` component with explicit stdin bytes and optional host env map.
pub async fn run_wasm_command_with_io(opts: &RunWasmOptions, stdin: Option<Vec<u8>>, host_env: Option<&BTreeMap<String, String>>) -> Result<WasiCommandOutput, String> {
  let resolved = resolve_standalone_wasm(opts)?;
  run_wasm_command_resolved(opts, resolved, stdin, host_env).await
}

async fn run_wasm_command_resolved(opts: &RunWasmOptions, resolved: ResolvedStandaloneWasm, stdin: Option<Vec<u8>>, host_env: Option<&BTreeMap<String, String>>) -> Result<WasiCommandOutput, String> {
  let ResolvedStandaloneWasm { base_dir, wasm_path, trust_store, manifest, verified_bundle, loader_limits, effective_limits: _ } = resolved;
  let resolved_preopened_dirs = resolve_host_wasi_preopened_dirs(&opts.preopened_dirs, &base_dir)?;
  let provenance_policy = build_slsa_provenance_policy(opts.require_provenance, &opts.provenance_builders, &opts.provenance_build_types)?;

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

  let mut wasi_policy = WasmWasiPolicy::bounded_logger().with_stdin(true);
  wasi_policy.preopened_dirs = resolved_preopened_dirs;

  let effective_allowed_env: Vec<String> =
    opts.env_allow.iter().map(String::as_str).chain(opts.env.iter().map(|(k, _)| k.as_str())).map(str::trim).filter(|k| !k.is_empty()).map(str::to_owned).collect();
  let mut loader = WasmPluginLoader::new(loader_limits)
    .map_err(|e| format!("failed to initialize WASM loader: {e}"))?
    .with_wasi_policy(wasi_policy)
    .with_trust_policy(if opts.allow_unsigned_wasm { WasmTrustPolicy::AllowUnsigned } else { WasmTrustPolicy::Strict })
    .with_allowed_env(effective_allowed_env);
  if let Some(store) = trust_store {
    loader = loader.with_trust_store(store);
  }
  if let Some(policy) = provenance_policy {
    loader = loader.with_provenance_policy(policy);
  }

  let mut compile_opts = CompileOptions::new();
  if let Some(ref m) = manifest {
    compile_opts = compile_opts.with_manifest(m.clone());
  }
  let source = match verified_bundle {
    Some(bundle) => {
      if manifest.as_ref().is_none_or(|m| m.signature.is_none()) {
        compile_opts.envelope = Some(bundle.envelope);
      }
      if loader.provenance_policy().is_some() {
        let wp = wasm_path.clone();
        compile_opts.provenance = crate::blocking(
          move || -> Result<Option<DsseEnvelope>, String> {
            match read_confined_wasm_provenance(&wp, None, MAX_DSSE_ENVELOPE_BYTES) {
              Ok(Some((p, prov_bytes))) => {
                let json = std::str::from_utf8(&prov_bytes).map_err(|e| format!("invalid provenance UTF-8 {}: {e}", p.display()))?;
                let prov_env = DsseEnvelope::from_json(json).map_err(|e| format!("invalid provenance envelope {}: {e}", p.display()))?;
                Ok(Some(prov_env))
              }
              Ok(None) => Ok(None),
              Err(e) => Err(e.to_string()),
            }
          },
          |e| format!("provenance read task failed: {e}"),
        )
        .await?;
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
  if compiled.world() != WasmComponentWorld::WasiCliCommand {
    return Err(format!("component `{}` exports {:?}, expected `wasi:cli/run@0.2.x` (`WasiCliCommand`)", opts.wasm_path, compiled.world()));
  }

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

  let observer = WasmPluginObserver::new();
  let mut comp_opts = ComponentOptions::new().with_observer(observer.clone());
  if let Some(m) = manifest {
    comp_opts = comp_opts.with_manifest(m);
  }
  let component = loader.into_component(compiled, comp_opts).map_err(|e| e.to_string())?;
  let ctx = Context::new();
  let fiber = ctx.use_component_with(component, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).map_err(|e| e.to_string())?;
  if let Err(err) = fiber.await_active().await {
    let _ = fiber.dispose().await;
    return Err(err.to_string());
  }
  let Some(handle) = observer.latest_handle() else {
    let _ = fiber.dispose().await;
    return Err(format!("failed to acquire WASI handle for `{}`", opts.wasm_path));
  };
  let result = handle.run_wasi_command_with(input).await.map_err(|e| e.to_string());
  let _ = fiber.dispose().await;
  result
}
