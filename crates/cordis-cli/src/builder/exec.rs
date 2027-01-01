use super::*;

enum PluginSigningKey {
  Resolved(Option<Arc<MlDsa65SecretKey>>),
  FallbackCli(Option<Arc<MlDsa65SecretKey>>),
}
pub(super) async fn build_single_plugin_with_timeout(
  spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>, cmd_timeout: Duration, max_output_bytes: usize,
) -> BuildResult<PluginBuildSuccess> {
  build_single_plugin_inner(spec, PluginSigningKey::FallbackCli(cli_key), env_map, cmd_timeout, max_output_bytes).await
}
pub(super) async fn build_single_plugin_with_resolved_key(
  spec: &ResolvedPluginBuild, resolved_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>, cmd_timeout: Duration, max_output_bytes: usize,
) -> BuildResult<PluginBuildSuccess> {
  build_single_plugin_inner(spec, PluginSigningKey::Resolved(resolved_key), env_map, cmd_timeout, max_output_bytes).await
}
async fn build_single_plugin_inner(
  spec: &ResolvedPluginBuild, signing_key: PluginSigningKey, env_map: Option<&BTreeMap<String, String>>, cmd_timeout: Duration, max_output_bytes: usize,
) -> BuildResult<PluginBuildSuccess> {
  if spec.emit_provenance {
    let has_key = match &signing_key {
      PluginSigningKey::Resolved(k) => k.is_some(),
      PluginSigningKey::FallbackCli(cli_key) => spec.sign_key_path.is_some() || cli_key.is_some(),
    };
    if !has_key {
      return Err(bmsg(MISSING_PROVENANCE_KEY_ERR));
    }
  }
  let start = Instant::now();
  let (prep_spec, prep_env) = (spec.clone(), env_map.cloned());
  let (cargo_target_root, expected_wasm_name, resolved_steps) = crate::blocking(
    move || -> BuildResult<PreparedBuildPlan> {
      prep_spec.uses_preset_build.then(|| validate_polyglot_plugin_source(&prep_spec, prep_spec.command_steps())).transpose()?;
      let expected_wasm_name = if prep_spec.uses_default_cargo { validate_rust_plugin_source_with_artifact(&prep_spec.source_dir, &prep_spec.id, &prep_spec.allowed_crates)? } else { None };
      non_empty_parent(&prep_spec.output_path).map(|dir| create_dir_all_nofollow(dir, None).map_err(|e| bctx("create output dir", e))).transpose()?;
      let cargo_target_root = prep_spec.uses_default_cargo.then(|| resolve_cargo_target_root(&prep_spec, prep_env.as_ref()));
      let steps = prep_spec
        .command_steps()
        .iter()
        .filter_map(|s| {
          s.split_first().map(|(p, a)| {
            let resolved =
              if prep_spec.uses_preset_build { resolve_preset_executable(p, &prep_spec.source_dir, |k| std::env::var_os(k)).unwrap_or_else(|| PathBuf::from(p)) } else { PathBuf::from(p) };
            (resolved, p.clone(), a.to_vec())
          })
        })
        .collect();
      Ok((cargo_target_root, expected_wasm_name, steps))
    },
    |e| bctx("build preparation task failed", e),
  )
  .await?;
  for (resolved_prog, prog, args) in resolved_steps {
    let mut cmd = tokio::process::Command::new(&resolved_prog);
    cmd.args(&args).current_dir(&spec.source_dir);
    if spec.uses_preset_build {
      cmd.env_clear().envs(preset_build_host_env());
    } else {
      std::env::vars_os()
        .filter(|(k, _)| k.to_str().is_some_and(|ks| is_dangerous_env_key(ks) && !ks.eq_ignore_ascii_case("PATH") && !ks.eq_ignore_ascii_case("TMPDIR")))
        .for_each(|(k, _)| _ = cmd.env_remove(&k));
      env_map.into_iter().flatten().for_each(|(k, v)| {
        if !is_dangerous_env_key(k) {
          _ = cmd.env(k, v);
        } else if std::env::var_os(k).as_deref() != Some(std::ffi::OsStr::new(v)) {
          eprintln!("cordis warning: build skipping dangerous env key `{k}`");
        }
      });
    }
    cmd.env("CORDIS_WIT_WORLD", &spec.world);
    (spec.uses_default_cargo && prog == "cargo").then(|| cargo_target_root.as_ref().map(|r| cmd.env("CARGO_TARGET_DIR", r)));
    let (status, out_bytes, err_bytes) = run_command_bounded(&mut cmd, &prog, cmd_timeout, max_output_bytes).await?;
    if !status.success() {
      let (e, o) = (String::from_utf8_lossy(&err_bytes), String::from_utf8_lossy(&out_bytes));
      let detail = [e.trim(), o.trim()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\n");
      return Err(bmsg(format!("plugin {:?} failed (`{prog}`): {}", spec.id, if detail.is_empty() { status.to_string() } else { detail })));
    }
  }
  let post_spec = spec.clone();
  let (byte_len, signed, provenance_path) = crate::blocking(
    move || -> BuildResult<(usize, bool, Option<PathBuf>)> {
      let canon_root = std::fs::canonicalize(&post_spec.project_root).map_err(|e| bctx("canonicalize project root", e))?;
      let confined_output = reconfine_output_path(&canon_root, &post_spec.project_root, &post_spec.output_path, &post_spec.id)?;
      let src = if let Some(art) = post_spec.artifact_path.as_deref() {
        let confined = canonicalize_under_canon_root(&canon_root, art, false).map_err(|e| match e {
          ConfineError::Escapes => BuildError::Policy(PluginPolicyError { path: post_spec.id.clone(), reason: format!("artifact `{}` escapes project root", art.display()) }),
          ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => bctx("read artifact", err),
        })?;
        Some(confined)
      } else if post_spec.uses_default_cargo {
        let raw_dir =
          cargo_target_root.as_deref().ok_or_else(|| bmsg("cargo target root missing for default cargo build"))?.join(&post_spec.target).join(if post_spec.release { "release" } else { "debug" });
        let dir = std::fs::canonicalize(&raw_dir).unwrap_or(raw_dir);
        let art = match expected_wasm_name {
          Some(n) => Some(dir.join(&n)).filter(|p| p.is_file()).ok_or_else(|| bmsg(format!("expected .wasm artifact `{n}` for {:?} not found in {}", post_spec.id, dir.display())))?,
          None => std::fs::read_dir(&dir)
            .ok()
            .and_then(|rd| rd.flatten().map(|e| e.path()).find(|p| p.extension().is_some_and(|e| e == "wasm")))
            .ok_or_else(|| bmsg(format!("no .wasm artifact for {:?} in {}", post_spec.id, dir.display())))?,
        };
        Some(art)
      } else {
        None
      };
      let bytes = cordis_fs::read_bounded_bytes(src.as_deref().unwrap_or(&confined_output), MAX_WASM_FILE_BYTES).map_err(|e| bctx(if src.is_some() { "read artifact" } else { "read output" }, e))?;
      if src.is_some() {
        non_empty_parent(&confined_output).map(|dir| create_dir_all_nofollow(dir, None).map_err(|e| bctx("create output dir", e))).transpose()?;
        atomic_write_wasm(&confined_output, &bytes)?
      } else {
        validate_wasm_component_header(Some(&confined_output), &bytes).map_err(bmsg)?
      }
      let sk = match signing_key {
        PluginSigningKey::Resolved(k) => k,
        PluginSigningKey::FallbackCli(cli_key) => post_spec.sign_key_path.as_deref().map(|p| load_secret_key(p).map(Arc::new).map_err(bmsg)).transpose()?.or(cli_key),
      };
      let signed = sk.is_some();
      let mut provenance_path = None;
      if let Some(key) = sk {
        let sidecar = load_confined_sidecar_manifest(&confined_output, Some(&canon_root)).map_err(bmsg)?.map(|(_, m)| m);
        let plugin_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&confined_output, None, sidecar.as_ref(), post_spec.explicit_id.as_deref());
        let env = sign_wasm_artifact(&key, &bytes, plugin_name.clone(), sidecar.as_ref()).map_err(bmsg)?;
        write_file_atomic(&wasm_signature_sidecar_path(&confined_output), &encode_wasm_envelope(&env).map_err(bmsg)?, "wasm signature").map_err(bmsg)?;
        if post_spec.emit_provenance {
          let subject_name = plugin_name.unwrap_or_else(|| post_spec.id.clone());
          let builder_id = post_spec.builder_id.as_deref().unwrap_or(DEFAULT_SLSA_BUILDER_ID);
          let build_type = post_spec.build_type.as_deref().unwrap_or(DEFAULT_SLSA_BUILD_TYPE);
          let mut external_parameters = BTreeMap::new();
          external_parameters.insert("pluginId".into(), AttestationValue::String(post_spec.id.clone()));
          external_parameters.insert("target".into(), AttestationValue::String(post_spec.target.clone()));
          external_parameters.insert("world".into(), AttestationValue::String(post_spec.world.clone()));
          external_parameters.insert("release".into(), AttestationValue::Bool(post_spec.release));
          external_parameters.insert("toolchain".into(), AttestationValue::String(post_spec.toolchain.as_str().to_owned()));
          let prov_env = sign_wasm_slsa_provenance(&key, &bytes, subject_name, builder_id, build_type, external_parameters, Vec::new()).map_err(bmsg)?;
          let prov_json = prov_env.to_json().map_err(bmsg)?;
          let pp = wasm_provenance_sidecar_path(&confined_output);
          write_file_atomic(&pp, prov_json.as_bytes(), "wasm provenance").map_err(bmsg)?;
          provenance_path = Some(pp);
        }
      } else if post_spec.emit_provenance {
        return Err(bmsg("`--provenance` requires a signing key (`--sign-key <path>` or plugin `sign_key` in cordis.yml)"));
      }
      Ok((bytes.len(), signed, provenance_path))
    },
    |e| bctx("build finalization task failed", e),
  )
  .await?;
  Ok(PluginBuildSuccess { id: spec.id.clone(), output_path: spec.output_path.clone(), bytes: byte_len, duration_ms: start.elapsed().as_millis() as u64, signed, provenance_path })
}
#[cfg(feature = "json")]
fn format_build_summary_json_impl(sum: &BuildSummary, pretty: bool) -> BuildResult<String> {
  struct DisplayStr<'a>(&'a dyn fmt::Display);
  impl serde::Serialize for DisplayStr<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serializer.collect_str(self.0)
    }
  }
  #[derive(serde::Serialize)]
  #[serde(tag = "status", rename_all = "lowercase")]
  enum OutcomeJson<'a> {
    Success {
      id: &'a str,
      output_path: std::borrow::Cow<'a, str>,
      bytes: usize,
      duration_ms: u64,
      signed: bool,
      #[serde(skip_serializing_if = "Option::is_none")]
      provenance_path: Option<std::borrow::Cow<'a, str>>,
    },
    Failed {
      id: &'a str,
      error: DisplayStr<'a>,
    },
  }
  struct OutcomesJson<'a>(&'a [PluginBuildOutcome]);
  impl serde::Serialize for OutcomesJson<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      serializer.collect_seq(self.0.iter().map(|o| match o {
        PluginBuildOutcome::Success(s) => OutcomeJson::Success {
          id: &s.id,
          output_path: s.output_path.to_string_lossy(),
          bytes: s.bytes,
          duration_ms: s.duration_ms,
          signed: s.signed,
          provenance_path: s.provenance_path.as_ref().map(|p| p.to_string_lossy()),
        },
        PluginBuildOutcome::Failed { id, error } => OutcomeJson::Failed { id, error: DisplayStr(error) },
      }))
    }
  }
  #[derive(serde::Serialize)]
  struct BuildSummaryJson<'a> {
    ok: bool,
    outcomes: OutcomesJson<'a>,
  }
  let payload = BuildSummaryJson { ok: sum.all_succeeded(), outcomes: OutcomesJson(&sum.outcomes) };
  if pretty { serde_json::to_string_pretty(&payload).map_err(bmsg) } else { serde_json::to_string(&payload).map_err(bmsg) }
}
#[cfg(feature = "json")]
#[doc(hidden)]
pub fn format_build_summary_json(sum: &BuildSummary) -> BuildResult<String> {
  format_build_summary_json_impl(sum, true)
}
#[cfg(feature = "json")]
#[doc(hidden)]
pub fn format_build_summary_json_compact(sum: &BuildSummary) -> BuildResult<String> {
  format_build_summary_json_impl(sum, false)
}
fn select_plugin_ids<'a>(specs: &[ResolvedPluginBuild], plugins: &'a [String], config_path: &str) -> BuildResult<HashSet<&'a str>> {
  let available: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
  let mut selected = HashSet::with_capacity(plugins.len());
  for raw in plugins {
    let id = raw.trim();
    ensure(!(id.is_empty()), || bmsg("`--plugin` filter cannot be empty"))?;
    if !available.contains(id) {
      let mut known: Vec<&str> = available.iter().copied().collect();
      known.sort_unstable();
      return Err(bmsg(format!("unknown plugin `{id}` in `{config_path}` (configured: {})", if known.is_empty() { "<none>".to_owned() } else { known.join(", ") })));
    }
    selected.insert(id);
  }
  Ok(selected)
}
pub(super) fn collect_build_trust_keys_with_cache(cli_key: Option<&MlDsa65SecretKey>, specs: &[ResolvedPluginBuild], cache: Option<&SignKeyCache>) -> BuildResult<Vec<MlDsa65PublicKey>> {
  let (mut keys, mut seen_ids, mut seen_paths) = (Vec::new(), HashSet::<Blake3Hash>::new(), HashSet::<PathBuf>::new());
  let mut push_unique = |pk: MlDsa65PublicKey| _ = seen_ids.insert(pk.key_id()).then(|| keys.push(pk));
  cli_key.into_iter().for_each(|sk| push_unique(sk.public_key()));
  for p in specs.iter().filter_map(|s| s.sign_key_path.as_deref()) {
    let canon = canonical_key_path(p);
    let true = seen_paths.insert(canon.clone()) else { continue };
    if let Some(sk) = cache.and_then(|c| c.get(&canon)) {
      push_unique(sk.public_key());
    } else {
      push_unique(load_secret_key(p).map_err(bmsg)?.public_key());
    }
  }
  Ok(keys)
}
pub fn collect_build_trust_keys(cli_key: Option<&MlDsa65SecretKey>, specs: &[ResolvedPluginBuild]) -> BuildResult<Vec<MlDsa65PublicKey>> {
  collect_build_trust_keys_with_cache(cli_key, specs, None)
}
pub(crate) fn resolve_filtered_specs_sync(
  path: &str, build_opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)], plugins: &[String], check_unselected: Option<&WorkerConfig>,
) -> BuildResult<Vec<ResolvedPluginBuild>> {
  let mut specs = resolve_specs_sync(path, build_opts, env, env_prefix, config_overrides)?;
  if !plugins.is_empty() {
    let selected = select_plugin_ids(&specs, plugins, path)?;
    if let Some(cfg) = check_unselected
      && !cfg.allow_unsigned_wasm
    {
      check_unselected_signed(&specs, &selected, cfg)?;
    }
    specs.retain(|s| selected.contains(s.id.as_str()));
  }
  Ok(specs)
}
pub(crate) async fn collect_build_trust_keys_async(cli_key: Option<Arc<MlDsa65SecretKey>>, specs: Vec<ResolvedPluginBuild>, cache: Arc<SignKeyCache>) -> BuildResult<Vec<MlDsa65PublicKey>> {
  crate::blocking(move || collect_build_trust_keys_with_cache(cli_key.as_deref(), &specs, Some(&cache)), |e| bctx("collect build signing public keys task failed", e)).await
}
pub(crate) async fn prepare_filtered_builds_async(
  path: &str, build_opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)], plugins: &[String], check_unselected: Option<&WorkerConfig>,
) -> BuildResult<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>, SignKeyCache)> {
  let (path, build_opts, env_owned, prefix_owned, overrides_owned, plugins_owned, check_cfg) =
    (path.to_owned(), build_opts.clone(), env.clone(), env_prefix.map(str::to_owned), config_overrides.to_vec(), plugins.to_vec(), check_unselected.cloned());
  crate::blocking(
    move || {
      let specs = resolve_filtered_specs_sync(&path, &build_opts, &env_owned, prefix_owned.as_deref(), &overrides_owned, &plugins_owned, check_cfg.as_ref())?;
      let (key, cache) = prepare_signing_keys_for_specs(&build_opts, &specs)?;
      Ok((specs, key, cache))
    },
    |e| bctx("prepare builds task failed", e),
  )
  .await
}
pub async fn collect_build_trust_keys_for_options(opts: &BuildOptions, env: &CliEnvResult) -> BuildResult<Vec<MlDsa65PublicKey>> {
  let false = opts.allow_unsigned_wasm else { return Ok(Vec::new()) };
  let (specs, key, cache) = prepare_filtered_builds_async(&opts.path, &opts.build, env, opts.env.env_prefix.as_deref(), &opts.config_overrides, &opts.plugins, None).await?;
  collect_build_trust_keys_async(key, specs, Arc::new(cache)).await
}
fn check_unselected_signed(specs: &[ResolvedPluginBuild], selected: &HashSet<&str>, cfg: &WorkerConfig) -> BuildResult<()> {
  let unselected: Vec<_> = specs.iter().filter(|s| !selected.contains(s.id.as_str()) && s.output_path.is_file()).collect();
  let false = unselected.is_empty() else { return Ok(()) };
  let base_dir = cfg.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
  let cfg_path = resolve_relative_path(&base_dir, &cfg.path);
  let cfg_dir = non_empty_parent(&cfg_path).unwrap_or(&base_dir);
  let store = (!cfg.trust_keys.is_empty()).then(|| load_trust_store_from_paths_with_fallback(&cfg.trust_keys, Some(&base_dir), Some(cfg_dir)).map_err(bmsg)).transpose()?;
  let unsigned: Vec<&str> = unselected
    .iter()
    .filter(|u| {
      !store.as_ref().is_some_and(|st| {
        let (base, target) = cordis_package_wasm::manifest::sidecar_io::confine_sidecar_target(&u.output_path, Some(cfg_dir), false).unwrap_or((None, u.output_path.as_path()));
        let base_ref = base.as_deref().unwrap_or(cfg_dir);
        let Ok(Some(bundle)) =
          cordis_package_wasm::read_confined_wasm_bundle_if_signed(target, Some(base_ref), MAX_WASM_FILE_BYTES, crate::MAX_SIGNATURE_FILE_BYTES, crate::MAX_MANIFEST_FILE_BYTES, false)
        else {
          return false;
        };
        let Ok(disk_sidecar) = cordis_package_wasm::manifest::sidecar_io::decode_optional_sidecar(bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref()) else {
          return false;
        };
        let sidecar_manifest = disk_sidecar.as_ref().map(|(_, m)| m);
        let Ok(Some(envelope)) = cordis_package_wasm::manifest::sidecar_io::decode_bundle_envelope(bundle.sig_bytes.as_deref(), sidecar_manifest) else {
          return false;
        };
        let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&u.output_path, None, sidecar_manifest, u.explicit_id.as_deref());
        crate::wasm_host::verify_wasm_bundle_envelope(
          st,
          &bundle.wasm_path,
          &bundle.wasm_bytes,
          &envelope,
          sidecar_manifest,
          expected_name.as_deref(),
          crate::wasm_host::ManifestCheckMode::WithFallback,
        )
        .is_ok()
      })
    })
    .map(|u| u.id.as_str())
    .collect();
  ensure(unsigned.is_empty(), || {
    bmsg(format!(
      "unselected plugin(s) [{}] are excluded by `--plugin` and lack a valid ML-DSA-65 signature under configured `--trust-key`s; \
       remove `--plugin`, sign them with `cordis sign-wasm` and pass `--trust-key`, or pass `--allow-unsigned-wasm`",
      unsigned.join(", ")
    ))
  })
}
