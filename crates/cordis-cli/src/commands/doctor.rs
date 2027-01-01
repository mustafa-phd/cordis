use super::*;

pub fn run_doctor(o: &DoctorOptions, penv_opt: Option<&BTreeMap<String, String>>, base_opt: Option<&Path>) -> DoctorReport {
  let mut owned = None;
  let penv = resolve_penv(penv_opt, &mut owned);
  let base = base_opt.unwrap_or_else(|| base_dir(Path::new(&o.path)));
  let (mut report, planned, merged_env) = run_doctor_pass(o, penv, base, base_opt, o.fix);
  let false = (!o.fix || planned.is_empty()) else { return report };
  if o.dry_run {
    report.fixes = planned
      .into_iter()
      .map(|(check, command, kind)| {
        let message = match &kind {
          #[cfg(feature = "builder")]
          DoctorFixKind::InstallRustTarget(_, t) => format!("would install Rust target `{t}`"),
          #[cfg(feature = "builder")]
          DoctorFixKind::BuildPlugin(pid, cfg) => format!("would build WASM plugin `{pid}` -> `{}`", cfg.output),
          DoctorFixKind::SignPlugin(wp, sk, _) => format!("would sign `{}` using `{}`", wp.display(), sk.display()),
        };
        DoctorFixAction { check, status: DoctorFixStatus::Planned, command, message }
      })
      .collect();
    return report;
  }
  let actions = execute_doctor_fixes(planned, base, merged_env.as_ref().unwrap_or(penv), o.target.as_deref());
  let (mut refreshed, _, _) = run_doctor_pass(o, penv, base, base_opt, false);
  (refreshed.fixes = actions, refreshed).1
}
type PlannedDoctorFix = (String, String, DoctorFixKind);
enum DoctorFixKind {
  #[cfg(feature = "builder")]
  InstallRustTarget(PathBuf, String),
  #[cfg(feature = "builder")]
  BuildPlugin(String, Box<PluginBuildConfig>),
  SignPlugin(PathBuf, PathBuf, Option<String>),
}
fn execute_doctor_fixes(planned: Vec<PlannedDoctorFix>, base: &Path, penv: &BTreeMap<String, String>, target: Option<&str>) -> Vec<DoctorFixAction> {
  #[cfg(feature = "builder")]
  if planned.iter().any(|(_, _, k)| matches!(k, DoctorFixKind::BuildPlugin(..))) {
    let run_with_rt = |planned: Vec<PlannedDoctorFix>, base: &Path, penv: &BTreeMap<String, String>, target: Option<&str>| -> Vec<DoctorFixAction> {
      let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("tokio runtime: {e}"));
      planned.into_iter().map(|p| execute_doctor_fix(p, base, penv, target, rt.as_ref().ok(), rt.as_ref().err().map(String::as_str))).collect()
    };
    if tokio::runtime::Handle::try_current().is_ok() {
      let (base_owned, penv_owned, target_owned) = (base.to_path_buf(), penv.clone(), target.map(str::to_owned));
      return std::thread::Builder::new()
        .name("cordis-doctor-fix".into())
        .spawn(move || run_with_rt(planned, &base_owned, &penv_owned, target_owned.as_deref()))
        .and_then(|h| h.join().map_err(|_| std::io::Error::other("doctor fix thread panicked")))
        .unwrap_or_else(|e| vec![DoctorFixAction { check: "doctor-fix".into(), status: DoctorFixStatus::Failed, command: String::new(), message: e.to_string() }]);
    }
    return run_with_rt(planned, base, penv, target);
  }
  planned.into_iter().map(|p| execute_doctor_fix(p, base, penv, target, None, None)).collect()
}
fn execute_doctor_fix(
  (check, command, kind): PlannedDoctorFix, base: &Path, penv: &BTreeMap<String, String>, target: Option<&str>, #[cfg(feature = "builder")] rt: Option<&tokio::runtime::Runtime>,
  #[cfg(not(feature = "builder"))] _rt: Option<&()>, rt_err: Option<&str>,
) -> DoctorFixAction {
  #[cfg(not(feature = "builder"))]
  let _ = (base, penv, target, rt_err);
  let res = match kind {
    #[cfg(feature = "builder")]
    DoctorFixKind::InstallRustTarget(src, target) => crate::builder::install_rust_wasm_target(&src, penv, &target),
    #[cfg(feature = "builder")]
    DoctorFixKind::BuildPlugin(_, cfg) => {
      rt.map_or_else(|| Err(rt_err.unwrap_or("tokio runtime unavailable").to_owned()), |rt| rt.block_on(crate::builder::build_plugin_for_doctor_async(base, &cfg, target, penv)))
    }
    DoctorFixKind::SignPlugin(wasm_path, sign_key_path, plugin_name) => {
      let opts = SignWasmOptions { wasm_path: wasm_path.to_string_lossy().into_owned(), secret_key_path: sign_key_path.to_string_lossy().into_owned(), plugin_name, ..Default::default() };
      run_sign_wasm(&opts).map(|out| format!("signed {} -> {}", out.wasm_path.display(), out.signature_path.display()))
    }
  };
  let (status, message) = res.map_or_else(|m| (DoctorFixStatus::Failed, m), |m| (DoctorFixStatus::Applied, m));
  DoctorFixAction { check, status, command, message }
}
fn run_doctor_pass(
  o: &DoctorOptions, penv: &BTreeMap<String, String>, base: &Path, base_opt: Option<&Path>, collect_fixes: bool,
) -> (DoctorReport, Vec<PlannedDoctorFix>, Option<BTreeMap<String, String>>) {
  use CheckStatus::*;
  let cfg_path = Path::new(&o.path);
  let (env_opts, extra, keys, unsigned, cli_overrides, target) = (&o.env, &o.extra_plugins, &o.trust_keys, o.allow_unsigned_wasm, &o.config_overrides, o.target.as_deref());
  let cs = cfg_path.to_string_lossy().into_owned();
  let env_res = load_cli_env_for_config(&cs, env_opts, Some(penv));
  let (enabled_feats, disabled_feats): (_, Vec<&str>) = (compiled_features(), COMPILED_FEATURES[2..].iter().filter(|&&(_, on)| !on).map(|&(n, _)| n).collect());
  let features_check = if disabled_feats.is_empty() {
    dcheck("features", Pass, format!("compiled features: {}", enabled_feats.join(", ")))
  } else {
    let msg = format!("compiled features: {} (disabled: {}; rebuild with `--features full-services` for all built-in services and HMR)", enabled_feats.join(", "), disabled_feats.join(", "));
    dcheck_with_fix("features", Warn, msg, Some("Rebuild cordis-cli with all built-in services and HMR enabled".into()), Some("cargo build -p cordis-cli --features full-services".into()), false)
  };
  let (mut checks, mut planned, mut resolved_value) = (vec![build_env_doctor_check(env_res.as_ref()), features_check], Vec::new(), None::<ConfigValue>);
  let mut wasm_paths: Vec<(Option<String>, String)> = extra.iter().cloned().map(|p| (None, p)).collect();
  match run_check_or_doctor_load(cfg_path, &cs, env_res.as_ref(), env_opts.env_prefix.as_deref(), cli_overrides) {
    Ok((_, None, errs)) if !errs.is_empty() => checks.push(dcheck("config", Fail, crate::yaml::format_yaml_errors(&cs, &errs))),
    Ok((val, mode_opt, _)) => {
      checks.push(dcheck("config", Pass, mode_opt.map_or_else(|| format!("parsed {cs}"), |m| format!("resolved {cs} (mode={m})"))));
      validate_decl_plugins(&val, |ev| match ev {
        DeclCheckEvent::Disabled(_) => {}
        DeclCheckEvent::Wasm(id, name, decl) => {
          validate_wasm_decl_entry(name, decl, |_, msg| checks.push(dcheck(&format!("manifest:{name}"), Fail, msg)));
          if crate::signing::is_oci_plugin_ref(name) {
            match validate_wasm_plugin_path(name) {
              Ok(()) => checks.push(dcheck(&format!("plugin:{name}"), Pass, format!("valid OCI plugin reference `{name}`"))),
              Err(e) => checks.push(dcheck(&format!("plugin:{name}"), Fail, e.to_string())),
            }
          } else {
            is_wasm_path(name).then(|| wasm_paths.push((id.map(String::from), String::from(name))));
          }
        }
        DeclCheckEvent::Service(name, err, disabled_cap) => {
          let check_name = format!("service:{name}");
          checks.push(match disabled_cap {
            Some(c) => dcheck_with_fix(
              &check_name,
              Fail,
              format!("{name}: {err}"),
              Some(format!("Rebuild cordis-cli with `--features {}` or `--features full-services`", c.feature)),
              Some(format!("cargo build -p cordis-cli --features {}", c.feature)),
              false,
            ),
            None => dcheck(&check_name, Fail, format!("{name}: {err}")),
          });
        }
        DeclCheckEvent::Intercept(name, _, msg) => checks.push(dcheck(&format!("manifest:{name}"), Fail, msg)),
      });
      resolved_value = Some(val);
    }
    Err((missing_file, e)) => {
      let msg = if env_res.is_ok() { e } else { format!("config unreadable ({cs}): {e}") };
      checks.push(if missing_file || !cfg_path.exists() {
        dcheck_with_fix("config", Fail, msg, Some("Initialize a Cordis project configuration or pass an explicit config path".into()), Some("cordis init".into()), false)
      } else {
        dcheck("config", Fail, msg)
      });
    }
  }
  let plugin_builds: Vec<PluginBuildConfig> = resolved_value.as_ref().and_then(|v| extract_plugin_builds(v).ok()).unwrap_or_default();
  #[cfg(feature = "builder")]
  if let Some(ref cfg_val) = resolved_value {
    let mut missing_targets = Vec::new();
    crate::builder::check_plugin_build_toolchains(cfg_val, base, penv, target, &mut checks, &mut missing_targets);
    collect_fixes.then(|| {
      let mut seen = FxHashSet::default();
      missing_targets
        .into_iter()
        .filter(|(_, _, t)| seen.insert(t.clone()))
        .for_each(|(c, src, target)| planned.push((c, format!("rustup target add {target}"), DoctorFixKind::InstallRustTarget(src, target))));
    });
  }
  #[cfg(not(feature = "builder"))]
  let _ = target;
  let cwd_owned = std::env::current_dir().ok();
  let primary_trust_base = base_opt.or(cwd_owned.as_deref());
  let store = (!keys.is_empty())
    .then(|| load_trust_store_from_paths_with_fallback(keys, primary_trust_base, Some(base_dir(cfg_path))))
    .and_then(|r| r.map_err(|e| checks.push(dcheck("trust-store", Fail, e))).ok());
  let canon_base = (!wasm_paths.is_empty()).then(|| std::fs::canonicalize(base).ok()).flatten();
  for (decl_id, raw) in wasm_paths {
    use cordis_package_wasm::WasmHostError;
    let lbl = format!("plugin:{raw}");
    let fail_hint = |checks: &mut Vec<DoctorCheck>, msg: String, hint: String| checks.push(dcheck_with_fix(&lbl, Fail, msg, Some(hint), None, false));
    let Ok(()) = validate_wasm_plugin_path(&raw).map_err(|e| checks.push(dcheck(&lbl, Fail, e.to_string()))) else { continue };
    let Ok((clean, rel)) = cordis_package_wasm::manifest::sidecar_io::validate_confined_wasm_specifier_with_canon(base, canon_base.as_deref(), &raw).map_err(|e| checks.push(dcheck(&lbl, Fail, e)))
    else {
      continue;
    };
    let matched_build = plugin_builds
      .iter()
      .enumerate()
      .find(|(_, b)| cordis_fs::normalize_confined_rel_path(Path::new(cordis_package_wasm::manifest::sidecar_io::normalize_wasm_specifier(&b.output))).as_deref() == Some(rel.as_path()));
    let bundle = match cordis_package_wasm::manifest::sidecar_io::read_confined_wasm_bundle_with_canon(
      &rel,
      Some(base),
      canon_base.as_deref(),
      false,
      MAX_WASM_FILE_BYTES,
      crate::MAX_SIGNATURE_FILE_BYTES,
      crate::MAX_MANIFEST_FILE_BYTES,
    ) {
      Ok(b) => b,
      Err(WasmHostError::Io { path, source }) if source.kind() == std::io::ErrorKind::NotFound => {
        let msg = format!("missing file {}", path.display());
        if let Some((idx, build_cfg)) = matched_build {
          let pid = build_cfg.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map_or_else(|| format!("plugin-{idx}"), str::to_owned);
          let cmd = format!("cordis build {} --plugin {pid}", o.path);
          checks.push(dcheck_with_fix(&lbl, Fail, msg, Some(format!("Build plugin `{pid}` to produce `{raw}`")), Some(cmd.clone()), cfg!(feature = "builder")));
          #[cfg(feature = "builder")]
          collect_fixes.then(|| planned.push((lbl, cmd, DoctorFixKind::BuildPlugin(pid, Box::new(build_cfg.clone())))));
        } else {
          fail_hint(&mut checks, msg, format!("Provide the compiled WASM component at `{raw}` or configure a `source:` build entry in cordis.yml"));
        }
        continue;
      }
      Err(e) => {
        checks.push(dcheck(&lbl, Fail, format!("read WASM plugin {}: {e}", base.join(&rel).display())));
        continue;
      }
    };
    let p = bundle.wasm_path;
    let Ok(()) = validate_wasm_component_header(Some(&p), &bundle.wasm_bytes).map_err(|e| checks.push(dcheck(&lbl, Fail, format!("invalid WASM component header: {e}")))) else { continue };
    if let Some(ref st) = store {
      let se = |e: &dyn std::fmt::Display| format!("signature verification failed: {e}");
      let explicit_id = decl_id.as_deref().or_else(|| matched_build.and_then(|(_, b)| b.id.as_deref()));
      let Ok(sidecar) =
        cordis_package_wasm::manifest::sidecar_io::decode_optional_sidecar(bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref()).map_err(|e| checks.push(dcheck(&lbl, Fail, se(&e))))
      else {
        continue;
      };
      let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&p, None, sidecar.as_ref().map(|(_, m)| m), explicit_id);
      let verify_res: Result<_, WasmHostError> = (|| {
        let sm = sidecar.as_ref().map(|(_, m)| m);
        let envelope = cordis_package_wasm::manifest::sidecar_io::decode_bundle_envelope(bundle.sig_bytes.as_deref(), sm)?
          .ok_or_else(|| WasmHostError::MissingSignature { path: cordis_package_wasm::wasm_signature_sidecar_path(&p) })?;
        crate::wasm_host::verify_wasm_bundle_envelope(st, &p, &bundle.wasm_bytes, &envelope, sm, expected_name.as_deref(), crate::wasm_host::ManifestCheckMode::Strict)
      })();
      match verify_res {
        Ok(_) => checks.push(dcheck(&lbl, Pass, "valid WASM component and signature")),
        Err(err @ WasmHostError::MissingSignature { .. }) => {
          let has_sidecar_name = sidecar.as_ref().is_some_and(|(_, m)| !m.name.trim().is_empty());
          let file_stem = p.file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty());
          let name_arg = (!has_sidecar_name).then(|| expected_name.as_deref().filter(|n| Some(*n) != file_stem)).flatten().map_or_else(String::new, |n| format!(" --plugin-name {n}"));
          let (hint, cmd, fixable) = if let Some(sk_raw) = matched_build.and_then(|(_, b)| b.sign_key.as_deref()) {
            let cmd = format!("cordis sign-wasm {clean} --key {sk_raw}{name_arg}");
            collect_fixes.then(|| planned.push((lbl.clone(), cmd.clone(), DoctorFixKind::SignPlugin(p, resolve_rel(base, sk_raw), expected_name))));
            (format!("Sign `{raw}` with configured ML-DSA-65 secret key `{sk_raw}`"), cmd, true)
          } else {
            (format!("Sign `{raw}` with a trusted ML-DSA-65 secret key"), format!("cordis sign-wasm {clean} --key {DEFAULT_SECRET_KEY_PATH}{name_arg}"), false)
          };
          checks.push(dcheck_with_fix(&lbl, Fail, se(&err), Some(hint), Some(cmd), fixable));
        }
        Err(err @ (WasmHostError::Io { .. } | WasmHostError::CapabilityDenied(_) | WasmHostError::FileTooLarge { .. })) => checks.push(dcheck(&lbl, Fail, se(&err))),
        Err(err) => fail_hint(&mut checks, se(&err), format!("Refusing to auto-re-sign `{raw}`: inspect artifact/manifest provenance for tampering or corruption before manually re-signing")),
      }
    } else if unsigned {
      checks.push(dcheck(&lbl, Pass, "valid WASM component header (unsigned allowed)"));
    } else if !keys.is_empty() {
      checks.push(dcheck(&lbl, Fail, "trust store failed to load; cannot verify WASM signature under strict trust policy"));
    } else {
      fail_hint(
        &mut checks,
        "unsigned WASM plugin rejected under strict trust policy (pass --trust-key <path> or --allow-unsigned-wasm)".into(),
        "Pass `--trust-key <path>` to verify signatures or `--allow-unsigned-wasm` for local development".into(),
      );
    }
  }
  let merged_env = collect_fixes.then(|| env_res.as_ref().ok().map(|e| e.loaded.env.as_map().clone())).flatten();
  (DoctorReport { config_path: cs, checks, fixes: Vec::new() }, planned, merged_env)
}
