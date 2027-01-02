use super::*;

pub(super) fn parse_run_command(spec: &CmdSpec, p: Parsed, base: WorkerConfig) -> Result<CliAction, CliError> {
  let c = spec.name;
  const OCI_RUN_OPTS: &[&str] = &["username", "password-stdin", "token-env", "ca-cert", "insecure-http", "cache-dir"];
  if let Some(wasm_path) = p.pos.first().filter(|s| is_standalone_run_target(s)).cloned() {
    let is_oci = is_oci_target_ref(&wasm_path);
    const RUN_WASM_ALLOWED: &[&str] = &[
      "wasm-profile", "wasm-manifest", "dep", "env-allow", "env", "dir", "trust-key", "trust-store", "allow-unsigned-wasm", "require-provenance", "provenance-builder", "provenance-build-type",
      "provenance-max-age", "provenance-min-finished-on", "require-tuf", "tuf-state", "tuf-targets-threshold", "listen", "host", "port", "variable", "secret", "kv-store", "blob-store", "sql-db",
      "otlp-endpoint", "otlp-traces-endpoint", "otlp-metrics-endpoint", "otlp-logs-endpoint", "otlp-header", "otlp-service-name", "otlp-allow-private-ips", "allow-loopback-http", "username",
      "password-stdin", "token-env", "ca-cert", "insecure-http", "cache-dir", "help",
    ];
    let seen = p.flags | p.set_vals;
    for (oi, opt) in spec.options.iter().enumerate() {
      if (seen & (1u64 << oi)) != 0 {
        if !RUN_WASM_ALLOWED.contains(&opt.long) {
          return Err(syn(c, format!("option `--{}` is not supported when running a standalone `.wasm` component", opt.long)));
        }
        if !is_oci && OCI_RUN_OPTS.contains(&opt.long) {
          return Err(syn(c, format!("option `--{}` is only supported when running an `oci://` reference", opt.long)));
        }
      }
    }
    let wasm_manifest = {
      let mut manifests = p.vals_iter("wasm-manifest");
      let first = manifests.next().map(str::to_owned);
      ensure(manifests.next().is_none(), || syn(c, "`--wasm-manifest` can only be specified once when running a standalone `.wasm` component"))?;
      first
    };
    let wasm_profile = p.opt("wasm-profile").map(|pr| parse_wasi_profile(c, pr)).transpose()?.or(base.wasm_profile);
    let mut deps = base.wasm_deps;
    parse_wasm_dep_specs(c, p.vals_iter("dep"), &mut deps)?;
    let mut env_allow = base.env_allow;
    env_allow.extend(p.vals_iter("env-allow").map(str::to_owned));
    let mut env = Vec::new();
    parse_wasi_env_specs(c, p.vals_iter("env"), &mut env)?;
    let mut preopened_dirs = base.wasm_preopened_dirs;
    parse_wasi_dir_specs(c, p.vals_iter("dir"), &mut preopened_dirs)?;
    let trust_keys = p.trust_keys(base.trust_keys);
    let allow_unsigned_wasm = base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm");
    let require_provenance = base.require_provenance || p.fl("require-provenance");
    let mut provenance_builders = base.provenance_builders;
    push_non_empty_vals(c, "provenance-builder", p.vals_iter("provenance-builder"), &mut provenance_builders)?;
    let mut provenance_build_types = base.provenance_build_types;
    push_non_empty_vals(c, "provenance-build-type", p.vals_iter("provenance-build-type"), &mut provenance_build_types)?;
    let provenance_max_age_secs = p.parse_ts(c, "provenance-max-age")?.or(base.provenance_max_age_secs);
    let provenance_min_finished_on_unix_secs = p.parse_ts(c, "provenance-min-finished-on")?.or(base.provenance_min_finished_on_unix_secs);
    let require_tuf = base.require_tuf || p.fl("require-tuf");
    let tuf_targets_threshold = p.opt("tuf-targets-threshold").map(|raw| posint(c, "tuf-targets-threshold", raw)).transpose()?.or(base.tuf_targets_threshold);
    let listen = match p.opt("listen") {
      Some(raw) => {
        let _ = parse_listen_addr(c, raw)?;
        Some(raw.trim().to_owned())
      }
      None => None,
    };
    let host = if p.fl("host") {
      Some(match p.opt("host") {
        Some(raw) => normalize_host_str(c, raw)?,
        None => "0.0.0.0".to_owned(),
      })
    } else {
      None
    };
    let port = p.opt("port").map(|raw| raw.trim().parse::<u16>().map_err(|_| syn(c, format!("invalid `--port` `{raw}`: expected 0..=65535")))).transpose()?;
    let mut variables = base.variables;
    parse_variable_specs(c, p.vals_iter("variable"), &mut variables)?;
    let mut secrets = base.secrets;
    parse_secret_specs(c, p.vals_iter("secret"), &mut secrets)?;
    let trim_opt = |flag: &str, msg: &str| p.opt(flag).map(|raw| Some(raw.trim()).filter(|t| !t.is_empty()).map(str::to_owned).ok_or_else(|| syn(c, msg))).transpose();
    let tuf_state = trim_opt("tuf-state", "`--tuf-state` requires a non-empty file path")?.or(base.tuf_state);
    let kv_store = trim_opt("kv-store", "`--kv-store` requires a non-empty path")?.or(base.kv_store);
    let blob_store = trim_opt("blob-store", "`--blob-store` requires a non-empty path")?.or(base.blob_store);
    let mut sql_databases = base.sql_databases;
    parse_sql_db_specs(c, p.vals_iter("sql-db"), &mut sql_databases)?;
    let otlp_endpoint = trim_opt("otlp-endpoint", "`--otlp-endpoint` requires a non-empty URL")?.or(base.otlp_endpoint);
    let otlp_traces_endpoint = trim_opt("otlp-traces-endpoint", "`--otlp-traces-endpoint` requires a non-empty URL")?.or(base.otlp_traces_endpoint);
    let otlp_metrics_endpoint = trim_opt("otlp-metrics-endpoint", "`--otlp-metrics-endpoint` requires a non-empty URL")?.or(base.otlp_metrics_endpoint);
    let otlp_logs_endpoint = trim_opt("otlp-logs-endpoint", "`--otlp-logs-endpoint` requires a non-empty URL")?.or(base.otlp_logs_endpoint);
    let mut otlp_headers = base.otlp_headers;
    parse_otlp_header_specs(c, p.vals_iter("otlp-header"), &mut otlp_headers)?;
    let otlp_service_name = trim_opt("otlp-service-name", "`--otlp-service-name` requires a non-empty service name")?.or(base.otlp_service_name);
    let otlp_allow_private_ips = base.otlp_allow_private_ips || p.fl("otlp-allow-private-ips");
    let allow_loopback_http = base.allow_loopback_http || p.fl("allow-loopback-http");
    let oci_username = p.sopt("username");
    let oci_password_stdin = p.fl("password-stdin");
    let oci_token_env = trim_opt("token-env", "`--token-env` requires a non-empty environment variable name")?;
    let oci_ca_cert = p.sopt("ca-cert");
    let oci_insecure_http = p.fl("insecure-http");
    let oci_cache_dir = p.sopt("cache-dir");
    return Ok(CliAction::RunWasm(RunWasmOptions {
      wasm_path,
      guest_args: p.guest_args,
      wasm_profile,
      wasm_manifest,
      deps,
      env_allow,
      env,
      preopened_dirs,
      trust_keys,
      allow_unsigned_wasm,
      require_provenance,
      provenance_builders,
      provenance_build_types,
      provenance_max_age_secs,
      provenance_min_finished_on_unix_secs,
      require_tuf,
      tuf_state,
      tuf_targets_threshold,
      listen,
      host,
      port,
      variables,
      secrets,
      kv_store,
      blob_store,
      sql_databases,
      otlp_endpoint,
      otlp_traces_endpoint,
      otlp_metrics_endpoint,
      otlp_logs_endpoint,
      otlp_headers,
      otlp_service_name,
      otlp_allow_private_ips,
      allow_loopback_http,
      oci_username,
      oci_password_stdin,
      oci_token_env,
      oci_ca_cert,
      oci_insecure_http,
      oci_cache_dir,
    }));
  }
  let seen = p.flags | p.set_vals;
  for (oi, opt) in spec.options.iter().enumerate() {
    if (seen & (1u64 << oi)) != 0 && OCI_RUN_OPTS.contains(&opt.long) {
      return Err(syn(c, format!("option `--{}` is only supported when running an `oci://` reference", opt.long)));
    }
  }
  ensure(p.vals_iter("env").next().is_none(), || syn(c, "option `--env` is only supported when running a standalone `.wasm` component"))?;
  let env = p.env(c)?;
  let mut config = apply_worker(c, &p, base)?;
  config.env = env.clone();
  Ok(CliAction::Run(RunOptions { config, in_process: p.fl("in-process"), env }))
}

pub(super) fn parse_core_command(spec: &CmdSpec, p: Parsed, base: WorkerConfig) -> Result<CliAction, CliError> {
  let c = spec.name;
  let path = || p.pos.first().map_or(base.path.as_str(), String::as_str).to_owned();
  let graph = || p.opt("graph").map(|g| GraphFormat::parse(g).map_err(|e| syn(c, e))).transpose();
  match c {
    "help" => match (p.pos.first().map(String::as_str), p.pos.get(1).map(String::as_str)) {
      (None, _) => Ok(CliAction::Output(show_command_list())),
      (Some(cmd), None) => show_command_help(cmd).map(CliAction::Output).ok_or_else(|| unknown_cmd_err(c, cmd)),
      (Some(cmd), Some(sub)) => {
        let t = find_command(cmd).ok_or_else(|| unknown_cmd_err(c, cmd))?;
        show_command_help(&format!("{cmd} {sub}")).map(CliAction::Output).ok_or_else(|| {
          let msg = if t.subcommands.is_empty() {
            format!("command `{}` has no subcommands (unexpected argument `{sub}`)", t.name)
          } else {
            format_invalid_choice(&format!("unknown {} subcommand", t.name), sub, t.subcommands, "")
          };
          syn(c, msg)
        })
      }
    },
    "init" | "new" => {
      let (forced, ignore_existing) = (p.fl("force"), p.fl("ignore-existing"));
      ensure(!(forced && ignore_existing), || syn(c, "cannot use `--force` and `--ignore-existing` together"))?;
      let (template, lang, from_git, branch, subdir) = (p.sopt("template"), p.sopt("lang"), p.sopt("from-git"), p.sopt("branch"), p.sopt("subdir"));
      ensure(!(from_git.is_some() && template.is_some()), || syn(c, "cannot use `--from-git` and `--template` together"))?;
      ensure(!(from_git.is_some() && lang.is_some()), || syn(c, "cannot use `--from-git` and `--lang` together"))?;
      ensure(!(from_git.is_none() && (branch.is_some() || subdir.is_some())), || syn(c, "`--branch` and `--subdir` require `--from-git <url>`"))?;
      let project = p.pos.first().cloned().or_else(|| (c == "init").then(|| ".".into()));
      let o = CreateArgs { project, template, lang, from_git, branch, subdir, yes: p.fl("yes"), forced, ignore_existing, git: p.fl("git"), dry_run: p.fl("dry-run") };
      Ok(if c == "init" { CliAction::Init(o) } else { CliAction::New(o) })
    }
    "add" => Ok(CliAction::Add(AddArgs {
      name: p.pos.first().cloned(),
      template: p.sopt("template"),
      lang: p.sopt("lang"),
      output: p.sopt("output"),
      file: p.sopt("file"),
      yes: p.fl("yes"),
      force: p.fl("force"),
      dry_run: p.fl("dry-run"),
    })),
    "run" => parse_run_command(spec, p, base),
    "dev" => {
      let (env, mut config) = (p.env(c)?, apply_worker(c, &p, base)?);
      (config.watch, config.env) = (true, env.clone());
      let debounce_ms = p.opt("debounce").map_or(Ok(DEFAULT_DEV_DEBOUNCE_MS), |v| v.parse().map_err(|_| syn(c, format!("invalid debounce `{v}`"))))?;
      let hmr_opt = p.opt("hmr-port");
      let hmr_port = hmr_opt.map_or(Ok(DEFAULT_DEV_HMR_PORT), |v| v.parse().map_err(|_| syn(c, format!("invalid hmr-port `{v}`"))))?;
      let no_clear = p.fl("no-clear-screen");
      ensure(!(p.fl("clear-screen") && no_clear), || syn(c, "cannot use `--clear-screen` and `--no-clear-screen` together"))?;
      let open = p.fl("open").then(|| validate_open_path(p.opt("open").unwrap_or("")).map(str::to_owned).map_err(|e| syn(c, e))).transpose()?;
      let (build, plugins, skip_build, no_hmr, strict_port) = (p.build_opts(c)?, p.list("plugin"), p.fl("skip-build"), p.fl("no-hmr"), p.fl("strict-port"));
      Ok(CliAction::Dev(Box::new(DevOptions {
        config,
        build,
        plugins,
        skip_build,
        debounce_ms,
        hmr_port,
        hmr_port_explicit: hmr_opt.is_some(),
        no_hmr,
        strict_port,
        open,
        clear_screen: !no_clear,
        env,
      })))
    }
    "build" => {
      let (json, watch, run) = (p.fl("json"), p.fl("watch"), p.fl("run"));
      ensure(!(json && watch && run), || syn(c, "cannot use `--json` with `--watch` and `--run` together"))?;
      ensure(!(json && run), || syn(c, "cannot use `--json` with `--run` (`--json` requires machine-readable stdout while `--run` runs the app)"))?;
      let (path, env, build, config_overrides, plugins, trust_keys) =
        (path(), p.env(c)?, p.build_opts(c)?, p.merge_overrides(base.config_overrides, c)?, p.list("plugin"), p.trust_keys(base.trust_keys));
      Ok(CliAction::Build(BuildOptions { path, build, env, config_overrides, plugins, trust_keys, allow_unsigned_wasm: base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"), json, watch, run }))
    }
    "info" => {
      let (config_path, env, log_level, config_overrides, json, graph) =
        (path(), p.env(c)?, p.sopt("log-level").or(base.log_level), p.merge_overrides(base.config_overrides, c)?, p.fl("json"), graph()?);
      reject_conflicting_output_flags(c, &[("--json", json), ("--graph", graph.is_some())])?;
      Ok(CliAction::Info(InfoOptions { config_path, log_level, env, config_overrides, json, graph }))
    }
    "check" => {
      let (path, env, extra_plugins, config_overrides, json, graph) = (path(), p.env(c)?, p.wasm(c, base.wasm_plugins)?, p.merge_overrides(base.config_overrides, c)?, p.fl("json"), graph()?);
      reject_conflicting_output_flags(c, &[("--json", json), ("--graph", graph.is_some())])?;
      Ok(CliAction::Check(CheckOptions { path, extra_plugins, env, config_overrides, json, graph }))
    }
    "config" => {
      let (path, env, config_overrides) = (path(), p.env(c)?, p.merge_overrides(base.config_overrides, c)?);
      let format = p.opt("format").map(|f| ConfigFormat::parse(f).map_err(|e| syn(c, e))).transpose()?.unwrap_or_default();
      Ok(CliAction::Config(ConfigOptions { path, env, config_overrides, format, key: p.sopt("key"), origins: p.fl("origins"), diff: p.sopt("diff"), reveal: p.fl("reveal") }))
    }
    "doctor" => {
      let (fix, dry_run, json, allow_unsigned_wasm) = (p.fl("fix"), p.fl("dry-run"), p.fl("json"), base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"));
      ensure(!dry_run || fix, || syn(c, "`--dry-run` requires `--fix`"))?;
      let target = p.opt("target").map(|t| validate_wasm_build_target(t).map(str::to_owned).map_err(|e| syn(c, e))).transpose()?;
      let (path, env, extra_plugins, trust_keys, config_overrides) = (path(), p.env(c)?, p.wasm(c, base.wasm_plugins)?, p.trust_keys(base.trust_keys), p.merge_overrides(base.config_overrides, c)?);
      Ok(CliAction::Doctor(DoctorOptions { path, target, extra_plugins, trust_keys, allow_unsigned_wasm, env, config_overrides, json, fix, dry_run }))
    }
    "keygen" => {
      let role = p.opt("role").map(|r| KeygenRole::parse(r).map_err(|e| syn(c, e))).transpose()?.unwrap_or_default();
      let (out_secret, out_public) = (p.opt("out-secret").unwrap_or(DEFAULT_SECRET_KEY_PATH).into(), p.opt("out-public").unwrap_or(DEFAULT_PUBLIC_KEY_PATH).into());
      let (encrypt, password_stdin) = (p.fl("encrypt"), p.fl("password-stdin"));
      Ok(CliAction::Keygen(KeygenOptions {
        out_secret,
        out_public,
        role,
        out_trust_store: p.sopt("out-trust-store"),
        encrypt: encrypt || password_stdin,
        password_stdin,
        force: p.fl("force"),
        json: p.fl("json"),
      }))
    }
    "key" => {
      let sub = p.req(c, 0, "missing subcommand (`inspect`, `public-key`, or `passwd`)")?;
      let pos_key = p.pos.get(1).cloned();
      let opt_key = p.sopt("key");
      let key_env = p.key_env_opt(c)?;
      let (secret_key_path, key_env) = match (pos_key, opt_key, key_env) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => return Err(syn(c, "cannot specify both positional <path> and `--key`/`--key-env`")),
        (None, Some(_), Some(_)) => return Err(syn(c, "cannot use `--key` and `--key-env` together")),
        (Some(k), None, None) | (None, Some(k), None) => (k, None),
        (None, None, Some(ev)) => (String::new(), Some(ev)),
        (None, None, None) => return Err(syn(c, "missing required secret key (pass <path>, `--key <path>`, or `--key-env [var]`)")),
      };
      let (password_stdin, new_password_stdin, out_path, force, json) = (p.fl("password-stdin"), p.fl("new-password-stdin"), p.sopt("out"), p.fl("force"), p.fl("json"));
      ensure(!(secret_key_path == "-" && password_stdin), || syn(c, "cannot use `--key -` and `--password-stdin` together"))?;
      ensure(!(secret_key_path == "-" && new_password_stdin), || syn(c, "cannot use `--key -` and `--new-password-stdin` together"))?;
      ensure(!(password_stdin && new_password_stdin), || syn(c, "cannot use `--password-stdin` and `--new-password-stdin` together"))?;
      Ok(CliAction::Key(match sub.as_str() {
        "inspect" => KeyAction::Inspect(KeyInspectOptions { secret_key_path, key_env, password_stdin, json }),
        "public-key" => KeyAction::PublicKey(KeyPublicKeyOptions { secret_key_path, key_env, password_stdin, out_path, force, json }),
        "passwd" => {
          ensure(out_path.is_some() || (key_env.is_none() && secret_key_path != "-"), || syn(c, "`key passwd` requires `--out <path>` when reading key from stdin or `--key-env`"))?;
          KeyAction::Passwd(KeyPasswdOptions { secret_key_path, key_env, password_stdin, new_password_stdin, out_path, force, json })
        }
        other => return Err(syn(c, format_invalid_choice("unknown key subcommand", other, spec.subcommands, ""))),
      }))
    }
    "sign-wasm" => {
      let wasm_path = p.req(c, 0, "missing required <wasm> path")?;
      let (secret_key_path, key_env) = p.req_signing_key(c)?;
      let password_stdin = p.fl("password-stdin");
      ensure(!(secret_key_path == "-" && password_stdin), || syn(c, "cannot use `--key -` and `--password-stdin` together"))?;
      let (not_before, expires_at) = (p.parse_ts(c, "not-before")?, p.parse_ts(c, "expires-at")?);
      if let (Some(nb), Some(exp)) = (not_before, expires_at) {
        ensure(nb <= exp, || syn(c, format!("invalid validity window: `--not-before` ({nb}) cannot exceed `--expires-at` ({exp})")))?;
      }
      let provenance_out = p.sopt("provenance-out");
      let provenance = p.fl("provenance") || provenance_out.is_some();
      Ok(CliAction::SignWasm(SignWasmOptions {
        wasm_path,
        secret_key_path,
        key_env,
        password_stdin,
        out_path: p.sopt("out"),
        plugin_name: p.sopt("plugin-name"),
        manifest_path: p.sopt("manifest"),
        not_before,
        expires_at,
        provenance,
        provenance_out,
        builder_id: p.sopt("builder-id"),
        build_type: p.sopt("build-type"),
        json: p.fl("json"),
      }))
    }
    "inspect" => {
      let wasm_path = p.req(c, 0, "missing required <wasm> path")?;
      let (json, wit) = (p.fl("json"), p.fl("wit"));
      reject_conflicting_output_flags(c, &[("--json", json), ("--wit", wit)])?;
      Ok(CliAction::Inspect(InspectOptions { wasm_path, json, wit, manifest_path: p.sopt("manifest"), check_link: p.fl("check-link") }))
    }
    "sign-ledger" => {
      let ledger_path = p.req(c, 0, "missing required <ledger> path")?;
      let (secret_key_path, key_env) = p.req_signing_key(c)?;
      let password_stdin = p.fl("password-stdin");
      ensure(!(secret_key_path == "-" && password_stdin), || syn(c, "cannot use `--key -` and `--password-stdin` together"))?;
      let witness_keys = p.list("witness-key");
      let witness_names = p.list("witness-name");
      let witness_store = p.sopt("witness-store");
      ensure(witness_names.is_empty() || witness_names.len() == witness_keys.len(), || syn(c, "`--witness-name` count must match `--witness-key` count"))?;
      ensure(witness_store.is_none() || !witness_keys.is_empty(), || syn(c, "`--witness-store` requires at least one `--witness-key <path>`"))?;
      Ok(CliAction::SignLedger(SignLedgerOptions {
        ledger_path,
        secret_key_path,
        key_env,
        password_stdin,
        out_path: p.sopt("out"),
        origin: p.sopt("origin"),
        witness_keys,
        witness_names,
        witness_store,
        tile_dir: p.sopt("tile-dir"),
        json: p.fl("json"),
      }))
    }
    "verify-ledger" => {
      let min_witnesses = p.opt("min-witnesses").map_or(Ok(0), |raw| raw.trim().parse::<usize>().map_err(|_| syn(c, format!("invalid integer `{raw}` for `--min-witnesses`"))))?;
      let max_witness_skew = p.opt("max-witness-skew").map(|raw| raw.trim().parse::<u64>().map_err(|_| syn(c, format!("invalid integer `{raw}` for `--max-witness-skew`")))).transpose()?;
      Ok(CliAction::VerifyLedger(VerifyLedgerOptions {
        ledger_path: p.req(c, 0, "missing required <ledger> path")?,
        sig_path: p.sopt("sig"),
        trust_keys: p.trust_keys(Vec::new()),
        origin: p.sopt("origin"),
        min_witnesses,
        witness_trust_keys: p.list("witness-trust-key"),
        max_witness_skew,
        tile_dir: p.sopt("tile-dir"),
        json: p.fl("json"),
      }))
    }
    "verify-wasm" => {
      let wasm_path = p.req(c, 0, "missing required <wasm> path")?;
      Ok(CliAction::VerifyWasm(VerifyWasmOptions {
        wasm_path,
        sig_path: p.sopt("sig"),
        trust_keys: p.trust_keys(Vec::new()),
        plugin_name: p.sopt("plugin-name"),
        manifest_path: p.sopt("manifest"),
        provenance_path: p.sopt("provenance"),
        builder_id: p.sopt("builder-id"),
        build_type: p.sopt("build-type"),
        provenance_max_age_secs: p.parse_ts(c, "provenance-max-age")?,
        provenance_min_finished_on_unix_secs: p.parse_ts(c, "provenance-min-finished-on")?,
        json: p.fl("json"),
      }))
    }
    "wit" => {
      ensure(p.pos.first().is_none_or(|sub| sub == "export"), || syn(c, format_invalid_choice("unknown wit subcommand", &p.pos[0], spec.subcommands, "")))?;
      let world = p.opt("world").map(|w| validate_wit_world(w).map_err(|e| syn(c, e))).transpose()?.unwrap_or(DEFAULT_WIT_WORLD);
      let default_ver = match world {
        "wasi-http" => DEFAULT_WASI_HTTP_WIT_VERSION,
        "wasi-cloud" | "wasi-messaging-handler" => DEFAULT_WASI_CLOUD_WIT_VERSION,
        _ => DEFAULT_WIT_VERSION,
      };
      let version = resolve_wit_contract_for_world(p.opt("version").unwrap_or(default_ver), world).map_err(|e| syn(c, e))?.0.into();
      Ok(CliAction::Wit { version, world: world.into(), out_path: p.sopt("out") })
    }
    "schema" => {
      let (service, schema_path) = (p.sopt("service"), p.sopt("schema"));
      ensure(!(service.is_some() && schema_path.is_some()), || syn(c, "--service and --schema cannot be used together"))?;
      Ok(CliAction::Schema { service, schema_path, out_path: p.sopt("out") })
    }
    "manifest" => {
      let (sub, mp, json) = (p.req(c, 0, "missing subcommand (`compile`, `inspect`, or `validate`)")?, p.req(c, 1, "missing required <path>")?, p.fl("json"));
      Ok(CliAction::Manifest(match sub.as_str() {
        "compile" => ManifestAction::Compile { input_path: mp, out_path: p.sopt("out") },
        "inspect" => ManifestAction::Inspect { path: mp, json },
        "validate" => ManifestAction::Validate { path: mp, json },
        o => return Err(syn(c, format_invalid_choice("unknown manifest subcommand", o, spec.subcommands, ""))),
      }))
    }
    "store" => {
      let kind = p.req(c, 0, "missing store kind (`kv` or `blob`)")?;
      let action = p.req(c, 1, "missing store action (`list`, `get`, `set`/`put`, or `delete`)")?;
      let json = p.fl("json");
      let out_path = p.sopt("out");
      let file = p.sopt("file");
      match kind.as_str() {
        "kv" => {
          let store_path = p.sopt("store").or_else(|| p.sopt("kv-store")).ok_or_else(|| syn("store kv", "missing required `--store <path>` (or `--kv-store <path>`)"))?;
          let bucket = p.sopt("bucket").unwrap_or_else(|| "default".to_owned());
          match action.as_str() {
            "list" => {
              ensure(p.pos.len() <= 2, || syn("store kv list", format!("unexpected argument `{}`", p.pos[2])))?;
              Ok(CliAction::Store(StoreAction::KvList { store_path, bucket, prefix: p.sopt("prefix"), json }))
            }
            "get" => {
              reject_conflicting_output_flags("store kv get", &[("--json", json), ("--out", out_path.is_some())])?;
              let key = p.req("store kv get", 2, "missing required <key>")?;
              ensure(p.pos.len() <= 3, || syn("store kv get", format!("unexpected argument `{}`", p.pos[3])))?;
              Ok(CliAction::Store(StoreAction::KvGet { store_path, bucket, key, out_path, json }))
            }
            "set" => {
              let key = p.req("store kv set", 2, "missing required <key>")?;
              let value = p.pos.get(3).cloned();
              ensure(p.pos.len() <= 4, || syn("store kv set", format!("unexpected argument `{}`", p.pos[4])))?;
              ensure(!(value.is_some() && file.is_some()), || syn("store kv set", "cannot pass both positional <value> and `--file`"))?;
              ensure(value.is_some() || file.is_some(), || syn("store kv set", "missing value (provide positional <value> or `--file <path>`)"))?;
              let ttl_ms = p.opt("ttl-ms").map(|v| v.parse::<u64>().map_err(|_| syn("store kv set", format!("invalid `--ttl-ms` value `{v}`")))).transpose()?;
              Ok(CliAction::Store(StoreAction::KvSet { store_path, bucket, key, value, file, ttl_ms, json }))
            }
            "delete" | "del" | "rm" => {
              let key = p.req("store kv delete", 2, "missing required <key>")?;
              ensure(p.pos.len() <= 3, || syn("store kv delete", format!("unexpected argument `{}`", p.pos[3])))?;
              Ok(CliAction::Store(StoreAction::KvDelete { store_path, bucket, key, json }))
            }
            other => Err(syn("store kv", format_invalid_choice("unknown store kv action", other, &["list", "get", "set", "delete"], ""))),
          }
        }
        "blob" => {
          let store_dir = p.sopt("store").or_else(|| p.sopt("blob-store")).ok_or_else(|| syn("store blob", "missing required `--store <dir>` (or `--blob-store <dir>`)"))?;
          match action.as_str() {
            "list" => {
              let container = p.pos.get(2).cloned();
              ensure(p.pos.len() <= 3, || syn("store blob list", format!("unexpected argument `{}`", p.pos[3])))?;
              Ok(CliAction::Store(StoreAction::BlobList { store_dir, container, json }))
            }
            "get" => {
              reject_conflicting_output_flags("store blob get", &[("--json", json), ("--out", out_path.is_some())])?;
              let container = p.req("store blob get", 2, "missing required <container>")?;
              let object = p.req("store blob get", 3, "missing required <object>")?;
              ensure(p.pos.len() <= 4, || syn("store blob get", format!("unexpected argument `{}`", p.pos[4])))?;
              Ok(CliAction::Store(StoreAction::BlobGet { store_dir, container, object, out_path, json }))
            }
            "put" | "set" => {
              let container = p.req("store blob put", 2, "missing required <container>")?;
              let object = p.req("store blob put", 3, "missing required <object>")?;
              let value = p.pos.get(4).cloned();
              ensure(!(value.is_some() && file.is_some()), || syn("store blob put", "cannot pass both positional <value> and `--file`"))?;
              ensure(value.is_some() || file.is_some(), || syn("store blob put", "missing payload (provide positional <value> or `--file <path>`)"))?;
              Ok(CliAction::Store(StoreAction::BlobPut { store_dir, container, object, value, file, json }))
            }
            "delete" | "del" | "rm" => {
              let container = p.req("store blob delete", 2, "missing required <container>")?;
              let object = p.pos.get(3).cloned();
              ensure(p.pos.len() <= 4, || syn("store blob delete", format!("unexpected argument `{}`", p.pos[4])))?;
              Ok(CliAction::Store(StoreAction::BlobDelete { store_dir, container, object, json }))
            }
            other => Err(syn("store blob", format_invalid_choice("unknown store blob action", other, &["list", "get", "put", "delete"], ""))),
          }
        }
        other => Err(syn(c, format_invalid_choice("unknown store kind", other, spec.subcommands, ""))),
      }
    }
    "completions" => {
      let sh = p.req(c, 0, "missing shell (expected: bash, zsh, fish, powershell)")?;
      Ok(CliAction::Completions(Shell::parse(&sh).map_err(|_| syn(c, format_invalid_choice("unsupported shell", &sh, spec.subcommands, "")))?))
    }
    _ => Ok(CliAction::None),
  }
}
