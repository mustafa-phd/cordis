#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod app {
  use cordis_cli::*;
  use std::io::Write;
  use std::path::{Path, PathBuf};

  fn die(cmd: &str, err: impl std::fmt::Display, use_color: bool) -> ! {
    let p = if cmd.is_empty() { String::new() } else { format!(" {cmd}") };
    if use_color {
      eprintln!("\x1b[1;31mcordis{p} error:\x1b[0m {err}")
    } else {
      eprintln!("cordis{p} error: {err}")
    }
    std::process::exit(1);
  }
  fn fail_cli(err: CliError, use_color: bool) -> ! {
    match err {
      CliError::Syntax(e) => {
        eprintln!("{}", format_error_with_color(&e.command, &e.message, use_color));
        std::process::exit(2);
      }
      CliError::Runtime(m) => die("", m, use_color),
    }
  }
  fn exit_if(c: i32) {
    if c != 0 {
      std::process::exit(c);
    }
  }
  fn die_startup(cmd: &str, err: &dyn std::fmt::Display, path: Option<&str>, use_color: bool) -> ! {
    let prefix = if cmd.is_empty() { "cordis error".to_owned() } else { format!("cordis {cmd} error") };
    if use_color {
      match path {
        Some(p) => eprintln!("\x1b[1;31m{prefix} ({p}):\x1b[0m {err}"),
        None => eprintln!("\x1b[1;31m{prefix}:\x1b[0m {err}"),
      }
    } else {
      eprintln!("{}", format_startup_error(&prefix, err, path));
    }
    std::process::exit(1);
  }
  fn run_async<F: std::future::Future>(fut: F, use_color: bool) -> F::Output {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap_or_else(|e| die("", format!("Tokio init failed: {e}"), use_color)).block_on(fut)
  }
  fn emit_text(t: &str) {
    if t.ends_with('\n') { print!("{t}") } else { println!("{t}") }
  }
  fn emit_out(cmd: &str, out: ConfigOutput, use_color: bool) {
    match out {
      ConfigOutput::Text(t) => emit_text(&t),
      ConfigOutput::Binary(b) => std::io::stdout().write_all(&b).unwrap_or_else(|e| die(cmd, e, use_color)),
    }
  }
  fn emit_res<T: std::fmt::Display>(cmd: &str, r: Result<T, String>, quiet: bool, use_color: bool) {
    let text = r.unwrap_or_else(|e| die(cmd, e, use_color)).to_string();
    if !quiet {
      emit_text(&text);
    }
  }
  fn emit_cmd_output(cmd: &str, r: Result<CommandOutput, String>, quiet: bool, color_out: bool, color_err: bool) {
    match r.unwrap_or_else(|e| die(cmd, e, color_err)) {
      CommandOutput::Payload(text) => emit_text(&text),
      CommandOutput::Status(text) if !quiet => emit_text(&colorize_report(text, color_out)),
      CommandOutput::Status(_) => {}
    }
  }
  fn colorize_report(s: String, use_color: bool) -> String {
    if !use_color {
      return s;
    }
    [
      ("[PASS]", "\x1b[32m[PASS]\x1b[0m"),
      ("[WARN]", "\x1b[33m[WARN]\x1b[0m"),
      ("[FAIL]", "\x1b[1;31m[FAIL]\x1b[0m"),
      ("[FIXED]", "\x1b[32m[FIXED]\x1b[0m"),
      ("[PLANNED]", "\x1b[36m[PLANNED]\x1b[0m"),
      ("[FAILED]", "\x1b[1;31m[FAILED]\x1b[0m"),
      ("  PASS", "  \x1b[32mPASS\x1b[0m"),
      ("  WARN", "  \x1b[33mWARN\x1b[0m"),
      ("  FAIL", "  \x1b[1;31mFAIL\x1b[0m"),
    ]
    .into_iter()
    .fold(s.replacen("OK:", "\x1b[32mOK:\x1b[0m", 1), |acc, (k, v)| acc.replace(k, v))
  }
  #[cfg(not(feature = "json"))]
  fn reject_json(cmd: &str, json: bool, color_err: bool) {
    if json {
      die(cmd, format!("`cordis {cmd} --json` requires the `json` feature"), color_err);
    }
  }
  #[cfg(feature = "json")]
  fn reject_json(_cmd: &str, _json: bool, _color_err: bool) {}
  fn emit_report<T: serde::Serialize>(cmd: &str, json: bool, v: &T, fmt: impl FnOnce(&T) -> String, to_err: bool, color_out: bool, color_err: bool) {
    #[cfg(feature = "json")]
    if json {
      println!("{}", format_report_json(v).unwrap_or_else(|e| die(cmd, e, color_err)));
      return;
    }
    reject_json(cmd, json, color_err);
    let text = colorize_report(fmt(v), if to_err { color_err } else { color_out });
    if to_err { eprintln!("{text}") } else { println!("{text}") }
  }
  fn emit_graph(cmd: &str, path: &str, env_opts: &EnvLoadOptions, overrides: &[(String, String)], gf: GraphFormat, use_color: bool) {
    let snap = build_dependency_graph(Path::new(path), env_opts, None, overrides).unwrap_or_else(|e| die(cmd, e, use_color));
    emit_out(cmd, format_dependency_graph(&snap, gf).unwrap_or_else(|e| die(cmd, e, use_color)), use_color);
  }
  fn load_env(path: &str, opts: &EnvLoadOptions, quiet: bool, use_color: bool) -> CliEnvResult {
    let r = load_cli_env_for_config(path, opts, None).unwrap_or_else(|e| die("", format!("failed to load .env files: {e}"), use_color));
    if !quiet {
      report_env_parse_warnings(&r.loaded.diagnostics);
    }
    r
  }
  fn apply_quiet(cfg: &mut WorkerConfig, quiet: bool) {
    if quiet && cfg.log_level.is_none() {
      cfg.log_level = Some("error".to_owned());
    }
  }
  fn run_with_signals<E: std::fmt::Display, F: std::future::Future<Output = Result<i32, E>>>(
    cmd: &str, c_err: bool, f: impl FnOnce(std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>) -> F,
  ) -> i32 {
    run_async(
      async move {
        let mut signals = ShutdownSignals::new().unwrap_or_else(|e| die(cmd, format!("register shutdown signals: {e}"), c_err));
        f(Box::pin(async move {
          let _ = signals.recv().await;
        }))
        .await
      },
      c_err,
    )
    .unwrap_or_else(|e| die(cmd, e, c_err))
  }
  fn launch_dev(cmd: &str, dev: DevOptions, env: &CliEnvResult, output: CliOutputOptions, c_err: bool) {
    exit_if(run_with_signals(cmd, c_err, |sig| run_dev(dev, DevExec { cli_env: Some(env), output, enable_tty_shortcuts: true, ..Default::default() }, sig)));
  }
  fn run_worker_in_process(cmd: &str, mut cfg: WorkerConfig, extra_trust_keys: &[cordis_integrity::MlDsa65PublicKey], quiet: bool, c_err: bool) {
    let cp = cfg.path.clone();
    apply_quiet(&mut cfg, quiet);
    exit_if(run_async(run_in_process_with_boot_options(cfg, None, extra_trust_keys), c_err).unwrap_or_else(|e| die_startup(cmd, &e, Some(&cp), c_err)));
  }

  pub fn run() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.len() >= 2 && raw_args[0] == WORKER_IPC_FLAG {
      let c_err = ColorChoice::Auto.should_color_stderr();
      match run_async(run_supervised_worker(&PathBuf::from(&raw_args[1])), c_err) {
        Ok(c) => return exit_if(c),
        Err(e) => die_startup("worker", &e, None, c_err),
      }
    }
    let (globals, args) = extract_global_options(&raw_args).unwrap_or_else(|e| fail_cli(e, ColorChoice::Auto.should_color_stderr()));
    let (quiet, out_opts) = (globals.quiet, globals.output_options());
    let (c_out, c_err) = (globals.color.should_color_stdout(), globals.color.should_color_stderr());
    if let Some(d) = globals.cwd
      && let Err(e) = std::env::set_current_dir(&d)
    {
      die("", format!("failed to change working directory to `{}`: {e}", d.display()), c_err);
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let base_config = WorkerConfig { path: discover_config_path(&cwd), color: globals.color, ..WorkerConfig::default() };
    match parse_args(&args, base_config).unwrap_or_else(|e| fail_cli(e, c_err)) {
      CliAction::Output(t) => emit_text(&t),
      CliAction::None => {}
      CliAction::Init(o) | CliAction::New(o) => {
        exit_if(run_scaffold_with_args(ScaffoldOptions { name: "cordis".into(), version: CORDIS_VERSION.into(), output: out_opts, ..Default::default() }, o, &cwd))
      }
      CliAction::Info(o) => {
        reject_json("info", o.json, c_err);
        match o.graph {
          Some(gf) => emit_graph("info", &o.config_path, &o.env, &o.config_overrides, gf, c_err),
          None => emit_report("info", o.json, &try_collect_info(&o).unwrap_or_else(|e| die("info", e, c_err)), format_info, false, c_out, c_err),
        }
      }
      CliAction::Check(o) => {
        reject_json("check", o.json, c_err);
        let r = run_check(&o, None);
        if !r.is_ok() {
          emit_report("check", o.json, &r, format_check_report, true, c_out, c_err);
          std::process::exit(1);
        }
        match o.graph {
          Some(gf) => emit_graph("check", &o.path, &o.env, &o.config_overrides, gf, c_err),
          None if !quiet || o.json => emit_report("check", o.json, &r, format_check_report, false, c_out, c_err),
          None => {}
        }
      }
      CliAction::Config(o) => emit_out("config", run_config(&o, None).unwrap_or_else(|e| die("config", e, c_err)), c_err),
      CliAction::Doctor(o) => {
        reject_json("doctor", o.json, c_err);
        let r = run_doctor(&o, None, None);
        if !quiet || o.json || r.has_failures() {
          emit_report("doctor", o.json, &r, format_doctor_report, false, c_out, c_err);
        }
        exit_if(i32::from(r.has_failures()));
      }
      CliAction::Keygen(o) => emit_res("keygen", run_keygen(&o), quiet, c_err),
      CliAction::SignWasm(o) => emit_res("sign-wasm", run_sign_wasm(&o), quiet, c_err),
      CliAction::SignLedger(o) => emit_res("sign-ledger", run_sign_ledger(&o), quiet, c_err),
      CliAction::VerifyLedger(o) => emit_res("verify-ledger", run_verify_ledger(&o), quiet, c_err),
      CliAction::VerifyWasm(o) => emit_res("verify-wasm", run_verify_wasm(&o), quiet, c_err),
      CliAction::Wit { version, world, out_path } => emit_cmd_output("wit", run_wit_for_world_output(&version, &world, out_path.as_deref()), quiet, c_out, c_err),
      CliAction::Schema { service, schema_path, out_path } => emit_cmd_output(
        "schema",
        schema_path.as_deref().map_or_else(|| run_schema_output(service.as_deref(), out_path.as_deref()), |p| run_schema_file_output(p, out_path.as_deref())),
        quiet,
        c_out,
        c_err,
      ),
      CliAction::Manifest(a) => emit_cmd_output("manifest", run_manifest_output(&a), quiet, c_out, c_err),
      CliAction::Completions(sh) => print!("{}", generate_completions(sh)),
      CliAction::Build(o) => {
        reject_json("build", o.json, c_err);
        let env = load_env(&o.path, &o.env, quiet, c_err);
        let mk_cfg = |o: &BuildOptions, watch: bool| {
          let mut c = WorkerConfig {
            path: o.path.clone(),
            mode: Some(env.mode.clone()),
            watch,
            env: o.env.clone(),
            config_overrides: o.config_overrides.clone(),
            trust_keys: o.trust_keys.clone(),
            allow_unsigned_wasm: o.allow_unsigned_wasm,
            color: globals.color,
            ..WorkerConfig::default()
          };
          apply_quiet(&mut c, quiet);
          c
        };
        if o.watch && o.run {
          let config = mk_cfg(&o, true);
          launch_dev(
            "build",
            DevOptions {
              config,
              build: o.build,
              plugins: o.plugins,
              skip_build: false,
              debounce_ms: DEFAULT_DEV_DEBOUNCE_MS,
              hmr_port: DEFAULT_DEV_HMR_PORT,
              hmr_port_explicit: false,
              no_hmr: false,
              env: o.env,
            },
            &env,
            out_opts,
            c_err,
          );
        } else {
          let exec = BuildExec { cli_env: Some(&env), output: out_opts, ..Default::default() };
          let code = if o.watch {
            run_with_signals("build", c_err, |sig| run_build(&o, exec, sig))
          } else {
            run_async(run_build(&o, exec, std::future::ready(())), c_err).unwrap_or_else(|e| die("build", e, c_err))
          };
          exit_if(code);
          if o.run {
            let extra_trust_keys = run_async(collect_build_trust_keys_for_options(&o, &env), c_err).unwrap_or_else(|e| die("build", e, c_err));
            run_worker_in_process("build", mk_cfg(&o, false), &extra_trust_keys, quiet, c_err);
          }
        }
      }
      CliAction::Dev(mut o) => {
        let env = load_env(&o.config.path, &o.env, quiet, c_err);
        (o.config.mode, o.config.env) = (Some(env.mode.clone()), o.env.clone());
        launch_dev("dev", *o, &env, out_opts, c_err);
      }
      CliAction::Run(mut r) => {
        let cp = r.config.path.clone();
        let env = load_env(&cp, &r.env, quiet, c_err);
        (r.config.mode, r.config.env) = (Some(env.mode), r.env);
        if r.in_process {
          run_worker_in_process("", r.config, &[], quiet, c_err);
        } else {
          apply_quiet(&mut r.config, quiet);
          let mut sp = WorkerLaunchSpec::current_exe().unwrap_or_else(|e| die("", e, c_err));
          if !env.disabled && !r.config.watch {
            sp.extra_env.extend(extra_env_pairs(&env.loaded));
          }
          exit_if(run_async(Supervisor::new(r.config, sp).run(), c_err).unwrap_or_else(|e| die_startup("supervisor", &e, Some(&cp), c_err)).exit_code);
        }
      }
    }
  }
}

fn main() {
  #[cfg(not(target_arch = "wasm32"))]
  app::run();
}
