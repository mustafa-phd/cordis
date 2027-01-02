#![forbid(unsafe_code)]
#![recursion_limit = "256"]
#[cfg(not(target_arch = "wasm32"))]
mod app {
  use cordis_cli::*;
  use std::io::Write;
  use std::path::{Path, PathBuf};
  fn eprint_red_prefix(pfx: &str, err: impl std::fmt::Display, use_color: bool) {
    if use_color { eprintln!("\x1b[1;31m{pfx}:\x1b[0m {err}") } else { eprintln!("{pfx}: {err}") }
  }
  fn die(cmd: &str, err: impl std::fmt::Display, use_color: bool) -> ! {
    let pfx = if cmd.is_empty() { "cordis error".to_owned() } else { format!("cordis {cmd} error") };
    eprint_red_prefix(&pfx, err, use_color);
    std::process::exit(1)
  }
  fn fail_cli(err: CliError, use_color: bool) -> ! {
    match err {
      CliError::Syntax(e) => {
        eprintln!("{}", format_error_with_color(&e.command, &e.message, use_color));
        std::process::exit(2)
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
    let pfx = if cmd.is_empty() { "cordis error".to_owned() } else { format!("cordis {cmd} error") };
    if use_color {
      let loc = path.map_or_else(String::new, |p| format!(" ({p})"));
      eprint_red_prefix(&format!("{pfx}{loc}"), err, true);
    } else {
      eprintln!("{}", format_startup_error(&pfx, err, path));
    }
    std::process::exit(1)
  }
  fn run_async<F: Future>(fut: F, use_color: bool) -> F::Output {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap_or_else(|e| die("", format!("Tokio init failed: {e}"), use_color)).block_on(fut)
  }
  fn vdiag(out: CliOutputOptions, cmd: &str, msg: impl std::fmt::Display) {
    if out.verbose && !out.quiet {
      eprintln!("[cordis {cmd}] {msg}");
    }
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
  fn emit_res<T: std::fmt::Display + serde::Serialize>(cmd: &str, json: bool, r: Result<T, String>, quiet: bool, color_out: bool, color_err: bool) {
    let v = r.unwrap_or_else(|e| die(cmd, e, color_err));
    if !quiet || json {
      emit_report(cmd, json, &v, ToString::to_string, false, color_out, color_err);
    }
  }
  fn emit_cmd_output(cmd: &str, r: Result<CommandOutput, String>, quiet: bool, color_out: bool, color_err: bool) {
    match r.unwrap_or_else(|e| die(cmd, e, color_err)) {
      CommandOutput::Payload(text) => emit_text(&text),
      CommandOutput::Status(text) if !quiet => emit_text(&colorize_report(text, color_out)),
      CommandOutput::Status(_) => {}
    }
  }
  fn reject_json(cmd: &str, json: bool, color_err: bool) {
    #[cfg(not(feature = "json"))]
    if json {
      die(cmd, format!("`cordis {cmd} --json` requires the `json` feature"), color_err);
    }
    #[cfg(feature = "json")]
    let _ = (cmd, json, color_err);
  }
  fn emit_report<T: serde::Serialize>(cmd: &str, json: bool, v: &T, fmt: impl FnOnce(&T) -> String, to_err: bool, color_out: bool, color_err: bool) {
    #[cfg(feature = "json")]
    let false = json else { return println!("{}", format_report_json(v).unwrap_or_else(|e| die(cmd, e, color_err))) };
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
  fn launch_dev(cmd: &str, dev: DevOptions, env: &CliEnvResult, output: CliOutputOptions, c_err: bool) {
    exit_if(run_with_signals(cmd, c_err, |sig| run_dev(dev, DevExec { cli_env: Some(env), output, enable_tty_shortcuts: true, ..Default::default() }, sig)));
  }
  fn run_worker_in_process(cmd: &str, mut cfg: WorkerConfig, extra_trust_keys: &[cordis_integrity::MlDsa65PublicKey], output: CliOutputOptions, c_err: bool) {
    let cp = cfg.path.clone();
    cfg.apply_output_log_level(output);
    exit_if(run_async(run_in_process_with_boot_options(cfg, None, extra_trust_keys), c_err).unwrap_or_else(|e| die_startup(cmd, &e, Some(&cp), c_err)));
  }
  fn colorize_report(s: String, use_color: bool) -> String {
    let true = use_color else { return s };
    let bytes = s.as_bytes();
    let (mut i, mut last, mut ok_done) = (0usize, 0usize, false);
    let mut out = String::new();
    while i < bytes.len() {
      let rest = &bytes[i..];
      let hit: Option<(usize, &str)> = match bytes[i] {
        b'O' if !ok_done && rest.starts_with(b"OK:") => {
          ok_done = true;
          Some((3, "\x1b[32mOK:\x1b[0m"))
        }
        b'[' => {
          if rest.starts_with(b"[PASS]") {
            Some((6, "\x1b[32m[PASS]\x1b[0m"))
          } else if rest.starts_with(b"[WARN]") {
            Some((6, "\x1b[33m[WARN]\x1b[0m"))
          } else if rest.starts_with(b"[FAIL]") {
            Some((6, "\x1b[1;31m[FAIL]\x1b[0m"))
          } else if rest.starts_with(b"[FIXED]") {
            Some((7, "\x1b[32m[FIXED]\x1b[0m"))
          } else if rest.starts_with(b"[PLANNED]") {
            Some((9, "\x1b[36m[PLANNED]\x1b[0m"))
          } else if rest.starts_with(b"[FAILED]") {
            Some((8, "\x1b[1;31m[FAILED]\x1b[0m"))
          } else {
            None
          }
        }
        b' ' => {
          if rest.starts_with(b"  PASS") {
            Some((6, "  \x1b[32mPASS\x1b[0m"))
          } else if rest.starts_with(b"  WARN") {
            Some((6, "  \x1b[33mWARN\x1b[0m"))
          } else if rest.starts_with(b"  FAIL") {
            Some((6, "  \x1b[1;31mFAIL\x1b[0m"))
          } else {
            None
          }
        }
        _ => None,
      };
      if let Some((len, repl)) = hit {
        if out.is_empty() {
          out.reserve(s.len() + 64);
        }
        out.push_str(&s[last..i]);
        out.push_str(repl);
        i += len;
        last = i;
      } else {
        i += 1;
      }
    }
    if last == 0 {
      return s;
    }
    out.push_str(&s[last..]);
    out
  }
  fn run_with_signals<E: std::fmt::Display, F: Future<Output = Result<i32, E>>>(cmd: &str, c_err: bool, f: impl FnOnce(std::pin::Pin<Box<dyn Future<Output = ()>>>) -> F) -> i32 {
    run_async(
      async move {
        let mut signals = ShutdownSignals::new().unwrap_or_else(|e| die(cmd, format!("register shutdown signals: {e}"), c_err));
        f(Box::pin(async move { _ = signals.recv().await })).await
      },
      c_err,
    )
    .unwrap_or_else(|e| die(cmd, e, c_err))
  }
  pub(super) fn run() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.len() >= 2 && raw_args[0] == WORKER_IPC_FLAG {
      let c_err = ColorChoice::Auto.should_color_stderr();
      match run_async(run_supervised_worker(&PathBuf::from(&raw_args[1])), c_err) {
        Ok(c) => return exit_if(c),
        Err(e) => die_startup("worker", &e, None, c_err),
      }
    }
    if raw_args.first().map(String::as_str) == Some(COMPLETE_FLAG) {
      let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
      complete_dynamic_args(&raw_args[1..], &cwd).into_iter().for_each(|c| println!("{c}"));
      return;
    }
    let (globals, args) = extract_global_options(&raw_args).unwrap_or_else(|e| fail_cli(e, ColorChoice::Auto.should_color_stderr()));
    let (quiet, out_opts, c_out, c_err) = (globals.quiet, globals.output_options(), globals.color.should_color_stdout(), globals.color.should_color_stderr());
    globals.cwd.as_ref().into_iter().for_each(|d| std::env::set_current_dir(d).unwrap_or_else(|e| die("", format!("failed to change working directory to `{}`: {e}", d.display()), c_err)));
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let base_config = WorkerConfig { path: discover_config_path(&cwd), color: globals.color, ..WorkerConfig::default() };
    match parse_args(&args, base_config).unwrap_or_else(|e| fail_cli(e, c_err)) {
      CliAction::Output(t) => emit_text(&t),
      CliAction::None => {}
      CliAction::Init(o) | CliAction::New(o) => {
        let is_new = o.project.as_deref() != Some(".");
        vdiag(out_opts, if is_new { "new" } else { "init" }, format!("cwd={} template={}", cwd.display(), o.template.as_deref().unwrap_or("default")));
        exit_if(run_scaffold_with_args(ScaffoldOptions { name: "cordis".into(), version: CORDIS_VERSION.into(), output: out_opts, ..Default::default() }, o, &cwd))
      }
      CliAction::Add(o) => {
        vdiag(out_opts, "add", format!("cwd={} template={}", cwd.display(), o.template.as_deref().unwrap_or("default")));
        exit_if(run_add_with_args(ScaffoldOptions { name: "cordis".into(), version: CORDIS_VERSION.into(), output: out_opts, ..Default::default() }, o, &cwd))
      }
      CliAction::Info(o) => {
        reject_json("info", o.json, c_err);
        vdiag(out_opts, "info", format!("cwd={} config={} mode={}", cwd.display(), o.config_path, o.env.mode.as_deref().unwrap_or("auto")));
        match o.graph {
          Some(gf) => emit_graph("info", &o.config_path, &o.env, &o.config_overrides, gf, c_err),
          None => emit_report("info", o.json, &try_collect_info(&o).unwrap_or_else(|e| die("info", e, c_err)), format_info, false, c_out, c_err),
        }
      }
      CliAction::Check(o) => {
        reject_json("check", o.json, c_err);
        vdiag(out_opts, "check", format!("cwd={} config={} mode={}", cwd.display(), o.path, o.env.mode.as_deref().unwrap_or("auto")));
        let r = run_check(&o, None);
        vdiag(out_opts, "check", format!("mode={} diagnostics={}", r.mode, r.diagnostics.len()));
        let true = r.is_ok() else {
          emit_report("check", o.json, &r, format_check_report, true, c_out, c_err);
          std::process::exit(1)
        };
        match o.graph {
          Some(gf) => emit_graph("check", &o.path, &o.env, &o.config_overrides, gf, c_err),
          None if !quiet || o.json => emit_report("check", o.json, &r, format_check_report, false, c_out, c_err),
          None => {}
        }
      }
      CliAction::Config(o) => {
        vdiag(out_opts, "config", format!("cwd={} config={} mode={} format={:?}", cwd.display(), o.path, o.env.mode.as_deref().unwrap_or("auto"), o.format));
        emit_out("config", run_config(&o, None).unwrap_or_else(|e| die("config", e, c_err)), c_err)
      }
      CliAction::Doctor(o) => {
        reject_json("doctor", o.json, c_err);
        vdiag(out_opts, "doctor", format!("cwd={} config={} fix={} dry_run={}", cwd.display(), o.path, o.fix, o.dry_run));
        let r = run_doctor(&o, None, None);
        let (p, w, f) = r.counts();
        vdiag(out_opts, "doctor", format!("checks: {p} passed, {w} warnings, {f} failed"));
        if !quiet || o.json || r.has_failures() {
          emit_report("doctor", o.json, &r, format_doctor_report, false, c_out, c_err);
        }
        exit_if(i32::from(r.has_failures()));
      }
      CliAction::Keygen(o) => {
        reject_json("keygen", o.json, c_err);
        vdiag(out_opts, "keygen", format!("role={:?} public={} secret={}", o.role, o.out_public, o.out_secret));
        emit_res("keygen", o.json, run_keygen(&o), quiet, c_out, c_err)
      }
      CliAction::Key(a) => {
        let json = a.json();
        reject_json("key", json, c_err);
        emit_res("key", json, run_key(&a), quiet, c_out, c_err)
      }
      CliAction::SignWasm(o) => {
        reject_json("sign-wasm", o.json, c_err);
        vdiag(out_opts, "sign-wasm", format!("wasm={} key={}", o.wasm_path, o.secret_key_path));
        emit_res("sign-wasm", o.json, run_sign_wasm(&o), quiet, c_out, c_err)
      }
      CliAction::SignLedger(o) => {
        reject_json("sign-ledger", o.json, c_err);
        vdiag(out_opts, "sign-ledger", format!("ledger={} key={}", o.ledger_path, o.secret_key_path));
        emit_res("sign-ledger", o.json, run_sign_ledger(&o), quiet, c_out, c_err)
      }
      CliAction::VerifyLedger(o) => {
        reject_json("verify-ledger", o.json, c_err);
        vdiag(out_opts, "verify-ledger", format!("ledger={} trust_keys={}", o.ledger_path, o.trust_keys.len()));
        emit_res("verify-ledger", o.json, run_verify_ledger(&o), quiet, c_out, c_err)
      }
      CliAction::VerifyWasm(o) => {
        reject_json("verify-wasm", o.json, c_err);
        vdiag(out_opts, "verify-wasm", format!("wasm={} trust_keys={}", o.wasm_path, o.trust_keys.len()));
        emit_res("verify-wasm", o.json, run_verify_wasm(&o), quiet, c_out, c_err)
      }
      CliAction::Inspect(o) => {
        reject_json("inspect", o.json, c_err);
        vdiag(out_opts, "inspect", format!("wasm={} wit={} check_link={}", o.wasm_path, o.wit, o.check_link));
        let out = run_inspect(&o).unwrap_or_else(|e| die("inspect", e, c_err));
        let failed = out.inspection.link_check.as_ref().is_some_and(|l| !l.ok);
        emit_cmd_output("inspect", format_inspect_output(&out, o.json, o.wit), quiet, c_out, c_err);
        exit_if(i32::from(failed));
      }
      CliAction::Trust(a) => {
        let json = a.json();
        reject_json("trust", json, c_err);
        emit_res("trust", json, run_trust(&a), quiet, c_out, c_err)
      }
      CliAction::Wit { version, world, out_path } => {
        vdiag(out_opts, "wit", format!("world={world} version={version} out={}", out_path.as_deref().unwrap_or("stdout")));
        emit_cmd_output("wit", run_wit_for_world_output(&version, &world, out_path.as_deref()), quiet, c_out, c_err)
      }
      CliAction::Schema { service, schema_path, out_path } => {
        vdiag(out_opts, "schema", format!("service={} file={} out={}", service.as_deref().unwrap_or("all"), schema_path.as_deref().unwrap_or("none"), out_path.as_deref().unwrap_or("stdout")));
        let out = schema_path.as_deref().map_or_else(|| run_schema_output(service.as_deref(), out_path.as_deref()), |p| run_schema_file_output(p, out_path.as_deref()));
        emit_cmd_output("schema", out, quiet, c_out, c_err);
      }
      CliAction::Manifest(a) => {
        let detail = match &a {
          ManifestAction::Compile { input_path, out_path } => format!("compile input={input_path} out={}", out_path.as_deref().unwrap_or("default")),
          ManifestAction::Inspect { path, .. } => format!("inspect path={path}"),
          ManifestAction::Validate { path, .. } => format!("validate path={path}"),
        };
        vdiag(out_opts, "manifest", detail);
        emit_cmd_output("manifest", run_manifest_output(&a), quiet, c_out, c_err)
      }
      CliAction::Oci(a) => {
        let json = a.json();
        reject_json("oci", json, c_err);
        #[cfg(all(feature = "http", feature = "json"))]
        {
          let out = run_async(run_oci(&a), c_err);
          emit_cmd_output("oci", out, quiet, c_out, c_err)
        }
        #[cfg(not(all(feature = "http", feature = "json")))]
        {
          let _ = a;
          die("oci", "`cordis oci` requires the `http` and `json` features", c_err)
        }
      }
      CliAction::Completions(sh) => {
        vdiag(out_opts, "completions", format!("shell={sh:?}"));
        print!("{}", generate_completions(sh))
      }
      CliAction::ListCommands => emit_text(&format_installed_commands(&list_external_subcommands())),
      CliAction::External { name, args } => {
        let Some(bin) = find_external_subcommand(&name) else {
          fail_cli(unknown_cmd_err("", &name), c_err);
        };
        vdiag(out_opts, &name, format!("exec={} args={args:?}", bin.display()));
        let mut cmd = std::process::Command::new(&bin);
        cmd.arg(&name).args(&args);
        if let Ok(exe) = std::env::current_exe() {
          cmd.env("CORDIS", exe);
        }
        let status = cmd.status().unwrap_or_else(|e| die(&name, format!("failed to execute `{}`: {e}", bin.display()), c_err));
        exit_if(status.code().unwrap_or(1));
      }
      CliAction::Build(o) => {
        reject_json("build", o.json, c_err);
        let env = load_env(&o.path, &o.env, quiet, c_err);
        if !o.run {
          vdiag(out_opts, "build", format!("cwd={} config={} mode={} target={} release={} watch={}", cwd.display(), o.path, env.mode, o.build.target, o.build.release, o.watch));
        }
        let mk_cfg = |o: &BuildOptions, watch: bool| {
          let (path, mode, e, ov, tk, u, col) = (o.path.clone(), Some(env.mode.clone()), o.env.clone(), o.config_overrides.clone(), o.trust_keys.clone(), o.allow_unsigned_wasm, globals.color);
          let mut c = WorkerConfig { path, mode, watch, env: e, config_overrides: ov, trust_keys: tk, allow_unsigned_wasm: u, color: col, ..WorkerConfig::default() };
          c.apply_output_log_level(out_opts);
          c
        };
        if o.watch && o.run {
          let config = mk_cfg(&o, true);
          launch_dev("build", DevOptions { config, build: o.build, plugins: o.plugins, env: o.env, ..DevOptions::default() }, &env, out_opts, c_err);
        } else {
          let exec = BuildExec { cli_env: Some(&env), output: out_opts, ..Default::default() };
          if o.watch {
            exit_if(run_with_signals("build", c_err, |sig| run_build(&o, exec, sig)));
          } else {
            let (code, extra_trust_keys) = run_async(run_build_with_trust_keys(&o, exec, std::future::ready(())), c_err).unwrap_or_else(|e| die("build", e, c_err));
            exit_if(code);
            if o.run {
              run_worker_in_process("build", mk_cfg(&o, false), &extra_trust_keys, out_opts, c_err);
            }
          }
        }
      }
      CliAction::Dev(mut o) => {
        let env = load_env(&o.config.path, &o.env, quiet, c_err);
        (o.config.mode, o.config.env) = (Some(env.mode.clone()), o.env.clone());
        launch_dev("dev", *o, &env, out_opts, c_err);
      }
      CliAction::RunWasm(o) => {
        vdiag(out_opts, "run", format!("wasm={} args={:?}", o.wasm_path, o.guest_args));
        let out = run_async(run_wasm_command(&o), c_err).unwrap_or_else(|e| die("run", e, c_err));
        if !out.stdout.is_empty() {
          let mut stdout = std::io::stdout().lock();
          stdout.write_all(&out.stdout).and_then(|()| stdout.flush()).unwrap_or_else(|e| die("run", e, c_err));
        }
        if !out.stderr.is_empty() {
          let mut stderr = std::io::stderr().lock();
          stderr.write_all(&out.stderr).and_then(|()| stderr.flush()).unwrap_or_else(|e| die("run", e, c_err));
        }
        exit_if(out.exit_code);
      }
      CliAction::Test(o) => {
        reject_json("test", o.json, c_err);
        vdiag(out_opts, "test", format!("cwd={} config={} plugins={:?} filter={:?}", cwd.display(), o.path, o.plugins, o.filter));
        let report = run_async(run_test(&o, None), c_err).unwrap_or_else(|e| die("test", e, c_err));
        if !quiet || o.json || !report.is_ok() {
          emit_report("test", o.json, &report, format_test_report, !report.is_ok() && !o.json, c_out, c_err);
        }
        exit_if(i32::from(!report.is_ok()));
      }
      CliAction::Store(action) => {
        emit_out("store", run_store(&action).unwrap_or_else(|e| die("store", e, c_err)), c_err);
      }
      CliAction::Run(mut r) => {
        let cp = r.config.path.clone();
        let env = load_env(&cp, &r.env, quiet, c_err);
        (r.config.mode, r.config.env) = (Some(env.mode), r.env);
        if r.in_process {
          run_worker_in_process("", r.config, &[], out_opts, c_err);
        } else {
          r.config.apply_output_log_level(out_opts);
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
