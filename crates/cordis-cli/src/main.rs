#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
mod app {
    use cordis_cli::*;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    fn die(cmd: &str, err: impl std::fmt::Display) -> ! {
        let p = if cmd.is_empty() {
            String::new()
        } else {
            format!(" {cmd}")
        };
        eprintln!("cordis{p} error: {err}");
        std::process::exit(1);
    }
    fn exit_if(c: i32) {
        if c != 0 {
            std::process::exit(c);
        }
    }
    fn run_async<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| die("", format!("Tokio init failed: {e}")))
            .block_on(fut)
    }
    fn emit_text(text: &str) {
        if text.ends_with('\n') {
            print!("{text}");
        } else {
            println!("{text}");
        }
    }
    fn emit_out(cmd: &str, out: ConfigOutput) {
        match out {
            ConfigOutput::Text(t) => emit_text(&t),
            ConfigOutput::Binary(b) => std::io::stdout()
                .write_all(&b)
                .unwrap_or_else(|e| die(cmd, e)),
        }
    }
    fn emit_res<T: std::fmt::Display>(cmd: &str, r: Result<T, String>) {
        emit_text(&r.unwrap_or_else(|e| die(cmd, e)).to_string());
    }
    fn emit_report<T: serde::Serialize>(
        cmd: &str,
        json: bool,
        v: &T,
        fmt: impl FnOnce(&T) -> String,
        to_err: bool,
    ) {
        let s = if json {
            format_report_json(v).unwrap_or_else(|e| die(cmd, e))
        } else {
            fmt(v)
        };
        if to_err && !json {
            eprintln!("{s}");
        } else {
            println!("{s}");
        }
    }
    fn emit_graph(cmd: &str, path: &str, gf: GraphFormat) {
        let snap =
            build_dependency_graph_for_config(Path::new(path)).unwrap_or_else(|e| die(cmd, e));
        emit_out(
            cmd,
            format_dependency_graph(&snap, gf).unwrap_or_else(|e| die(cmd, e)),
        );
    }
    fn load_env(path: &str, opts: &EnvLoadOptions) -> CliEnvResult {
        let r = load_cli_env_for_config(path, opts)
            .unwrap_or_else(|e| die("", format!("failed to load .env files: {e}")));
        report_env_parse_warnings(&r.loaded.diagnostics);
        r
    }

    pub fn run() {
        let raw_args: Vec<String> = std::env::args().skip(1).collect();
        if raw_args.len() >= 2 && raw_args[0] == WORKER_IPC_FLAG {
            match run_async(run_supervised_worker(&PathBuf::from(&raw_args[1]))) {
                Ok(c) => return exit_if(c),
                Err(e) => die(
                    "worker",
                    format_startup_error("cordis worker error", &e, None),
                ),
            }
        }
        let args = match extract_global_cwd(&raw_args) {
            Ok((Some(d), rest)) => {
                if let Err(e) = std::env::set_current_dir(&d) {
                    die(
                        "",
                        format!(
                            "failed to change working directory to `{}`: {e}",
                            d.display()
                        ),
                    );
                }
                rest
            }
            Ok((None, rest)) => rest,
            Err(CliError::Syntax(e)) => {
                eprintln!("{}", format_error(&e.command, &e.message));
                std::process::exit(1);
            }
            Err(CliError::Runtime(m)) => die("", m),
        };
        match parse_args(&args, WorkerConfig::default()) {
            Ok(CliAction::Output(t)) => emit_text(&t),
            Ok(CliAction::None) => {}
            Ok(CliAction::Init(o) | CliAction::New(o)) => {
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                let sc = ScaffoldOptions {
                    name: "cordis".into(),
                    version: CORDIS_VERSION.into(),
                    ..Default::default()
                };
                exit_if(run_scaffold_with_args(sc, o.to_create_args(), &cwd));
            }
            Ok(CliAction::Info(o)) => match o.graph {
                Some(gf) => emit_graph("info", &o.config_path, gf),
                None => emit_report("info", o.json, &collect_info(&o), format_info, false),
            },
            Ok(CliAction::Check(o)) => {
                let r = run_check(&o);
                if !r.is_ok() {
                    emit_report("check", o.json, &r, format_check_report, true);
                    std::process::exit(1);
                }
                match o.graph {
                    Some(gf) => emit_graph("check", &o.path, gf),
                    None => emit_report("check", o.json, &r, format_check_report, false),
                }
            }
            Ok(CliAction::Config(o)) => emit_out(
                "config",
                run_config(&o).unwrap_or_else(|e| die("config", e)),
            ),
            Ok(CliAction::Doctor(o)) => {
                let r = run_doctor(&o);
                emit_report("doctor", o.json, &r, format_doctor_report, false);
                exit_if(i32::from(r.has_failures()));
            }
            Ok(CliAction::Keygen(o)) => emit_res("keygen", run_keygen(&o)),
            Ok(CliAction::SignWasm(o)) => {
                let res = validate_secret_key_permissions(Path::new(&o.secret_key_path))
                    .and_then(|()| run_sign_wasm(&o));
                emit_res("sign-wasm", res);
            }
            Ok(CliAction::SignLedger(o)) => {
                let res = validate_secret_key_permissions(Path::new(&o.secret_key_path))
                    .and_then(|()| run_sign_ledger(&o));
                emit_res("sign-ledger", res);
            }
            Ok(CliAction::VerifyLedger(o)) => emit_res("verify-ledger", run_verify_ledger(&o)),
            Ok(CliAction::VerifyWasm(o)) => emit_res("verify-wasm", run_verify_wasm(&o)),
            Ok(CliAction::Wit { version, out_path }) => {
                emit_res("wit", run_wit(&version, out_path.as_deref()))
            }
            Ok(CliAction::Schema { service, out_path }) => emit_res(
                "schema",
                run_schema(service.as_deref(), out_path.as_deref()),
            ),
            Ok(CliAction::Manifest(a)) => emit_res("manifest", run_manifest(&a)),
            Ok(CliAction::Completions(sh)) => print!("{}", generate_completions(sh)),
            Ok(CliAction::Build(o)) => {
                let env = load_env(&o.path, &o.env);
                exit_if(
                    run_async(run_build(&o, env.loaded.env.as_map()))
                        .unwrap_or_else(|e| die("build", e)),
                );
            }
            Ok(CliAction::Dev(mut o)) => {
                let env = load_env(&o.config.path, &o.env);
                (o.config.mode, o.config.env) = (Some(env.mode.clone()), o.env.clone());
                exit_if(
                    run_async(run_dev(*o, env.loaded.env.as_map()))
                        .unwrap_or_else(|e| die("dev", e)),
                );
            }
            Ok(CliAction::Run(mut r)) => {
                let cp = r.config.path.clone();
                let env = load_env(&cp, &r.env);
                (r.config.mode, r.config.env) = (Some(env.mode.clone()), r.env.clone());
                if r.in_process {
                    let ex = (!env.disabled).then(|| env.loaded.env.as_map());
                    match run_async(run_in_process_with_env(r.config, ex)) {
                        Ok(c) => exit_if(c),
                        Err(e) => die("", format_startup_error("cordis error", &e, Some(&cp))),
                    }
                } else {
                    let mut sp = WorkerLaunchSpec::current_exe().unwrap_or_else(|e| die("", e));
                    if !env.disabled && !r.config.watch {
                        sp.extra_env.extend(extra_env_pairs(&env.loaded));
                    }
                    match run_async(Supervisor::new(r.config, sp).run()) {
                        Ok(out) => exit_if(out.exit_code),
                        Err(e) => die(
                            "supervisor",
                            format_startup_error("cordis supervisor error", &e, Some(&cp)),
                        ),
                    }
                }
            }
            Err(CliError::Syntax(e)) => {
                eprintln!("{}", format_error(&e.command, &e.message));
                std::process::exit(1);
            }
            Err(CliError::Runtime(m)) => die("", m),
        }
    }
}

fn main() {
    #[cfg(not(target_arch = "wasm32"))]
    app::run();
}
