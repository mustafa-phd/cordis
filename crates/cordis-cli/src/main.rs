#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
fn build_tokio_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|err| {
            eprintln!("cordis error: failed to initialize Tokio runtime: {err}");
            std::process::exit(1);
        })
}

#[cfg(not(target_arch = "wasm32"))]
fn print_report_json_or_exit<T: serde::Serialize>(cmd: &str, report: &T) {
    match cordis_cli::format_report_json(report) {
        Ok(json) => println!("{json}"),
        Err(err) => {
            eprintln!("cordis {cmd} error: failed to serialize JSON: {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    use std::io::{IsTerminal, Write};
    use std::path::PathBuf;

    use cordis_cli::{
        CORDIS_PLUGIN_WIT, Cli, CliAction, CliError, ConfigOutput, GraphOutput, ManifestAction,
        Supervisor, WORKER_IPC_FLAG, WorkerConfig, WorkerLaunchSpec, build_cli,
        build_dependency_graph_for_config, collect_info, extra_env_pairs, format_check_report,
        format_dependency_graph, format_doctor_report, format_error, format_info,
        format_keygen_output, format_manifest_inspect_output, format_sign_ledger_output,
        format_sign_wasm_output, format_startup_error, format_verify_wasm_output,
        load_cli_env_for_config, parse_args, render_completions, report_env_parse_warnings,
        run_build, run_check, run_config, run_dev, run_doctor, run_in_process_with_env, run_keygen,
        run_manifest_compile, run_manifest_inspect, run_manifest_validate, run_sign_ledger,
        run_sign_wasm, run_supervised_worker_default, run_verify_wasm, run_wit,
    };

    let args: Vec<String> = std::env::args().skip(1).collect();

    // Internal worker bootstrap mode invoked by the supervisor via `--worker-ipc <socket_path>`.
    if args.len() >= 2 && args[0] == WORKER_IPC_FLAG {
        let socket_path = PathBuf::from(&args[1]);
        let rt = build_tokio_runtime();
        let result = rt.block_on(run_supervised_worker_default(&socket_path));
        drop(rt);
        match result {
            Ok(code) => {
                if code != 0 {
                    std::process::exit(code);
                }
                return;
            }
            Err(err) => {
                eprintln!(
                    "{}",
                    format_startup_error("cordis worker error", &err, None)
                );
                std::process::exit(1);
            }
        }
    }

    let stdout_is_tty = std::io::stdout().is_terminal();
    let stderr_is_tty = std::io::stderr().is_terminal();
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let ansi = Cli::resolve_ansi(true, stdout_is_tty, stderr_is_tty, no_color);

    match parse_args(&args, WorkerConfig::default(), ansi) {
        Ok(CliAction::Output(text)) => {
            println!("{text}");
        }
        Ok(CliAction::Init(options) | CliAction::New(options)) => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let scaffold_options = create_cordis::ScaffoldOptions {
                name: "cordis".to_string(),
                version: cordis_cli::CORDIS_VERSION.to_string(),
                ..create_cordis::ScaffoldOptions::default()
            };
            let code = create_cordis::run_scaffold_with_args(
                scaffold_options,
                options.to_create_args(),
                &cwd,
            );
            if code != 0 {
                std::process::exit(code);
            }
        }
        Ok(CliAction::Info(options)) => {
            if let Some(graph_format) = options.graph {
                let snapshot = match build_dependency_graph_for_config(
                    &options.config_path,
                    &options.env,
                    &[],
                    false,
                ) {
                    Ok(snap) => snap,
                    Err(err) => {
                        eprintln!("cordis info error: {err}");
                        std::process::exit(1);
                    }
                };
                match format_dependency_graph(&snapshot, graph_format) {
                    Ok(GraphOutput::Text(text)) => {
                        if text.ends_with('\n') {
                            print!("{text}");
                        } else {
                            println!("{text}");
                        }
                    }
                    Ok(GraphOutput::Binary(bytes)) => {
                        if let Err(err) = std::io::stdout().write_all(&bytes) {
                            eprintln!("cordis info error: failed to write postcard graph: {err}");
                            std::process::exit(1);
                        }
                    }
                    Err(err) => {
                        eprintln!("cordis info error: {err}");
                        std::process::exit(1);
                    }
                }
            } else {
                let report = collect_info(&options);
                if options.json {
                    print_report_json_or_exit("info", &report);
                } else {
                    println!("{}", format_info(&report));
                }
            }
        }
        Ok(CliAction::Check(options)) => {
            let report = run_check(&options);
            if !report.is_ok() {
                if options.json {
                    print_report_json_or_exit("check", &report);
                } else {
                    eprintln!("{}", format_check_report(&report));
                }
                std::process::exit(1);
            }
            if let Some(graph_format) = options.graph {
                let snapshot = match build_dependency_graph_for_config(
                    &options.path,
                    &options.env,
                    &options.extra_plugins,
                    true,
                ) {
                    Ok(snap) => snap,
                    Err(err) => {
                        eprintln!("cordis check error: {err}");
                        std::process::exit(1);
                    }
                };
                match format_dependency_graph(&snapshot, graph_format) {
                    Ok(GraphOutput::Text(text)) => {
                        if text.ends_with('\n') {
                            print!("{text}");
                        } else {
                            println!("{text}");
                        }
                    }
                    Ok(GraphOutput::Binary(bytes)) => {
                        if let Err(err) = std::io::stdout().write_all(&bytes) {
                            eprintln!("cordis check error: failed to write postcard graph: {err}");
                            std::process::exit(1);
                        }
                    }
                    Err(err) => {
                        eprintln!("cordis check error: {err}");
                        std::process::exit(1);
                    }
                }
            } else if options.json {
                print_report_json_or_exit("check", &report);
            } else {
                println!("{}", format_check_report(&report));
            }
        }
        Ok(CliAction::Config(options)) => match run_config(&options) {
            Ok(ConfigOutput::Text(text)) => {
                if text.ends_with('\n') {
                    print!("{text}");
                } else {
                    println!("{text}");
                }
            }
            Ok(ConfigOutput::Binary(bytes)) => {
                if let Err(err) = std::io::stdout().write_all(&bytes) {
                    eprintln!("cordis config error: failed to write postcard config: {err}");
                    std::process::exit(1);
                }
            }
            Err(err) => {
                eprintln!("cordis config error: {err}");
                std::process::exit(1);
            }
        },
        Ok(CliAction::Doctor(options)) => {
            let report = run_doctor(&options);
            if options.json {
                print_report_json_or_exit("doctor", &report);
            } else {
                println!("{}", format_doctor_report(&report));
            }
            if report.has_failures() {
                std::process::exit(1);
            }
        }
        Ok(CliAction::Keygen(options)) => match run_keygen(&options) {
            Ok(out) => println!("{}", format_keygen_output(&out)),
            Err(err) => {
                eprintln!("cordis keygen error: {err}");
                std::process::exit(1);
            }
        },
        Ok(CliAction::SignWasm(options)) => match run_sign_wasm(&options) {
            Ok(out) => println!("{}", format_sign_wasm_output(&out)),
            Err(err) => {
                eprintln!("cordis sign-wasm error: {err}");
                std::process::exit(1);
            }
        },
        Ok(CliAction::SignLedger(options)) => match run_sign_ledger(&options) {
            Ok(out) => println!("{}", format_sign_ledger_output(&out)),
            Err(err) => {
                eprintln!("cordis sign-ledger error: {err}");
                std::process::exit(1);
            }
        },
        Ok(CliAction::VerifyWasm(options)) => match run_verify_wasm(&options) {
            Ok(out) => println!("{}", format_verify_wasm_output(&out)),
            Err(err) => {
                eprintln!("cordis verify-wasm error: {err}");
                std::process::exit(1);
            }
        },
        Ok(CliAction::Wit(options)) => match run_wit(options.out_path.as_deref()) {
            Ok(out) => {
                if let Some(out_path) = out.out_path {
                    println!(
                        "Wrote cordis:plugin@0.1.0 WIT contract to {} ({} bytes)",
                        out_path.display(),
                        out.bytes_written
                    );
                } else {
                    print!("{CORDIS_PLUGIN_WIT}");
                }
            }
            Err(err) => {
                eprintln!("cordis wit error: {err}");
                std::process::exit(1);
            }
        },
        Ok(CliAction::Manifest(action)) => match action {
            ManifestAction::Compile {
                input_path,
                out_path,
            } => match run_manifest_compile(&input_path, out_path.as_deref()) {
                Ok(out) => {
                    let label = if out.plugin_name.is_empty() {
                        "<unnamed>"
                    } else {
                        &out.plugin_name
                    };
                    println!(
                        "Compiled manifest ({label}): {} -> {} ({} bytes)",
                        out.input_path.display(),
                        out.output_path.display(),
                        out.bytes_written
                    );
                }
                Err(err) => {
                    eprintln!("cordis manifest compile error: {err}");
                    std::process::exit(1);
                }
            },
            ManifestAction::Inspect { path, json } => match run_manifest_inspect(&path) {
                Ok(out) => match format_manifest_inspect_output(&out, json) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(err) => {
                        eprintln!("cordis manifest inspect error: {err}");
                        std::process::exit(1);
                    }
                },
                Err(err) => {
                    eprintln!("cordis manifest inspect error: {err}");
                    std::process::exit(1);
                }
            },
            ManifestAction::Validate { path, json } => match run_manifest_validate(&path) {
                Ok(out) => {
                    if json {
                        print_report_json_or_exit("manifest validate", &out);
                    } else {
                        let label = if out.name.is_empty() {
                            "<unnamed>"
                        } else {
                            &out.name
                        };
                        println!(
                            "Manifest valid ({label}): {} (inject={}, events={}, outbound_hosts={})",
                            out.path,
                            out.inject_count,
                            out.allowed_events_count,
                            out.allowed_outbound_hosts_count
                        );
                    }
                }
                Err(err) => {
                    eprintln!("cordis manifest validate error: {err}");
                    std::process::exit(1);
                }
            },
        },
        Ok(CliAction::Completions(shell)) => {
            print!("{}", render_completions(shell));
        }
        Ok(CliAction::Build(options)) => {
            let env_res = match load_cli_env_for_config(&options.path, &options.env) {
                Ok(res) => res,
                Err(err) => {
                    eprintln!("cordis error: failed to load .env files: {err}");
                    std::process::exit(1);
                }
            };
            report_env_parse_warnings(&env_res.loaded.diagnostics);
            let rt = build_tokio_runtime();
            let result = rt.block_on(run_build(&options, env_res.loaded.env.as_map()));
            drop(rt);
            match result {
                Ok(code) if code != 0 => std::process::exit(code),
                Ok(_) => {}
                Err(err) => {
                    eprintln!("cordis build error: {err}");
                    std::process::exit(1);
                }
            }
        }
        Ok(CliAction::Dev(mut options)) => {
            let config_path = options.config.path.clone();
            let env_res = match load_cli_env_for_config(&config_path, &options.env) {
                Ok(res) => res,
                Err(err) => {
                    eprintln!("cordis error: failed to load .env files: {err}");
                    std::process::exit(1);
                }
            };
            report_env_parse_warnings(&env_res.loaded.diagnostics);
            options.config.mode = Some(env_res.mode.clone());
            let env_map = env_res.loaded.env.as_map().clone();
            let rt = build_tokio_runtime();
            let result = rt.block_on(run_dev(*options, &env_map));
            drop(rt);

            match result {
                Ok(code) if code != 0 => std::process::exit(code),
                Ok(_) => {}
                Err(err) => {
                    eprintln!("cordis dev error: {err}");
                    std::process::exit(1);
                }
            }
        }
        Ok(CliAction::None) => {}
        Ok(CliAction::Run(mut run)) => {
            let config_path = run.config.path.clone();
            let env_res = match load_cli_env_for_config(&config_path, &run.env) {
                Ok(res) => res,
                Err(err) => {
                    eprintln!("cordis error: failed to load .env files: {err}");
                    std::process::exit(1);
                }
            };
            report_env_parse_warnings(&env_res.loaded.diagnostics);
            run.config.mode = Some(env_res.mode.clone());

            if run.in_process {
                let explicit_env = (!env_res.disabled).then(|| env_res.loaded.env.as_map());
                let rt = build_tokio_runtime();
                let result = rt.block_on(run_in_process_with_env(run.config, explicit_env));
                drop(rt);

                match result {
                    Ok(code) if code != 0 => std::process::exit(code),
                    Ok(_) => {}
                    Err(err) => {
                        eprintln!(
                            "{}",
                            format_startup_error("cordis error", &err, Some(&config_path))
                        );
                        std::process::exit(1);
                    }
                }
            } else {
                let mut launch_spec = match WorkerLaunchSpec::current_exe() {
                    Ok(spec) => spec,
                    Err(err) => {
                        eprintln!("cordis error: failed to locate current executable: {err}");
                        std::process::exit(1);
                    }
                };
                if !env_res.disabled {
                    launch_spec
                        .extra_env
                        .extend(extra_env_pairs(&env_res.loaded));
                }

                let rt = build_tokio_runtime();
                let result = rt.block_on(Supervisor::new(run.config, launch_spec).run());
                drop(rt);

                match result {
                    Ok(outcome) => {
                        if outcome.exit_code != 0 {
                            std::process::exit(outcome.exit_code);
                        }
                    }
                    Err(err) => {
                        eprintln!(
                            "{}",
                            format_startup_error(
                                "cordis supervisor error",
                                &err,
                                Some(&config_path)
                            )
                        );
                        std::process::exit(1);
                    }
                }
            }
        }
        Err(CliError::Syntax(err)) => {
            let (cli, _) = build_cli(WorkerConfig::default(), ansi);
            eprintln!("{}", format_error(&cli, &err.command, &err.message));
            std::process::exit(1);
        }
        Err(CliError::Runtime(msg)) => {
            eprintln!("{msg}");
            std::process::exit(1);
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn main() {}
