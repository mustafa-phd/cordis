#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
#[tokio::main]
async fn main() {
    use std::io::IsTerminal;
    use std::path::PathBuf;

    use cordis_cli::{format_error, Cli, CliError};
    use cordis_cli_cordis::{
        build_cli, collect_info, format_check_report, format_doctor_report, format_info,
        format_startup_error, parse_args, render_completions, run_check, run_doctor,
        run_in_process, run_supervised_worker_default, CliAction, Supervisor, WorkerConfig,
        WorkerLaunchSpec, WORKER_IPC_FLAG,
    };

    let args: Vec<String> = std::env::args().skip(1).collect();

    // Internal worker bootstrap mode invoked by the supervisor via `--worker-ipc <socket_path>`.
    if args.len() >= 2 && args[0] == WORKER_IPC_FLAG {
        let socket_path = PathBuf::from(&args[1]);
        match run_supervised_worker_default(&socket_path).await {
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
        Ok(CliAction::Info(options)) => {
            let report = collect_info(&options);
            println!("{}", format_info(&report));
        }
        Ok(CliAction::Check(options)) => {
            let report = run_check(&options);
            let rendered = format_check_report(&report);
            if report.is_ok() {
                println!("{rendered}");
            } else {
                eprintln!("{rendered}");
                std::process::exit(1);
            }
        }
        Ok(CliAction::Doctor(options)) => {
            let report = run_doctor(&options);
            println!("{}", format_doctor_report(&report));
            if report.has_failures() {
                std::process::exit(1);
            }
        }
        Ok(CliAction::Completions(shell)) => {
            print!("{}", render_completions(shell));
        }
        Ok(CliAction::None) => {}
        Ok(CliAction::Run(run)) => {
            let config_path = run.config.path.clone();
            if run.in_process {
                match run_in_process(run.config).await {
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
                let launch_spec = match WorkerLaunchSpec::current_exe() {
                    Ok(spec) => spec,
                    Err(err) => {
                        eprintln!("cordis error: failed to locate current executable: {err}");
                        std::process::exit(1);
                    }
                };
                match Supervisor::new(run.config, launch_spec).run().await {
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
