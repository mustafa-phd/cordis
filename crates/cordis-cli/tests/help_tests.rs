use cordis_cli::{
    format_error, strip_ansi, ArgvInput, Cli, CliConfig, CliError, CommandConfig, OptionConfig,
    ParamType, StringInput,
};

#[test]
fn help_command_and_flags() {
    let cli = Cli::default();
    let deploy = cli
        .command("help-deploy <target>", "", CommandConfig::default())
        .unwrap();
    deploy
        .option("-f, --force", "", OptionConfig::default())
        .unwrap();
    deploy
        .option("-p, --port <port:number>", "", OptionConfig::default())
        .unwrap();

    let list = cli.execute(&mut StringInput::new("help")).unwrap().unwrap();
    assert!(list.contains("help-deploy"));
    assert!(list.contains("Commands:"));
    assert!(list.contains("--help"));

    let specific = cli
        .execute(&mut StringInput::new("help help-deploy"))
        .unwrap()
        .unwrap();
    assert!(specific.contains("help-deploy"));
    assert!(specific.contains("<target>"));
    assert!(specific.contains("-f, --force"));
    assert!(specific.contains("-p, --port <port:number>"));

    let missing = cli
        .execute(&mut StringInput::new("help nonexistent"))
        .unwrap_err();
    match missing {
        CliError::Syntax(s) => {
            assert!(s.message.contains("command \"nonexistent\" not found"));
            assert_eq!(s.token.as_deref(), Some("nonexistent"));
        }
        other => panic!("expected syntax error, got {other:?}"),
    }

    // -h / --help interception skips action even when required args are missing
    let strict = cli
        .command("help-strict <a> <b> <c>", "", CommandConfig::default())
        .unwrap();
    strict.action(|_| panic!("action should not run on --help"));
    let intercepted = cli
        .execute(&mut StringInput::new("help-strict --help"))
        .unwrap()
        .unwrap();
    assert!(intercepted.contains("help-strict"));
    assert!(intercepted.contains("<a>"));
}

#[test]
fn nested_subcommand_help_and_hidden_items() {
    let cli = Cli::default();
    let _parent = cli
        .command("pkg", "Package manager", CommandConfig::default())
        .unwrap();
    let build = cli
        .command(
            "pkg.build <target>",
            "Build packages",
            CommandConfig::default(),
        )
        .unwrap();
    build
        .option("-w, --watch", "Watch mode", OptionConfig::default())
        .unwrap();
    build
        .option("--internal", "", OptionConfig::default().hidden())
        .unwrap();
    let _hidden_cmd = cli
        .command(
            "secret-cmd",
            "Secret",
            CommandConfig {
                hidden: true,
                ..Default::default()
            },
        )
        .unwrap();

    for mut input in [
        Box::new(StringInput::new("help pkg build")) as Box<dyn cordis_cli::Input>,
        Box::new(ArgvInput::new(["help", "pkg", "build"])),
    ] {
        let out = cli.execute(input.as_mut()).unwrap().unwrap();
        assert!(out.contains("Build packages"));
        assert!(out.contains("pkg build"));
        assert!(out.contains("<target>"));
        assert!(out.contains("--watch"));
        assert!(!out.contains("--internal"));
    }

    let with_hidden = cli
        .execute(&mut StringInput::new("help -H pkg build"))
        .unwrap()
        .unwrap();
    assert!(with_hidden.contains("--internal"));

    let not_found = cli
        .execute(&mut StringInput::new("help pkg missing"))
        .unwrap_err();
    match not_found {
        CliError::Syntax(s) => {
            assert!(s.message.contains("command \"pkg missing\" not found"));
            assert_eq!(s.token.as_deref(), Some("pkg missing"));
        }
        other => panic!("expected syntax error, got {other:?}"),
    }

    let list_default = cli.execute(&mut StringInput::new("help")).unwrap().unwrap();
    assert!(!list_default.contains("secret-cmd"));
    let list_hidden = cli
        .execute(&mut StringInput::new("help -H"))
        .unwrap()
        .unwrap();
    assert!(list_hidden.contains("secret-cmd"));
}

#[test]
fn two_column_padding_and_root_command_regressions() {
    let cli = Cli::default();
    let _go = cli
        .command("go", "Short command", CommandConfig::default())
        .unwrap();
    let long = cli
        .command(
            "very-long-command",
            "Long command",
            CommandConfig::default(),
        )
        .unwrap();
    long.option("-a", "Short option", OptionConfig::default())
        .unwrap();
    long.option(
        "--very-long-option <val>",
        "Long option",
        OptionConfig::default(),
    )
    .unwrap();
    long.option("--no-desc", "", OptionConfig::default())
        .unwrap();
    cli.command("very-long-command.a", "Short sub", CommandConfig::default())
        .unwrap();
    cli.command(
        "very-long-command.longer-sub",
        "Long sub",
        CommandConfig::default(),
    )
    .unwrap();

    let list_plain = strip_ansi(&cli.execute(&mut StringInput::new("help")).unwrap().unwrap());
    let go_line = list_plain
        .lines()
        .find(|l| l.contains("Short command"))
        .unwrap();
    let long_line = list_plain
        .lines()
        .find(|l| l.contains("Long command"))
        .unwrap();
    assert_eq!(go_line, "  go                   Short command");
    assert_eq!(long_line, "  very-long-command    Long command");

    let cmd_plain = strip_ansi(
        &cli.execute(&mut StringInput::new("help very-long-command"))
            .unwrap()
            .unwrap(),
    );
    let short_opt = cmd_plain
        .lines()
        .find(|l| l.contains("Short option"))
        .unwrap();
    let long_opt = cmd_plain
        .lines()
        .find(|l| l.contains("Long option"))
        .unwrap();
    let no_desc = cmd_plain.lines().find(|l| l.contains("--no-desc")).unwrap();
    assert_eq!(short_opt, "  -a                          Short option");
    assert_eq!(long_opt, "  --very-long-option <val>    Long option");
    assert_eq!(no_desc, "  --no-desc");

    let short_sub = cmd_plain.lines().find(|l| l.contains("Short sub")).unwrap();
    let long_sub = cmd_plain.lines().find(|l| l.contains("Long sub")).unwrap();
    assert_eq!(short_sub, "  a             Short sub");
    assert_eq!(long_sub, "  longer-sub    Long sub");

    // Root command empty displayName consistency between format_error and --help
    let cli2 = Cli::new(CliConfig::default());
    let root = cli2
        .command("", "Root app", CommandConfig::default())
        .unwrap();
    root.option("-v, --version", "Show version", OptionConfig::default())
        .unwrap();
    cli2.command("build", "Build project", CommandConfig::default())
        .unwrap();

    let err_out = format_error(&cli2, "", "unknown option");
    let help_out = cli2
        .execute(&mut StringInput::new("--help"))
        .unwrap()
        .unwrap();
    let err_usage = err_out
        .lines()
        .find(|l| strip_ansi(l).starts_with("Usage:"))
        .unwrap();
    let help_usage = help_out
        .lines()
        .find(|l| strip_ansi(l).starts_with("Usage:"))
        .unwrap();
    assert_eq!(strip_ansi(err_usage), "Usage: [OPTIONS] [COMMAND]");
    assert_eq!(err_usage, help_usage);
}

#[test]
fn show_command_help_renders_types_defaults_options_and_help_flag() {
    let cli = Cli::new(CliConfig {
        name: None,
        ansi: false,
    });
    let serve = cli
        .command(
            "serve <host> <port:posint> [tag:string]",
            "Start server",
            CommandConfig::default(),
        )
        .unwrap();
    serve
        .option(
            "-p, --port <port>",
            "Port number",
            OptionConfig::default()
                .with_type_name("number")
                .with_default(3000_i64),
        )
        .unwrap();
    serve
        .option(
            "--log-level <level>",
            "Log verbosity",
            OptionConfig::default()
                .with_type(ParamType::from_enum(vec![
                    "error".into(),
                    "warn".into(),
                    "info".into(),
                    "debug".into(),
                ]))
                .with_default("info"),
        )
        .unwrap();
    serve
        .option(
            "-w, --watch",
            "Watch files",
            OptionConfig::default().with_default(false),
        )
        .unwrap();

    let output = cli
        .execute(&mut StringInput::new("serve --help"))
        .unwrap()
        .unwrap();
    assert!(output.contains("Usage: serve [OPTIONS] <host> <port:posint> [tag:string]"));
    assert!(output.contains("<host>"));
    assert!(output.contains("<port:posint>"));
    assert!(output.contains("[tag:string]"));
    assert!(output.contains("-p, --port <port:number>"));
    assert!(output.contains("Port number (default: 3000)"));
    assert!(output.contains("--log-level <level:error|warn|info|debug>"));
    assert!(output.contains("Log verbosity (default: \"info\")"));
    assert!(output.contains("Watch files (default: false)"));
    assert!(output.contains("-h, --help"));
    assert!(output.contains("Show help"));

    // Command with no custom options still shows [OPTIONS] and -h, --help
    cli.command("bare", "Bare command", CommandConfig::default())
        .unwrap();
    let bare_help = cli
        .execute(&mut StringInput::new("bare --help"))
        .unwrap()
        .unwrap();
    assert!(bare_help.contains("Usage: bare [OPTIONS]"));
    assert!(bare_help.contains("-h, --help"));
    assert!(bare_help.contains("Show help"));

    // Command defining its own -h / --help does not duplicate the built-in entry
    let custom = cli
        .command("custom-help", "Custom", CommandConfig::default())
        .unwrap();
    custom
        .option("-h, --help", "Custom help", OptionConfig::default())
        .unwrap();
    let custom_out = cli
        .execute(&mut StringInput::new("help custom-help"))
        .unwrap()
        .unwrap();
    assert!(custom_out.contains("Custom help"));
    assert!(!custom_out.contains("Show help"));
}

#[test]
fn unknown_help_targets_return_syntax_error_with_suggestions_and_exit_1() {
    let cli = Cli::new(CliConfig {
        name: None,
        ansi: false,
    });
    cli.command("run", "Run app", CommandConfig::default())
        .unwrap();
    cli.command("pkg", "Package manager", CommandConfig::default())
        .unwrap();
    cli.command("pkg.build", "Build packages", CommandConfig::default())
        .unwrap();

    // <unknown> --help suggests closest top-level command
    let err1 = cli
        .execute(&mut StringInput::new("rnu --help"))
        .unwrap_err();
    match err1 {
        CliError::Syntax(s) => {
            assert_eq!(
                s.message,
                "command \"rnu\" not found. Did you mean \"run\"?"
            );
            assert_eq!(s.token.as_deref(), Some("rnu"));
        }
        other => panic!("expected syntax error, got {other:?}"),
    }

    // <cmd> <badsub> --help suggests closest sibling subcommand
    let err2 = cli
        .execute(&mut StringInput::new("pkg bulid --help"))
        .unwrap_err();
    match err2 {
        CliError::Syntax(s) => {
            assert_eq!(
                s.message,
                "command \"pkg bulid\" not found. Did you mean \"pkg build\"?"
            );
            assert_eq!(s.token.as_deref(), Some("pkg bulid"));
        }
        other => panic!("expected syntax error, got {other:?}"),
    }

    // help <cmd> <badsub> suggests closest sibling subcommand
    let err3 = cli
        .execute(&mut StringInput::new("help pkg bulid"))
        .unwrap_err();
    match err3 {
        CliError::Syntax(s) => {
            assert_eq!(
                s.message,
                "command \"pkg bulid\" not found. Did you mean \"pkg build\"?"
            );
            assert_eq!(s.token.as_deref(), Some("pkg bulid"));
        }
        other => panic!("expected syntax error, got {other:?}"),
    }

    // execute_with_writers writes to stderr (not stdout) and returns exit code 1
    for args in [
        vec!["help", "nonexistent"],
        vec!["nonexistent", "--help"],
        vec!["pkg", "bulid", "--help"],
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cli.execute_with_writers(&mut ArgvInput::new(args), &mut out, &mut err);
        assert_eq!(code, 1);
        assert!(out.is_empty(), "expected empty stdout");
        let stderr_text = String::from_utf8(err).unwrap();
        assert!(stderr_text.contains("Error:"));
        assert!(stderr_text.contains("not found"));
    }
}
