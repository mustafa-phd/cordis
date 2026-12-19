use cordis_cli::{
    format_error, strip_ansi, ArgvInput, Cli, CliConfig, CommandConfig, OptionConfig, StringInput,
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
        .unwrap()
        .unwrap();
    assert!(missing.contains("Error:"));
    assert!(missing.contains("not found"));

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
        .unwrap()
        .unwrap();
    assert!(not_found.contains("command \"pkg missing\" not found"));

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
