use cordis_cli::{
    generate_completions, Cli, CliConfig, CommandAlias, CommandConfig, OptionConfig, ParamType,
    Shell, SUPPORTED_SHELLS,
};

fn build_sample_cli() -> Cli {
    let cli = Cli::new(CliConfig {
        name: Some("cordis".to_string()),
        ansi: false,
    });

    cli.define(
        "shell",
        ParamType::from_enum(vec![
            "bash".to_string(),
            "zsh".to_string(),
            "fish".to_string(),
        ]),
    );

    let root = cli
        .command("", "Root command", CommandConfig::default())
        .unwrap();
    root.option("-v, --version", "Show version", OptionConfig::default())
        .unwrap();

    let run = cli
        .command(
            "run [url]",
            "Start a Cordis application",
            CommandConfig::default(),
        )
        .unwrap();
    run.alias("start", CommandAlias::default());
    run.option("-d, --daemon", "Run as daemon", OptionConfig::default())
        .unwrap();
    run.option(
        "--in-process",
        "Run in current process",
        OptionConfig::default(),
    )
    .unwrap();
    run.option(
        "--secret-flag",
        "Hidden flag",
        OptionConfig::default().hidden(),
    )
    .unwrap();

    let plugin = cli
        .command("plugin", "Manage plugins", CommandConfig::default())
        .unwrap();
    plugin.alias("plug", CommandAlias::default());

    let plugin_list = cli
        .command("plugin.list", "List plugins", CommandConfig::default())
        .unwrap();
    plugin_list
        .option("--all", "Show all plugins", OptionConfig::default())
        .unwrap();

    let _completions = cli
        .command(
            "completions <shell:shell>",
            "Generate shell completions",
            CommandConfig::default(),
        )
        .unwrap();

    let _hidden = cli
        .command(
            "internal",
            "Internal hidden command",
            CommandConfig {
                hidden: true,
                ..CommandConfig::default()
            },
        )
        .unwrap();

    cli
}

#[test]
fn shell_parse_and_display_roundtrip() {
    assert_eq!(SUPPORTED_SHELLS, ["bash", "zsh", "fish"]);
    assert_eq!(Shell::parse("bash"), Some(Shell::Bash));
    assert_eq!(Shell::parse("ZSH"), Some(Shell::Zsh));
    assert_eq!(Shell::parse(" Fish "), Some(Shell::Fish));
    assert_eq!(Shell::parse("powershell"), None);
    assert_eq!(Shell::parse(""), None);

    assert_eq!(Shell::Bash.to_string(), "bash");
    assert_eq!(Shell::Zsh.to_string(), "zsh");
    assert_eq!(Shell::Fish.to_string(), "fish");
    assert!("invalid".parse::<Shell>().is_err());
}

#[test]
fn bash_completions_include_commands_aliases_flags_and_exclude_hidden() {
    let cli = build_sample_cli();
    let script = cli.generate_completions(Shell::Bash);

    assert!(script.contains("_cordis_completions()"));
    assert!(script.contains("complete -o default -F _cordis_completions 'cordis'"));
    assert!(script.contains("run"));
    assert!(script.contains("start"));
    assert!(script.contains("plugin"));
    assert!(script.contains("plug"));
    assert!(script.contains("plugin list"));
    assert!(script.contains("plug list"));
    assert!(script.contains("--version"));
    assert!(script.contains("-v"));
    assert!(script.contains("--daemon"));
    assert!(script.contains("--in-process"));
    assert!(script.contains("--all"));
    assert!(script.contains("bash"));
    assert!(script.contains("zsh"));
    assert!(script.contains("fish"));

    // Hidden commands and hidden options must be excluded
    assert!(!script.contains("internal"));
    assert!(!script.contains("--secret-flag"));
}

#[test]
fn zsh_completions_include_compdef_commands_aliases_and_flags() {
    let cli = build_sample_cli();
    let script = generate_completions(&cli, Shell::Zsh);

    assert!(script.starts_with("#compdef cordis\n"));
    assert!(script.contains("_cordis()"));
    assert!(script.contains("_cordis_run()"));
    assert!(script.contains("_cordis_plugin()"));
    assert!(script.contains("_cordis_plugin_list()"));
    assert!(script.contains("start:Start a Cordis application"));
    assert!(script.contains("--daemon[Run as daemon]"));
    assert!(script.contains("--in-process[Run in current process]"));
    assert!(script.contains("(bash zsh fish)"));

    assert!(!script.contains("internal"));
    assert!(!script.contains("--secret-flag"));
}

#[test]
fn fish_completions_include_commands_aliases_subcommands_and_flags() {
    let cli = build_sample_cli();
    let script = cli.generate_completions(Shell::Fish);

    assert!(script.contains("complete -c 'cordis'"));
    assert!(script.contains("-n '__fish_use_subcommand' -a 'run'"));
    assert!(script.contains("-n '__fish_use_subcommand' -a 'start'"));
    assert!(script.contains("__fish_seen_subcommand_from run start"));
    assert!(script.contains("-s d -l 'daemon'"));
    assert!(script.contains("-l 'in-process'"));
    assert!(script
        .contains("__fish_seen_subcommand_from plugin plug; and __fish_seen_subcommand_from list"));
    assert!(script.contains("-l 'all'"));
    assert!(script.contains("-a 'bash'"));
    assert!(script.contains("-a 'zsh'"));
    assert!(script.contains("-a 'fish'"));

    assert!(!script.contains("internal"));
    assert!(!script.contains("secret-flag"));
}
