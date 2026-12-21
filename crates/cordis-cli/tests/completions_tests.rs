use cordis_cli::{
    Cli, CliConfig, CommandAlias, CommandConfig, OptionConfig, ParamType, SUPPORTED_SHELLS, Shell,
    generate_completions,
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
    assert_eq!(SUPPORTED_SHELLS, ["bash", "zsh", "fish", "powershell"]);
    assert_eq!(Shell::parse("bash"), Some(Shell::Bash));
    assert_eq!(Shell::parse("ZSH"), Some(Shell::Zsh));
    assert_eq!(Shell::parse(" Fish "), Some(Shell::Fish));
    assert_eq!(Shell::parse("powershell"), Some(Shell::PowerShell));
    assert_eq!(Shell::parse("PowerShell"), Some(Shell::PowerShell));
    assert_eq!(Shell::parse("pwsh"), Some(Shell::PowerShell));
    assert_eq!(Shell::parse(" PWSH "), Some(Shell::PowerShell));
    assert_eq!(Shell::parse("tcsh"), None);
    assert_eq!(Shell::parse(""), None);

    assert_eq!(Shell::Bash.to_string(), "bash");
    assert_eq!(Shell::Zsh.to_string(), "zsh");
    assert_eq!(Shell::Fish.to_string(), "fish");
    assert_eq!(Shell::PowerShell.to_string(), "powershell");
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
    assert!(
        script.contains(
            "__fish_seen_subcommand_from plugin plug; and __fish_seen_subcommand_from list"
        )
    );
    assert!(script.contains("-l 'all'"));
    assert!(script.contains("-a 'bash'"));
    assert!(script.contains("-a 'zsh'"));
    assert!(script.contains("-a 'fish'"));

    assert!(!script.contains("internal"));
    assert!(!script.contains("secret-flag"));
}

#[test]
fn powershell_completions_include_commands_aliases_flags_enums_and_exe_registration() {
    let cli = build_sample_cli();
    let script = cli.generate_completions(Shell::PowerShell);

    assert!(script.starts_with("# PowerShell completion for cordis (generated by cordis-cli)\n"));
    assert!(script.contains(
        "Register-ArgumentCompleter -Native -CommandName @('cordis', 'cordis.exe') -ScriptBlock {"
    ));
    assert!(script.contains("'run' = $true"));
    assert!(script.contains("'start' = $true"));
    assert!(script.contains("'plugin' = $true"));
    assert!(script.contains("'plug' = $true"));
    assert!(script.contains("'plugin list' = $true"));
    assert!(script.contains("'plug list' = $true"));
    assert!(script.contains("T = '-v'; K = 'ParameterName'"));
    assert!(script.contains("T = '--version'; K = 'ParameterName'"));
    assert!(script.contains("T = '-d'; K = 'ParameterName'"));
    assert!(script.contains("T = '--daemon'; K = 'ParameterName'"));
    assert!(script.contains("T = '--in-process'; K = 'ParameterName'"));
    assert!(script.contains("T = '--all'; K = 'ParameterName'"));
    assert!(script.contains("T = 'bash'; K = 'ParameterValue'"));
    assert!(script.contains("T = 'zsh'; K = 'ParameterValue'"));
    assert!(script.contains("T = 'fish'; K = 'ParameterValue'"));
    assert!(script.contains("[System.Management.Automation.CompletionResult]::new("));

    // Hidden commands and hidden options must be excluded.
    assert!(!script.contains("internal"));
    assert!(!script.contains("secret-flag"));
}

#[test]
fn powershell_completions_handle_exe_suffix_and_flag_enum_values() {
    let cli = Cli::new(CliConfig {
        name: Some("cordis.exe".to_string()),
        ansi: false,
    });
    cli.define(
        "format",
        ParamType::from_enum(vec!["json".to_string(), "yaml".to_string()]),
    );
    let export = cli
        .command("export", "Export config", CommandConfig::default())
        .unwrap();
    export
        .option(
            "-f, --format <fmt:format>",
            "Output format",
            OptionConfig::default(),
        )
        .unwrap();

    let script = cli.generate_completions(Shell::PowerShell);
    // Program names already ending in `.exe` must not be registered with `.exe.exe`.
    assert!(script.contains(
        "Register-ArgumentCompleter -Native -CommandName @('cordis.exe') -ScriptBlock {"
    ));
    assert!(!script.contains(".exe.exe"));
    // Flag enum values should be emitted in `$flagValues` for both short and long forms.
    assert!(script.contains("'-f' = @('json', 'yaml')"));
    assert!(script.contains("'--format' = @('json', 'yaml')"));
}

#[test]
fn completions_sanitize_shell_injection_payloads_across_all_shells() {
    let cli = Cli::new(CliConfig {
        name: Some("cordis\ntouch /tmp/pwn; $(id) `uname` 'q'".to_string()),
        ansi: false,
    });

    cli.define(
        "evil_enum",
        ParamType::from_enum(vec![
            "safe".to_string(),
            "$(touch /tmp/enum_pwn)".to_string(),
            "`id`".to_string(),
            "a'; touch /tmp/q; '".to_string(),
            "line1\nline2".to_string(),
            "close)evil(open".to_string(),
        ]),
    );

    let sub = cli
        .command(
            "deploy <mode:evil_enum>",
            "Desc with 'quotes', `ticks`, $(sub), and\nnewline",
            CommandConfig::default(),
        )
        .unwrap();
    sub.alias("dep'; touch /tmp/alias; (id)", CommandAlias::default());
    sub.option(
        "-;, --opt'$(id)`uname` <val:evil_enum>",
        "Flag desc\ninjected; $(id)",
        OptionConfig::default(),
    )
    .unwrap();

    // --- Bash ---
    let bash = cli.generate_completions(Shell::Bash);
    let bash_first_line = bash.lines().next().unwrap();
    assert!(bash_first_line.starts_with("# Bash completion for "));
    // Program-name newline must not break out into a top-level command line
    assert!(!bash.lines().any(|l| l.trim_start().starts_with("touch ")));
    // Every `opts='...'` line (passed to `compgen -W`) must escape `$(...)` and backticks
    let opts_lines: Vec<&str> = bash
        .lines()
        .filter(|l| l.trim_start().starts_with("opts='"))
        .collect();
    assert!(!opts_lines.is_empty());
    for line in &opts_lines {
        assert!(
            !line.contains("$(touch"),
            "unescaped command substitution in Bash opts: {line}"
        );
        assert!(
            !line.contains("`id`") && !line.contains("`uname`"),
            "unescaped backticks in Bash opts: {line}"
        );
    }

    // --- Zsh ---
    let zsh = cli.generate_completions(Shell::Zsh);
    let mut zsh_lines = zsh.lines();
    let compdef_line = zsh_lines.next().unwrap();
    assert!(compdef_line.starts_with("#compdef "));
    assert!(!compdef_line.contains(';'));
    assert!(!compdef_line.contains("$("));
    assert!(!compdef_line.contains('`'));
    let zsh_comment_line = zsh_lines.next().unwrap();
    assert!(zsh_comment_line.starts_with("# Zsh completion for "));
    assert!(!zsh.lines().any(|l| l.trim_start().starts_with("touch ")));
    // Unsafe non-alphanumeric short flag `-;` must be omitted in Zsh
    assert!(!zsh.contains("'-;["));
    // Every `$` and backtick in Zsh `_arguments` specs must be backslash-escaped
    for line in zsh.lines().skip(2) {
        let trimmed = line.trim_start();
        if trimmed.starts_with("compdef ")
            || trimmed.starts_with("if [")
            || trimmed.starts_with("case ")
            || trimmed.starts_with("_cordis")
        {
            continue;
        }
        let bytes = line.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'$' || b == b'`' {
                assert!(
                    idx > 0 && bytes[idx - 1] == b'\\',
                    "unescaped shell metacharacter in Zsh spec: {line}"
                );
            }
        }
    }

    // --- Fish ---
    let fish = cli.generate_completions(Shell::Fish);
    let fish_first_line = fish.lines().next().unwrap();
    assert!(fish_first_line.starts_with("# Fish completion for "));
    assert!(!fish.lines().any(|l| l.trim_start().starts_with("touch ")));
    // Unsafe non-alphanumeric short flag `-s ;` must be omitted in Fish
    assert!(!fish.contains(" -s ;"));
    // Every non-comment Fish line must be a single `complete` statement
    for line in fish.lines().skip(1) {
        assert!(
            line.starts_with("complete -c '"),
            "unexpected non-complete line in Fish output: {line}"
        );
    }
    // Fish `-n` condition must quote unsafe alias names so `;` and `(id)` cannot execute
    assert!(
        fish.contains(
            "__fish_seen_subcommand_from deploy \\'dep\\\\\\'\\; touch /tmp/alias\\; (id)\\'"
        ) || fish.contains(
            "__fish_seen_subcommand_from deploy \\'dep\\\\\\'; touch /tmp/alias; (id)\\'"
        )
    );

    // --- PowerShell ---
    let ps = cli.generate_completions(Shell::PowerShell);
    let ps_first_line = ps.lines().next().unwrap();
    assert!(ps_first_line.starts_with("# PowerShell completion for "));
    // Program-name newline must not break out into a top-level command line.
    assert!(!ps.lines().any(|l| l.trim_start().starts_with("touch ")));
    // Unsafe non-alphanumeric short flag `-;` must be omitted in PowerShell.
    assert!(!ps.contains("T = '-;'"));
    assert!(!ps.contains("'-;' ="));
    // Single quotes in program name, alias, option name, description, and enum values must be doubled.
    assert!(ps.contains("''q''"));
    assert!(ps.contains("dep''; touch /tmp/alias; (id)"));
    assert!(ps.contains("Desc with ''quotes'', `ticks`, $(sub), and newline"));
    assert!(ps.contains("Flag desc injected; $(id)"));
    assert!(ps.contains("a''; touch /tmp/q; ''"));
    assert!(ps.contains("line1 line2"));
    // CommandName must register both escaped program and `<program>.exe` inside single quotes.
    assert!(ps.contains("Register-ArgumentCompleter -Native -CommandName @('cordis touch /tmp/pwn; $(id) `uname` ''q''', 'cordis touch /tmp/pwn; $(id) `uname` ''q''.exe')"));
}
