use cordis_cli::{
    edit_distance, find_closest_match, ArgvInput, Cli, CliConfig, CliError, CliSyntaxError,
    CommandAlias, CommandConfig, OptionConfig, ParamType, StringInput, UnknownOption, Value,
};

#[test]
#[allow(clippy::approx_constant)]
fn builtin_types_validate_values_and_errors() {
    let cli = Cli::default();
    assert_eq!(
        cli.builtin_type("string").unwrap().parse("hello").unwrap(),
        Value::String("hello".into())
    );
    assert!(cli.builtin_type("text").unwrap().greedy);
    assert_eq!(
        cli.builtin_type("boolean").unwrap().parse("").unwrap(),
        Value::Bool(true)
    );
    assert_eq!(
        cli.builtin_type("number").unwrap().parse("-3.14").unwrap(),
        Value::Number(-3.14)
    );
    assert!(cli
        .builtin_type("number")
        .unwrap()
        .parse("abc")
        .unwrap_err()
        .message
        .contains("invalid number"));
    assert!(cli
        .builtin_type("integer")
        .unwrap()
        .parse("3.14")
        .unwrap_err()
        .message
        .contains("invalid integer"));
    assert!(cli
        .builtin_type("posint")
        .unwrap()
        .parse("0")
        .unwrap_err()
        .message
        .contains("invalid positive integer"));
    assert_eq!(
        cli.builtin_type("natural").unwrap().parse("0").unwrap(),
        Value::Number(0.0)
    );
    assert!(cli
        .builtin_type("natural")
        .unwrap()
        .parse("-1")
        .unwrap_err()
        .message
        .contains("invalid natural number"));
    assert_eq!(
        cli.builtin_type("date")
            .unwrap()
            .parse("2026-01-01")
            .unwrap(),
        Value::Date("2026-01-01".into())
    );
    assert!(cli
        .builtin_type("date")
        .unwrap()
        .parse("not-a-date")
        .unwrap_err()
        .message
        .contains("invalid date"));

    let enum_t = ParamType::from_enum(vec!["foo".into(), "bar".into(), "baz".into()]);
    assert_eq!(enum_t.parse("foo").unwrap(), Value::String("foo".into()));
    assert!(enum_t
        .parse("qux")
        .unwrap_err()
        .message
        .contains("expected one of: foo, bar, baz"));

    let err = cli
        .command("demo <x:bogus>", "", CommandConfig::default())
        .err()
        .unwrap();
    assert_eq!(err.0, "unknown type \"bogus\"");
}

#[test]
fn command_registration_and_option_validation() {
    let cli = Cli::default();
    let cmd = cli
        .command("fooBar <name> [greeting]", "", CommandConfig::default())
        .unwrap();
    assert!(cli.resolve_alias("foo-bar").is_some());
    assert_eq!(cmd.snapshot().unwrap().arguments().len(), 2);

    cmd.option("-v, --verbose", "", OptionConfig::default())
        .unwrap();
    assert!(cmd
        .option("-v", "", OptionConfig::default())
        .unwrap_err()
        .0
        .contains("duplicate option"));
    assert!(cmd
        .option("-verbose", "", OptionConfig::default())
        .unwrap_err()
        .0
        .contains("invalid option name"));
    assert!(cmd
        .option("--range <start> <end>", "", OptionConfig::default())
        .unwrap_err()
        .0
        .contains("option accepts at most one argument"));
    assert!(cmd
        .option(
            "--typed-flag",
            "",
            OptionConfig::default().with_type_name("number")
        )
        .unwrap_err()
        .0
        .contains("option with type requires argument"));

    cmd.alias("fb", CommandAlias::default());
    cmd.alias(".hidden", CommandAlias::default());
    assert!(cli.resolve_alias("fb").is_some());
    assert!(cli.resolve_alias(".hidden").is_none());
    cmd.dispose();
    assert!(cli.resolve_alias("foo-bar").is_none());
    assert!(cli.resolve_alias("fb").is_none());
}

#[test]
fn command_parsing_options_args_negatives_and_negation() {
    let cli = Cli::default();

    // Negative numbers treated as arguments by default
    let num_cmd = cli
        .command("neg <num:number>", "", CommandConfig::default())
        .unwrap();
    let argv = num_cmd.parse(&mut StringInput::new("-5")).unwrap();
    assert_eq!(argv.args, vec![Value::Number(-5.0)]);

    // Combined short options with space and =
    let comb = cli.command("comb", "", CommandConfig::default()).unwrap();
    comb.option("-a, --alpha", "", OptionConfig::default())
        .unwrap();
    comb.option("-b, --beta <val:number>", "", OptionConfig::default())
        .unwrap();
    let r1 = comb.parse(&mut StringInput::new("-ab 42")).unwrap();
    assert_eq!(r1.options.get("alpha"), Some(&Value::Bool(true)));
    assert_eq!(r1.options.get("beta"), Some(&Value::Number(42.0)));
    let r2 = comb.parse(&mut StringInput::new("-ab=42")).unwrap();
    assert_eq!(r2.options.get("alpha"), Some(&Value::Bool(true)));
    assert_eq!(r2.options.get("beta"), Some(&Value::Number(42.0)));

    // --no-xxx negates default true, unless --no-xxx is explicitly defined
    let neg_opt = cli
        .command("neg-opt", "", CommandConfig::default())
        .unwrap();
    neg_opt
        .option(
            "-d, --daemon",
            "",
            OptionConfig::default().with_default(true),
        )
        .unwrap();
    neg_opt
        .option("--no-color", "", OptionConfig::default())
        .unwrap();
    neg_opt
        .option("--color", "", OptionConfig::default())
        .unwrap();
    let r = neg_opt
        .parse(&mut StringInput::new("--no-daemon --no-color"))
        .unwrap();
    assert!(!r.options.contains_key("daemon"));
    assert_eq!(r.options.get("noColor"), Some(&Value::Bool(true)));
    assert!(!r.options.contains_key("color"));

    // Trailing valued option without value
    let trailing = cli
        .command("trailing", "", CommandConfig::default())
        .unwrap();
    trailing
        .option("--port <port:number>", "", OptionConfig::default())
        .unwrap();
    assert!(trailing
        .parse(&mut ArgvInput::new(["--port"]))
        .unwrap_err()
        .message
        .contains("requires a value"));

    // Variadic option
    let var_opt = cli
        .command("var-opt", "", CommandConfig::default())
        .unwrap();
    var_opt
        .option("--tags <...tag>", "", OptionConfig::default())
        .unwrap();
    let r = var_opt
        .parse(&mut StringInput::new("--tags a --tags b"))
        .unwrap();
    assert_eq!(
        r.options.get("tags"),
        Some(&Value::List(vec!["a".into(), "b".into()]))
    );

    // Unknown option allowed
    let unk = cli
        .command(
            "unk",
            "",
            CommandConfig {
                unknown_option: UnknownOption::Allow,
                ..Default::default()
            },
        )
        .unwrap();
    let r = unk.parse(&mut StringInput::new("--foo bar")).unwrap();
    assert_eq!(r.options.get("foo"), Some(&Value::String("bar".into())));
}

#[test]
fn multi_level_subcommands_greedy_and_error_formatting() {
    let cli = Cli::new(CliConfig {
        name: None,
        ansi: false,
    });
    let parent = cli
        .command("ml-parent", "", CommandConfig::default())
        .unwrap();
    parent.action(|_| Ok(Some("parent".into())));
    let child = cli
        .command("ml-parent.sub <val>", "", CommandConfig::default())
        .unwrap();
    child.action(|argv| Ok(Some(format!("sub:{}", argv.args[0].as_str().unwrap()))));

    assert_eq!(
        cli.execute(&mut StringInput::new("ml-parent sub hello"))
            .unwrap(),
        Some("sub:hello".into())
    );

    // Greedy text preserved with help interception active
    let greedy = cli
        .command("exec-greedy <msg:text>", "", CommandConfig::default())
        .unwrap();
    greedy.action(|argv| Ok(Some(argv.args[0].as_str().unwrap().to_string())));
    assert_eq!(
        cli.execute(&mut ArgvInput::new([
            "exec-greedy",
            "hello",
            "world",
            "again"
        ]))
        .unwrap(),
        Some("hello world again".into())
    );
    assert_eq!(
        cli.execute(&mut StringInput::new("exec-greedy hello world again"))
            .unwrap(),
        Some("hello world again".into())
    );

    // Subcommand-bearing parent turns "too many arguments" into "unknown command"
    let err = cli
        .execute(&mut StringInput::new("ml-parent bogus"))
        .unwrap_err();
    match err {
        CliError::Syntax(s) => assert!(s.message.contains("unknown command")),
        other => panic!("expected syntax error, got {other:?}"),
    }

    // execute_with_writers formats CliSyntaxError with Usage + --help
    let num_cmd = cli
        .command("exec-num <count:number>", "", CommandConfig::default())
        .unwrap();
    num_cmd.action(|_| Ok(Some("ok".into())));
    let mut out = Vec::new();
    let mut err_buf = Vec::new();
    let code = cli.execute_with_writers(
        &mut ArgvInput::new(["exec-num", "not-a-num"]),
        &mut out,
        &mut err_buf,
    );
    assert_eq!(code, 1);
    let stderr_text = String::from_utf8(err_buf).unwrap();
    assert!(stderr_text.contains("invalid number"));
    assert!(stderr_text.contains("Usage:"));
    assert!(stderr_text.contains("--help"));
}

#[test]
fn suggest_edit_distance_and_closest_match() {
    assert_eq!(edit_distance("", ""), 0);
    assert_eq!(edit_distance("run", ""), 3);
    assert_eq!(edit_distance("", "run"), 3);
    assert_eq!(edit_distance("rnu", "run"), 1);
    assert_eq!(edit_distance("bulid", "build"), 1);
    assert_eq!(edit_distance("dry-rn", "dry-run"), 1);

    let cmds = ["run", "build", "test", "deploy"];
    assert_eq!(find_closest_match("rnu", cmds), Some("run".to_string()));
    assert_eq!(find_closest_match("bulid", cmds), Some("build".to_string()));
    assert_eq!(find_closest_match("RUN", cmds), Some("run".to_string()));
    assert_eq!(find_closest_match("completely-unrelated", cmds), None);
    assert_eq!(find_closest_match("", cmds), None);

    // Single-character input only matches case-differing exact candidate
    assert_eq!(find_closest_match("a", ["b", "c"]), None);
    assert_eq!(find_closest_match("a", ["A", "b"]), Some("A".to_string()));
}

#[test]
fn cli_syntax_error_token_and_postcard_roundtrip() {
    let err_with_token = CliSyntaxError::new("unknown option: \"--dry-rn\"")
        .with_command("deploy")
        .with_token("--dry-rn");
    let bytes = postcard::to_allocvec(&err_with_token).unwrap();
    let decoded: CliSyntaxError = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, err_with_token);
    assert_eq!(decoded.token.as_deref(), Some("--dry-rn"));

    let err_no_token = CliSyntaxError::new("no command provided");
    let bytes_none = postcard::to_allocvec(&err_no_token).unwrap();
    let decoded_none: CliSyntaxError = postcard::from_bytes(&bytes_none).unwrap();
    assert_eq!(decoded_none, err_no_token);
    assert_eq!(decoded_none.token, None);

    let json = serde_json::to_string(&err_with_token).unwrap();
    let from_json: CliSyntaxError = serde_json::from_str(&json).unwrap();
    assert_eq!(from_json, err_with_token);
}

#[test]
fn optional_option_parameter_lookahead_and_defaults() {
    let cli = Cli::default();
    let cmd = cli
        .command("opt-optional", "", CommandConfig::default())
        .unwrap();
    cmd.option("--inspect [address]", "", OptionConfig::default())
        .unwrap();
    cmd.option("-w, --watch", "", OptionConfig::default())
        .unwrap();
    cmd.option("--port <port:number>", "", OptionConfig::default())
        .unwrap();

    // End of input defaults optional option to Bool(true)
    let r1 = cmd
        .parse(&mut StringInput::new("--port 3000 --inspect"))
        .unwrap();
    assert_eq!(r1.options.get("inspect"), Some(&Value::Bool(true)));
    assert_eq!(r1.options.get("port"), Some(&Value::Number(3000.0)));

    // Followed by another flag: unshifts next flag and defaults to Bool(true)
    let r2 = cmd
        .parse(&mut StringInput::new("--port 3000 --inspect --watch"))
        .unwrap();
    assert_eq!(r2.options.get("inspect"), Some(&Value::Bool(true)));
    assert_eq!(r2.options.get("watch"), Some(&Value::Bool(true)));
    assert_eq!(r2.options.get("w"), Some(&Value::Bool(true)));

    // Followed by a value token: consumes value
    let r3 = cmd
        .parse(&mut StringInput::new(
            "--port 3000 --inspect 127.0.0.1:9229",
        ))
        .unwrap();
    assert_eq!(
        r3.options.get("inspect"),
        Some(&Value::String("127.0.0.1:9229".into()))
    );

    // Inline = syntax: consumes value
    let r4 = cmd
        .parse(&mut StringInput::new("--port 3000 --inspect=0.0.0.0:9229"))
        .unwrap();
    assert_eq!(
        r4.options.get("inspect"),
        Some(&Value::String("0.0.0.0:9229".into()))
    );

    // Required option still rejects missing value
    let err = cmd.parse(&mut StringInput::new("--port")).unwrap_err();
    assert!(err.message.contains("requires a value"));
}

#[test]
fn unknown_option_raw_flag_names_and_suggestions() {
    let cli = Cli::default();
    let cmd = cli.command("deploy", "", CommandConfig::default()).unwrap();
    cmd.option("--dry-run", "Simulate deploy", OptionConfig::default())
        .unwrap();
    cmd.option("-w, --watch", "Watch mode", OptionConfig::default())
        .unwrap();

    let err_long = cmd.parse(&mut StringInput::new("--dry-rn")).unwrap_err();
    assert_eq!(
        err_long.message,
        "unknown option: \"--dry-rn\". Did you mean \"--dry-run\"?"
    );
    assert_eq!(err_long.token.as_deref(), Some("--dry-rn"));

    let err_short = cmd.parse(&mut StringInput::new("-z")).unwrap_err();
    assert_eq!(err_short.message, "unknown option: \"-z\"");
    assert_eq!(err_short.token.as_deref(), Some("-z"));

    let err_unrelated = cmd
        .parse(&mut StringInput::new("--completely-unrelated"))
        .unwrap_err();
    assert_eq!(
        err_unrelated.message,
        "unknown option: \"--completely-unrelated\""
    );
    assert_eq!(
        err_unrelated.token.as_deref(),
        Some("--completely-unrelated")
    );
}

#[test]
fn execute_suggests_top_level_and_sibling_subcommands() {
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
    cli.command("pkg.test", "Test packages", CommandConfig::default())
        .unwrap();

    let top_err = cli.execute(&mut StringInput::new("rnu")).unwrap_err();
    match top_err {
        CliError::Syntax(s) => {
            assert_eq!(
                s.message,
                "command \"rnu\" not found. Did you mean \"run\"?"
            );
            assert_eq!(s.token.as_deref(), Some("rnu"));
        }
        other => panic!("expected syntax error, got {other:?}"),
    }

    let sub_err = cli.execute(&mut StringInput::new("pkg bulid")).unwrap_err();
    match sub_err {
        CliError::Syntax(s) => {
            assert_eq!(
                s.message,
                "unknown command \"bulid\". Did you mean \"build\"?"
            );
            assert_eq!(s.token.as_deref(), Some("bulid"));
            assert_eq!(s.command, "pkg");
        }
        other => panic!("expected syntax error, got {other:?}"),
    }
}

#[test]
fn resolve_ansi_respects_tty_and_no_color() {
    assert!(Cli::resolve_ansi(true, true, true, false));
    assert!(!Cli::resolve_ansi(false, true, true, false));
    assert!(!Cli::resolve_ansi(true, false, true, false));
    assert!(!Cli::resolve_ansi(true, true, false, false));
    assert!(!Cli::resolve_ansi(true, true, true, true));

    // execute_with_writers honors CliConfig.ansi directly
    let cli_plain = Cli::new(CliConfig {
        name: None,
        ansi: false,
    });
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        cli_plain.execute_with_writers(&mut StringInput::new("help"), &mut out, &mut err),
        0
    );
    assert!(!String::from_utf8(out).unwrap().contains('\u{001b}'));

    let cli_ansi = Cli::new(CliConfig {
        name: None,
        ansi: true,
    });
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    assert_eq!(
        cli_ansi.execute_with_writers(&mut StringInput::new("help"), &mut out2, &mut err2),
        0
    );
    assert!(String::from_utf8(out2).unwrap().contains('\u{001b}'));
}
