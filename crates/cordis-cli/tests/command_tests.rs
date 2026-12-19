use cordis_cli::{
    ArgvInput, Cli, CliConfig, CliError, CommandAlias, CommandConfig, OptionConfig, ParamType,
    StringInput, UnknownOption, Value,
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
