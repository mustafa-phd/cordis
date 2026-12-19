use cordis_cli::{ArgvInput, Input, StringInput, Token};

#[test]
fn string_input_basic_tokenization() {
    let mut input = StringInput::new("foo bar baz");
    assert_eq!(input.next_token().unwrap().content, "foo");
    assert_eq!(input.next_token().unwrap().content, "bar");
    assert_eq!(input.next_token().unwrap().content, "baz");
    assert!(input.is_empty());

    let mut leading = StringInput::new("  foo");
    assert_eq!(leading.next_token().unwrap().content, "foo");
    assert!(leading.is_empty());

    assert!(StringInput::new("").is_empty());
}

#[test]
fn string_input_quoted_strings() {
    let mut d = StringInput::new("\"foo bar\" baz");
    let tok = d.next_token().unwrap();
    assert_eq!(tok.content, "foo bar");
    assert!(tok.quotes.is_some());
    assert_eq!(d.next_token().unwrap().content, "baz");

    let mut s = StringInput::new("'foo bar' baz");
    let tok = s.next_token().unwrap();
    assert_eq!(tok.content, "foo bar");
    assert!(tok.quotes.is_some());

    let mut ld = StringInput::new("\u{201c}foo bar\u{201d} baz");
    let tok = ld.next_token().unwrap();
    assert_eq!(tok.content, "foo bar");
    assert!(tok.quotes.is_some());

    let mut ls = StringInput::new("\u{2018}foo bar\u{2019} baz");
    let tok = ls.next_token().unwrap();
    assert_eq!(tok.content, "foo bar");
    assert!(tok.quotes.is_some());

    let mut plain = StringInput::new("foo");
    assert!(plain.next_token().unwrap().quotes.is_none());
}

#[test]
fn string_input_drain_and_unshift_preserve_order() {
    let mut input = StringInput::new("a b c d");
    let mut tokens: Vec<Token> = Vec::new();
    while !input.is_empty() {
        tokens.push(input.next_token().unwrap());
    }
    for tok in tokens.into_iter().rev() {
        input.unshift(tok);
    }
    assert_eq!(input.next_token().unwrap().content, "a");
    assert_eq!(input.drain(), "b c d");
    assert!(input.is_empty());

    let mut input2 = StringInput::new("a b c d");
    let a = input2.next_token().unwrap();
    let b = input2.next_token().unwrap();
    input2.unshift(b);
    input2.unshift(a);
    assert_eq!(input2.drain(), "a b c d");
    assert!(input2.is_empty());
}

#[test]
fn argv_input_tokenization_unshift_and_drain() {
    let mut input = ArgvInput::new(["foo", "bar", "baz"]);
    assert_eq!(input.next_token().unwrap().content, "foo");
    assert_eq!(input.drain(), "bar baz");
    assert!(input.is_empty());

    let mut input2 = ArgvInput::new(["a", "b", "c", "d"]);
    let a = input2.next_token().unwrap();
    let b = input2.next_token().unwrap();
    input2.unshift(b);
    input2.unshift(a);
    assert_eq!(input2.drain(), "a b c d");
    assert!(input2.is_empty());
}

#[test]
fn tokenization_matches_shared_json_parity_fixture() {
    #[derive(serde::Deserialize)]
    struct FixtureCase {
        input: String,
        tokens: Vec<Token>,
    }

    let raw = include_str!("fixtures/tokenization_parity.json");
    let cases: Vec<FixtureCase> = serde_json::from_str(raw).unwrap();
    for case in cases {
        let mut input = StringInput::new(&case.input);
        let mut actual = Vec::new();
        while !input.is_empty() {
            actual.push(input.next_token().unwrap());
        }
        assert_eq!(actual, case.tokens, "mismatch for input: {:?}", case.input);
    }
}
