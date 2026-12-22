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
    let cases: Vec<FixtureCase> = sonic_rs::from_str(raw).unwrap();
    for case in cases {
        let mut input = StringInput::new(&case.input);
        let mut actual = Vec::new();
        while !input.is_empty() {
            actual.push(input.next_token().unwrap());
        }
        assert_eq!(actual, case.tokens, "mismatch for input: {:?}", case.input);
    }
}

#[test]
fn ascii_and_unicode_curly_quotes() {
    let mut input = StringInput::new(
        "\"double quoted\" 'single quoted' \u{201c}curly double\u{201d} \u{2018}curly single\u{2019}",
    );

    assert_eq!(
        input.next_token(),
        Some(Token::quoted("double quoted", "\"", ""))
    );
    assert_eq!(
        input.next_token(),
        Some(Token::quoted("single quoted", "'", ""))
    );
    assert_eq!(
        input.next_token(),
        Some(Token::quoted("curly double", "\u{201c}", ""))
    );
    assert_eq!(
        input.next_token(),
        Some(Token::quoted("curly single", "\u{2018}", "\u{2019}"))
    );
    assert!(input.is_empty());
    assert_eq!(input.next_token(), None);
}

#[test]
fn unclosed_quotes_ascii_and_unicode() {
    let mut ascii = StringInput::new("\"unclosed ascii value");
    assert_eq!(
        ascii.next_token(),
        Some(Token::quoted("unclosed ascii value", "\"", ""))
    );
    assert!(ascii.is_empty());
    assert_eq!(ascii.next_token(), None);

    let mut unicode = StringInput::new("\u{201c}unclosed curly value");
    assert_eq!(
        unicode.next_token(),
        Some(Token::quoted("unclosed curly value", "\u{201c}", ""))
    );
    assert!(unicode.is_empty());

    let mut lone = StringInput::new("\"");
    assert_eq!(lone.next_token(), Some(Token::quoted("", "\"", "\"")));
    assert!(lone.is_empty());

    let mut lone_curly = StringInput::new("\u{201c}");
    assert_eq!(
        lone_curly.next_token(),
        Some(Token::quoted("", "\u{201c}", ""))
    );
    assert!(lone_curly.is_empty());
}

#[test]
fn multiple_and_unicode_whitespace() {
    let mut input = StringInput::new(" \t\n alpha \t\r\n \"beta  gamma\"\u{3000}  delta \n\t ");
    assert_eq!(input.next_token(), Some(Token::plain("alpha")));
    assert_eq!(
        input.next_token(),
        Some(Token::quoted("beta  gamma", "\"", ""))
    );
    assert_eq!(input.next_token(), Some(Token::plain("delta")));
    assert!(input.is_empty());
    assert_eq!(input.next_token(), None);
    assert_eq!(input.drain(), "");
    assert!(input.is_empty());
}

#[test]
fn unshift_and_drain_edge_cases() {
    // Drain at cursor == 0 takes the owned input directly.
    let mut fresh = StringInput::new("one two three");
    assert_eq!(fresh.drain(), "one two three");
    assert!(fresh.is_empty());
    assert_eq!(fresh.cursor(), 0);
    assert_eq!(fresh.drain(), "");
    assert!(fresh.is_empty());

    // Drain after partial consumption + unshift.
    let mut partial = StringInput::new("\"first val\" second third");
    let first = partial.next_token().unwrap();
    let second = partial.next_token().unwrap();
    partial.unshift(second);
    partial.unshift(first);
    assert_eq!(partial.drain(), "\"first val second third");
    assert!(partial.is_empty());
    assert_eq!(partial.cursor(), 0);
    assert_eq!(partial.drain(), "");

    // Drain when cursor == input.len() with buffered tokens must not emit a trailing space.
    let mut exhausted = StringInput::new("only");
    let only = exhausted.next_token().unwrap();
    assert_eq!(exhausted.cursor(), exhausted.raw_input().len());
    exhausted.unshift(only);
    assert!(!exhausted.is_empty());
    assert_eq!(exhausted.drain(), "only");
    assert!(exhausted.is_empty());
    assert_eq!(exhausted.cursor(), 0);

    // Drain when cursor == input.len() with empty buffer.
    let mut fully_consumed = StringInput::new("alpha beta");
    assert_eq!(fully_consumed.next_token().unwrap().content, "alpha");
    assert_eq!(fully_consumed.next_token().unwrap().content, "beta");
    assert_eq!(fully_consumed.cursor(), fully_consumed.raw_input().len());
    assert!(fully_consumed.is_empty());
    assert_eq!(fully_consumed.drain(), "");
    assert!(fully_consumed.is_empty());
}

#[test]
fn multi_thousand_token_linear_scaling_unquoted_and_quoted() {
    let unquoted_count = 20_000usize;
    let unquoted_str = (0..unquoted_count)
        .map(|i| format!("tok{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let mut unquoted = StringInput::new(unquoted_str);
    let original_ptr = unquoted.raw_input().as_ptr();
    let original_len = unquoted.raw_input().len();

    let mut seen = 0usize;
    while let Some(tok) = unquoted.next_token() {
        assert_eq!(tok.content, format!("tok{seen}"));
        assert!(tok.quotes.is_none());
        seen += 1;
    }
    assert_eq!(seen, unquoted_count);
    assert!(unquoted.is_empty());
    assert_eq!(unquoted.cursor(), original_len);
    assert_eq!(
        unquoted.raw_input().as_ptr(),
        original_ptr,
        "StringInput::next_token must advance cursor without reallocating input"
    );

    let quoted_count = 10_000usize;
    let quoted_str = (0..quoted_count)
        .map(|i| format!("\"val {i}\""))
        .collect::<Vec<_>>()
        .join(" ");
    let mut quoted = StringInput::new(quoted_str);
    let quoted_ptr = quoted.raw_input().as_ptr();
    let quoted_len = quoted.raw_input().len();

    let mut q_seen = 0usize;
    while let Some(tok) = quoted.next_token() {
        assert_eq!(tok.content, format!("val {q_seen}"));
        assert!(tok.quotes.is_some());
        q_seen += 1;
    }
    assert_eq!(q_seen, quoted_count);
    assert!(quoted.is_empty());
    assert_eq!(quoted.cursor(), quoted_len);
    assert_eq!(
        quoted.raw_input().as_ptr(),
        quoted_ptr,
        "StringInput::next_token must advance cursor without reallocating quoted input"
    );
}

#[test]
fn edit_distance_handles_transpositions_and_non_ascii() {
    use cordis_cli::edit_distance;
    assert_eq!(edit_distance("rnu", "run"), 1);
    assert_eq!(edit_distance("bulid", "build"), 1);
    assert_eq!(edit_distance("caéf", "café"), 1);
    assert_eq!(edit_distance("日語本", "日本語"), 1);
    assert_eq!(edit_distance("café", "cafe"), 1);
}

#[test]
fn find_closest_match_preserves_threshold_tie_breaking_and_non_ascii() {
    use cordis_cli::find_closest_match;
    // First-best tie-breaking when two candidates have identical distance.
    assert_eq!(
        find_closest_match("cat", ["bat", "car"]),
        Some("bat".to_string())
    );
    assert_eq!(
        find_closest_match("cat", ["car", "bat"]),
        Some("car".to_string())
    );

    // Threshold boundary: max_len = 5 => ((5 * 2) / 5).clamp(1, 3) = 2.
    assert_eq!(
        find_closest_match("abcxy", ["abcde"]),
        Some("abcde".to_string())
    );
    assert_eq!(find_closest_match("abxyz", ["abcde"]), None);

    // Non-ASCII case-insensitive and transposition matches.
    assert_eq!(
        find_closest_match("CAFÉ", ["café", "tea"]),
        Some("café".to_string())
    );
    assert_eq!(
        find_closest_match("caéf", ["café", "tea"]),
        Some("café".to_string())
    );
    assert_eq!(
        find_closest_match("日語本", ["日本語", "英語"]),
        Some("日本語".to_string())
    );

    // Single-character case-only fallback (ASCII and non-ASCII).
    assert_eq!(find_closest_match("a", ["a", "b"]), None);
    assert_eq!(find_closest_match("a", ["a", "A"]), Some("A".to_string()));
    assert_eq!(find_closest_match("ä", ["ä", "Ä"]), Some("Ä".to_string()));
    assert_eq!(find_closest_match("ä", ["ö", "ü"]), None);
}

#[test]
fn computes_bounded_damerau_levenshtein_and_closest_match() {
    use cordis_cli::suggest::{damerau_levenshtein, find_closest_match};

    // Transposition distance 1 (ASCII and non-ASCII).
    assert_eq!(damerau_levenshtein("rnu", "run", 1), 1);
    assert_eq!(damerau_levenshtein("froce", "force", 1), 1);
    assert_eq!(damerau_levenshtein("ab", "ba", 1), 1);
    assert_eq!(damerau_levenshtein("caéf", "café", 1), 1);
    assert_eq!(damerau_levenshtein("日語本", "日本語", 1), 1);

    // Early-exit boundaries and length-difference pruning.
    assert_eq!(damerau_levenshtein("abcdef", "abcxyz", 2), 3);
    assert_eq!(damerau_levenshtein("abcdef", "abcxyz", 3), 3);
    assert_eq!(damerau_levenshtein("abc", "abcdef", 2), 3);
    assert_eq!(damerau_levenshtein("abc", "abd", 0), 1);
    assert_eq!(damerau_levenshtein("abc", "abc", 0), 0);
    assert_eq!(damerau_levenshtein("", "abc", 2), 3);
    assert_eq!(damerau_levenshtein("run", "", usize::MAX), 3);
    assert_eq!(damerau_levenshtein("rnu", "run", usize::MAX), 1);
    assert_eq!(damerau_levenshtein("日", "日本語英語", 1), 2);

    // Case-insensitive closest match with adaptive threshold and first-best tie-breaking.
    assert_eq!(
        find_closest_match("rnu", ["run", "build", "test"]),
        Some("run".to_string())
    );
    assert_eq!(
        find_closest_match("RUN", ["run", "build"]),
        Some("run".to_string())
    );
    assert_eq!(
        find_closest_match("cat", ["bat", "car"]),
        Some("bat".to_string())
    );
    assert_eq!(
        find_closest_match("cat", ["car", "bat"]),
        Some("car".to_string())
    );
    // Threshold boundary: max_len = 5 => ((5 * 2) / 5).clamp(1, 3) = 2.
    assert_eq!(
        find_closest_match("abcxy", ["abcde"]),
        Some("abcde".to_string())
    );
    assert_eq!(find_closest_match("abxyz", ["abcde"]), None);

    // Non-ASCII inputs.
    assert_eq!(
        find_closest_match("CAFÉ", ["café", "tea"]),
        Some("café".to_string())
    );
    assert_eq!(
        find_closest_match("caéf", ["café", "tea"]),
        Some("café".to_string())
    );
    assert_eq!(
        find_closest_match("日語本", ["日本語", "英語"]),
        Some("日本語".to_string())
    );

    // Single-character case-only fallback.
    assert_eq!(find_closest_match("a", ["b", "c"]), None);
    assert_eq!(find_closest_match("a", ["a", "b"]), None);
    assert_eq!(find_closest_match("a", ["a", "A"]), Some("A".to_string()));
    assert_eq!(find_closest_match("ä", ["ä", "Ä"]), Some("Ä".to_string()));
    assert_eq!(find_closest_match("", ["run"]), None);
}
