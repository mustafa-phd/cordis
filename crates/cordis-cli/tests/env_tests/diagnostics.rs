use cordis_cli::env::{
    EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedEnvEntry, parse_dotenv,
    parse_dotenv_with_diagnostics,
};

#[test]
fn parse_dotenv_with_diagnostics_tracks_lines_and_reports_syntax_issues() {
    let src = "\
# comment on line 1
VALID=1
MISSING_SEP_LINE
=empty_key
BAD$KEY=secret_value
DUP=first
DUP=second
MULTILINE=\"line1\nline2\"
AFTER_MULTI=ok
";
    let parsed = parse_dotenv_with_diagnostics(src, Some("./.env"));

    assert_eq!(
        parsed.entries,
        vec![
            ParsedEnvEntry {
                key: "VALID".into(),
                value: "1".into(),
                line: 2,
            },
            ParsedEnvEntry {
                key: "DUP".into(),
                value: "second".into(),
                line: 7,
            },
            ParsedEnvEntry {
                key: "MULTILINE".into(),
                value: "line1\nline2".into(),
                line: 8,
            },
            ParsedEnvEntry {
                key: "AFTER_MULTI".into(),
                value: "ok".into(),
                line: 10,
            },
        ]
    );

    assert_eq!(parsed.diagnostics.len(), 3);
    assert_eq!(
        parsed.diagnostics[0],
        EnvParseDiagnostic {
            file: Some("./.env".into()),
            line: 3,
            kind: EnvParseDiagnosticKind::MissingSeparator,
            message: "missing '=' or ':' separator".into(),
        }
    );
    assert_eq!(parsed.diagnostics[1].line, 4);
    assert_eq!(
        parsed.diagnostics[1].kind,
        EnvParseDiagnosticKind::InvalidKey
    );
    assert_eq!(parsed.diagnostics[2].line, 5);
    assert_eq!(
        parsed.diagnostics[2].kind,
        EnvParseDiagnosticKind::InvalidKey
    );
    // Diagnostic message must not leak the value on an invalid-key line.
    assert!(!parsed.diagnostics[2].message.contains("secret_value"));

    // Thin wrapper preserves exact (key, value) output.
    assert_eq!(
        parse_dotenv(src),
        parsed
            .entries
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect::<Vec<_>>()
    );
}

#[test]
fn parse_dotenv_with_diagnostics_reports_unclosed_quotes_at_opening_line_without_duplicates() {
    for (quote, name) in [('"', "double"), ('\'', "single"), ('`', "backtick")] {
        let src = format!("A=1\r\nA={quote}line one\r\nline two without closing quote",);
        let parsed = parse_dotenv_with_diagnostics(&src, Some(".env"));
        assert_eq!(
            parsed.entries.len(),
            1,
            "unclosed {name} quote must not duplicate existing key on EOF"
        );
        assert_eq!(parsed.entries[0].key, "A");
        assert_eq!(parsed.entries[0].line, 2);
        assert_eq!(
            parsed.entries[0].value,
            "line one\nline two without closing quote"
        );
        assert_eq!(parsed.diagnostics.len(), 1);
        assert_eq!(parsed.diagnostics[0].file.as_deref(), Some(".env"));
        assert_eq!(parsed.diagnostics[0].line, 2);
        assert_eq!(
            parsed.diagnostics[0].kind,
            EnvParseDiagnosticKind::UnclosedQuote
        );
        assert!(parsed.diagnostics[0].message.contains(quote));
    }
}
