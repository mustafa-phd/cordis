use cordis_include::{ConfigEngine, LoadReconcileError, Utf16Range, YamlError};
use cordis_include::{HostError, SourceLocation};
use cordis_spec::{decode_wire, encode_wire};

use crate::common::MockNativeHost;

#[test]
fn load_reconcile_error_postcard_roundtrip() {
    let host_err = LoadReconcileError::Host(HostError::new("APPLY_ERR", "boom").with_location(
        SourceLocation {
            filename: "cordis.yml".into(),
            line: 3,
            column: 5,
        },
    ));
    let host_bytes = encode_wire(&host_err).expect("encode host error");
    let decoded_host: LoadReconcileError = decode_wire(&host_bytes).expect("decode host error");
    assert_eq!(decoded_host, host_err);

    let yaml_err = LoadReconcileError::Yaml(vec![
        YamlError {
            message: "bad yaml".into(),
            range: Utf16Range { start: 0, end: 4 },
            filename: Some("cordis.yml".into()),
            line: Some(2),
            column: Some(5),
            code_frame: Some("1 | a: 1\n2 | b: [bad\n  |     ^".into()),
        },
        YamlError::new(
            "plain error without location",
            Utf16Range { start: 0, end: 0 },
        ),
    ]);
    let yaml_bytes = encode_wire(&yaml_err).expect("encode yaml error");
    let decoded_yaml: LoadReconcileError = decode_wire(&yaml_bytes).expect("decode yaml error");
    assert_eq!(decoded_yaml, yaml_err);
}

#[test]
fn load_and_reconcile_single_syntax_error_includes_location_and_code_frame() {
    let source = ["- id: a", "  name: [unclosed", "  extra: true", ""].join("\n");
    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = MockNativeHost::new();

    let err = engine
        .load_and_reconcile(&source, &mut host)
        .expect_err("syntax error should fail");
    let rendered = err.to_string();
    assert!(
        rendered.starts_with("cordis.yml:"),
        "expected filename prefix, got:\n{rendered}"
    );
    assert!(
        rendered.contains("2 |   name: [unclosed"),
        "expected offending line in code frame, got:\n{rendered}"
    );
    assert!(
        rendered.contains('^'),
        "expected caret pointer in code frame, got:\n{rendered}"
    );
    assert!(
        !rendered.starts_with("Found "),
        "single error should not print multi-error header, got:\n{rendered}"
    );

    if let LoadReconcileError::Yaml(errs) = err {
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].filename.as_deref(), Some("cordis.yml"));
        assert!(errs[0].line.is_some());
        assert!(errs[0].column.is_some());
        assert!(errs[0].code_frame.is_some());
    } else {
        panic!("expected LoadReconcileError::Yaml");
    }
}

#[test]
fn load_and_reconcile_multiple_errors_renders_summary_header_and_all_frames() {
    let source = [
        "- id: a",
        "  one: !badone foo",
        "  two: !badtwo bar",
        "- id: b",
        "  ref: *missing",
        "",
    ]
    .join("\n");
    let mut engine = ConfigEngine::new("config/cordis.yml");
    let mut host = MockNativeHost::new();

    let err = engine
        .load_and_reconcile(&source, &mut host)
        .expect_err("multiple YAML errors should fail");
    let rendered = err.to_string();
    assert!(
        rendered.starts_with("Found 3 YAML errors:\nconfig/cordis.yml:2:16:"),
        "expected summary header and first error location, got:\n{rendered}"
    );
    assert!(
        rendered.contains("Unresolved tag: !badone"),
        "missing first error:\n{rendered}"
    );
    assert!(
        rendered.contains("Unresolved tag: !badtwo"),
        "missing second error:\n{rendered}"
    );
    assert!(
        rendered.contains("config/cordis.yml:3:16:"),
        "missing second error location:\n{rendered}"
    );
    assert!(
        rendered.contains("config/cordis.yml:5:8: Unresolved alias: *missing"),
        "missing third error (unresolved alias):\n{rendered}"
    );
    assert!(
        rendered.contains("2 |   one: !badone foo"),
        "missing first code frame:\n{rendered}"
    );
    assert!(
        rendered.contains("3 |   two: !badtwo bar"),
        "missing second code frame:\n{rendered}"
    );
    assert!(
        rendered.contains("5 |   ref: *missing"),
        "missing third code frame:\n{rendered}"
    );
}

#[test]
fn load_and_reconcile_non_array_root_includes_location_and_code_frame() {
    let source = ["name: not-an-array", "enabled: true", ""].join("\n");
    let mut engine = ConfigEngine::new("cordis.yml");
    let mut host = MockNativeHost::new();

    let err = engine
        .load_and_reconcile(&source, &mut host)
        .expect_err("non-array root should fail");
    let rendered = err.to_string();
    assert_eq!(
        rendered,
        [
            "cordis.yml:1:1: config file must be a top-level array",
            "1 | name: not-an-array",
            "  | ^",
            "2 | enabled: true",
        ]
        .join("\n")
    );
}

#[test]
fn load_and_reconcile_empty_file_does_not_panic_and_clamps_location() {
    let mut engine = ConfigEngine::new("empty.yml");
    let mut host = MockNativeHost::new();

    let err = engine
        .load_and_reconcile("", &mut host)
        .expect_err("empty file is not an array");
    let rendered = err.to_string();
    assert_eq!(
        rendered,
        [
            "empty.yml:1:1: config file must be a top-level array",
            "1 |",
            "  | ^",
        ]
        .join("\n")
    );
}

#[test]
fn load_and_reconcile_crlf_and_utf16_surrogate_pair_column_alignment() {
    let source = "- id: a\r\n  label: \"🚀\" !badtag val\r\n  next: 1\r\n";
    let mut engine = ConfigEngine::new("emoji.yml");
    let mut host = MockNativeHost::new();

    let err = engine
        .load_and_reconcile(source, &mut host)
        .expect_err("unknown tag should fail");
    let rendered = err.to_string();
    assert!(
        !rendered.contains('\r'),
        "CRLF carriage returns should be stripped from code frame:\n{rendered:?}"
    );
    assert!(
        rendered.contains("2 |   label: \"🚀\" !badtag val"),
        "expected CRLF-stripped source line:\n{rendered}"
    );
    // In `  label: "🚀" !badtag val`:
    //   2 spaces + `label: "` (8) + `🚀` (2 UTF-16) + `" ` (2) = 14 -> 1-based col 15 at `!`
    assert!(
        rendered.starts_with("emoji.yml:2:15:"),
        "expected UTF-16 column 15:\n{rendered}"
    );
    assert!(
        rendered.contains("  |               ^"),
        "expected caret aligned to UTF-16 column 15:\n{rendered}"
    );
}

#[test]
fn load_reconcile_error_display_falls_back_to_plain_message_when_optional_fields_none() {
    let err = LoadReconcileError::Yaml(vec![YamlError::new(
        "plain diagnostic message",
        Utf16Range { start: 0, end: 0 },
    )]);
    assert_eq!(err.to_string(), "plain diagnostic message");
}
