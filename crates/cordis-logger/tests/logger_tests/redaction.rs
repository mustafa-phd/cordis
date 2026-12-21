use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_logger::{
    ConsoleExporter, DEFAULT_REDACT_MAX_DEPTH, EncodedRecord, ExporterConfig, ExporterMeta,
    LogError, LogValue, Logger, LoggerLevel, LoggerService, LoggerType, Message, OutputFormat,
    RedactConfig, SanitizeOptions, encode_message_postcard, parse_log_level, redact_message,
    redact_message_postcard, redact_value, redact_value_postcard, resolve_env_log_level_from,
    sanitize_for_json,
};

use crate::harness::{CaptureExporter, SharedWriter, json_to_log_value};

#[test]
fn child_logger_merges_bindings_without_mutating_parent() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
    let (cap, captured) = CaptureExporter::new(3);
    service.register_exporter(cap);

    let parent = service.logger("http");
    let req_logger = parent.child([("reqId", LogValue::from("1"))]);
    let user_logger = req_logger.child([("user", LogValue::from("a"))]);

    parent.info(vec!["parent".into()]);
    req_logger.info(vec!["req".into()]);
    user_logger.info(vec!["user".into()]);

    let msgs = captured.lock().unwrap();
    assert_eq!(msgs.len(), 3);
    assert!(msgs[0].bindings.is_empty());
    assert_eq!(
        *msgs[1].bindings,
        BTreeMap::from([("reqId".into(), LogValue::from("1"))])
    );
    assert_eq!(
        *msgs[2].bindings,
        BTreeMap::from([
            ("reqId".into(), LogValue::from("1")),
            ("user".into(), LogValue::from("a")),
        ])
    );
}

#[test]
fn redaction_applies_before_buffer_json_and_postcard_encoding() {
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_123));
    service.set_redact(Some(RedactConfig::new([
        "req.headers.authorization",
        "*.password",
    ])));

    let mut headers = BTreeMap::new();
    headers.insert("authorization".into(), LogValue::from("Bearer top-secret"));
    headers.insert("host".into(), LogValue::from("api.example.com"));
    let mut req = BTreeMap::new();
    req.insert("headers".into(), LogValue::Object(headers));
    let mut payload = BTreeMap::new();
    payload.insert("req".into(), LogValue::Object(req));

    let mut creds = BTreeMap::new();
    creds.insert("password".into(), LogValue::from("hunter2"));
    creds.insert("username".into(), LogValue::from("alice"));

    let child = service
        .logger("auth")
        .child([("creds", LogValue::Object(creds))]);
    child.info(vec!["request %o".into(), LogValue::Object(payload)]);

    // Verify ring buffer never stores unredacted secrets
    let buffered = service.buffer_snapshot();
    assert_eq!(buffered.len(), 1);
    let msg = &buffered[0];
    let json_cfg = ExporterConfig::new().with_format(OutputFormat::Json);
    let EncodedRecord::Text(ndjson) = Logger::encode(&json_cfg, msg).unwrap() else {
        panic!("expected Text for Json format");
    };
    assert!(!ndjson.contains('\n'));
    assert!(!ndjson.contains("Bearer top-secret"));
    assert!(!ndjson.contains("hunter2"));

    let parsed: serde_json::Value = serde_json::from_str(&ndjson).unwrap();
    assert_eq!(parsed["ts"], 1_700_000_000_123u64);
    assert_eq!(parsed["level"], 2);
    assert_eq!(parsed["type"], "info");
    assert_eq!(parsed["name"], "auth");
    assert!(parsed["msg"].as_str().unwrap().contains("[Redacted]"));
    assert_eq!(parsed["bindings"]["creds"]["password"], "[Redacted]");
    assert_eq!(parsed["bindings"]["creds"]["username"], "alice");

    // Verify postcard binary round-trip preserves redacted message & bindings
    let postcard_cfg = ExporterConfig::new().with_format(OutputFormat::Postcard);
    let EncodedRecord::Binary(bytes) = Logger::encode(&postcard_cfg, msg).unwrap() else {
        panic!("expected Binary for Postcard format");
    };
    let decoded = Message::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, *msg);
    assert_eq!(
        decoded.bindings.get("creds"),
        Some(&LogValue::Object(BTreeMap::from([
            ("password".into(), LogValue::from("[Redacted]")),
            ("username".into(), LogValue::from("alice")),
        ])))
    );
}

#[test]
fn exporter_meta_deserializes_string_and_numeric_levels_and_roundtrips_postcard() {
    let raw = r#"{
        "colors": 2,
        "format": "json",
        "levels": { "default": "debug", "http": "warn", "db": 0 },
        "redact": { "paths": ["req.headers.authorization"], "remove": true }
    }"#;
    let meta: ExporterMeta = serde_json::from_str(raw).unwrap();
    assert_eq!(meta.format, OutputFormat::Json);
    let levels = meta.levels.as_ref().unwrap();
    assert_eq!(levels.get("default"), Some(&3));
    assert_eq!(levels.get("http"), Some(&1));
    assert_eq!(levels.get("db"), Some(&0));
    assert!(meta.redact.as_ref().unwrap().remove);

    // Postcard binary round-trip of ExporterMeta
    let bytes = postcard::to_allocvec(&meta).unwrap();
    let decoded: ExporterMeta = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, meta);
}

#[test]
fn structured_logging_matches_shared_conformance_fixture() {
    let raw = include_str!("../fixtures/structured_logging_conformance.json");
    let fixture: serde_json::Value = serde_json::from_str(raw).unwrap();

    // 1. Redaction conformance
    for case in fixture["redaction"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let paths: Vec<String> = case["paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let cfg = RedactConfig::new(paths)
            .with_censor(case["censor"].as_str().unwrap())
            .with_remove(case["remove"].as_bool().unwrap());
        let input = json_to_log_value(&case["input"]);
        let expected = json_to_log_value(&case["expected"]);
        let actual = redact_value(&input, &cfg);
        assert_eq!(actual, expected, "redaction mismatch for {name}");
    }

    // 2. Child bindings conformance
    for case in fixture["childBindings"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let service = LoggerService::new();
        let (cap, captured) = CaptureExporter::new(3);
        service.register_exporter(cap);

        let mut logger = service.logger("conformance");
        for step in case["steps"].as_array().unwrap() {
            let LogValue::Object(map) = json_to_log_value(step) else {
                panic!("step must be object");
            };
            logger = logger.child(map);
        }
        logger.info(vec!["hello".into()]);
        let msgs = captured.lock().unwrap();
        let LogValue::Object(expected) = json_to_log_value(&case["expected"]) else {
            panic!("expected must be object");
        };
        assert_eq!(*msgs[0].bindings, expected, "bindings mismatch for {name}");
    }

    // 3. Level parsing conformance
    for case in fixture["levelParsing"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let expected = case["expected"].as_u64().map(|n| n as u8);
        assert_eq!(
            parse_log_level(input),
            expected,
            "level mismatch for {input:?}"
        );
    }

    // 4. Env precedence conformance
    for case in fixture["envPrecedence"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let cordis = case["cordisLogLevel"].as_str().map(ToString::to_string);
        let log = case["logLevel"].as_str().map(ToString::to_string);
        let expected = case["expected"].as_u64().map(|n| n as u8);
        let actual = resolve_env_log_level_from(|k| match k {
            "CORDIS_LOG_LEVEL" => cordis.clone(),
            "LOG_LEVEL" => log.clone(),
            _ => None,
        });
        assert_eq!(actual, expected, "env precedence mismatch for {name}");
    }
}

#[test]
fn redacts_tagged_non_plain_objects_across_json_postcard_format_and_buffer() {
    const MARKER: &str = "INERT_CLASS_TOKEN_MARKER_001";
    const BINDING_MARKER: &str = "INERT_BINDING_TOKEN_MARKER_002";

    let auth_ctx = LogValue::tagged_object(
        "AuthContext",
        [
            ("user", LogValue::from("alice")),
            ("token", LogValue::from(MARKER)),
        ],
    );
    let payload = LogValue::object([("auth", auth_ctx.clone())]);
    let redact = RedactConfig::new(["auth.token", "**.token"]);

    // 1. redact_value returns a plain redacted Object copy without mutating the original input.
    let redacted = redact_value(&payload, &redact);
    assert_eq!(
        redacted,
        LogValue::object([(
            "auth",
            LogValue::object([
                ("user", LogValue::from("alice")),
                ("token", LogValue::from("[Redacted]")),
            ]),
        )])
    );
    assert_eq!(
        payload,
        LogValue::object([(
            "auth",
            LogValue::tagged_object(
                "AuthContext",
                [
                    ("user", LogValue::from("alice")),
                    ("token", LogValue::from(MARKER)),
                ],
            ),
        )])
    );

    // 2. sanitize_for_json redacts nested TaggedObject fields with zero plaintext marker leak.
    let sanitized = sanitize_for_json(
        &payload,
        &SanitizeOptions::new().with_redact(redact.clone()),
    );
    let sanitized_json = sanitized.stringify().unwrap();
    assert!(!sanitized_json.contains(MARKER));
    let parsed_sanitized: serde_json::Value = serde_json::from_str(&sanitized_json).unwrap();
    assert_eq!(parsed_sanitized["auth"]["user"], "alice");
    assert_eq!(parsed_sanitized["auth"]["token"], "[Redacted]");

    // 3. encode_message_postcard redacts TaggedObject fields with zero plaintext bytes.
    let msg = Message {
        sn: 1,
        ts: 1_700_000_000_000,
        name: Arc::from("auth"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["login".into(), payload.clone()],
        fiber: None,
        bindings: Arc::new(BTreeMap::from([(
            "session".to_string(),
            LogValue::tagged_object(
                "SessionContext",
                [
                    ("id", LogValue::from("sess-1")),
                    ("token", LogValue::from(BINDING_MARKER)),
                ],
            ),
        )])),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let postcard_bytes =
        encode_message_postcard(&msg, &SanitizeOptions::new().with_redact(redact.clone())).unwrap();
    let raw_text = String::from_utf8_lossy(&postcard_bytes);
    assert!(!raw_text.contains(MARKER));
    assert!(!raw_text.contains(BINDING_MARKER));
    assert!(raw_text.contains("[Redacted]"));
    let decoded = Message::from_postcard(&postcard_bytes).unwrap();
    assert_eq!(
        decoded.args[1],
        LogValue::object([(
            "auth",
            LogValue::object([
                ("user", LogValue::from("alice")),
                ("token", LogValue::from("[Redacted]")),
            ]),
        )])
    );

    // 4. Logger::format, Logger::format_json, and Logger::encode all redact TaggedObject.
    let cfg = ExporterConfig::new().with_redact(redact.clone());
    let formatted = Logger::format(&cfg, &msg);
    assert!(!formatted.contains(MARKER));
    assert!(formatted.contains("\"token\":\"[Redacted]\""));
    assert!(formatted.contains("\"user\":\"alice\""));

    let json_line = Logger::format_json(&cfg, &msg);
    assert!(!json_line.contains(MARKER));
    assert!(!json_line.contains(BINDING_MARKER));
    let parsed_json: serde_json::Value = serde_json::from_str(&json_line).unwrap();
    assert!(parsed_json["msg"].as_str().unwrap().contains("[Redacted]"));
    assert_eq!(parsed_json["bindings"]["session"]["token"], "[Redacted]");
    assert_eq!(parsed_json["bindings"]["session"]["id"], "sess-1");

    let EncodedRecord::Binary(encoded_bin) =
        Logger::encode(&cfg.clone().with_format(OutputFormat::Postcard), &msg).unwrap()
    else {
        panic!("expected Binary for Postcard format");
    };
    assert!(!String::from_utf8_lossy(&encoded_bin).contains(MARKER));
    assert!(!String::from_utf8_lossy(&encoded_bin).contains(BINDING_MARKER));

    // 5. LoggerService::set_redact + ConsoleExporter + ring buffer never store or emit plaintext.
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.set_redact(Some(redact.clone()));

    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    service
        .logger("auth")
        .child([("auth", auth_ctx)])
        .info(vec!["login".into(), payload]);
    service.flush();

    let console_out = writer.take_string();
    assert!(!console_out.contains(MARKER));
    assert!(console_out.contains("[Redacted]"));

    let buffered = service.buffer_snapshot();
    assert_eq!(buffered.len(), 1);
    let buf_bytes = buffered[0].to_postcard().unwrap();
    assert!(!String::from_utf8_lossy(&buf_bytes).contains(MARKER));
}

#[test]
fn preserves_unmatched_tagged_objects_and_supports_nested_arrays_and_remove() {
    let unmatched = LogValue::tagged_object(
        "PublicContext",
        [
            ("user", LogValue::from("bob")),
            ("role", LogValue::from("viewer")),
        ],
    );
    let redact = RedactConfig::new(["auth.token", "**.secret"]);
    // Fast path: untouched TaggedObject preserves its tag and fields.
    assert_eq!(redact_value(&unmatched, &redact), unmatched);

    let nested = LogValue::object([(
        "items",
        LogValue::Array(vec![
            LogValue::tagged_object(
                "Cred",
                [
                    ("name", LogValue::from("primary")),
                    ("secret", LogValue::from("SECRET_ARR_1")),
                ],
            ),
            LogValue::tagged_object(
                "Cred",
                [
                    ("name", LogValue::from("backup")),
                    ("secret", LogValue::from("SECRET_ARR_2")),
                ],
            ),
        ]),
    )]);
    let removed = redact_value(&nested, &RedactConfig::new(["**.secret"]).with_remove(true));
    assert_eq!(
        removed,
        LogValue::object([(
            "items",
            LogValue::Array(vec![
                LogValue::object([("name", LogValue::from("primary"))]),
                LogValue::object([("name", LogValue::from("backup"))]),
            ]),
        )])
    );
}

#[test]
fn redacts_error_chains_and_own_properties_without_mutating_inputs() {
    let cause_err = LogError::new("inner db auth failed").with_property(
        "auth",
        LogValue::tagged_object(
            "DbAuth",
            [
                ("user", LogValue::from("dbadmin")),
                ("token", LogValue::from("CANARY_CAUSE_TOKEN")),
            ],
        ),
    );
    let outer_err = LogError::new("request failed")
        .with_stack("Error: request failed\n    at handler")
        .with_cause(cause_err)
        .with_property("token", LogValue::from("CANARY_OUTER_TOKEN"))
        .with_property("code", LogValue::from("E_AUTH"));

    let input = LogValue::Error(outer_err.clone());
    let redact = RedactConfig::new(["**.token", "cause.auth.token"]);

    let redacted = redact_value(&input, &redact);
    let sanitized = sanitize_for_json(&input, &SanitizeOptions::new().with_redact(redact.clone()));
    let sanitized_json = sanitized.stringify().unwrap();
    assert!(!sanitized_json.contains("CANARY_CAUSE_TOKEN"));
    assert!(!sanitized_json.contains("CANARY_OUTER_TOKEN"));

    let parsed: serde_json::Value = serde_json::from_str(&sanitized_json).unwrap();
    assert_eq!(parsed["name"], "Error");
    assert_eq!(parsed["message"], "request failed");
    assert_eq!(parsed["code"], "E_AUTH");
    assert_eq!(parsed["token"], "[Redacted]");
    assert_eq!(parsed["cause"]["auth"]["token"], "[Redacted]");
    assert_eq!(parsed["cause"]["auth"]["user"], "dbadmin");

    // Original error remains completely unmutated.
    assert_eq!(
        outer_err.properties.get("token"),
        Some(&LogValue::from("CANARY_OUTER_TOKEN"))
    );

    // Direct match on `cause` with remove: true omits cause from redacted output & service expansion.
    let removed_cause = sanitize_for_json(
        &input,
        &SanitizeOptions::new().with_redact(RedactConfig::new(["cause"]).with_remove(true)),
    );
    let removed_json = removed_cause.stringify().unwrap();
    assert!(!removed_json.contains("inner db auth failed"));
    assert!(!removed_json.contains("CANARY_CAUSE_TOKEN"));

    // Broad single-segment wildcard `*` redacts chain keys and own properties but preserves name/message/stack.
    let wildcard_sanitized = sanitize_for_json(
        &input,
        &SanitizeOptions::new().with_redact(RedactConfig::new(["*"])),
    );
    let wc_json: serde_json::Value =
        serde_json::from_str(&wildcard_sanitized.stringify().unwrap()).unwrap();
    assert_eq!(wc_json["name"], "Error");
    assert_eq!(wc_json["message"], "request failed");
    assert!(wc_json["stack"].as_str().unwrap().contains("at handler"));
    assert_eq!(wc_json["cause"], "[Redacted]");
    assert_eq!(wc_json["token"], "[Redacted]");

    // AggregateError & SuppressedError chains with own properties.
    let agg = LogValue::Error(LogError::aggregate(
        vec![LogError::new("member").with_property("token", LogValue::from("CANARY_AGG_TOKEN"))],
        "batch failed",
    ));
    let agg_json = sanitize_for_json(&agg, &SanitizeOptions::new().with_redact(redact.clone()))
        .stringify()
        .unwrap();
    assert!(!agg_json.contains("CANARY_AGG_TOKEN"));
    assert!(agg_json.contains("[Redacted]"));

    let sup = LogValue::Error(LogError::suppressed(
        LogError::new("primary").with_property("token", LogValue::from("CANARY_PRI_TOKEN")),
        LogError::new("suppressed").with_property("token", LogValue::from("CANARY_SUP_TOKEN")),
        "suppressed failure",
    ));
    let sup_json = sanitize_for_json(&sup, &SanitizeOptions::new().with_redact(redact.clone()))
        .stringify()
        .unwrap();
    assert!(!sup_json.contains("CANARY_PRI_TOKEN"));
    assert!(!sup_json.contains("CANARY_SUP_TOKEN"));
    assert!(sup_json.contains("[Redacted]"));

    // LoggerService single-Error dispatch redacts `cause` BEFORE expand_error.
    let service = LoggerService::with_clock(Arc::new(|| 1_700_000_000_000));
    let console_id = service.console_exporter_id().unwrap();
    assert!(service.remove_exporter(console_id));
    service.set_redact(Some(RedactConfig::new(["cause"])));
    let writer = SharedWriter::default();
    service.register_exporter(Arc::new(ConsoleExporter::with_writer(
        ExporterConfig::new(),
        writer.clone(),
    )));

    service.logger("err").error(vec![LogValue::Error(
        LogError::new("outer failure").with_cause(LogError::new("CANARY_EXPANDED_CAUSE_SECRET")),
    )]);
    service.flush();
    let console_out = writer.take_string();
    assert!(console_out.contains("outer failure"));
    assert!(!console_out.contains("CANARY_EXPANDED_CAUSE_SECRET"));
    let buffered = service.buffer_snapshot();
    assert_eq!(buffered.len(), 1);
    assert!(
        !String::from_utf8_lossy(&buffered[0].to_postcard().unwrap())
            .contains("CANARY_EXPANDED_CAUSE_SECRET")
    );

    // Postcard redaction of Error chains.
    let err_msg = Message {
        sn: 2,
        ts: 1_700_000_000_000,
        name: Arc::from("svc"),
        kind: LoggerType::Error,
        level: LoggerLevel::Error.as_u8(),
        args: vec![redacted],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let pc = encode_message_postcard(&err_msg, &SanitizeOptions::new()).unwrap();
    assert!(!String::from_utf8_lossy(&pc).contains("CANARY_CAUSE_TOKEN"));
    assert!(!String::from_utf8_lossy(&pc).contains("CANARY_OUTER_TOKEN"));
}

#[test]
fn leaves_atomic_values_intact_and_handles_cycles_and_depth_limits_safely() {
    let created = LogValue::date("2026-12-20T14:30:00.000Z");
    let raw_bytes = LogValue::bytes(vec![0xde, 0xad, 0xbe, 0xef]);
    let payload = LogValue::tagged_object(
        "AuditRecord",
        [
            ("createdAt", created.clone()),
            ("digest", raw_bytes.clone()),
            ("token", LogValue::from("INERT_ATOMIC_TEST_SECRET")),
            ("count", LogValue::Int(42)),
            ("active", LogValue::Bool(true)),
        ],
    );
    let redact = RedactConfig::new(["**.token"]);

    let redacted = redact_value(&payload, &redact);
    let LogValue::Object(map) = &redacted else {
        panic!("expected plain redacted Object");
    };
    assert_eq!(map.get("createdAt"), Some(&created));
    assert_eq!(map.get("digest"), Some(&raw_bytes));
    assert_eq!(map.get("token"), Some(&LogValue::from("[Redacted]")));
    assert_eq!(map.get("count"), Some(&LogValue::Int(42)));
    assert_eq!(map.get("active"), Some(&LogValue::Bool(true)));

    // Sanitized JSON preserves atomic date string and bytes array while redacting token.
    let sanitized = sanitize_for_json(
        &payload,
        &SanitizeOptions::new().with_redact(redact.clone()),
    );
    let json = sanitized.stringify().unwrap();
    assert!(!json.contains("INERT_ATOMIC_TEST_SECRET"));
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["createdAt"], "2026-12-20T14:30:00.000Z");
    assert_eq!(
        parsed["digest"],
        serde_json::json!([0xde, 0xad, 0xbe, 0xef])
    );
    assert_eq!(parsed["token"], "[Redacted]");

    // Cyclic LogError (same id in cause) resolves safely to [Circular].
    let cyclic_err = LogValue::Error(
        LogError::new("cyclic boom")
            .with_id(77)
            .with_cause(LogError::new("cyclic boom").with_id(77)),
    );
    let cyc_sanitized = sanitize_for_json(
        &cyclic_err,
        &SanitizeOptions::new().with_redact(redact.clone()),
    );
    let cyc_json: serde_json::Value =
        serde_json::from_str(&cyc_sanitized.stringify().unwrap()).unwrap();
    assert_eq!(cyc_json["name"], "Error");
    assert_eq!(cyc_json["message"], "cyclic boom");
    assert_eq!(cyc_json["cause"], "[Circular]");

    // Bounded depth truncation in sanitize_for_json & encode_message_postcard.
    let deep = LogValue::object([(
        "l1",
        LogValue::object([("l2", LogValue::object([("l3", LogValue::from("deep"))]))]),
    )]);
    assert_eq!(
        sanitize_for_json(&deep, &SanitizeOptions::new().with_max_depth(2)),
        LogValue::object([("l1", LogValue::object([("l2", LogValue::from("[Object]"))]))])
    );

    let deep_msg = Message {
        sn: 3,
        ts: 1_700_000_000_000,
        name: Arc::from("depth"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec![deep],
        fiber: None,
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let deep_bytes =
        encode_message_postcard(&deep_msg, &SanitizeOptions::new().with_max_depth(2)).unwrap();
    let decoded_deep = Message::from_postcard(&deep_bytes).unwrap();
    assert_eq!(
        decoded_deep.args[0],
        LogValue::object([("l1", LogValue::object([("l2", LogValue::from("[Object]"))]))])
    );

    // Exceeding DEFAULT_REDACT_MAX_DEPTH truncates safely without stack overflow or secret leak.
    let mut very_deep = LogValue::object([("token", LogValue::from("TOO_DEEP_SECRET"))]);
    for _ in 0..(DEFAULT_REDACT_MAX_DEPTH + 4) {
        very_deep = LogValue::object([("nest", very_deep)]);
    }
    let deep_redacted = redact_value(&very_deep, &redact);
    assert!(
        !deep_redacted
            .stringify()
            .unwrap()
            .contains("TOO_DEEP_SECRET")
    );
}

#[test]
fn postcard_redaction_helpers_round_trip_tagged_objects_and_messages() {
    const MARKER: &str = "INERT_WASM_POSTCARD_MARKER_003";
    let config = RedactConfig::new(["auth.token", "**.token"]);
    let config_bytes = postcard::to_allocvec(&config).unwrap();

    let value = LogValue::object([
        (
            "auth",
            LogValue::tagged_object(
                "AuthContext",
                [
                    ("user", LogValue::from("carol")),
                    ("token", LogValue::from(MARKER)),
                ],
            ),
        ),
        ("at", LogValue::date("2026-12-20T00:00:00.000Z")),
        ("raw", LogValue::bytes(vec![1, 2, 3])),
    ]);
    let value_bytes = postcard::to_allocvec(&value).unwrap();
    let redacted_value_bytes = redact_value_postcard(&value_bytes, &config_bytes).unwrap();
    assert!(!String::from_utf8_lossy(&redacted_value_bytes).contains(MARKER));
    let decoded_value: LogValue = postcard::from_bytes(&redacted_value_bytes).unwrap();
    assert_eq!(
        decoded_value,
        LogValue::object([
            (
                "auth",
                LogValue::object([
                    ("user", LogValue::from("carol")),
                    ("token", LogValue::from("[Redacted]")),
                ]),
            ),
            ("at", LogValue::date("2026-12-20T00:00:00.000Z")),
            ("raw", LogValue::bytes(vec![1, 2, 3])),
        ])
    );

    let msg = Message {
        sn: 9,
        ts: 1_700_000_000_000,
        name: Arc::from("wasm"),
        kind: LoggerType::Info,
        level: LoggerLevel::Info.as_u8(),
        args: vec!["event".into(), value],
        fiber: Some("f1".to_string()),
        bindings: Arc::new(BTreeMap::new()),
        trace_id: None,
        span_id: None,
        trace_flags: None,
    };
    let msg_bytes = msg.to_postcard().unwrap();
    let redacted_msg_bytes = redact_message_postcard(&msg_bytes, &config_bytes).unwrap();
    assert!(!String::from_utf8_lossy(&redacted_msg_bytes).contains(MARKER));
    let decoded_msg = Message::from_postcard(&redacted_msg_bytes).unwrap();
    assert_eq!(decoded_msg, redact_message(&msg, &config));
}
