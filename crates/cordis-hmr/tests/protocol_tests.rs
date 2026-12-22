use std::path::Path;

use cordis_core::integrity::Blake3Hash;
use cordis_hmr::is_css_path;
use cordis_hmr::protocol::{
    HmrConfig, HmrError, HmrEventEnvelope, HmrReloadRequest, HmrStatusResponse,
    MAX_CUSTOM_EVENT_NAME_LEN, MAX_CUSTOM_EVENT_PAYLOAD_BYTES, ReloadError, ReloadErrorPhase,
    ReloadEvent, decode_postcard, decode_postcard_frame, encode_postcard, encode_postcard_frame,
    is_forbidden_native_extension, is_valid_custom_event_name, is_wasm_path, validate_custom_event,
    validate_wasm_path,
};

#[test]
fn rejects_forbidden_native_extensions_and_accepts_wasm() {
    for ext in [
        ".node", ".so", ".dylib", ".dll", ".pyd", ".sl", ".SO", ".DLL",
    ] {
        let candidate = format!("/plugins/evil{ext}");
        assert!(
            is_forbidden_native_extension(&candidate),
            "expected {candidate} to be rejected"
        );
        assert!(!is_wasm_path(&candidate));
        assert!(matches!(
            validate_wasm_path(Path::new(&candidate)),
            Err(HmrError::ForbiddenNativeExtension(_))
        ));
    }

    assert!(is_wasm_path("/plugins/good.wasm"));
    assert!(is_wasm_path("/plugins/GOOD.WASM?v=1#frag"));
    assert!(!is_forbidden_native_extension("/plugins/good.wasm"));
    assert!(validate_wasm_path(Path::new("/plugins/good.wasm")).is_ok());
    assert!(matches!(
        validate_wasm_path(Path::new("/plugins/readme.txt")),
        Err(HmrError::NonWasmPath(_))
    ));
}

#[test]
fn postcard_roundtrip_for_protocol_messages() {
    let ev = ReloadEvent::Reloaded {
        path: "/tmp/demo.wasm".to_owned(),
        plugin_name: "demo".to_owned(),
        replaced_fibers: 2,
    };
    let bytes = encode_postcard(&ev).unwrap();
    let decoded: ReloadEvent = decode_postcard(&bytes).unwrap();
    assert_eq!(decoded, ev);

    let req = HmrReloadRequest {
        paths: vec!["/tmp/demo.wasm".to_owned()],
    };
    let req_bytes = encode_postcard(&req).unwrap();
    assert_eq!(
        decode_postcard::<HmrReloadRequest>(&req_bytes).unwrap(),
        req
    );

    let status = HmrStatusResponse {
        watched_plugins: vec!["/tmp/demo.wasm".to_owned()],
        reloaded_count: 1,
        failed_count: 0,
        skipped_count: 3,
        ledger_head: Blake3Hash::ZERO,
        ledger_len: 0,
        latest_seq: 4,
        last_error: Some(ReloadError {
            phase: ReloadErrorPhase::SettleRollback,
            plugin_name: "demo".to_owned(),
            path: "/tmp/demo.wasm".to_owned(),
            message: "fiber failed".to_owned(),
            fiber_ids: vec![7],
        }),
    };
    let status_bytes = encode_postcard(&status).unwrap();
    assert_eq!(
        decode_postcard::<HmrStatusResponse>(&status_bytes).unwrap(),
        status
    );

    let envelope = HmrEventEnvelope {
        seq: 5,
        timestamp_ms: 1_700_000_000_000,
        event: ReloadEvent::Failed {
            path: "/tmp/demo.wasm".to_owned(),
            error: ReloadError {
                phase: ReloadErrorPhase::Compile,
                plugin_name: "demo".to_owned(),
                path: "/tmp/demo.wasm".to_owned(),
                message: "bad magic".to_owned(),
                fiber_ids: Vec::new(),
            },
        },
    };
    let frame = encode_postcard_frame(&envelope).unwrap();
    let (decoded_env, consumed): (HmrEventEnvelope, usize) = decode_postcard_frame(&frame).unwrap();
    assert_eq!(consumed, frame.len());
    assert_eq!(decoded_env, envelope);

    let custom_ev = ReloadEvent::Custom {
        event: "plugin:island.state_updated-v1".to_owned(),
        payload: "{\"count\":42,\"ok\":true}".to_owned(),
    };
    assert_eq!(custom_ev.event_type(), "custom");
    let custom_bytes = encode_postcard(&custom_ev).unwrap();
    let decoded_custom: ReloadEvent = decode_postcard(&custom_bytes).unwrap();
    assert_eq!(decoded_custom, custom_ev);

    let custom_env = HmrEventEnvelope {
        seq: 6,
        timestamp_ms: 1_700_000_000_123,
        event: custom_ev,
    };
    let custom_frame = encode_postcard_frame(&custom_env).unwrap();
    let (decoded_custom_env, custom_consumed): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&custom_frame).unwrap();
    assert_eq!(custom_consumed, custom_frame.len());
    assert_eq!(decoded_custom_env, custom_env);
}

#[test]
fn validates_custom_event_names_and_payload_bounds_without_regex() {
    for valid in [
        "a",
        "Z0",
        "plugin:refresh",
        "theme.tokens_updated-v2",
        "cordis:hmr:island.1_2-3",
        &"x".repeat(MAX_CUSTOM_EVENT_NAME_LEN),
    ] {
        assert!(
            is_valid_custom_event_name(valid),
            "expected valid custom event name: {valid:?}"
        );
        assert!(validate_custom_event(valid, "").is_ok());
        assert!(validate_custom_event(valid, "{\"ok\":true}").is_ok());
    }

    let oversized_name = "a".repeat(MAX_CUSTOM_EVENT_NAME_LEN + 1);
    for invalid in [
        "",
        "has space",
        "bad\nnewline",
        "bad\rcarriage",
        "bad\ttab",
        "bad\0null",
        "slash/name",
        "query?x=1",
        "quote\"name",
        "non_ascii_\u{00e9}",
        oversized_name.as_str(),
    ] {
        assert!(
            !is_valid_custom_event_name(invalid),
            "expected invalid custom event name to be rejected: {invalid:?}"
        );
        assert!(matches!(
            validate_custom_event(invalid, "ok"),
            Err(HmrError::InvalidCustomEventName(_))
        ));
    }

    let max_payload = "p".repeat(MAX_CUSTOM_EVENT_PAYLOAD_BYTES);
    assert!(validate_custom_event("plugin:ok", &max_payload).is_ok());

    let oversized_payload = "p".repeat(MAX_CUSTOM_EVENT_PAYLOAD_BYTES + 1);
    assert!(matches!(
        validate_custom_event("plugin:ok", &oversized_payload),
        Err(HmrError::CustomEventPayloadTooLarge { size, max })
            if size == MAX_CUSTOM_EVENT_PAYLOAD_BYTES + 1 && max == MAX_CUSTOM_EVENT_PAYLOAD_BYTES
    ));
}

#[test]
fn default_hmr_config_watches_wasm_and_sig_sidecars() {
    let config = HmrConfig::default();
    assert!(
        config.watch_patterns.iter().any(|p| p == "**/*.wasm"),
        "expected default watch_patterns to include **/*.wasm, got: {:?}",
        config.watch_patterns
    );
    assert!(
        config.watch_patterns.iter().any(|p| p == "**/*.wasm.sig"),
        "expected default watch_patterns to include **/*.wasm.sig, got: {:?}",
        config.watch_patterns
    );
    assert!(
        config.watch_patterns.iter().any(|p| p == "**/*.css"),
        "expected default watch_patterns to include **/*.css, got: {:?}",
        config.watch_patterns
    );
}

#[test]
fn is_css_path_handles_case_insensitivity_queries_and_edge_cases() {
    for valid in [
        "app.css",
        "/styles/main.css",
        "/styles/THEME.CSS",
        "assets/Site.Css?v=123#section",
        "C:\\web\\styles\\dark.css",
        "  /public/reset.css  ",
        ".hidden.css",
    ] {
        assert!(is_css_path(valid), "expected valid CSS path: {valid:?}");
        assert!(
            matches!(
                validate_wasm_path(Path::new(valid)),
                Err(HmrError::NonWasmPath(_))
            ),
            "validate_wasm_path must still reject CSS path: {valid:?}"
        );
    }

    // Verify UTF-8 multibyte filenames are handled safely without char-boundary panics.
    assert!(is_css_path("styles/日本語.css"));

    for invalid in [
        "",
        "   ",
        ".css",
        ".CSS",
        "/dir/.css",
        "C:\\dir\\.css",
        "/dir/app.css/",
        "/dir/app.css\\",
        "app.scss",
        "app.css.map",
        "app.wasm",
        "evil.so",
        "evil.css.so",
        "aé.cs",
        "😀a.c",
    ] {
        assert!(
            !is_css_path(invalid),
            "expected invalid CSS path to be rejected: {invalid:?}"
        );
    }
}

#[test]
fn postcard_roundtrip_for_css_updated_event_and_envelope() {
    let ev = ReloadEvent::CssUpdated {
        path: "/workspace/public/styles/app.css".to_owned(),
        href: "/styles/app.css".to_owned(),
        timestamp_ms: 1_700_000_000_987,
    };
    assert_eq!(ev.event_type(), "css-update");

    let bytes = encode_postcard(&ev).expect("encode CssUpdated");
    let decoded: ReloadEvent = decode_postcard(&bytes).expect("decode CssUpdated");
    assert_eq!(decoded, ev);

    let env = HmrEventEnvelope {
        seq: 12,
        timestamp_ms: 1_700_000_000_987,
        event: ev,
    };
    let frame = encode_postcard_frame(&env).expect("encode CssUpdated frame");
    let (decoded_env, consumed): (HmrEventEnvelope, usize) =
        decode_postcard_frame(&frame).expect("decode CssUpdated frame");
    assert_eq!(consumed, frame.len());
    assert_eq!(decoded_env, env);
}
