#![cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]

use cordis_hmr::http::{
    EventWireFormat, HMR_CLIENT_JS, HMR_SESSION_COOKIE_NAME, HmrCookieError,
    MAX_COOKIE_HEADER_BYTES, MAX_COOKIE_PAIRS, ParsedLastEventId, SseFormatError,
    encode_event_chunk, encode_shared_event_chunk, format_envelope_json, format_hmr_session_cookie,
    format_sse_event, generate_ephemeral_token, is_allowed_sec_fetch_site, is_loopback_authority,
    is_valid_loopback_origin, is_valid_loopback_referer, parse_last_event_id_str,
    scan_cookie_header_for_name,
};
use cordis_hmr::protocol::{HmrEventEnvelope, ReloadEvent};
use cordis_hmr::watcher::SharedHmrEvent;

#[test]
fn encode_event_chunk_formats_sse_frames_with_local_formatter() {
    let env = HmrEventEnvelope {
        seq: 7,
        timestamp_ms: 1_700_000_000_000,
        event: ReloadEvent::Reloaded {
            path: "/plugins/demo.wasm".to_owned(),
            plugin_name: "demo".to_owned(),
            replaced_fibers: 2,
        },
    };
    let chunk = encode_event_chunk(EventWireFormat::Sse, &env);
    let text = std::str::from_utf8(&chunk).expect("valid utf8");
    let expected_json = format_envelope_json(&env);
    assert_eq!(
        text,
        format!("id: 7\nevent: reloaded\ndata: {expected_json}\n\n")
    );
}

#[test]
fn format_sse_event_splits_multiline_data_and_rejects_control_bytes() {
    let multi = format_sse_event("42", "update", "line1\nline2\r\nline3\rline4")
        .expect("valid multiline event");
    assert_eq!(
        multi,
        b"id: 42\nevent: update\ndata: line1\ndata: line2\ndata: line3\ndata: line4\n\n"
    );

    assert_eq!(
        format_sse_event("1", "ping", "").expect("empty data"),
        b"id: 1\nevent: ping\ndata: \n\n"
    );
    assert_eq!(
        format_sse_event("1", "ping", "a\n").expect("trailing newline"),
        b"id: 1\nevent: ping\ndata: a\ndata: \n\n"
    );

    for bad_event in ["bad\rname", "bad\nname", "bad\r\nname", "\r", "\n"] {
        assert_eq!(
            format_sse_event("1", bad_event, "ok"),
            Err(SseFormatError::InvalidEventName)
        );
    }
    for bad_id in ["bad\rid", "bad\nid", "bad\0id", "a\r\nb", "\0"] {
        assert_eq!(
            format_sse_event(bad_id, "ok", "ok"),
            Err(SseFormatError::InvalidEventId)
        );
    }
}

#[test]
fn encode_shared_event_chunk_populates_only_requested_format() {
    let shared = SharedHmrEvent::new(HmrEventEnvelope {
        seq: 9,
        timestamp_ms: 1_700_000_000_000,
        event: ReloadEvent::Reloaded {
            path: "/plugins/demo.wasm".to_owned(),
            plugin_name: "demo".to_owned(),
            replaced_fibers: 1,
        },
    });
    assert!(!shared.has_cached_sse());
    assert!(!shared.has_cached_postcard());

    let sse_a = encode_shared_event_chunk(EventWireFormat::Sse, &shared);
    let sse_b = encode_shared_event_chunk(EventWireFormat::Sse, &shared);
    assert_eq!(sse_a, sse_b);
    assert!(shared.has_cached_sse());
    assert!(!shared.has_cached_postcard());

    let bin_a = encode_shared_event_chunk(EventWireFormat::Postcard, &shared);
    let bin_b = encode_shared_event_chunk(EventWireFormat::Postcard, &shared);
    assert_eq!(bin_a, bin_b);
    assert!(shared.has_cached_postcard());
}

#[test]
fn client_js_uses_shadow_dom_eventsource_and_zero_unsafe_dom_or_regex() {
    assert!(HMR_CLIENT_JS.contains("cordis-error-overlay"));
    assert!(HMR_CLIENT_JS.contains("attachShadow"));
    assert!(HMR_CLIENT_JS.contains("EventSource"));
    assert!(HMR_CLIENT_JS.contains("document.currentScript"));
    assert!(HMR_CLIENT_JS.contains("new URL(\"/hmr/events\", scriptSrc)"));
    assert!(HMR_CLIENT_JS.contains("withCredentials: true"));
    assert!(HMR_CLIENT_JS.contains("/hmr/events"));
    assert!(HMR_CLIENT_JS.contains("window.location.reload()"));
    assert!(HMR_CLIENT_JS.contains("Escape"));
    assert!(HMR_CLIENT_JS.contains("textContent"));

    // Verify all structured ReloadError fields are handled.
    for field in ["phase", "plugin_name", "path", "message", "fiber_ids"] {
        assert!(
            HMR_CLIENT_JS.contains(field),
            "expected HMR client JS to render ReloadError field: {field}"
        );
    }

    // Security guardrails: zero innerHTML/XSS sinks and zero regular expressions.
    for forbidden in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "RegExp",
    ] {
        assert!(
            !HMR_CLIENT_JS.contains(forbidden),
            "HMR client JS must not contain forbidden API: {forbidden}"
        );
    }
}

#[test]
fn format_envelope_json_and_sse_framing_escape_custom_events() {
    let env = HmrEventEnvelope {
        seq: 11,
        timestamp_ms: 1_700_000_000_555,
        event: ReloadEvent::Custom {
            event: "island:state.updated".to_owned(),
            payload: "{\"msg\":\"hello\\n\\\"world\\\"\",\"tab\":\"\t\",\"ctrl\":\"\x01\"}"
                .to_owned(),
        },
    };
    let json = format_envelope_json(&env);
    assert_eq!(
        json,
        "{\"seq\":11,\"timestamp_ms\":1700000000555,\"type\":\"custom\",\"event\":{\"event\":\"island:state.updated\",\"payload\":\"{\\\"msg\\\":\\\"hello\\\\n\\\\\\\"world\\\\\\\"\\\",\\\"tab\\\":\\\"\\t\\\",\\\"ctrl\\\":\\\"\\u0001\\\"}\"}}"
    );

    let chunk = encode_event_chunk(EventWireFormat::Sse, &env);
    let text = std::str::from_utf8(&chunk).expect("valid utf8");
    assert_eq!(text, format!("id: 11\nevent: custom\ndata: {json}\n\n"));

    let shared = SharedHmrEvent::new(env);
    assert!(!shared.has_cached_sse());
    assert!(!shared.has_cached_postcard());
    let sse_frame = encode_shared_event_chunk(EventWireFormat::Sse, &shared);
    assert_eq!(sse_frame, chunk);
    assert!(shared.has_cached_sse());
    assert!(!shared.has_cached_postcard());
}

#[test]
fn client_js_exposes_frozen_subscription_api_with_map_set_and_error_isolation() {
    assert!(HMR_CLIENT_JS.contains("window.__CORDIS_HMR_CLIENT__ = Object.freeze("));
    assert!(HMR_CLIENT_JS.contains("on: addListener"));
    assert!(HMR_CLIENT_JS.contains("off: removeListener"));
    assert!(HMR_CLIENT_JS.contains("once: addOnceListener"));
    assert!(HMR_CLIENT_JS.contains("new Map()"));
    assert!(HMR_CLIENT_JS.contains("new Set()"));
    assert!(HMR_CLIENT_JS.contains("catch (err)"));

    for ev_name in [
        "\"connected\"",
        "\"reloaded\"",
        "\"failed\"",
        "\"skipped\"",
        "\"full-reload\"",
        "\"custom\"",
    ] {
        assert!(
            HMR_CLIENT_JS.contains(&format!("source.addEventListener({ev_name}")),
            "expected HMR client JS to subscribe to EventSource event {ev_name}"
        );
    }
}

#[test]
fn ephemeral_tokens_are_64_hex_chars_and_unique() {
    let t1 = generate_ephemeral_token();
    let t2 = generate_ephemeral_token();
    assert_eq!(t1.len(), 64);
    assert_eq!(t2.len(), 64);
    assert!(t1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert!(t2.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(t1, t2);
}

#[test]
fn loopback_authority_accepts_only_loopback_hosts_and_valid_ports() {
    for valid in [
        "127.0.0.1",
        "127.0.0.1:80",
        "127.0.0.1:65535",
        "localhost",
        "LOCALHOST",
        "localhost:3000",
        "[::1]",
        "[::1]:8080",
    ] {
        assert!(
            is_loopback_authority(valid),
            "expected loopback authority to be accepted: {valid}"
        );
    }

    for invalid in [
        "",
        "0.0.0.0",
        "127.0.0.2",
        "evil.example",
        "evil.example:8080",
        "localhost.evil.example",
        "127.0.0.1.evil.example",
        "127.0.0.1@evil.example",
        "user@127.0.0.1",
        "127.0.0.1:",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:abc",
        "127.0.0.1:80:80",
        "127.0.0.1:80/path",
        "::1",
        "[::1]:",
        "[::1]:0",
        "[::1]:99999",
        "[::2]",
    ] {
        assert!(
            !is_loopback_authority(invalid),
            "expected non-loopback or malformed authority to be rejected: {invalid}"
        );
    }
}

#[test]
fn loopback_origin_validation_accepts_only_http_https_loopback() {
    for valid in [
        "http://127.0.0.1",
        "http://127.0.0.1:3000",
        "https://127.0.0.1:8443",
        "http://localhost",
        "HTTPS://LOCALHOST:5173",
        "http://[::1]",
        "https://[::1]:8080",
    ] {
        assert!(
            is_valid_loopback_origin(valid),
            "expected loopback origin to be accepted: {valid}"
        );
    }

    for invalid in [
        "",
        "null",
        "https://evil.example",
        "http://localhost.evil.example",
        "http://127.0.0.1:3000/path",
        "http://user@127.0.0.1:3000",
        "file://localhost",
        "ws://127.0.0.1:3000",
        "javascript://localhost",
    ] {
        assert!(
            !is_valid_loopback_origin(invalid),
            "expected untrusted origin to be rejected: {invalid}"
        );
    }
}

#[test]
fn loopback_referer_validation_accepts_only_http_https_loopback_urls() {
    for valid in [
        "http://127.0.0.1",
        "http://127.0.0.1:3000/",
        "http://127.0.0.1:3000/app/index.html?dev=1#top",
        "https://localhost:5173/dashboard",
        "HTTP://LOCALHOST/page",
        "http://[::1]:3000/",
        "https://[::1]/app?foo=bar",
    ] {
        assert!(
            is_valid_loopback_referer(valid),
            "expected loopback referer to be accepted: {valid}"
        );
    }

    for invalid in [
        "",
        "https://evil.example/",
        "http://localhost.evil.example/app",
        "http://127.0.0.1.evil.example/",
        "http://user@127.0.0.1:3000/",
        "http://127.0.0.1:3000@evil.example/",
        "http://127.0.0.1:3000\\evil.example/",
        "file:///tmp/index.html",
        "javascript://localhost/x",
    ] {
        assert!(
            !is_valid_loopback_referer(invalid),
            "expected untrusted referer to be rejected: {invalid}"
        );
    }
}

#[test]
fn sec_fetch_site_accepts_only_same_origin_and_none() {
    assert!(is_allowed_sec_fetch_site("same-origin"));
    assert!(is_allowed_sec_fetch_site("SAME-ORIGIN"));
    assert!(is_allowed_sec_fetch_site("none"));
    assert!(is_allowed_sec_fetch_site("NONE"));

    for invalid in ["", "cross-site", "same-site", "same-origin, cross-site"] {
        assert!(
            !is_allowed_sec_fetch_site(invalid),
            "expected Sec-Fetch-Site to be rejected: {invalid}"
        );
    }
}

#[test]
fn session_cookie_formatting_sets_httponly_samesite_strict_and_events_path() {
    let header = format_hmr_session_cookie("abc123").expect("valid cookie");
    assert_eq!(
        header,
        "cordis_hmr_session=abc123; Path=/hmr/events; HttpOnly; SameSite=Strict"
    );

    let token = generate_ephemeral_token();
    let ephemeral_header = format_hmr_session_cookie(&token).expect("valid ephemeral token");
    assert_eq!(
        ephemeral_header,
        format!("cordis_hmr_session={token}; Path=/hmr/events; HttpOnly; SameSite=Strict")
    );

    for invalid in [
        "tok\r\nX-Injected: 1",
        "tok\nval",
        "tok\rval",
        "tok\0val",
        "tok\x1fval",
        "tok\x7fval",
        "tok with space",
        "tok\twith\ttab",
        "\"quoted\"",
        "tok\"quote",
        "tok; Evil=1",
        "tok,comma",
        "tok\\slash",
        "tok\u{00e9}",
    ] {
        assert_eq!(
            format_hmr_session_cookie(invalid),
            Err(HmrCookieError::InvalidValue),
            "expected invalid RFC 6265 token to be rejected: {invalid:?}"
        );
    }
}

#[test]
fn bounded_cookie_scanner_extracts_first_match_and_enforces_limits() {
    let mut count = 0;
    assert_eq!(
        scan_cookie_header_for_name(
            "other=1; cordis_hmr_session=tok123; cordis_hmr_session=second",
            HMR_SESSION_COOKIE_NAME,
            &mut count
        ),
        Some("tok123")
    );

    let mut count = 0;
    assert_eq!(
        scan_cookie_header_for_name(
            " cordis_hmr_session = \"quoted-tok\" ; theme=dark",
            HMR_SESSION_COOKIE_NAME,
            &mut count
        ),
        Some("quoted-tok")
    );

    let mut count = 0;
    assert_eq!(
        scan_cookie_header_for_name("other=1; foo=bar", HMR_SESSION_COOKIE_NAME, &mut count),
        None
    );

    // Oversized Cookie header is rejected.
    let oversized = format!(
        "pad={}; {HMR_SESSION_COOKIE_NAME}=tok",
        "a".repeat(MAX_COOKIE_HEADER_BYTES)
    );
    let mut count = 0;
    assert_eq!(
        scan_cookie_header_for_name(&oversized, HMR_SESSION_COOKIE_NAME, &mut count),
        None
    );

    // Excessive cookie pairs before target are bounded and rejected.
    let mut many_pairs = String::new();
    for i in 0..=MAX_COOKIE_PAIRS {
        many_pairs.push_str(&format!("k{i}=v; "));
    }
    many_pairs.push_str(&format!("{HMR_SESSION_COOKIE_NAME}=tok"));
    let mut count = 0;
    assert_eq!(
        scan_cookie_header_for_name(&many_pairs, HMR_SESSION_COOKIE_NAME, &mut count),
        None
    );
}

#[test]
fn parse_last_event_id_str_supports_epoch_prefixed_and_legacy_numeric_cursors() {
    assert_eq!(
        parse_last_event_id_str("a1b2c3d4e5f60718:42"),
        Some(ParsedLastEventId {
            epoch: Some("a1b2c3d4e5f60718".to_owned()),
            seq: 42,
        })
    );
    assert_eq!(
        parse_last_event_id_str("  epoch1:0  "),
        Some(ParsedLastEventId {
            epoch: Some("epoch1".to_owned()),
            seq: 0,
        })
    );
    assert_eq!(
        parse_last_event_id_str("7"),
        Some(ParsedLastEventId {
            epoch: None,
            seq: 7,
        })
    );

    for invalid in ["", "   ", ":1", "epoch:", "epoch:abc", "abc", "a:b:1"] {
        assert_eq!(
            parse_last_event_id_str(invalid),
            None,
            "expected invalid Last-Event-ID to return None: {invalid:?}"
        );
    }
}

#[test]
fn format_envelope_json_includes_server_epoch_in_connected_payload() {
    let env = HmrEventEnvelope {
        seq: 3,
        timestamp_ms: 1_700_000_000_000,
        event: ReloadEvent::Connected {
            latest_seq: 3,
            server_epoch: "0123456789abcdef".to_owned(),
        },
    };
    let json = format_envelope_json(&env);
    assert_eq!(
        json,
        "{\"seq\":3,\"timestamp_ms\":1700000000000,\"type\":\"connected\",\"event\":{\"latest_seq\":3,\"server_epoch\":\"0123456789abcdef\"}}"
    );
}

#[test]
fn client_js_implements_onerror_recovery_backoff_epoch_reload_and_per_plugin_error_map() {
    assert!(HMR_CLIENT_JS.contains("cordis-hmr-status"));
    assert!(HMR_CLIENT_JS.contains("source.onerror"));
    assert!(HMR_CLIENT_JS.contains("method: \"HEAD\""));
    assert!(HMR_CLIENT_JS.contains("credentials: \"include\""));
    assert!(HMR_CLIENT_JS.contains("cache: \"no-store\""));
    assert!(HMR_CLIENT_JS.contains("RECONNECT_INITIAL_MS = 250"));
    assert!(HMR_CLIENT_JS.contains("RECONNECT_MAX_MS = 5000"));
    assert!(HMR_CLIENT_JS.contains("server_epoch"));
    assert!(HMR_CLIENT_JS.contains("activeErrors = new Map()"));
    assert!(HMR_CLIENT_JS.contains("activeErrors.delete("));
}

#[test]
fn client_js_skipped_listener_clears_active_error_and_reconciles_overlay_on_unchanged_digest() {
    assert!(HMR_CLIENT_JS.contains("SKIP_REASON_DIGEST_UNCHANGED = \"artifact digest unchanged\""));

    let skipped_start = HMR_CLIENT_JS
        .find("source.addEventListener(\"skipped\"")
        .expect("expected skipped EventSource listener");
    let full_reload_start = HMR_CLIENT_JS
        .find("source.addEventListener(\"full-reload\"")
        .expect("expected full-reload EventSource listener");
    assert!(skipped_start < full_reload_start);

    let skipped_block = &HMR_CLIENT_JS[skipped_start..full_reload_start];
    assert!(
        skipped_block.contains("payload.event.reason === SKIP_REASON_DIGEST_UNCHANGED"),
        "expected skipped listener to guard on SKIP_REASON_DIGEST_UNCHANGED"
    );
    assert!(
        skipped_block.contains("typeof payload.event.path === \"string\""),
        "expected skipped listener to guard on string path"
    );
    assert!(
        skipped_block.contains("activeErrors.delete(payload.event.path)"),
        "expected skipped listener to delete plugin path from activeErrors"
    );
    assert!(
        skipped_block.contains("clearOverlay()"),
        "expected skipped listener to clear overlay when no active errors remain"
    );
    assert!(
        skipped_block.contains("showOverlay(activeErrors.values().next().value)"),
        "expected skipped listener to show remaining active error when other errors remain"
    );
    assert!(
        skipped_block.contains("dispatch(\"skipped\", payload.event, payload)"),
        "expected skipped listener to continue dispatching skipped events"
    );
}
