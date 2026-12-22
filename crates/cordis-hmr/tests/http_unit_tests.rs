#![cfg(all(not(target_arch = "wasm32"), feature = "ntex"))]

use cordis_hmr::http::{
    EventWireFormat, HMR_CLIENT_JS, HMR_SESSION_COOKIE_NAME, HmrCookieError,
    MAX_COOKIE_HEADER_BYTES, MAX_COOKIE_PAIRS, ParsedLastEventId, SseFormatError,
    encode_event_chunk, encode_shared_event_chunk, format_envelope_json, format_hmr_session_cookie,
    format_sse_event, generate_ephemeral_token, is_allowed_sec_fetch_site, is_loopback_authority,
    is_valid_loopback_origin, is_valid_loopback_referer, parse_last_event_id_query,
    parse_last_event_id_str, scan_cookie_header_for_name,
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
fn ephemeral_tokens_have_expected_format_uniqueness_and_entropy_distribution() {
    use std::collections::HashSet;

    const SAMPLES: usize = 64;
    let mut seen = HashSet::with_capacity(SAMPLES);
    let mut nibble_counts = [0usize; 16];
    let mut ones = 0u32;

    for _ in 0..SAMPLES {
        let token = generate_ephemeral_token();
        assert_eq!(token.len(), 64);
        for b in token.bytes() {
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as usize,
                b'a'..=b'f' => (b - b'a' + 10) as usize,
                other => panic!("unexpected non-lowercase-hex byte in token: {other:#x}"),
            };
            nibble_counts[nibble] += 1;
            ones += (nibble as u8).count_ones();
        }
        assert!(seen.insert(token), "duplicate ephemeral token generated");
    }

    assert_eq!(seen.len(), SAMPLES);
    for (nibble, &count) in nibble_counts.iter().enumerate() {
        assert!(
            count > 0,
            "expected all 16 hex digits to appear across {SAMPLES} tokens, missing {nibble:x}"
        );
    }
    let total_bits = (SAMPLES * 32 * 8) as u32;
    assert!(
        (total_bits * 40 / 100..=total_bits * 60 / 100).contains(&ones),
        "unexpected bit balance across {SAMPLES} tokens: {ones}/{total_bits} ones"
    );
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

#[test]
fn parse_last_event_id_query_decodes_and_validates_bounded_cursors() {
    assert_eq!(
        parse_last_event_id_query("last_event_id=a1b2c3d4e5f60718%3A42"),
        Some(ParsedLastEventId {
            epoch: Some("a1b2c3d4e5f60718".to_owned()),
            seq: 42,
        })
    );
    assert_eq!(
        parse_last_event_id_query("foo=1&last_event_id=epoch1%3a0&bar=2"),
        Some(ParsedLastEventId {
            epoch: Some("epoch1".to_owned()),
            seq: 0,
        })
    );
    assert_eq!(
        parse_last_event_id_query("last_event_id=epoch1:9"),
        Some(ParsedLastEventId {
            epoch: Some("epoch1".to_owned()),
            seq: 9,
        })
    );
    assert_eq!(
        parse_last_event_id_query("last_event_id=17"),
        Some(ParsedLastEventId {
            epoch: None,
            seq: 17,
        })
    );
    // First matching `last_event_id` parameter wins.
    assert_eq!(
        parse_last_event_id_query("last_event_id=ep1%3A3&last_event_id=ep2%3A9"),
        Some(ParsedLastEventId {
            epoch: Some("ep1".to_owned()),
            seq: 3,
        })
    );

    // Malformed, empty, control-char, or invalid percent-encoded values return None.
    for invalid in [
        "",
        "other=1",
        "last_event_id=",
        "last_event_id=%20",
        "last_event_id=%3A1",
        "last_event_id=epoch%3A",
        "last_event_id=epoch%3Aabc",
        "last_event_id=epoch%3",
        "last_event_id=epoch%",
        "last_event_id=epoch%ZZ1",
        "last_event_id=%FF%FE%3A1",
        "last_event_id=bad%00epoch%3A1",
        "last_event_id=bad%0Depoch%3A1",
        "last_event_id=bad%0Aepoch%3A1",
        "last_event_id=bad%20epoch%3A1",
    ] {
        assert_eq!(
            parse_last_event_id_query(invalid),
            None,
            "expected invalid query string to return None: {invalid:?}"
        );
    }

    // Oversized value (> 128 bytes) returns None.
    let oversized_val = format!("last_event_id={}:1", "a".repeat(128));
    assert_eq!(parse_last_event_id_query(&oversized_val), None);
    assert_eq!(
        parse_last_event_id_str(&format!("{}:1", "a".repeat(128))),
        None
    );

    // Oversized query string (> 2048 bytes) returns None.
    let oversized_query = format!("pad={}&last_event_id=ep1%3A1", "x".repeat(2048));
    assert_eq!(parse_last_event_id_query(&oversized_query), None);

    // Excessive query pairs (> 64) returns None.
    let mut many_pairs = String::new();
    for i in 0..65 {
        many_pairs.push_str(&format!("k{i}=v&"));
    }
    many_pairs.push_str("last_event_id=ep1%3A1");
    assert_eq!(parse_last_event_id_query(&many_pairs), None);
}

#[test]
fn client_js_tracks_last_event_id_and_reconciles_active_errors_on_non_replayed_connected() {
    assert!(HMR_CLIENT_JS.contains("var lastEventId = null;"));
    assert!(HMR_CLIENT_JS.contains("function recordLastEventId(ev)"));
    assert!(HMR_CLIENT_JS.contains("ev.lastEventId"));
    assert!(HMR_CLIENT_JS.contains("function buildEventsUrl(cursor)"));
    assert!(HMR_CLIENT_JS.contains("last_event_id="));
    assert!(HMR_CLIENT_JS.contains("encodeURIComponent(cursor)"));

    let connected_start = HMR_CLIENT_JS
        .find("source.addEventListener(\"connected\"")
        .expect("expected connected EventSource listener");
    let failed_start = HMR_CLIENT_JS
        .find("source.addEventListener(\"failed\"")
        .expect("expected failed EventSource listener");
    assert!(connected_start < failed_start);

    let connected_block = &HMR_CLIENT_JS[connected_start..failed_start];
    assert!(connected_block.contains("recordLastEventId(ev)"));
    assert!(connected_block.contains("if (!sentCursor)"));
    assert!(connected_block.contains("activeErrors.clear()"));
    assert!(connected_block.contains("clearOverlay()"));
}

#[test]
fn client_js_runtime_preserves_last_event_id_and_reconciles_active_errors_on_reconnect() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let harness = r##"
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");

const clientCode = fs.readFileSync(0, "utf8");

function runScenario(fn) {
  const sources = [];
  const timers = [];
  let reloadCount = 0;

  class FakeElement {
    constructor(tag = "") {
      this.tagName = String(tag).toUpperCase();
      this.children = [];
      this.parentNode = null;
      this.attributes = new Map();
      this.className = "";
      this.textContent = "";
    }
    get firstChild() {
      return this.children[0] || null;
    }
    appendChild(child) {
      child.parentNode = this;
      this.children.push(child);
      return child;
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx !== -1) this.children.splice(idx, 1);
      child.parentNode = null;
      return child;
    }
    remove() {
      if (this.parentNode) this.parentNode.removeChild(this);
    }
    setAttribute(k, v) {
      this.attributes.set(k, v);
    }
    addEventListener() {}
    attachShadow() {
      return new FakeElement("#shadow-root");
    }
  }

  const registry = new Map();
  const body = new FakeElement("body");
  const document = {
    currentScript: null,
    body,
    documentElement: body,
    createElement(tag) {
      const Ctor = registry.get(tag);
      const el = Ctor ? new Ctor() : new FakeElement(tag);
      el.tagName = String(tag).toUpperCase();
      return el;
    },
    querySelector(tag) {
      return body.children.find((c) => c.tagName === tag.toUpperCase()) || null;
    }
  };

  class FakeEventSource {
    constructor(url, opts) {
      this.url = url;
      this.opts = opts;
      this.closed = false;
      this.listeners = new Map();
      this.onerror = null;
      sources.push(this);
    }
    addEventListener(name, cb) {
      const list = this.listeners.get(name) || [];
      list.push(cb);
      this.listeners.set(name, list);
    }
    emit(name, dataObj, lastEventId = "") {
      const list = this.listeners.get(name) || [];
      const ev = { data: JSON.stringify(dataObj), lastEventId };
      for (const cb of list) cb(ev);
    }
    close() {
      this.closed = true;
    }
  }

  const sandbox = {
    HTMLElement: FakeElement,
    customElements: {
      get: (tag) => registry.get(tag),
      define: (tag, ctor) => registry.set(tag, ctor)
    },
    document,
    EventSource: FakeEventSource,
    URL,
    encodeURIComponent,
    console,
    setTimeout(cb) {
      const id = timers.length + 1;
      timers.push({ id, cb, cleared: false });
      return id;
    },
    clearTimeout(id) {
      const entry = timers.find((t) => t.id === id);
      if (entry) entry.cleared = true;
    },
    fetch: () => Promise.resolve({ ok: true, status: 204 }),
    window: null
  };
  sandbox.window = {
    location: {
      origin: "http://127.0.0.1:3000",
      reload() {
        reloadCount += 1;
      }
    },
    addEventListener() {},
    removeEventListener() {}
  };

  vm.runInNewContext(clientCode, sandbox);

  async function flushReconnect() {
    while (timers.length > 0) {
      const t = timers.shift();
      if (!t.cleared) t.cb();
    }
    await Promise.resolve();
    await Promise.resolve();
  }

  return fn({
    sources,
    document,
    flushReconnect,
    getReloadCount: () => reloadCount
  });
}

(async () => {
  // Scenario 1: Cursor-replayed reconnect appends ?last_event_id=<encoded>, preserves
  // activeErrors on connected, and clears overlay when replayed reloaded events arrive.
  await runScenario(async ({ sources, document, flushReconnect, getReloadCount }) => {
    assert.equal(sources.length, 1);
    assert.equal(sources[0].url, "/hmr/events");

    sources[0].emit(
      "connected",
      { seq: 0, event: { latest_seq: 0, server_epoch: "ep1" } },
      "ep1:0"
    );
    sources[0].emit(
      "failed",
      {
        seq: 1,
        event: {
          path: "/a.wasm",
          error: { phase: "compile", plugin_name: "a", path: "/a.wasm", message: "err a", fiber_ids: [] }
        }
      },
      "ep1:1"
    );
    sources[0].emit(
      "failed",
      {
        seq: 2,
        event: {
          path: "/b.wasm",
          error: { phase: "compile", plugin_name: "b", path: "/b.wasm", message: "err b", fiber_ids: [] }
        }
      },
      "ep1:2"
    );
    assert.ok(document.querySelector("cordis-error-overlay"));

    sources[0].onerror();
    assert.equal(sources[0].closed, true);
    await flushReconnect();

    assert.equal(sources.length, 2);
    assert.equal(sources[1].url, "/hmr/events?last_event_id=ep1%3A2");

    // Replayed connected keeps existing activeErrors until replayed events clear them.
    sources[1].emit(
      "connected",
      { seq: 4, event: { latest_seq: 4, server_epoch: "ep1" } },
      "ep1:4"
    );
    assert.ok(document.querySelector("cordis-error-overlay"));

    sources[1].emit(
      "reloaded",
      { seq: 3, event: { path: "/a.wasm", plugin_name: "a", replaced_fibers: 1 } },
      "ep1:3"
    );
    assert.ok(document.querySelector("cordis-error-overlay"));

    sources[1].emit(
      "reloaded",
      { seq: 4, event: { path: "/b.wasm", plugin_name: "b", replaced_fibers: 1 } },
      "ep1:4"
    );
    assert.equal(document.querySelector("cordis-error-overlay"), null);
    assert.equal(getReloadCount(), 0);
  });

  // Scenario 2: Non-replayed snapshot reconnect (no lastEventId) clears stale activeErrors
  // and overlay on connected before subsequent snapshot failed frames arrive.
  await runScenario(async ({ sources, document, flushReconnect, getReloadCount }) => {
    sources[0].emit("connected", { seq: 0, event: { latest_seq: 0, server_epoch: "ep1" } }, "");
    sources[0].emit(
      "failed",
      {
        seq: 1,
        event: {
          path: "/stale.wasm",
          error: { phase: "compile", plugin_name: "stale", path: "/stale.wasm", message: "old", fiber_ids: [] }
        }
      },
      ""
    );
    sources[0].emit(
      "failed",
      {
        seq: 2,
        event: {
          path: "/still-bad.wasm",
          error: { phase: "compile", plugin_name: "bad", path: "/still-bad.wasm", message: "bad", fiber_ids: [] }
        }
      },
      ""
    );
    assert.ok(document.querySelector("cordis-error-overlay"));

    sources[0].onerror();
    await flushReconnect();
    assert.equal(sources.length, 2);
    assert.equal(sources[1].url, "/hmr/events");

    // Fresh snapshot connected clears stale errors & overlay before snapshot failed frames.
    sources[1].emit("connected", { seq: 3, event: { latest_seq: 3, server_epoch: "ep1" } }, "");
    assert.equal(document.querySelector("cordis-error-overlay"), null);

    // Server sends only /still-bad.wasm in the fresh snapshot; fixing it clears the overlay completely.
    sources[1].emit(
      "failed",
      {
        seq: 3,
        event: {
          path: "/still-bad.wasm",
          error: { phase: "compile", plugin_name: "bad", path: "/still-bad.wasm", message: "bad", fiber_ids: [] }
        }
      },
      ""
    );
    assert.ok(document.querySelector("cordis-error-overlay"));

    sources[1].emit(
      "reloaded",
      { seq: 4, event: { path: "/still-bad.wasm", plugin_name: "bad", replaced_fibers: 1 } },
      ""
    );
    assert.equal(document.querySelector("cordis-error-overlay"), null);
    assert.equal(getReloadCount(), 0);
  });

  // Scenario 3: Epoch mismatch on reconnect triggers window.location.reload().
  await runScenario(async ({ sources, flushReconnect, getReloadCount }) => {
    sources[0].emit("connected", { seq: 0, event: { latest_seq: 0, server_epoch: "ep1" } }, "ep1:0");
    sources[0].onerror();
    await flushReconnect();
    assert.equal(sources[1].url, "/hmr/events?last_event_id=ep1%3A0");

    sources[1].emit("connected", { seq: 0, event: { latest_seq: 0, server_epoch: "ep2" } }, "ep2:0");
    assert.equal(getReloadCount(), 1);
  });
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"##;

    let mut child = match Command::new("node")
        .arg("-e")
        .arg(harness)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => panic!("failed to spawn node for client_js runtime test: {err}"),
    };

    child
        .stdin
        .take()
        .expect("stdin piped")
        .write_all(HMR_CLIENT_JS.as_bytes())
        .expect("write HMR_CLIENT_JS to node stdin");

    let output = child.wait_with_output().expect("wait for node");
    assert!(
        output.status.success(),
        "node client_js runtime test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn format_envelope_json_and_sse_framing_escape_css_updated_events() {
    let env = HmrEventEnvelope {
        seq: 15,
        timestamp_ms: 1_700_000_001_234,
        event: ReloadEvent::CssUpdated {
            path: "/app/public/styles/\"quoted\"\\main.css".to_owned(),
            href: "/styles/\"quoted\"/main.css".to_owned(),
            timestamp_ms: 1_700_000_001_234,
        },
    };
    let json = format_envelope_json(&env);
    assert_eq!(
        json,
        "{\"seq\":15,\"timestamp_ms\":1700000001234,\"type\":\"css-update\",\"event\":{\"path\":\"/app/public/styles/\\\"quoted\\\"\\\\main.css\",\"href\":\"/styles/\\\"quoted\\\"/main.css\",\"timestamp_ms\":1700000001234}}"
    );

    let chunk = encode_event_chunk(EventWireFormat::Sse, &env);
    let text = std::str::from_utf8(&chunk).expect("valid utf8");
    assert_eq!(text, format!("id: 15\nevent: css-update\ndata: {json}\n\n"));

    let shared = SharedHmrEvent::new(env);
    assert!(!shared.has_cached_sse());
    assert!(!shared.has_cached_postcard());
    let sse_frame = encode_shared_event_chunk(EventWireFormat::Sse, &shared);
    assert_eq!(sse_frame, chunk);
    assert!(shared.has_cached_sse());
    assert!(!shared.has_cached_postcard());
}

#[test]
fn client_js_registers_css_update_listener_with_zero_regex() {
    assert!(HMR_CLIENT_JS.contains("source.addEventListener(\"css-update\""));
    assert!(HMR_CLIENT_JS.contains("link[rel=\"stylesheet\"]"));
    assert!(HMR_CLIENT_JS.contains("searchParams.set(\"t\""));
    assert!(HMR_CLIENT_JS.contains("insertBefore"));
    assert!(HMR_CLIENT_JS.contains("onload"));
    assert!(HMR_CLIENT_JS.contains("onerror"));
    assert!(!HMR_CLIENT_JS.contains("RegExp"));
}

#[test]
fn client_js_runtime_css_update_performs_fouc_free_swap_preserves_query_and_cleans_up_on_error() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let harness = r##"
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const clientCode = fs.readFileSync(0, "utf8");

function createLink(href) {
  const link = {
    tagName: "LINK",
    rel: "stylesheet",
    _href: href,
    dataset: {},
    parentNode: null,
    onload: null,
    onerror: null,
    get href() {
      return this._href;
    },
    set href(v) {
      this._href = String(v);
    },
    getAttribute(name) {
      if (name === "href") return this._href;
      if (name === "rel") return this.rel;
      return null;
    },
    cloneNode() {
      return createLink(this._href);
    },
    get nextSibling() {
      if (!this.parentNode) return null;
      const idx = this.parentNode.children.indexOf(this);
      return idx >= 0 && idx + 1 < this.parentNode.children.length
        ? this.parentNode.children[idx + 1]
        : null;
    }
  };
  return link;
}

const head = {
  children: [],
  appendChild(el) {
    el.parentNode = this;
    this.children.push(el);
    return el;
  },
  insertBefore(newEl, refEl) {
    newEl.parentNode = this;
    if (!refEl) {
      this.children.push(newEl);
      return newEl;
    }
    const idx = this.children.indexOf(refEl);
    if (idx === -1) {
      this.children.push(newEl);
    } else {
      this.children.splice(idx, 0, newEl);
    }
    return newEl;
  },
  removeChild(el) {
    const idx = this.children.indexOf(el);
    if (idx !== -1) {
      this.children.splice(idx, 1);
      el.parentNode = null;
    }
    return el;
  }
};

const appLink = createLink("/styles/app.css?v=1&theme=dark");
const vendorLink = createLink("/styles/vendor.css");
head.appendChild(appLink);
head.appendChild(vendorLink);

const sources = [];
let reloadCount = 0;

class FakeEventSource {
  constructor(url) {
    this.url = url;
    this.listeners = new Map();
    sources.push(this);
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  close() {}
  emit(type, dataObj, lastEventId) {
    for (const fn of this.listeners.get(type) || []) {
      fn({ data: JSON.stringify(dataObj), lastEventId: lastEventId || "" });
    }
  }
}

const document = {
  currentScript: { src: "http://127.0.0.1:4173/hmr/client.js" },
  head,
  body: null,
  documentElement: head,
  querySelector() { return null; },
  querySelectorAll(sel) {
    if (sel === 'link[rel="stylesheet"]') {
      return head.children.slice();
    }
    return [];
  }
};

const window = {
  location: {
    href: "http://127.0.0.1:4173/dashboard",
    reload() { reloadCount += 1; }
  }
};

const sandbox = {
  window,
  document,
  URL,
  EventSource: FakeEventSource,
  setTimeout,
  clearTimeout,
  console,
  Map,
  Set,
  Array,
  Object,
  String,
  Boolean,
  Date,
  encodeURIComponent
};

vm.runInNewContext(clientCode, sandbox);
assert.equal(sources.length, 1);

const dispatched = [];
window.__CORDIS_HMR_CLIENT__.on("css-update", (data) => dispatched.push(data));

// 1. Matching css-update inserts clone after old link (FOUC-free) and preserves query params.
sources[0].emit("css-update", {
  seq: 1,
  timestamp_ms: 1700000001000,
  type: "css-update",
  event: {
    path: "/abs/public/styles/app.css",
    href: "/styles/app.css",
    timestamp_ms: 1700000001000
  }
}, "ep:1");

assert.equal(head.children.length, 3, "old link must remain until clone loads");
assert.equal(head.children[0], appLink);
const clone1 = head.children[1];
assert.equal(head.children[2], vendorLink);
const clone1Url = new URL(clone1.href);
assert.equal(clone1Url.pathname, "/styles/app.css");
assert.equal(clone1Url.searchParams.get("v"), "1");
assert.equal(clone1Url.searchParams.get("theme"), "dark");
assert.equal(clone1Url.searchParams.get("t"), "1700000001000");
assert.equal(reloadCount, 0);
assert.equal(dispatched.length, 1);

// Trigger onload: old link is removed, clone remains active.
clone1.onload();
assert.equal(head.children.length, 2);
assert.equal(head.children[0], clone1);
assert.equal(head.children[1], vendorLink);

// 2. Second css-update replaces `t` in place without duplicating query params, and onerror cleans up clone.
sources[0].emit("css-update", {
  seq: 2,
  timestamp_ms: 1700000002000,
  type: "css-update",
  event: {
    path: "/abs/public/styles/app.css",
    href: "/styles/app.css",
    timestamp_ms: 1700000002000
  }
}, "ep:2");

assert.equal(head.children.length, 3);
const clone2 = head.children[1];
const clone2Url = new URL(clone2.href);
assert.deepEqual(clone2Url.searchParams.getAll("t"), ["1700000002000"]);
assert.equal(clone2Url.searchParams.get("v"), "1");
assert.equal(clone2Url.searchParams.get("theme"), "dark");

clone2.onerror();
assert.equal(head.children.length, 2);
assert.equal(head.children[0], clone1, "previous stylesheet stays active on error");
assert.equal(head.children[1], vendorLink);

// 3. Unmatched stylesheet href is ignored without reloading the page.
sources[0].emit("css-update", {
  seq: 3,
  timestamp_ms: 1700000003000,
  type: "css-update",
  event: {
    path: "/abs/public/styles/unmatched.css",
    href: "/styles/unmatched.css",
    timestamp_ms: 1700000003000
  }
}, "ep:3");

assert.equal(head.children.length, 2);
assert.equal(head.children[0], clone1);
assert.equal(head.children[1], vendorLink);
assert.equal(reloadCount, 0);
assert.equal(dispatched.length, 3);
"##;

    let mut child = match Command::new("node")
        .arg("-e")
        .arg(harness)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => panic!("failed to spawn node for css-update runtime test: {err}"),
    };

    child
        .stdin
        .take()
        .expect("stdin piped")
        .write_all(HMR_CLIENT_JS.as_bytes())
        .expect("write HMR_CLIENT_JS to node stdin");

    let output = child.wait_with_output().expect("wait for node");
    assert!(
        output.status.success(),
        "node css-update runtime test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
