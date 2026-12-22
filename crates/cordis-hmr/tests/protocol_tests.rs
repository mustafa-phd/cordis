use std::path::Path;

use cordis_core::integrity::Blake3Hash;
use cordis_hmr::protocol::{
    HmrError, HmrEventEnvelope, HmrReloadRequest, HmrStatusResponse, ReloadError, ReloadErrorPhase,
    ReloadEvent, decode_postcard, decode_postcard_frame, encode_postcard, encode_postcard_frame,
    is_forbidden_native_extension, is_wasm_path, validate_wasm_path,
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
}
