#![cfg(not(target_arch = "wasm32"))]

use cordis_package_wasm::{WasmPluginLoader, WasmResourceLimits, WasmResourceProfile};

#[test]
fn polyglot_profile_raises_max_wasm_module_bytes_to_64_mib_while_keeping_minimal_and_standard_at_32_mib()
 {
    let minimal = WasmResourceLimits::from_profile(WasmResourceProfile::Minimal);
    let standard = WasmResourceLimits::from_profile(WasmResourceProfile::Standard);
    let polyglot = WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot);

    assert_eq!(minimal.max_wasm_module_bytes, 32 * 1024 * 1024);
    assert_eq!(standard.max_wasm_module_bytes, 32 * 1024 * 1024);
    assert_eq!(polyglot.max_wasm_module_bytes, 64 * 1024 * 1024);

    // Loader initialized with Polyglot profile exposes the 64 MiB module ceiling.
    let polyglot_loader = WasmPluginLoader::with_profile(WasmResourceProfile::Polyglot)
        .expect("polyglot loader initializes");
    assert_eq!(
        polyglot_loader.limits().max_wasm_module_bytes,
        64 * 1024 * 1024
    );

    // Clamping a Polyglot request against a Minimal host ceiling keeps the host's 32 MiB cap.
    let clamped = polyglot.clamp_to(&minimal);
    assert_eq!(clamped.max_wasm_module_bytes, 32 * 1024 * 1024);
}
