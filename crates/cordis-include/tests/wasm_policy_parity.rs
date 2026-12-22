use cordis_include::{is_native_dynamic_library, is_wasm_specifier};

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
const POLICY_TEST_CASES: &[&str] = &[
    // Forbidden native extensions (lowercase, uppercase, mixed case)
    "addon.node",
    "addon.NODE",
    "./native/libfoo.so",
    "./native/libfoo.So",
    "/usr/local/lib/plugin.dylib",
    "/usr/local/lib/plugin.DYLIB",
    "C:\\plugins\\mod.dll",
    "C:\\plugins\\mod.DlL",
    "ext.pyd",
    "ext.PYD",
    "legacy.sl",
    "legacy.SL",
    // Forbidden native extensions with queries, fragments, and whitespace
    "addon.node?v=1",
    "addon.node#exports",
    "addon.node?v=1&raw=true#section",
    "libfoo.so#frag?not-query",
    "  ./native/libfoo.SO?cache=bust#top  ",
    "\tplugin.dylib?foo=bar\n",
    "mod.dll#",
    "mod.dll?",
    "file:///tmp/ext.pyd?hash=abc#init",
    "legacy.sl?a=1#b=2",
    // WASM specifiers (lowercase, uppercase, mixed case, queries, fragments, whitespace)
    "plugin.wasm",
    "plugin.WASM",
    "./plugins/echo.WaSm",
    "file:///srv/plugins/worker.wasm",
    "plugin.wasm?v=2",
    "plugin.wasm#main",
    "plugin.wasm?v=2#main",
    "plugin.wasm#frag?after",
    "  ./plugins/echo.WASM?t=123#entry  ",
    ".wasm",
    // Allowed / non-matching / tricky specifiers
    "",
    "   ",
    "@cordisjs/group",
    "@cordisjs/plugin-logger",
    "./plugins/my-component",
    "plugin.js",
    "plugin.ts",
    "plugin.wasm.bak",
    "plugin.wasm.so",
    "plugin.so.wasm",
    "plugin.node.wasm",
    "plugin.wasm.node",
    "not-so",
    "also",
    "node",
    "wasm",
    "foo.was",
    "foo.dll2",
    "foo.dylib.txt",
    "foo.pyd_backup",
    "foo.sl.gz",
    "foo.txt?file=bad.so",
    "foo.txt#bad.dll",
    "foo.txt?file=plugin.wasm",
    "foo.txt#plugin.wasm",
    "?plugin.wasm",
    "#addon.node",
    ".node",
    ".so",
    ".dylib",
    ".dll",
    ".pyd",
    ".sl",
];

#[test]
fn inline_suffix_checks_enforce_wasm_only_policy_across_variants() {
    for &ext in &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"] {
        let lower = format!("./mod{ext}");
        let upper = format!("./mod{}", ext.to_ascii_uppercase());
        let with_query = format!("./mod{ext}?v=1#frag");
        assert!(
            is_native_dynamic_library(&lower),
            "must reject native dynamic library `{lower}`"
        );
        assert!(
            is_native_dynamic_library(&upper),
            "must reject uppercase native dynamic library `{upper}`"
        );
        assert!(
            is_native_dynamic_library(&with_query),
            "must reject native dynamic library with query/fragment `{with_query}`"
        );
        assert!(
            !is_wasm_specifier(&lower),
            "native dynamic library `{lower}` must not match .wasm"
        );
    }

    for &wasm in &[
        "plugin.wasm",
        "plugin.WASM",
        "  ./a/b/plugin.WaSm?v=1#main  ",
        "file:///opt/plugin.wasm#init",
    ] {
        assert!(
            is_wasm_specifier(wasm),
            "must recognize wasm specifier `{wasm}`"
        );
        assert!(
            !is_native_dynamic_library(wasm),
            "wasm specifier `{wasm}` must not be rejected as native dynamic library"
        );
    }

    // Non-ASCII UTF-8 paths whose length minus suffix length could cross a char boundary
    // must never panic.
    for &utf8_case in &[
        "日本語",
        "日本語.wasm",
        "日本語.SO",
        "éé.so",
        "é.wasm",
        "🦀",
    ] {
        let _ = is_native_dynamic_library(utf8_case);
        let _ = is_wasm_specifier(utf8_case);
    }
    assert!(is_wasm_specifier("日本語.wasm?x=1#y"));
    assert!(is_native_dynamic_library("日本語.SO?x=1#y"));
    assert!(!is_wasm_specifier("日本語"));
    assert!(!is_native_dynamic_library("🦀"));
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
#[test]
fn inline_suffix_checks_match_cordis_package_wasm_policy_exactly() {
    for &case in POLICY_TEST_CASES {
        assert_eq!(
            is_native_dynamic_library(case),
            cordis_package_wasm::wasm_policy::is_forbidden_native_extension(case),
            "native dynamic library parity mismatch for `{case}`"
        );
        assert_eq!(
            is_wasm_specifier(case),
            cordis_package_wasm::wasm_policy::is_wasm_path(case),
            "wasm specifier parity mismatch for `{case}`"
        );
    }
}
