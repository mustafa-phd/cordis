use super::render_sync;
use cordis_ssr::*;

const SAMPLE_VITE_MANIFEST: &str = r#"{
  "src/main.ts": {
    "file": "assets/main-4889e940.js",
    "src": "src/main.ts",
    "isEntry": true,
    "css": ["assets/main-css-111.css"],
    "imports": ["_shared-222.js", "_vendor-333.js"],
    "dynamicImports": ["src/lazy.ts"],
    "assets": ["assets/logo-999.svg"]
  },
  "_shared-222.js": {
    "file": "assets/shared-222.js",
    "css": ["assets/shared-444.css", "assets/main-css-111.css"],
    "imports": ["_vendor-333.js"]
  },
  "_vendor-333.js": {
    "file": "assets/vendor-333.js",
    "css": ["assets/vendor-555.css"]
  },
  "src/lazy.ts": {
    "file": "assets/lazy-666.js",
    "src": "src/lazy.ts",
    "isDynamicEntry": true
  }
}"#;

#[test]
fn manifest_json_parsing_postcard_round_trip_and_errors() {
    let manifest = AssetManifest::from_json_str(SAMPLE_VITE_MANIFEST).expect("parse json str");
    assert_eq!(manifest.len(), 4);
    assert!(!manifest.is_empty());
    assert!(manifest.contains("src/main.ts"));
    assert!(!manifest.contains("src/missing.ts"));

    let main_entry = manifest.get("src/main.ts").expect("main entry");
    assert_eq!(main_entry.file, "assets/main-4889e940.js");
    assert_eq!(main_entry.src.as_deref(), Some("src/main.ts"));
    assert!(main_entry.is_entry);
    assert!(!main_entry.is_dynamic_entry);
    assert_eq!(main_entry.css, vec!["assets/main-css-111.css"]);
    assert_eq!(main_entry.imports, vec!["_shared-222.js", "_vendor-333.js"]);
    assert_eq!(main_entry.dynamic_imports, vec!["src/lazy.ts"]);
    assert_eq!(main_entry.assets, vec!["assets/logo-999.svg"]);

    let lazy_entry = manifest.get("src/lazy.ts").expect("lazy entry");
    assert!(lazy_entry.is_dynamic_entry);

    // Byte slice parsing matches string parsing identically.
    let from_bytes =
        AssetManifest::from_json_bytes(SAMPLE_VITE_MANIFEST.as_bytes()).expect("parse json bytes");
    assert_eq!(from_bytes, manifest);

    // Binary postcard round-trip preserves entries and custom base URL.
    let with_base = manifest.with_base("https://cdn.example.com/static/");
    let encoded = with_base.to_postcard().expect("encode postcard");
    assert!(!encoded.is_empty());
    let decoded = AssetManifest::from_postcard(&encoded).expect("decode postcard");
    assert_eq!(decoded, with_base);
    assert_eq!(decoded.base(), "https://cdn.example.com/static/");

    // Malformed JSON and postcard bytes return SsrError::Codec.
    assert!(matches!(
        AssetManifest::from_json_str("{not-valid-json"),
        Err(SsrError::Codec(_))
    ));
    assert!(matches!(
        AssetManifest::from_json_bytes(b"[1, 2, 3]"),
        Err(SsrError::Codec(_))
    ));
    assert!(matches!(
        AssetManifest::from_postcard(&[0xff, 0xff, 0xff]),
        Err(SsrError::Codec(_))
    ));
}

#[test]
fn manifest_transitive_resolution_dedupes_diamond_and_breaks_cycles() {
    let manifest = AssetManifest::from_json_str(SAMPLE_VITE_MANIFEST).expect("parse manifest");
    let tags = manifest.entry_tags("src/main.ts").expect("entry exists");
    let rendered = render_sync(fragment(tags));
    assert_eq!(
        rendered,
        concat!(
            r#"<link rel="stylesheet" href="/assets/main-css-111.css">"#,
            r#"<link rel="stylesheet" href="/assets/shared-444.css">"#,
            r#"<link rel="stylesheet" href="/assets/vendor-555.css">"#,
            r#"<link rel="modulepreload" href="/assets/shared-222.js">"#,
            r#"<link rel="modulepreload" href="/assets/vendor-333.js">"#,
            r#"<script type="module" src="/assets/main-4889e940.js"></script>"#,
        )
    );

    // Missing entry key returns None for entry_tags and empty Vec for head_tags.
    assert!(manifest.entry_tags("src/does-not-exist.ts").is_none());
    assert!(manifest.head_tags("src/does-not-exist.ts").is_empty());

    // Cyclic imports (A -> B -> A, B -> B) and missing import targets terminate cleanly.
    let cyclic_json = r#"{
      "entry.ts": {
        "file": "assets/entry.js",
        "css": ["assets/entry.css"],
        "imports": ["chunk_b.js", "missing_chunk.js"]
      },
      "chunk_b.js": {
        "file": "assets/chunk_b.js",
        "css": ["assets/chunk_b.css", "assets/entry.css"],
        "imports": ["entry.ts", "chunk_b.js"]
      }
    }"#;
    let cyclic = AssetManifest::from_json_str(cyclic_json).expect("parse cyclic");
    let rendered_cyclic = render_sync(fragment(cyclic.head_tags("entry.ts")));
    assert_eq!(
        rendered_cyclic,
        concat!(
            r#"<link rel="stylesheet" href="/assets/entry.css">"#,
            r#"<link rel="stylesheet" href="/assets/chunk_b.css">"#,
            r#"<link rel="modulepreload" href="/assets/chunk_b.js">"#,
            r#"<script type="module" src="/assets/entry.js"></script>"#,
        )
    );
}

#[test]
fn manifest_base_url_normalization_and_url_sanitization() {
    let manifest_json = r#"{
      "app": {
        "file": "/assets/app.js",
        "css": ["///assets/app.css", "https://fonts.example.com/app.css"],
        "imports": ["chunk"]
      },
      "chunk": {
        "file": "assets/chunk.js"
      },
      "evil": {
        "file": "javascript:alert(1)",
        "css": ["  data:text/css,body{color:red}", "vbscript:msgbox(1)"]
      }
    }"#;

    // Default "/" base collapses duplicate leading slashes.
    let default_m = AssetManifest::from_json_str(manifest_json).expect("parse");
    assert_eq!(default_m.resolve_url("/assets/app.js"), "/assets/app.js");
    assert_eq!(default_m.resolve_url("assets/app.js"), "/assets/app.js");
    assert_eq!(
        default_m.resolve_url("https://fonts.example.com/app.css"),
        "https://fonts.example.com/app.css"
    );

    // Subpath base without or with trailing slash normalizes identically.
    let subpath_a = default_m.clone().with_base("/static");
    let subpath_b = default_m.clone().with_base("/static/");
    let expected_subpath = concat!(
        r#"<link rel="stylesheet" href="/static/assets/app.css">"#,
        r#"<link rel="stylesheet" href="https://fonts.example.com/app.css">"#,
        r#"<link rel="modulepreload" href="/static/assets/chunk.js">"#,
        r#"<script type="module" src="/static/assets/app.js"></script>"#,
    );
    assert_eq!(
        render_sync(fragment(subpath_a.head_tags("app"))),
        expected_subpath
    );
    assert_eq!(
        render_sync(fragment(subpath_b.head_tags("app"))),
        expected_subpath
    );

    // CDN base URL normalization.
    let cdn = default_m.clone().with_base("https://cdn.example.com/");
    assert_eq!(
        cdn.resolve_url("/assets/app.js"),
        "https://cdn.example.com/assets/app.js"
    );

    // Empty base preserves relative vs leading-slash paths without doubling slashes.
    let empty_base = default_m.clone().with_base("");
    assert_eq!(empty_base.resolve_url("assets/chunk.js"), "assets/chunk.js");
    assert_eq!(empty_base.resolve_url("/assets/app.js"), "/assets/app.js");

    // Malicious schemes in manifest entries are neutralized to about:blank.
    let evil_rendered = render_sync(fragment(default_m.head_tags("evil")));
    assert!(!evil_rendered.contains("javascript:"));
    assert!(!evil_rendered.contains("data:text/css"));
    assert!(!evil_rendered.contains("vbscript:"));
    assert_eq!(
        evil_rendered,
        concat!(
            r#"<link rel="stylesheet" href="about:blank">"#,
            r#"<link rel="stylesheet" href="about:blank">"#,
            r#"<script type="module" src="about:blank"></script>"#,
        )
    );

    // Direct asset tag builders sanitize dangerous schemes and preserve safe URLs.
    assert_eq!(
        render_sync(stylesheet("javascript:alert(1)")),
        r#"<link rel="stylesheet" href="about:blank">"#
    );
    assert_eq!(
        render_sync(modulepreload("  JAVASCRIPT:void(0)")),
        r#"<link rel="modulepreload" href="about:blank">"#
    );
    assert_eq!(
        render_sync(preload("data:text/javascript,evil()", "script")),
        r#"<link rel="preload" href="about:blank" as="script">"#
    );
    assert_eq!(
        render_sync(script_module("vbscript:evil()")),
        r#"<script type="module" src="about:blank"></script>"#
    );
    assert_eq!(
        render_sync(preload("/fonts/inter.woff2", "font")),
        r#"<link rel="preload" href="/fonts/inter.woff2" as="font">"#
    );
}

#[test]
fn dedupe_head_nodes_and_elements_handle_modulepreload_and_preload() {
    let nodes = dedupe_head_nodes([
        h("title").text("First"),
        stylesheet("/app.css"),
        modulepreload("/chunks/shared.js"),
        preload("/asset.bin", "script"),
        preload("/asset.bin", "style"),
        preload("/asset.bin", "SCRIPT"),
        h("link").attr("rel", "preload").attr("href", "/asset.bin"),
        h("link").attr("rel", "PRELOAD").attr("href", "/asset.bin"),
        h("link")
            .attr("rel", "MODULEPRELOAD")
            .attr("href", "/chunks/shared.js"),
        stylesheet("/app.css"),
        h("title").text("Second"),
    ]);
    let rendered = render_sync(fragment(nodes));
    assert_eq!(
        rendered,
        concat!(
            r#"<title>Second</title>"#,
            r#"<link rel="stylesheet" href="/app.css">"#,
            r#"<link rel="modulepreload" href="/chunks/shared.js">"#,
            r#"<link rel="preload" href="/asset.bin" as="script">"#,
            r#"<link rel="preload" href="/asset.bin" as="style">"#,
            r#"<link rel="preload" href="/asset.bin">"#,
        )
    );

    let elements = dedupe_head_elements([
        HeadElement::Link {
            rel: "modulepreload".to_owned(),
            href: "/chunks/a.js".to_owned(),
        },
        HeadElement::Link {
            rel: "MODULEPRELOAD".to_owned(),
            href: "/chunks/a.js".to_owned(),
        },
        HeadElement::Link {
            rel: "preload".to_owned(),
            href: "/font.woff2".to_owned(),
        },
        HeadElement::Link {
            rel: "PRELOAD".to_owned(),
            href: "/font.woff2".to_owned(),
        },
        HeadElement::Link {
            rel: "stylesheet".to_owned(),
            href: "/a.css".to_owned(),
        },
        HeadElement::Link {
            rel: "stylesheet".to_owned(),
            href: "/a.css".to_owned(),
        },
    ]);
    assert_eq!(
        elements,
        vec![
            HeadElement::Link {
                rel: "modulepreload".to_owned(),
                href: "/chunks/a.js".to_owned(),
            },
            HeadElement::Link {
                rel: "preload".to_owned(),
                href: "/font.woff2".to_owned(),
            },
            HeadElement::Link {
                rel: "stylesheet".to_owned(),
                href: "/a.css".to_owned(),
            },
        ]
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn deferred_suspense_stream_dedupes_modulepreload_and_preload_links() {
    use futures_util::StreamExt;

    let page = document(
        "en",
        h("head")
            .child(h("title").text("App"))
            .child(stylesheet("/base.css"))
            .child(modulepreload("/chunks/shared.js"))
            .child(preload("/hero.dat", "fetch")),
        h("body")
            .child(suspense("loading-a", async {
                fragment([
                    Html::Head(vec![
                        stylesheet("/base.css"),
                        modulepreload("/chunks/shared.js"),
                        modulepreload("/chunks/widget-a.js"),
                        preload("/hero.dat", "FETCH"),
                        preload("/hero.dat", "image"),
                    ]),
                    h("section").text("A"),
                ])
            }))
            .child(suspense("loading-b", async {
                fragment([
                    Html::Head(vec![
                        modulepreload("/chunks/shared.js"),
                        modulepreload("/chunks/widget-a.js"),
                        modulepreload("/chunks/widget-b.js"),
                        preload("/hero.dat", "image"),
                    ]),
                    h("section").text("B"),
                ])
            })),
    );

    let mut chunks = Vec::new();
    let mut stream = render_stream(page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }
    let full = chunks.concat();

    // Every emit-once link appears exactly once across shell + both deferred chunks.
    assert_eq!(
        full.matches(r#"<link rel="stylesheet" href="/base.css">"#)
            .count(),
        1
    );
    assert_eq!(
        full.matches(r#"<link rel="modulepreload" href="/chunks/shared.js">"#)
            .count(),
        1
    );
    assert_eq!(
        full.matches(r#"<link rel="modulepreload" href="/chunks/widget-a.js">"#)
            .count(),
        1
    );
    assert_eq!(
        full.matches(r#"<link rel="modulepreload" href="/chunks/widget-b.js">"#)
            .count(),
        1
    );
    // Preload tags sharing href="/hero.dat" with different `as` attributes are distinct,
    // while case-insensitive duplicate `as="FETCH"` is deduplicated.
    assert_eq!(
        full.matches(r#"<link rel="preload" href="/hero.dat" as="fetch">"#)
            .count(),
        1
    );
    assert!(!full.contains(r#"as="FETCH""#));
    assert_eq!(
        full.matches(r#"<link rel="preload" href="/hero.dat" as="image">"#)
            .count(),
        1
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn swap_runtime_tracks_emit_once_modulepreload_and_preload_links() {
    use futures_util::StreamExt;

    let page = document(
        "en",
        h("head")
            .child(
                h("link")
                    .attr("rel", "canonical")
                    .attr("href", "https://example.com/a"),
            )
            .child(stylesheet("/app.css"))
            .child(modulepreload("/chunks/core.js"))
            .child(preload("/fonts/inter.woff2", "font")),
        h("body").child(suspense("loading", async {
            fragment([
                Html::Head(vec![
                    h("link")
                        .attr("rel", "canonical")
                        .attr("href", "https://example.com/b"),
                    stylesheet("/app.css"),
                    modulepreload("/chunks/core.js"),
                    modulepreload("/chunks/lazy.js"),
                    preload("/fonts/inter.woff2", "FONT"),
                    preload("/fonts/inter.woff2", "fetch"),
                    h("link").attr("rel", "preload").attr("href", "/raw.bin"),
                ]),
                h("div").text("ready"),
            ])
        })),
    );

    let mut chunks = Vec::new();
    let mut stream = render_stream(page);
    while let Some(item) = stream.next().await {
        chunks.push(item.expect("chunk"));
    }

    let rt = chunks
        .iter()
        .find(|c| c.contains("window.$cordisRC="))
        .expect("swap runtime chunk must be emitted");

    // Client-side head keyer must track canonical (singleton) plus stylesheet,
    // modulepreload, and preload (emit-once, including case-insensitive `as`).
    assert!(rt.contains("r==='canonical'"));
    assert!(rt.contains("r==='stylesheet'"));
    assert!(rt.contains("r==='modulepreload'"));
    assert!(rt.contains("r==='preload'"));
    assert!(rt.contains("e.getAttribute('as')"));
    assert!(rt.contains("y.slice(0,2)==='e:'&&hk[y]"));

    // No RegExp or unsafe DOM HTML sinks in the swap runtime.
    assert!(!rt.contains("RegExp"));
    assert!(!rt.contains("innerHTML"));
    assert!(!rt.contains("outerHTML"));
    assert!(!rt.contains("insertAdjacentHTML"));
    assert!(!rt.contains("document.write"));

    // Deferred head template contains canonical override + only newly-seen emit-once links.
    let deferred = chunks.last().expect("deferred chunk");
    assert!(deferred.contains(r#"<link rel="canonical" href="https://example.com/b">"#));
    assert!(deferred.contains(r#"<link rel="modulepreload" href="/chunks/lazy.js">"#));
    assert!(deferred.contains(r#"<link rel="preload" href="/fonts/inter.woff2" as="fetch">"#));
    assert!(deferred.contains(r#"<link rel="preload" href="/raw.bin">"#));
    assert!(!deferred.contains("/app.css"));
    assert!(!deferred.contains("/chunks/core.js"));
    assert!(!deferred.contains(r#"as="FONT""#));
}
