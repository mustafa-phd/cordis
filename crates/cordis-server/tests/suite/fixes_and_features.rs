use crate::common::*;
#[cfg(feature = "compression")]
use bytes::Bytes;
#[cfg(all(feature = "compression", feature = "json"))]
use cordis_server::Json;
#[cfg(feature = "acl")]
use cordis_server::acl::{self, AclConfig, AllowedHosts};
#[cfg(feature = "cors")]
use cordis_server::cors::{self, CorsConfig, OriginPolicy};
#[cfg(any(feature = "compression", feature = "json"))]
use cordis_server::{BodyLimit, CompressionEncoding, RequestDecompressionConfig};
#[cfg(feature = "json")]
use cordis_server::{ErrorFormat, ForceCloseConnections};
#[cfg(feature = "compression")]
use cordis_server::{Form, Postcard, RouteOptions};
use cordis_server::{Path, Request, ServerConfig, config_schema};
use cordis_spec::ConfigValue;
use serde::Deserialize;
#[cfg(feature = "compression")]
use serde::Serialize;
use std::collections::BTreeMap;

fn cfg_obj(pairs: Vec<(&str, ConfigValue)>) -> ConfigValue {
  ConfigValue::object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>())
}

// ============================================================================
// 1. ServerConfig schema alignment
// ============================================================================

#[test]
fn server_config_schema_matches_serde_and_rejects_invalid_and_phantom_fields() {
  let schema = config_schema();

  // Valid ConfigValue payloads covering all enum/union variants and new fields
  let valid_bytes = cfg_obj(vec![
    ("host", ConfigValue::String("0.0.0.0".into())),
    ("port", ConfigValue::Int(8080)),
    ("max_port", ConfigValue::Null),
    ("public_url", ConfigValue::Null),
    ("body_limit", cfg_obj(vec![("Bytes", ConfigValue::Int(2_097_152))])),
    ("force_close_connections", ConfigValue::String("Force".into())),
    ("return_503_on_closing", ConfigValue::Bool(true)),
    ("close_timeout_ms", ConfigValue::Int(5000)),
    ("workers", ConfigValue::Int(2)),
    (
      "compression",
      cfg_obj(vec![
        ("enabled", ConfigValue::Bool(true)),
        ("threshold", ConfigValue::Int(1024)),
        ("encodings", ConfigValue::Array(vec![ConfigValue::String("Zstd".into()), ConfigValue::String("Gzip".into())])),
        ("mime_types", ConfigValue::Null),
      ]),
    ),
    ("request_decompression", cfg_obj(vec![("enabled", ConfigValue::Bool(true)), ("max_layers", ConfigValue::Int(4))])),
    ("request_id_header", ConfigValue::String("x-req-id".into())),
    ("keep_alive_ms", ConfigValue::Int(10_000)),
    ("client_request_timeout_ms", ConfigValue::Int(5_000)),
    ("request_timeout_ms", ConfigValue::Int(15_000)),
    ("max_connections", ConfigValue::Int(512)),
    ("max_header_bytes", ConfigValue::Int(8192)),
    ("security_headers", cfg_obj(vec![("enabled", ConfigValue::Bool(false))])),
    ("error_format", ConfigValue::String("ProblemDetails".into())),
    ("expose_internal_errors", ConfigValue::Bool(true)),
    ("tls", ConfigValue::Null),
  ]);
  assert!(schema.validate(&valid_bytes).is_ok(), "valid Bytes config must pass: {:?}", schema.validate(&valid_bytes));

  let valid_unlimited = cfg_obj(vec![
    ("body_limit", ConfigValue::String("Unlimited".into())),
    ("force_close_connections", ConfigValue::String("Idle".into())),
    ("error_format", ConfigValue::String("Legacy".into())),
    ("expose_internal_errors", ConfigValue::Bool(false)),
  ]);
  assert!(schema.validate(&valid_unlimited).is_ok(), "valid Unlimited config must pass: {:?}", schema.validate(&valid_unlimited));

  // Invalid / lowercase / phantom fields must fail validation with field- and constraint-specific errors
  let invalid_cases = [
    ("lowercase error_format json", cfg_obj(vec![("error_format", ConfigValue::String("json".into()))]), "error_format", "Legacy"),
    ("lowercase error_format legacy", cfg_obj(vec![("error_format", ConfigValue::String("legacy".into()))]), "error_format", "Legacy"),
    ("old error_format html", cfg_obj(vec![("error_format", ConfigValue::String("html".into()))]), "error_format", "ProblemDetails"),
    ("bool force_close_connections", cfg_obj(vec![("force_close_connections", ConfigValue::Bool(true))]), "force_close_connections", "expected"),
    ("lowercase force_close_connections", cfg_obj(vec![("force_close_connections", ConfigValue::String("idle".into()))]), "force_close_connections", "Idle"),
    ("bare integer body_limit", cfg_obj(vec![("body_limit", ConfigValue::Int(1024))]), "body_limit", "expected"),
    ("lowercase Unlimited body_limit", cfg_obj(vec![("body_limit", ConfigValue::String("unlimited".into()))]), "body_limit", "Unlimited"),
    ("negative Bytes body_limit", cfg_obj(vec![("body_limit", cfg_obj(vec![("Bytes", ConfigValue::Int(-1))]))]), "body_limit", "Bytes"),
    ("phantom health", cfg_obj(vec![("health", cfg_obj(vec![]))]), "health", "unknown"),
    ("phantom max_payload", cfg_obj(vec![("max_payload", ConfigValue::Int(1024))]), "max_payload", "unknown"),
    ("phantom heartbeat_interval_ms", cfg_obj(vec![("heartbeat_interval_ms", ConfigValue::Int(1000))]), "heartbeat_interval_ms", "unknown"),
    ("phantom heartbeat_timeout_ms", cfg_obj(vec![("heartbeat_timeout_ms", ConfigValue::Int(1000))]), "heartbeat_timeout_ms", "unknown"),
    ("non-bool expose_internal_errors", cfg_obj(vec![("expose_internal_errors", ConfigValue::String("yes".into()))]), "expose_internal_errors", "boolean"),
  ];
  for (label, bad, expected_field, expected_constraint) in invalid_cases {
    let err = schema.validate(&bad).expect_err(&format!("expected schema validation failure for {label}"));
    let rendered = err.to_string();
    assert!(err.path.contains(expected_field) || rendered.contains(expected_field), "expected error for {label} to mention field {expected_field:?}, got: {rendered:?}");
    assert!(rendered.to_ascii_lowercase().contains(&expected_constraint.to_ascii_lowercase()), "expected error for {label} to mention constraint {expected_constraint:?}, got: {rendered:?}");
  }

  // Postcard wire round-trip of ServerConfig::default()
  let def = ServerConfig::default();
  let wire = cordis_http::to_postcard_bytes(&def).expect("serialize ServerConfig to postcard");
  let decoded: ServerConfig = cordis_http::from_postcard_bytes(&wire).expect("deserialize ServerConfig from postcard");
  assert_eq!(decoded, def);

  // Full JSON <-> ConfigValue <-> ServerConfig round-trip when json feature is enabled
  #[cfg(feature = "json")]
  {
    crate::common_cfg_val::define_json_helpers!();

    let default_cv = json_to_cv(&serde_json::to_value(&def).unwrap());
    assert!(schema.validate(&default_cv).is_ok(), "serialized ServerConfig::default() must pass config_schema(): {:?}", schema.validate(&default_cv));
    let roundtrip: ServerConfig = serde_json::from_value(cv_to_json(&default_cv)).unwrap();
    assert_eq!(roundtrip, def);

    let custom = ServerConfig {
      port: 9090,
      body_limit: BodyLimit::Unlimited,
      force_close_connections: ForceCloseConnections::Force,
      error_format: ErrorFormat::ProblemDetails,
      expose_internal_errors: true,
      request_decompression: RequestDecompressionConfig { enabled: true, encodings: vec![CompressionEncoding::Gzip, CompressionEncoding::Zstd], max_decompression_ratio: 50, max_layers: 2 },
      ..ServerConfig::default()
    };
    let custom_cv = json_to_cv(&serde_json::to_value(&custom).unwrap());
    assert!(schema.validate(&custom_cv).is_ok(), "custom ServerConfig must pass config_schema(): {:?}", schema.validate(&custom_cv));
    let custom_rt: ServerConfig = serde_json::from_value(cv_to_json(&custom_cv)).unwrap();
    assert_eq!(custom_rt, custom);

    // Schema-valid ConfigValue objects also deserialize cleanly into ServerConfig
    let parsed_bytes: ServerConfig = serde_json::from_value(cv_to_json(&valid_bytes)).unwrap();
    assert_eq!(
      (parsed_bytes.port, parsed_bytes.body_limit, parsed_bytes.force_close_connections, parsed_bytes.error_format, parsed_bytes.expose_internal_errors),
      (8080, BodyLimit::Bytes(2_097_152), ForceCloseConnections::Force, ErrorFormat::ProblemDetails, true)
    );
    let parsed_unlim: ServerConfig = serde_json::from_value(cv_to_json(&valid_unlimited)).unwrap();
    assert_eq!((parsed_unlim.body_limit, parsed_unlim.force_close_connections, parsed_unlim.error_format), (BodyLimit::Unlimited, ForceCloseConnections::Idle, ErrorFormat::Legacy));

    // Lowercase / invalid enum values also fail ServerConfig serde deserialization
    for (bad_json, expect_data, expected_msg) in [
      (r#"{"error_format":"json"}"#, true, "unknown variant `json`"),
      (r#"{"force_close_connections":true}"#, false, "expected value"),
      (r#"{"body_limit":1024}"#, false, "expected value"),
      (r#"{"body_limit":"unlimited"}"#, true, "unknown variant `unlimited`"),
    ] {
      let err = serde_json::from_str::<ServerConfig>(bad_json).expect_err(&format!("serde must reject {bad_json}"));
      assert_eq!(err.is_data(), expect_data, "unexpected serde error category for {bad_json}: {err:?}");
      assert!(err.to_string().contains(expected_msg), "unexpected error for {bad_json}: {err}");
    }
  }
}

// ============================================================================
// 2. Precompressed static file lookup ordering
// ============================================================================

#[cfg(all(feature = "static-files", feature = "compression"))]
#[tokio::test]
async fn static_files_precompressed_respects_directories_denied_paths_and_precompressed_only() {
  use crate::common::HookedLocalFs;
  use std::sync::Arc;

  let gz_archive = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"sibling-archive-payload").unwrap();
  let br_archive = cordis_http::codec::compress_bytes(CompressionEncoding::Br, b"sibling-br-payload").unwrap();
  let zst_archive = cordis_http::codec::compress_bytes(CompressionEncoding::Zstd, b"sibling-zst-payload").unwrap();
  let gz_app = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"console.log('precompressed');").unwrap();
  let gz_only = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"only-compressed-asset").unwrap();

  let provider = Arc::new(HookedLocalFs::new().deny_suffix("/secret.txt"));
  let app = StaticApp::with_opts(
    "static-precomp-order",
    &[
      ("docs/index.html", b"<h1>Docs Index</h1>"),
      ("docs.gz", &gz_archive),
      ("docs.br", &br_archive),
      ("docs.zst", &zst_archive),
      ("secret.txt", b"top-secret"),
      ("secret.txt.gz", &gz_archive),
      ("app.js", b"console.log('plain');"),
      ("app.js.gz", &gz_app),
      ("only.txt.gz", &gz_only),
    ],
    provider,
    no_comp_cfg(),
    |c| {
      c.precompressed = true;
      c.redirect = true;
    },
  )
  .await;

  // 1. Directory `/docs` with sibling `docs.gz`/`docs.br`/`docs.zst` must redirect to `/docs/`, NOT serve sibling archive
  for ae in ["gzip", "br", "zstd", "zstd, br, gzip"] {
    let r = send_ae(&app.server, "/docs", ae).await;
    assert_eq!((r.status, r.header("location").as_deref(), r.header("content-encoding")), (301, Some("/docs/"), None), "directory redirect failed for AE={ae}");
  }
  let idx = send_ae(&app.server, "/docs/", "gzip, br, zstd").await;
  assert_eq!((idx.status, idx.text().as_str(), idx.header("content-encoding")), (200, "<h1>Docs Index</h1>", None));

  // 2. Denied direct path `/secret.txt` with readable `secret.txt.gz` sibling must return 403, NOT serve sibling
  let denied = send_ae(&app.server, "/secret.txt", "gzip").await;
  assert_eq!((denied.status, denied.header("content-encoding")), (403, None));

  // 3. Normal file with `.gz` sibling serves precompressed when accepted and plain otherwise
  let pre_hit = send_ae(&app.server, "/app.js", "gzip").await;
  assert_eq!((pre_hit.status, pre_hit.header("content-encoding").as_deref()), (200, Some("gzip")));
  assert_eq!(decompress_all(CompressionEncoding::Gzip, &pre_hit.body), b"console.log('precompressed');");
  let plain_hit = send_get(&app.server, "/app.js").await;
  assert_eq!((plain_hit.status, plain_hit.header("content-encoding"), plain_hit.text().as_str()), (200, None, "console.log('plain');"));

  // 4. Precompressed-only asset (`only.txt.gz` with no `only.txt`) still works when gzip accepted
  let only_hit = send_ae(&app.server, "/only.txt", "gzip").await;
  assert_eq!((only_hit.status, only_hit.header("content-encoding").as_deref()), (200, Some("gzip")));
  assert_eq!(decompress_all(CompressionEncoding::Gzip, &only_hit.body), b"only-compressed-asset");

  app.dispose().await;
}

// ============================================================================
// 3. Zero-copy Request::params_as Deserializer
// ============================================================================

#[tokio::test]
async fn path_params_direct_deserializer_supports_scalars_tuples_options_newtypes_and_errors() {
  #[derive(Deserialize)]
  struct UserPath {
    org: String,
    id: u64,
  }
  #[derive(Deserialize)]
  struct NewtypeId(u64);
  #[derive(Deserialize, Debug, PartialEq)]
  #[serde(rename_all = "lowercase")]
  enum Role {
    Admin,
    Guest,
  }
  #[derive(Deserialize)]
  struct DupPath {
    id: String,
  }

  let (ctx, srv) = start_no_comp().await;
  srv.handle(&ctx, "GET", "/orgs/:org/users/:id", |Path(u): Path<UserPath>| async move { format!("struct:{}:{}", u.org, u.id) }).unwrap();
  srv.handle(&ctx, "GET", "/num/:id", |Path(id): Path<u64>| async move { format!("u64:{id}") }).unwrap();
  srv.handle(&ctx, "GET", "/str/:name", |Path(s): Path<String>| async move { format!("str:{s}") }).unwrap();
  srv.handle(&ctx, "GET", "/pair/:a/:b", |Path((a, b)): Path<(String, u32)>| async move { format!("tuple:{a}:{b}") }).unwrap();
  srv.handle(&ctx, "GET", "/opt/:id?", |Path(id): Path<Option<u64>>| async move { format!("opt:{id:?}") }).unwrap();
  srv.handle(&ctx, "GET", "/nt/:id", |Path(NewtypeId(id)): Path<NewtypeId>| async move { format!("nt:{id}") }).unwrap();
  srv.handle(&ctx, "GET", "/role/:r", |Path(r): Path<Role>| async move { format!("role:{r:?}") }).unwrap();
  srv.handle(&ctx, "GET", "/dup/:id/sub/:id", |Path(d): Path<DupPath>| async move { format!("dup:{}", d.id) }).unwrap();
  srv
    .handle(&ctx, "GET", "/map/:a/:b", |Path(m): Path<BTreeMap<String, String>>| async move { format!("map:{}={}", m.get("a").map_or("", String::as_str), m.get("b").map_or("", String::as_str)) })
    .unwrap();
  srv.handle(&ctx, "GET", "/extra/:a/:b/:c", |Path((a, b)): Path<(String, u32)>| async move { format!("{a}:{b}") }).unwrap();

  assert_eq!(send_get(&srv, "/orgs/acme/users/42").await.text(), "struct:acme:42");
  assert_eq!(send_get(&srv, "/num/9001").await.text(), "u64:9001");
  // Percent-encoded value & literal '+' must not be double-decoded or turned into space
  assert_eq!(send_get(&srv, "/str/hello%20world%25+1").await.text(), "str:hello world%+1");
  assert_eq!(send_get(&srv, "/pair/widget/77").await.text(), "tuple:widget:77");
  assert_eq!(send_get(&srv, "/opt").await.text(), "opt:None");
  assert_eq!(send_get(&srv, "/opt/55").await.text(), "opt:Some(55)");
  assert_eq!(send_get(&srv, "/nt/1234").await.text(), "nt:1234");
  assert_eq!(send_get(&srv, "/role/admin").await.text(), "role:Admin");
  // Duplicate parameter name: last wins
  assert_eq!(send_get(&srv, "/dup/first/sub/second").await.text(), "dup:second");
  assert_eq!(send_get(&srv, "/map/k1/v2").await.text(), "map:k1=v2");

  // 400 INVALID_PARAM on unparseable, invalid enum, extra params
  for bad_path in ["/num/not-a-number", "/pair/ok/bad", "/opt/abc", "/role/superuser", "/extra/a/1/c"] {
    let r = send_get(&srv, bad_path).await;
    assert_eq!(r.status, 400, "expected 400 for {bad_path}, got {}", r.status);
    assert!(r.text().contains("INVALID_PARAM"), "expected INVALID_PARAM for {bad_path}, got {}", r.text());
  }

  dispose(&ctx).await;
}

// ============================================================================
// 4. Transparent incoming request decompression
// ============================================================================

#[cfg(feature = "compression")]
#[tokio::test]
async fn request_decompression_codecs_extractors_stacked_overrides_and_security_bounds() {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct Payload {
    name: String,
    count: u32,
  }

  let (ctx, srv) = start_with(|c| {
    c.compression = cordis_server::CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(256 * 1024);
  })
  .await;

  srv.handle(&ctx, "POST", "/bytes", |body: Bytes| async move { body }).unwrap();
  srv.handle(&ctx, "POST", "/string", |body: String| async move { body }).unwrap();
  srv.handle(&ctx, "POST", "/form", |Form(p): Form<Payload>| async move { format!("form:{}:{}", p.name, p.count) }).unwrap();
  srv.handle(&ctx, "POST", "/postcard", |Postcard(p): Postcard<Payload>| async move { format!("pc:{}:{}", p.name, p.count) }).unwrap();
  #[cfg(feature = "json")]
  srv.handle(&ctx, "POST", "/json", |Json(p): Json<Payload>| async move { format!("json:{}:{}", p.name, p.count) }).unwrap();
  srv
    .on(&ctx, "POST", "/stream", |req, res| async move {
      let data = collect_stream(req.stream().await?).await;
      res.bytes(data);
      Ok(())
    })
    .unwrap();
  srv
    .on(&ctx, "POST", "/raw", |req, res| async move {
      let raw = req.raw_body_bytes().await?;
      res.bytes(raw);
      Ok(())
    })
    .unwrap();
  srv
    .on_with_options(&ctx, "POST", "/opt-out", RouteOptions::new().with_request_decompression(false), |req, res| async move {
      let raw = req.body_bytes().await?;
      res.bytes(raw);
      Ok(())
    })
    .unwrap();
  srv
    .on_with_options(&ctx, "POST", "/tiny-limit", RouteOptions::new().with_body_limit(BodyLimit::Bytes(128)), |req, res| async move {
      let data = req.body_bytes().await?;
      res.bytes(data);
      Ok(())
    })
    .unwrap();

  // 1. All four codecs: gzip, deflate, br, zstd + stream + String + Bytes
  let msg = b"hello transparent request decompression!".repeat(32);
  for enc in ALL_ENCS {
    let compressed = cordis_http::codec::compress_bytes(enc, &msg).unwrap();
    let r = send(&srv, TestRequest::post("/bytes").header("content-encoding", enc.as_str()).body(compressed.clone())).await;
    assert_eq!((r.status, r.body.as_slice()), (200, msg.as_slice()), "Bytes {enc:?}");
    let rs = send(&srv, TestRequest::post("/stream").header("content-encoding", enc.as_str()).body(compressed.clone())).await;
    assert_eq!((rs.status, rs.body.as_slice()), (200, msg.as_slice()), "Stream {enc:?}");
    let rt = send(&srv, TestRequest::post("/string").header("content-encoding", enc.as_str()).body(compressed)).await;
    assert_eq!((rt.status, rt.body.as_slice()), (200, msg.as_slice()), "String {enc:?}");
  }

  // 2. Typed extractors: Form, Postcard, Json
  let sample = Payload { name: "cordis".into(), count: 7 };
  let form_gz = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"name=cordis&count=7").unwrap();
  let rf = send(&srv, TestRequest::post("/form").header("content-type", "application/x-www-form-urlencoded").header("content-encoding", "gzip").body(form_gz)).await;
  assert_eq!((rf.status, rf.text().as_str()), (200, "form:cordis:7"));

  let pc_bytes = cordis_http::to_postcard_bytes(&sample).unwrap();
  let pc_zst = cordis_http::codec::compress_bytes(CompressionEncoding::Zstd, &pc_bytes).unwrap();
  let rp = send(&srv, TestRequest::post("/postcard").header("content-encoding", "zstd").body(pc_zst)).await;
  assert_eq!((rp.status, rp.text().as_str()), (200, "pc:cordis:7"));

  #[cfg(feature = "json")]
  {
    let json_br = cordis_http::codec::compress_bytes(CompressionEncoding::Br, br#"{"name":"cordis","count":7}"#).unwrap();
    let rj = send(&srv, TestRequest::post("/json").header("content-type", "application/json").header("content-encoding", "br").body(json_br)).await;
    assert_eq!((rj.status, rj.text().as_str()), (200, "json:cordis:7"));
  }

  // 3. Stacked encodings (applied in reverse order: inner gzip, outer br)
  let inner_gz = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"stacked-payload").unwrap();
  let outer_br = cordis_http::codec::compress_bytes(CompressionEncoding::Br, &inner_gz).unwrap();
  let r_stack = send(&srv, TestRequest::post("/string").header("content-encoding", "gzip, br").body(outer_br)).await;
  assert_eq!((r_stack.status, r_stack.text().as_str()), (200, "stacked-payload"));

  // 4. raw_body_bytes and RouteOptions opt-out return compressed bytes untouched
  let gz_raw = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"untouched").unwrap();
  let r_raw = send(&srv, TestRequest::post("/raw").header("content-encoding", "gzip").body(gz_raw.clone())).await;
  assert_eq!((r_raw.status, r_raw.body.as_slice()), (200, gz_raw.as_slice()));
  let r_opt = send(&srv, TestRequest::post("/opt-out").header("content-encoding", "gzip").body(gz_raw.clone())).await;
  assert_eq!((r_opt.status, r_opt.body.as_slice()), (200, gz_raw.as_slice()));

  // 5. identity encoding is a no-op
  let r_id = send(&srv, TestRequest::post("/string").header("content-encoding", "identity").body(b"plain-id".to_vec())).await;
  assert_eq!((r_id.status, r_id.text().as_str()), (200, "plain-id"));

  // 6. Unknown encoding -> 415 Unsupported Media Type + Accept-Encoding listing enabled codecs
  let r_415 = send(&srv, TestRequest::post("/bytes").header("content-encoding", "lz4").body(b"abc".to_vec())).await;
  assert_eq!((r_415.status, r_415.header("accept-encoding").as_deref()), (415, Some("gzip, deflate, br, zstd")));

  // 7. Corrupt stream -> 400 INVALID_CONTENT_ENCODING
  let r_corrupt = send(&srv, TestRequest::post("/bytes").header("content-encoding", "gzip").body(b"not-valid-gzip".to_vec())).await;
  assert_eq!(r_corrupt.status, 400);
  assert!(r_corrupt.text().contains("INVALID_CONTENT_ENCODING"), "got {}", r_corrupt.text());

  // 8. >4 layers -> 400 INVALID_CONTENT_ENCODING
  let r_layers = send(&srv, TestRequest::post("/bytes").header("content-encoding", "gzip, gzip, gzip, gzip, gzip").body(gz_raw)).await;
  assert_eq!(r_layers.status, 400);
  assert!(r_layers.text().contains("INVALID_CONTENT_ENCODING"), "got {}", r_layers.text());

  // 9. BodyLimit enforcement on decompressed output (compressed < 128 bytes, decompressed = 4096 bytes) -> 413 PAYLOAD_TOO_LARGE
  let small_bomb = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, &vec![b'A'; 4096]).unwrap();
  assert!(small_bomb.len() < 128);
  let r_lim = send(&srv, TestRequest::post("/tiny-limit").header("content-encoding", "gzip").body(small_bomb)).await;
  assert_eq!(r_lim.status, 413);
  assert!(r_lim.text().contains("PAYLOAD_TOO_LARGE"), "got {}", r_lim.text());

  // 10. Decompression ratio bomb (compressed ~400 bytes, decompressed 200 KiB > 64 KiB floor and > 100x ratio) -> 413 PAYLOAD_TOO_LARGE
  let ratio_bomb = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, &vec![b'Z'; 200 * 1024]).unwrap();
  assert!(ratio_bomb.len() * 100 < 200 * 1024);
  let r_bomb = send(&srv, TestRequest::post("/bytes").header("content-encoding", "gzip").body(ratio_bomb)).await;
  assert_eq!(r_bomb.status, 413);
  assert!(r_bomb.text().contains("PAYLOAD_TOO_LARGE"), "got {}", r_bomb.text());

  dispose(&ctx).await;

  // 11. Disabled codec in RequestDecompressionConfig -> 415 with Accept-Encoding listing only enabled codecs
  let (ctx2, srv2) = start_with(|c| {
    c.compression = cordis_server::CompressionConfig::disabled();
    c.request_decompression = RequestDecompressionConfig { enabled: true, encodings: vec![CompressionEncoding::Gzip], max_decompression_ratio: 100, max_layers: 4 };
  })
  .await;
  srv2.handle(&ctx2, "POST", "/only-gz", |body: String| async move { body }).unwrap();
  let br_body = cordis_http::codec::compress_bytes(CompressionEncoding::Br, b"nope").unwrap();
  let r_dis = send(&srv2, TestRequest::post("/only-gz").header("content-encoding", "br").body(br_body)).await;
  assert_eq!((r_dis.status, r_dis.header("accept-encoding").as_deref()), (415, Some("gzip")));
  dispose(&ctx2).await;
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn request_decompression_rejects_forged_zstd_frame_content_size_without_oom() {
  let (ctx, srv) = start_with(|c| {
    c.compression = cordis_server::CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(64 * 1024);
  })
  .await;

  srv.handle(&ctx, "POST", "/bounded", |body: Bytes| async move { body }).unwrap();
  srv
    .on_with_options(&ctx, "POST", "/tiny", RouteOptions::new().with_body_limit(BodyLimit::Bytes(128)), |req, res| async move {
      let data = req.body_bytes().await?;
      res.bytes(data);
      Ok(())
    })
    .unwrap();

  // Crafted 14-byte Zstd frame (RFC 8878):
  //   [0..4]   magic = 0xFD2FB528 (LE)
  //   [4]      FHD = 0xA0 (Single_Segment_Flag=1, Frame_Content_Size_Flag=2 => 4-byte FCS)
  //   [5..9]   forged Frame_Content_Size = 1 GiB (0x4000_0000 LE)
  //   [9..12]  Block_Header = Last_Block=1, Raw_Block=0, Block_Size=2 (0x000011 LE)
  //   [12..14] 2-byte raw block payload
  let mut forged_zstd = Vec::with_capacity(14);
  forged_zstd.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
  forged_zstd.push(0xA0);
  forged_zstd.extend_from_slice(&(1u32 << 30).to_le_bytes());
  forged_zstd.extend_from_slice(&[0x11, 0x00, 0x00]);
  forged_zstd.extend_from_slice(b"hi");
  assert_eq!(forged_zstd.len(), 14);

  for path in ["/bounded", "/tiny"] {
    let r = send(&srv, TestRequest::post(path).header("content-encoding", "zstd").body(forged_zstd.clone())).await;
    assert!(matches!(r.status, 400 | 413), "expected 413 or 400 for forged zstd Frame_Content_Size on {path}, got {} ({})", r.status, r.text());
    let body = r.text();
    assert!(body.contains("PAYLOAD_TOO_LARGE") || body.contains("INVALID_CONTENT_ENCODING"), "unexpected error body on {path}: {body}");
  }

  dispose(&ctx).await;
}

// ============================================================================
// 5. Automatic OPTIONS responses (RFC 9110 / Express 5 parity)
// ============================================================================

#[tokio::test]
async fn automatic_options_exact_dynamic_custom_star_explicit_acl_and_cors() {
  let (ctx, srv) = start_no_comp().await;
  text_route(&srv, &ctx, "GET", "/exact", "ok");
  text_route(&srv, &ctx, "POST", "/exact", "ok");
  text_route(&srv, &ctx, "PUT", "/items/:id", "ok");
  text_route(&srv, &ctx, "PURGE", "/cache/:key", "ok");
  text_route(&srv, &ctx, "GET", "/explicit", "get");
  text_route(&srv, &ctx, "OPTIONS", "/explicit", "custom-options");

  // Exact route automatic OPTIONS -> 200 empty body + Allow
  let r_exact = send(&srv, TestRequest::options("/exact")).await;
  assert_eq!((r_exact.status, r_exact.body.is_empty(), r_exact.header("allow").as_deref()), (200, true, Some("GET, HEAD, OPTIONS, POST")));

  // Dynamic route automatic OPTIONS -> 200 empty body + Allow
  let r_dyn = send(&srv, TestRequest::options("/items/42")).await;
  assert_eq!((r_dyn.status, r_dyn.body.is_empty(), r_dyn.header("allow").as_deref()), (200, true, Some("OPTIONS, PUT")));

  // Custom method route automatic OPTIONS -> 200 empty body + Allow
  let r_custom = send(&srv, TestRequest::options("/cache/k1")).await;
  assert_eq!((r_custom.status, r_custom.body.is_empty(), r_custom.header("allow").as_deref()), (200, true, Some("OPTIONS, PURGE")));

  // Explicit OPTIONS route takes precedence
  let r_exp = send(&srv, TestRequest::options("/explicit")).await;
  assert_eq!((r_exp.status, r_exp.text().as_str()), (200, "custom-options"));

  // Missing path still returns 404
  let r_miss = send(&srv, TestRequest::options("/does-not-exist")).await;
  assert_eq!((r_miss.status, r_miss.header("allow")), (404, None));

  // OPTIONS * returns 200 empty body with server-wide Allow header (including OPTIONS)
  let r_star = send(&srv, TestRequest::options("*")).await;
  assert_eq!((r_star.status, r_star.body.is_empty(), r_star.header("allow").as_deref()), (200, true, Some("GET, HEAD, OPTIONS, POST, PUT")));

  // Also verify OPTIONS * via inject
  let star_inj = srv.inject(Request::options("*")).await;
  assert_eq!((star_inj.status, star_inj.headers.get_joined("allow").as_deref()), (200, Some("GET, HEAD, OPTIONS, POST, PUT")));

  dispose(&ctx).await;

  // ACL-blocked path hides existence with 404 even for OPTIONS
  #[cfg(feature = "acl")]
  {
    let (acl_ctx, acl_srv) = start_no_comp().await;
    acl::register(&acl_ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["allowed.example".into()])), deny_hosts: vec![] }).unwrap();
    text_route(&acl_srv, &acl_ctx, "GET", "/secret", "ok");
    let blocked = send(&acl_srv, TestRequest::options("/secret").header("host", "evil.example")).await;
    assert_eq!((blocked.status, blocked.header("allow")), (404, None));
    let allowed = send(&acl_srv, TestRequest::options("/secret").header("host", "allowed.example")).await;
    assert_eq!((allowed.status, allowed.body.is_empty(), allowed.header("allow").as_deref()), (200, true, Some("GET, HEAD, OPTIONS")));
    dispose(&acl_ctx).await;
  }

  // CORS preflight still takes precedence over automatic OPTIONS
  #[cfg(feature = "cors")]
  {
    let (cors_ctx, cors_srv) = start_no_comp().await;
    cors::register(&cors_ctx, CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), ..CorsConfig::default() }).unwrap();
    text_route(&cors_srv, &cors_ctx, "POST", "/submit", "ok");
    let pre = send(&cors_srv, TestRequest::options("/submit").header("origin", "https://app.example").header("access-control-request-method", "POST")).await;
    assert_eq!((pre.status, pre.header("access-control-allow-origin").as_deref()), (204, Some("https://app.example")));
    // Non-preflight OPTIONS (no Origin / ACRM) falls through to automatic OPTIONS
    let plain_opt = send(&cors_srv, TestRequest::options("/submit")).await;
    assert_eq!((plain_opt.status, plain_opt.header("allow").as_deref()), (200, Some("OPTIONS, POST")));
    dispose(&cors_ctx).await;
  }
}

// ============================================================================
// 6. Streaming raw_body_bytes body-limit pre-check, forwarded IP parsing,
//    and serde_json error wire format
// ============================================================================

#[tokio::test]
async fn streaming_raw_body_bytes_enforces_body_limit_before_buffering() {
  use cordis_server::BodyLimit;
  use std::sync::Arc;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::sync::Notify;

  let entered = Arc::new(Notify::new());
  let (ctx, srv) = start_with(|c| {
    c.compression = cordis_server::CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(64);
  })
  .await;

  let entered_route = Arc::clone(&entered);
  srv
    .post_async(&ctx, "/raw", move |req, res| {
      let entered = Arc::clone(&entered_route);
      async move {
        entered.notify_one();
        let bytes = req.raw_body_bytes().await?;
        res.bytes(bytes);
        Ok(())
      }
    })
    .unwrap();

  let read_http_response = |mut stream: tokio::net::TcpStream| async move {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
      let n = timed(stream.read(&mut tmp), "read response headers").await.expect("read response headers");
      assert!(n > 0, "unexpected EOF reading headers");
      buf.extend_from_slice(&tmp[..n]);
      if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = head
      .lines()
      .find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
      })
      .unwrap_or(0);
    while buf.len() < header_end + content_len {
      let n = timed(stream.read(&mut tmp), "read response body").await.expect("read response body");
      if n == 0 {
        break;
      }
      buf.extend_from_slice(&tmp[..n]);
    }
    let status = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    let body = buf[header_end..].to_vec();
    (status, body)
  };

  let port = srv.port();

  // 1. Exact-limit multi-chunk stream (32 + 32 == 64) succeeds
  let mut s1 = connect_loopback(port).await;
  s1.write_all(b"POST /raw HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n20\r\n").await.unwrap();
  s1.write_all(&[b'a'; 32]).await.unwrap();
  s1.write_all(b"\r\n").await.unwrap();
  s1.flush().await.unwrap();
  timed(entered.notified(), "handler entered (case 1)").await;
  s1.write_all(b"20\r\n").await.unwrap();
  s1.write_all(&[b'b'; 32]).await.unwrap();
  s1.write_all(b"\r\n0\r\n\r\n").await.unwrap();
  s1.flush().await.unwrap();
  let (status1, body1) = read_http_response(s1).await;
  assert_eq!(status1, 200);
  let mut expected1 = vec![b'a'; 32];
  expected1.extend_from_slice(&[b'b'; 32]);
  assert_eq!(body1, expected1);

  // 2. Second chunk pushes total past limit (32 + 40 > 64) -> immediate 413 without terminator
  let mut s2 = connect_loopback(port).await;
  s2.write_all(b"POST /raw HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n20\r\n").await.unwrap();
  s2.write_all(&[b'x'; 32]).await.unwrap();
  s2.write_all(b"\r\n").await.unwrap();
  s2.flush().await.unwrap();
  timed(entered.notified(), "handler entered (case 2)").await;
  s2.write_all(b"28\r\n").await.unwrap();
  s2.write_all(&[b'y'; 40]).await.unwrap();
  s2.write_all(b"\r\n").await.unwrap();
  s2.flush().await.unwrap();
  let (status2, body2) = read_http_response(s2).await;
  assert_eq!(status2, 413);
  assert!(String::from_utf8_lossy(&body2).contains("PAYLOAD_TOO_LARGE"), "got {}", String::from_utf8_lossy(&body2));

  // 3. Single oversized streamed chunk (65 > 64) -> immediate 413 without terminator
  let mut s3 = connect_loopback(port).await;
  s3.write_all(b"POST /raw HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
  s3.flush().await.unwrap();
  timed(entered.notified(), "handler entered (case 3)").await;
  s3.write_all(b"41\r\n").await.unwrap();
  s3.write_all(&[b'z'; 65]).await.unwrap();
  s3.write_all(b"\r\n").await.unwrap();
  s3.flush().await.unwrap();
  let (status3, body3) = read_http_response(s3).await;
  assert_eq!(status3, 413);
  assert!(String::from_utf8_lossy(&body3).contains("PAYLOAD_TOO_LARGE"), "got {}", String::from_utf8_lossy(&body3));

  dispose(&ctx).await;
}

#[cfg(feature = "forwarded")]
#[test]
fn forwarded_parse_ip_std_net_valid_and_rejected_edge_cases() {
  use cordis_server::forwarded::{TrustProxyConfig, parse_ip};
  use std::net::IpAddr;

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();

  for (raw, expected) in [
    ("127.0.0.1", "127.0.0.1"),
    ("0.0.0.0", "0.0.0.0"),
    ("255.255.255.255", "255.255.255.255"),
    (" \t203.0.113.42\t ", "203.0.113.42"),
    ("\"198.51.100.7\"", "198.51.100.7"),
    ("203.0.113.42:54321", "203.0.113.42"),
    ("127.0.0.1:0", "127.0.0.1"),
    ("127.0.0.1:65535", "127.0.0.1"),
    (" \"10.0.0.1:8080\" ", "10.0.0.1"),
    ("::", "::"),
    ("::1", "::1"),
    ("2001:db8:85a3::8a2e:370:7334", "2001:db8:85a3::8a2e:370:7334"),
    ("2001:DB8::1", "2001:db8::1"),
    ("::ffff:192.0.2.128", "192.0.2.128"),
    ("[::]", "::"),
    ("[::1]", "::1"),
    ("[::1]:8080", "::1"),
    ("[2001:db8::1]:443", "2001:db8::1"),
    ("[2001:db8::1]:0", "2001:db8::1"),
    ("[2001:db8::1]:65535", "2001:db8::1"),
    ("\"[::ffff:10.0.0.2]:8080\"", "10.0.0.2"),
  ] {
    assert_eq!(parse_ip(raw), Some(ip(expected)), "expected valid ip for {raw:?}");
  }

  for invalid in [
    "", "   ", "\t", "\"\"", "\u{00a0}127.0.0.1", "127.0.0.1\u{00a0}", "\n127.0.0.1", "127.0.0.1\r", "01.2.3.4", "127.0.0.01", "256.0.0.1", "1.2.3", "1.2.3.4.5", "127.0.0.1:", "127.0.0.1:65536",
    "127.0.0.1:+80", "127.0.0.1:80abc", "[127.0.0.1]", "[127.0.0.1]:80", "[::1", "::1]", "[]", "[::1]extra", "[::1]:", "[::1]:65536", "[::1]:+80", "[::1]:80extra", "[::1]:abc", "[::1][::2]",
    "[fe80::1%1]:8080", "fe80::1%1", "1::2::3", "2001:db8:::1", "2001:db8::gggg",
  ] {
    assert_eq!(parse_ip(invalid), None, "expected None for {invalid:?}");
  }

  let matcher = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]).compile();
  assert_eq!(matcher.resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9:1234, [::ffff:10.0.0.2]:8080")), ip("203.0.113.9"));
  assert_eq!(matcher.resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9, [fe80::1%1]:8080, 10.0.0.2")), ip("10.0.0.2"));
}

#[tokio::test]
async fn error_json_wire_format_escapes_special_chars_for_problem_details_and_legacy() {
  use cordis_server::{ErrorFormat, HttpError, ServerError};

  let tricky_msg = "bad \"quote\" \\slash\\\x08\x0c\n\r\t\x00\x1f café 🚀";
  let escaped_msg = r#"bad \"quote\" \\slash\\\b\f\n\r\t\u0000\u001f café 🚀"#;

  for (format, expected_ct, expose) in [(ErrorFormat::ProblemDetails, "application/problem+json", false), (ErrorFormat::Legacy, "application/json", true)] {
    let (ctx, srv) = in_mem(ServerConfig { error_format: format, expose_internal_errors: expose, ..no_comp_cfg() });
    get_sync(&srv, &ctx, "/with-code", move |_, _| Err(HttpError::new(422, Some(tricky_msg)).with_code("E\"\\1\n").into()));
    get_sync(&srv, &ctx, "/no-code", |_, _| Err(HttpError::new(404, Some("plain not found")).into()));
    get_sync(&srv, &ctx, "/internal", |_, _| Err(ServerError::internal("secret\t\"boom\"")));

    let r1 = srv.inject(Request::get("/with-code")).await;
    assert_eq!((r1.status, r1.headers.get("content-type")), (422, Some(expected_ct)));
    let body1 = r1.into_text().await.unwrap();
    let expected1 = match format {
      ErrorFormat::ProblemDetails => format!(r#"{{"type":"about:blank","title":"Unprocessable Entity","status":422,"detail":"{escaped_msg}","code":"E\"\\1\n"}}"#),
      ErrorFormat::Legacy => format!(r#"{{"status":422,"message":"{escaped_msg}","code":"E\"\\1\n"}}"#),
    };
    assert_eq!(body1, expected1);

    let r2 = srv.inject(Request::get("/no-code")).await;
    assert_eq!((r2.status, r2.headers.get("content-type")), (404, Some(expected_ct)));
    let body2 = r2.into_text().await.unwrap();
    let expected2 = match format {
      ErrorFormat::ProblemDetails => r#"{"type":"about:blank","title":"Not Found","status":404,"detail":"plain not found"}"#,
      ErrorFormat::Legacy => r#"{"status":404,"message":"plain not found"}"#,
    };
    assert_eq!(body2, expected2);

    let r3 = srv.inject(Request::get("/internal")).await;
    assert_eq!((r3.status, r3.headers.get("content-type")), (500, Some(expected_ct)));
    let body3 = r3.into_text().await.unwrap();
    let expected3 = match format {
      ErrorFormat::ProblemDetails => r#"{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"Internal Server Error","code":"INTERNAL_ERROR"}"#,
      ErrorFormat::Legacy => r#"{"status":500,"message":"secret\t\"boom\"","code":"INTERNAL_ERROR"}"#,
    };
    assert_eq!(body3, expected3);

    dispose(&ctx).await;
  }
}

#[tokio::test]
async fn request_clone_preserves_state_extensions_and_streaming_body() {
  use cordis_server::{Extension, Handler, State, async_middleware};
  use std::sync::Arc;

  struct AppTag(&'static str);
  struct MwTag(&'static str);

  let (ctx, server) = start_no_comp().await;
  server.with_state(AppTag("prod-state"));

  let inner_handler = Arc::new(|State(app): State<AppTag>, Extension(tag): Extension<MwTag>, req: Request| async move {
    let hdr = req.header("x-mw").unwrap_or_default().into_owned();
    let cookie = req.cookies().get("sid").cloned().unwrap_or_default();
    let body = req.body_bytes().await?;
    Ok::<_, cordis_server::ServerError>(format!("state={};ext={};hdr={hdr};cookie={cookie};len={};head={};tail={}", app.0, tag.0, body.len(), body[0] as char, body[body.len() - 1] as char))
  });

  server
    .post(
      &ctx,
      "/stream",
      async_middleware(move |req, res, _| {
        let handler = Arc::clone(&inner_handler);
        async move {
          assert_eq!(req.cookies().get("sid").map(String::as_str), Some("old"));
          req.insert_ext(MwTag("mw-ext"));
          let req = req.with_header("x-mw", "injected").with_header("cookie", "sid=new");
          handler.call(req, res).await
        }
      }),
      cordis_server::RouteOptions::new(),
    )
    .unwrap();

  // Send a >64 KiB body over live TCP so ntex creates IncomingBody::NativeStream.
  let mut payload = vec![b'a'; 70 * 1024];
  payload[0] = b'S';
  let last = payload.len() - 1;
  payload[last] = b'E';
  let resp = send(&server, TestRequest::post("/stream").header("cookie", "sid=old").body(payload)).await;
  assert_eq!(resp.status, 200, "unexpected error: {}", resp.text());
  assert_eq!(resp.text(), format!("state=prod-state;ext=mw-ext;hdr=injected;cookie=new;len={};head=S;tail=E", 70 * 1024));

  // Buffered body clones remain independent when mutated via with_body.
  let orig = Request::post("/buf").with_body(b"original".to_vec());
  let mutated = orig.clone().with_body(b"changed".to_vec());
  assert_eq!(orig.body_bytes().await.unwrap().as_ref(), b"original");
  assert_eq!(mutated.body_bytes().await.unwrap().as_ref(), b"changed");

  // Unique (strong_count == 1) cookie header mutation invalidates cached cookies.
  let req = Request::get("/c").with_header("cookie", "k=v1");
  assert_eq!(req.cookies().get("k").map(String::as_str), Some("v1"));
  let req = req.with_header("cookie", "k=v2");
  assert_eq!(req.cookies().get("k").map(String::as_str), Some("v2"));

  dispose(&ctx).await;
}

#[tokio::test]
async fn route_check_bail_returns_405_and_auto_options() {
  use cordis_server::{RouteKind, RouteOptions, async_middleware};

  let (ctx, srv) = in_mem(no_comp_cfg());
  text_route(&srv, &ctx, "GET", "/items", "get-items");
  text_route(&srv, &ctx, "POST", "/items", "post-items");
  text_route(&srv, &ctx, "GET", "/dyn/:id", "get-dyn");
  text_route(&srv, &ctx, "POST", "/dyn/:id", "post-dyn");
  text_route(&srv, &ctx, "OPTIONS", "/opt", "explicit-opt");
  text_route(&srv, &ctx, "POST", "/opt", "post-opt");
  srv.get(&ctx, "/pass", async_middleware(|_, _, _| async { Ok(None) }), RouteOptions::new()).unwrap();
  text_route(&srv, &ctx, "POST", "/pass", "post-pass");

  let bail_get_and_opt = on_route_check(&ctx, |p| {
    let RouteKind::Http { ref method } = p.route.kind;
    let is_pass = matches!(&p.route.pattern, cordis_server::RoutePatternDescriptor::Pattern { full_pattern, .. } if full_pattern == "/pass");
    if !is_pass && (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("OPTIONS")) {
      return Ok(Some(true));
    }
    Ok(None)
  });

  // Bailing GET /items when POST /items is active returns 405 with Allow: OPTIONS, POST.
  let r_get = srv.inject(Request::get("/items")).await;
  assert_eq!((r_get.status, r_get.headers.get("allow")), (405, Some("OPTIONS, POST")));

  // Dynamic route: bailing GET /dyn/:id when POST /dyn/:id is active returns 405.
  let r_dyn = srv.inject(Request::get("/dyn/42")).await;
  assert_eq!((r_dyn.status, r_dyn.headers.get("allow")), (405, Some("OPTIONS, POST")));

  // Multi-matched routes (RouteLookup::Matched): all bailed still returns 405.
  text_route(&srv, &ctx, "GET", "/items", "get-items-2");
  let r_multi = srv.inject(Request::get("/items")).await;
  assert_eq!((r_multi.status, r_multi.headers.get("allow")), (405, Some("OPTIONS, POST")));

  // Bailing explicit OPTIONS /opt when POST /opt is active returns auto-OPTIONS 200.
  let r_opt = srv.inject(Request::options("/opt")).await;
  assert_eq!((r_opt.status, r_opt.headers.get("allow")), (200, Some("OPTIONS, POST")));
  assert!(r_opt.bytes().await.unwrap().is_empty());

  // Non-bailed handler returning Ok(None) without finalizing preserves 404 (not 405).
  let r_pass = srv.inject(Request::get("/pass")).await;
  assert_eq!(r_pass.status, 404);

  // When all other-method routes are also bailed, fall through to 404.
  drop(bail_get_and_opt);
  let _bail_all = on_route_check(&ctx, |_| Ok(Some(true)));
  let r_none = srv.inject(Request::get("/items")).await;
  assert_eq!(r_none.status, 404);

  dispose(&ctx).await;
}
