use crate::common::*;
use bytes::Bytes;
#[cfg(all(feature = "compression", feature = "json"))]
use cordis_server::Json;
#[cfg(feature = "acl")]
use cordis_server::acl::{self, AclConfig, AllowedHosts};
#[cfg(feature = "cors")]
use cordis_server::cors::{self, CorsConfig, OriginPolicy};
use cordis_server::{BodyLimit, Path, Request, RouteOptions, ServerConfig, config_schema};
#[cfg(any(feature = "compression", feature = "json"))]
use cordis_server::{CompressionEncoding, RequestDecompressionConfig};
#[cfg(feature = "json")]
use cordis_server::{ErrorFormat, ForceCloseConnections};
#[cfg(feature = "compression")]
use cordis_server::{Form, Postcard};
use cordis_spec::ConfigValue;
use serde::Deserialize;
#[cfg(feature = "compression")]
use serde::Serialize;
use std::collections::BTreeMap;

#[cfg(feature = "json")]
crate::common_cfg_val::define_json_helpers!();

fn cfg_obj(pairs: Vec<(&str, ConfigValue)>) -> ConfigValue {
  ConfigValue::object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>())
}

#[test]
fn server_config_schema_matches_serde_and_rejects_invalid_and_phantom_fields() {
  let schema = config_schema();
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
  assert!(schema.validate(&valid_bytes).is_ok());

  let valid_unlimited = cfg_obj(vec![
    ("body_limit", ConfigValue::String("Unlimited".into())),
    ("force_close_connections", ConfigValue::String("Idle".into())),
    ("error_format", ConfigValue::String("Legacy".into())),
    ("expose_internal_errors", ConfigValue::Bool(false)),
  ]);
  assert!(schema.validate(&valid_unlimited).is_ok());

  for (label, bad, field, constraint) in [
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
  ] {
    let err = schema.validate(&bad).expect_err(label);
    let rendered = err.to_string();
    assert!(err.path.contains(field) || rendered.contains(field), "{label}: {rendered:?}");
    assert!(rendered.to_ascii_lowercase().contains(&constraint.to_ascii_lowercase()), "{label}: {rendered:?}");
  }

  let def = ServerConfig::default();
  assert_eq!(cordis_http::from_postcard_bytes::<ServerConfig>(&cordis_http::to_postcard_bytes(&def).unwrap()).unwrap(), def);

  #[cfg(feature = "json")]
  {
    let custom = ServerConfig {
      port: 9090,
      body_limit: BodyLimit::Unlimited,
      force_close_connections: ForceCloseConnections::Force,
      error_format: ErrorFormat::ProblemDetails,
      expose_internal_errors: true,
      request_decompression: RequestDecompressionConfig { enabled: true, encodings: vec![CompressionEncoding::Gzip, CompressionEncoding::Zstd], max_decompression_ratio: 50, max_layers: 2 },
      ..ServerConfig::default()
    };
    for cfg in [&def, &custom] {
      let cv = json_to_cv(&serde_json::to_value(cfg).unwrap());
      assert!(schema.validate(&cv).is_ok());
      assert_eq!(serde_json::from_value::<ServerConfig>(cv_to_json(&cv)).unwrap(), *cfg);
    }
    let pb: ServerConfig = serde_json::from_value(cv_to_json(&valid_bytes)).unwrap();
    assert_eq!(
      (pb.port, pb.body_limit, pb.force_close_connections, pb.error_format, pb.expose_internal_errors),
      (8080, BodyLimit::Bytes(2_097_152), ForceCloseConnections::Force, ErrorFormat::ProblemDetails, true)
    );
    let pu: ServerConfig = serde_json::from_value(cv_to_json(&valid_unlimited)).unwrap();
    assert_eq!((pu.body_limit, pu.force_close_connections, pu.error_format), (BodyLimit::Unlimited, ForceCloseConnections::Idle, ErrorFormat::Legacy));
    for (bad_json, expect_data, expected_msg) in [
      (r#"{"error_format":"json"}"#, true, "unknown variant `json`"),
      (r#"{"force_close_connections":true}"#, false, "expected value"),
      (r#"{"body_limit":1024}"#, false, "expected value"),
      (r#"{"body_limit":"unlimited"}"#, true, "unknown variant `unlimited`"),
    ] {
      let err = serde_json::from_str::<ServerConfig>(bad_json).expect_err(bad_json);
      assert_eq!(err.is_data(), expect_data);
      assert!(err.to_string().contains(expected_msg));
    }
  }

  #[cfg(feature = "forwarded")]
  {
    for (label, val) in [
      ("snake none", ConfigValue::String("none".into())),
      ("pascal None", ConfigValue::String("None".into())),
      ("snake all", cfg_obj(vec![("all", ConfigValue::Bool(true))])),
      ("pascal All", cfg_obj(vec![("All", ConfigValue::Bool(false))])),
      ("snake hops", cfg_obj(vec![("hops", ConfigValue::Int(2))])),
      ("pascal Hops", cfg_obj(vec![("Hops", ConfigValue::Int(0))])),
      ("snake ranges", cfg_obj(vec![("ranges", ConfigValue::Array(vec![ConfigValue::String("loopback".into()), ConfigValue::String("10.0.0.0/8".into())]))])),
      ("pascal Ranges", cfg_obj(vec![("Ranges", ConfigValue::Array(vec![ConfigValue::String("uniquelocal".into())]))])),
    ] {
      let cv = cfg_obj(vec![("trust_proxy", val)]);
      assert!(schema.validate(&cv).is_ok(), "trust_proxy valid case {label}");
    }
    for (label, val, expected_reason) in [
      ("unknown string", ConfigValue::String("all".into()), "one of"),
      ("negative hops", cfg_obj(vec![("hops", ConfigValue::Int(-1))]), "minimum"),
      ("extra key in hops", cfg_obj(vec![("hops", ConfigValue::Int(1)), ("extra", ConfigValue::Bool(true))]), "unknown field \"extra\""),
      ("non-string range", cfg_obj(vec![("ranges", ConfigValue::Array(vec![ConfigValue::Int(123)]))]), "expected string"),
      ("non-bool all", cfg_obj(vec![("all", ConfigValue::String("true".into()))]), "expected boolean"),
    ] {
      let cv = cfg_obj(vec![("trust_proxy", val)]);
      let err = schema.validate(&cv).expect_err(&format!("trust_proxy invalid case {label}"));
      let rendered = err.to_string();
      assert!(err.path.contains("trust_proxy") || rendered.contains("trust_proxy"), "case {label}: expected trust_proxy path, got {rendered:?}");
      assert!(rendered.contains(expected_reason), "case {label}: expected reason {expected_reason:?}, got {rendered:?}");
    }
    #[cfg(feature = "json")]
    {
      use cordis_server::forwarded::TrustProxyConfig;
      for tp in [TrustProxyConfig::None, TrustProxyConfig::All(true), TrustProxyConfig::All(false), TrustProxyConfig::Hops(3), TrustProxyConfig::Ranges(vec!["loopback".into()])] {
        let cfg = ServerConfig { trust_proxy: tp.clone(), ..ServerConfig::default() };
        let cv = json_to_cv(&serde_json::to_value(&cfg).unwrap());
        assert!(schema.validate(&cv).is_ok(), "serde trust_proxy {tp:?}");
        assert_eq!(serde_json::from_value::<ServerConfig>(cv_to_json(&cv)).unwrap().trust_proxy, tp);
      }
    }
  }
  #[cfg(not(feature = "forwarded"))]
  {
    let err = schema.validate(&cfg_obj(vec![("trust_proxy", ConfigValue::String("none".into()))])).expect_err("trust_proxy must be rejected when forwarded feature is disabled");
    let rendered = err.to_string();
    assert!(err.path.contains("trust_proxy") || rendered.contains("trust_proxy"), "{rendered:?}");
    assert!(rendered.to_ascii_lowercase().contains("unknown"), "{rendered:?}");
  }
}

#[test]
fn server_middleware_config_schemas_match_serde_and_feature_gates() {
  let schema = config_schema();
  let assert_schema_err = |cv: &ConfigValue, expected_path: &str, expected_reason: &str| {
    let err = schema.validate(cv).expect_err(&format!("expected schema validation error at {expected_path} ({expected_reason})"));
    let rendered = err.to_string();
    assert!(err.path.contains(expected_path) || rendered.contains(expected_path), "expected path containing {expected_path:?}, got path={:?} rendered={rendered:?}", err.path);
    assert!(rendered.contains(expected_reason), "expected reason containing {expected_reason:?}, got {rendered:?}");
  };

  // Tracing is always active regardless of feature flags.
  let valid_tracing = cfg_obj(vec![(
    "tracing",
    cfg_obj(vec![("enabled", ConfigValue::Bool(true)), ("skip_paths", ConfigValue::Array(vec![ConfigValue::String("/health".into())])), ("min_level", ConfigValue::String("warn".into()))]),
  )]);
  assert!(schema.validate(&valid_tracing).is_ok());
  assert!(schema.validate(&cfg_obj(vec![("tracing", ConfigValue::Null)])).is_ok());
  assert_schema_err(&cfg_obj(vec![("tracing", cfg_obj(vec![("min_level", ConfigValue::String("trace".into()))]))]), "tracing", "value must be one of");
  assert_schema_err(&cfg_obj(vec![("tracing", cfg_obj(vec![("unknown_field", ConfigValue::Bool(true))]))]), "tracing", "unknown field \"unknown_field\"");

  #[cfg(feature = "json")]
  {
    use cordis_server::tracing::{TraceLevel, TracingConfig};
    for lvl in [TraceLevel::Info, TraceLevel::Warn, TraceLevel::Error] {
      let tr = TracingConfig::new().with_enabled(true).with_skip_paths(["/health", "/ready"]).with_min_level(lvl);
      let cv = cfg_obj(vec![("tracing", json_to_cv(&serde_json::to_value(&tr).unwrap()))]);
      assert!(schema.validate(&cv).is_ok(), "tracing {lvl:?}");
    }
  }

  #[cfg(feature = "acl")]
  {
    let valid_acl = cfg_obj(vec![(
      "acl",
      cfg_obj(vec![
        ("allowed_hosts", cfg_obj(vec![("list", ConfigValue::Array(vec![ConfigValue::String("example.com".into())]))])),
        ("deny_hosts", ConfigValue::Array(vec![ConfigValue::String("bad.example.com".into())])),
      ]),
    )]);
    assert!(schema.validate(&valid_acl).is_ok());
    for v in [
      ConfigValue::Bool(true),
      ConfigValue::Bool(false),
      ConfigValue::Array(vec![ConfigValue::String(".example.com".into())]),
      ConfigValue::String("any".into()),
      ConfigValue::String("Any".into()),
      ConfigValue::String("loopback".into()),
      ConfigValue::String("Loopback".into()),
      cfg_obj(vec![("List", ConfigValue::Array(vec![ConfigValue::String("example.com".into())]))]),
    ] {
      assert!(schema.validate(&cfg_obj(vec![("acl", cfg_obj(vec![("allowed_hosts", v)]))])).is_ok());
    }
    assert!(schema.validate(&cfg_obj(vec![("acl", ConfigValue::Null)])).is_ok());
    assert_schema_err(&cfg_obj(vec![("acl", cfg_obj(vec![("unknown_acl", ConfigValue::Bool(true))]))]), "acl", "unknown field \"unknown_acl\"");
    #[cfg(feature = "json")]
    {
      for allowed in [None, Some(AllowedHosts::Any), Some(AllowedHosts::Loopback), Some(AllowedHosts::List(vec!["*.example.com".into(), ".example.org".into()]))] {
        let cfg = AclConfig { allowed_hosts: allowed, deny_hosts: vec!["blocked.local".into()] };
        let cv = cfg_obj(vec![("acl", json_to_cv(&serde_json::to_value(&cfg).unwrap()))]);
        assert!(schema.validate(&cv).is_ok());
      }
    }
  }
  #[cfg(not(feature = "acl"))]
  {
    assert_schema_err(&cfg_obj(vec![("acl", cfg_obj(vec![]))]), "acl", "unknown field \"acl\"");
  }

  #[cfg(feature = "cors")]
  {
    let valid_cors = cfg_obj(vec![(
      "cors",
      cfg_obj(vec![
        ("origin", cfg_obj(vec![("exact", ConfigValue::String("https://app.example.com".into()))])),
        ("methods", ConfigValue::Array(vec![ConfigValue::String("GET".into()), ConfigValue::String("POST".into())])),
        ("allowed_headers", ConfigValue::Array(vec![ConfigValue::String("authorization".into())])),
        ("exposed_headers", ConfigValue::Array(vec![ConfigValue::String("x-req-id".into())])),
        ("credentials", ConfigValue::Bool(true)),
        ("max_age", ConfigValue::Int(600)),
        ("preflight_continue", ConfigValue::Bool(false)),
        ("options_success_status", ConfigValue::Int(204)),
      ]),
    )]);
    assert!(schema.validate(&valid_cors).is_ok());
    assert!(schema.validate(&cfg_obj(vec![("cors", ConfigValue::Null)])).is_ok());
    assert_schema_err(&cfg_obj(vec![("cors", cfg_obj(vec![("options_success_status", ConfigValue::Int(99))]))]), "cors", "below the minimum");
    assert_schema_err(&cfg_obj(vec![("cors", cfg_obj(vec![("options_success_status", ConfigValue::Int(600))]))]), "cors", "above the maximum");
    assert_schema_err(&cfg_obj(vec![("cors", cfg_obj(vec![("unknown_cors", ConfigValue::Bool(true))]))]), "cors", "unknown field \"unknown_cors\"");
    #[cfg(feature = "json")]
    {
      for origin in [OriginPolicy::Any, OriginPolicy::Reflect, OriginPolicy::Exact("https://a.test".into()), OriginPolicy::List(vec!["https://a.test".into(), "https://b.test".into()])] {
        let cfg = CorsConfig {
          origin,
          allowed_headers: Some(vec!["content-type".into()]),
          exposed_headers: vec!["x-trace".into()],
          credentials: true,
          max_age: Some(3600),
          preflight_continue: false,
          options_success_status: 200,
          ..CorsConfig::default()
        };
        let cv = cfg_obj(vec![("cors", json_to_cv(&serde_json::to_value(&cfg).unwrap()))]);
        assert!(schema.validate(&cv).is_ok());
      }
    }
  }
  #[cfg(not(feature = "cors"))]
  {
    assert_schema_err(&cfg_obj(vec![("cors", cfg_obj(vec![]))]), "cors", "unknown field \"cors\"");
  }

  #[cfg(feature = "rate-limit")]
  {
    let valid_rl = cfg_obj(vec![(
      "rate_limit",
      cfg_obj(vec![
        ("max", ConfigValue::Int(120)),
        ("window_ms", ConfigValue::Int(60_000)),
        ("max_keys", ConfigValue::Int(5_000)),
        ("add_headers", ConfigValue::Bool(true)),
        ("error_message", ConfigValue::String("Slow down".into())),
        ("trust_proxy", cfg_obj(vec![("hops", ConfigValue::Int(1))])),
      ]),
    )]);
    assert!(schema.validate(&valid_rl).is_ok());
    assert!(schema.validate(&cfg_obj(vec![("rate_limit", ConfigValue::Null)])).is_ok());
    assert_schema_err(&cfg_obj(vec![("rate_limit", cfg_obj(vec![("max", ConfigValue::Int(-1))]))]), "rate_limit", "below the minimum");
    assert_schema_err(&cfg_obj(vec![("rate_limit", cfg_obj(vec![("unknown_rl", ConfigValue::Bool(true))]))]), "rate_limit", "unknown field \"unknown_rl\"");
    #[cfg(feature = "json")]
    {
      use cordis_server::forwarded::TrustProxyConfig;
      use cordis_server::rate_limit::RateLimitConfig;
      for tp in [TrustProxyConfig::None, TrustProxyConfig::All(true), TrustProxyConfig::Hops(2), TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()])] {
        let cfg = RateLimitConfig { max: 50, window_ms: 10_000, max_keys: 256, add_headers: false, error_message: "Limited".into(), trust_proxy: tp, ..RateLimitConfig::default() };
        let cv = cfg_obj(vec![("rate_limit", json_to_cv(&serde_json::to_value(&cfg).unwrap()))]);
        assert!(schema.validate(&cv).is_ok());
      }
    }
  }
  #[cfg(not(feature = "rate-limit"))]
  {
    assert_schema_err(&cfg_obj(vec![("rate_limit", cfg_obj(vec![]))]), "rate_limit", "unknown field \"rate_limit\"");
  }

  #[cfg(feature = "static-files")]
  {
    let item = cfg_obj(vec![
      ("root", ConfigValue::String("./public".into())),
      ("index", ConfigValue::Array(vec![ConfigValue::String("index.html".into())])),
      ("dotfiles", ConfigValue::String("deny".into())),
      ("etag", ConfigValue::Bool(true)),
      ("max_age", ConfigValue::Int(3600)),
      ("spa_fallback", ConfigValue::String("index.html".into())),
      ("headers", cfg_obj(vec![("x-static", ConfigValue::String("1".into()))])),
      ("disposition", ConfigValue::String("attachment".into())),
      ("error_pages", cfg_obj(vec![("404", ConfigValue::String("404.html".into())), ("403", ConfigValue::String("403.html".into()))])),
    ]);
    assert!(schema.validate(&cfg_obj(vec![("static_files", item.clone())])).is_ok());
    assert!(schema.validate(&cfg_obj(vec![("static_files", ConfigValue::Array(vec![item]))])).is_ok());
    assert!(schema.validate(&cfg_obj(vec![("static_files", ConfigValue::Null)])).is_ok());
    assert_schema_err(
      &cfg_obj(vec![("static_files", cfg_obj(vec![("root", ConfigValue::String("./public".into())), ("disposition", ConfigValue::String("bogus".into()))]))]),
      "static_files",
      "value must be one of",
    );
    assert_schema_err(&cfg_obj(vec![("static_files", cfg_obj(vec![("root", ConfigValue::String(String::new()))]))]), "static_files", "root");
    assert_schema_err(
      &cfg_obj(vec![("static_files", cfg_obj(vec![("root", ConfigValue::String("./public".into())), ("unknown_sf", ConfigValue::Bool(true))]))]),
      "static_files",
      "unknown field \"unknown_sf\"",
    );
    #[cfg(feature = "json")]
    {
      use cordis_server::DispositionType;
      use cordis_server::static_files::{DotfilesPolicy, StaticConfig};
      let mut headers = BTreeMap::new();
      headers.insert("x-served-by".into(), "cordis".into());
      let mut error_pages = BTreeMap::new();
      error_pages.insert(404u16, "errors/404.html".into());
      error_pages.insert(403u16, "errors/403.html".into());
      for (df, disp) in [(DotfilesPolicy::Ignore, None), (DotfilesPolicy::Deny, Some(DispositionType::Inline)), (DotfilesPolicy::Allow, Some(DispositionType::Attachment))] {
        let mut cfg = StaticConfig::new("./assets");
        cfg.dotfiles = df;
        cfg.max_age = 86_400;
        cfg.immutable = true;
        cfg.precompressed = true;
        cfg.spa_fallback = Some("index.html".into());
        cfg.exclude = vec!["*.map".into()];
        cfg.headers = headers.clone();
        cfg.disposition = disp;
        cfg.error_pages = error_pages.clone();
        let single_cv = cfg_obj(vec![("static_files", json_to_cv(&serde_json::to_value(&cfg).unwrap()))]);
        let list_cv = cfg_obj(vec![("static_files", json_to_cv(&serde_json::to_value(vec![&cfg]).unwrap()))]);
        assert!(schema.validate(&single_cv).is_ok(), "static_files single {df:?} {disp:?}");
        assert!(schema.validate(&list_cv).is_ok(), "static_files list {df:?} {disp:?}");
        let roundtrip: StaticConfig = serde_json::from_value(serde_json::to_value(&cfg).unwrap()).unwrap();
        assert_eq!(roundtrip, cfg);
      }
    }
  }
  #[cfg(not(feature = "static-files"))]
  {
    assert_schema_err(&cfg_obj(vec![("static_files", cfg_obj(vec![("root", ConfigValue::String("./public".into()))]))]), "static_files", "unknown field \"static_files\"");
  }
}

#[cfg(all(feature = "static-files", feature = "compression"))]
#[tokio::test]
async fn static_files_precompressed_respects_directories_denied_paths_and_precompressed_only() {
  use std::sync::Arc;
  let comp = |enc, b: &[u8]| cordis_http::codec::compress_bytes(enc, b).unwrap();
  let (gz_arc, br_arc, zst_arc) =
    (comp(CompressionEncoding::Gzip, b"sibling-archive-payload"), comp(CompressionEncoding::Br, b"sibling-br-payload"), comp(CompressionEncoding::Zstd, b"sibling-zst-payload"));
  let (gz_app, gz_only) = (comp(CompressionEncoding::Gzip, b"console.log('precompressed');"), comp(CompressionEncoding::Gzip, b"only-compressed-asset"));

  let app = StaticApp::with_opts(
    "static-precomp-order",
    &[
      ("docs/index.html", b"<h1>Docs Index</h1>"),
      ("docs.gz", &gz_arc),
      ("docs.br", &br_arc),
      ("docs.zst", &zst_arc),
      ("secret.txt", b"top-secret"),
      ("secret.txt.gz", &gz_arc),
      ("app.js", b"console.log('plain');"),
      ("app.js.gz", &gz_app),
      ("only.txt.gz", &gz_only),
    ],
    Arc::new(HookedLocalFs::new().deny_suffix("/secret.txt")),
    no_comp_cfg(),
    |c| {
      c.precompressed = true;
      c.redirect = true;
    },
  )
  .await;

  for ae in ["gzip", "br", "zstd", "zstd, br, gzip"] {
    let r = send_ae(&app.server, "/docs", ae).await;
    assert_eq!((r.status, r.header("location").as_deref(), r.header("content-encoding")), (301, Some("/docs/"), None));
  }
  let idx = send_ae(&app.server, "/docs/", "gzip, br, zstd").await;
  assert_eq!((idx.status, idx.text().as_str(), idx.header("content-encoding")), (200, "<h1>Docs Index</h1>", None));
  let denied = send_ae(&app.server, "/secret.txt", "gzip").await;
  assert_eq!((denied.status, denied.header("content-encoding")), (403, None));
  assert_compressed_get(&app.server, "/app.js", CompressionEncoding::Gzip, b"console.log('precompressed');").await;
  let plain = send_get(&app.server, "/app.js").await;
  assert_eq!((plain.status, plain.header("content-encoding"), plain.text().as_str()), (200, None, "console.log('plain');"));
  assert_compressed_get(&app.server, "/only.txt", CompressionEncoding::Gzip, b"only-compressed-asset").await;
  app.dispose().await;
}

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

  check_gets(
    &srv,
    &[
      ("/orgs/acme/users/42", 200, "struct:acme:42"),
      ("/num/9001", 200, "u64:9001"),
      ("/str/hello%20world%25+1", 200, "str:hello world%+1"),
      ("/pair/widget/77", 200, "tuple:widget:77"),
      ("/opt", 200, "opt:None"),
      ("/opt/55", 200, "opt:Some(55)"),
      ("/nt/1234", 200, "nt:1234"),
      ("/role/admin", 200, "role:Admin"),
      ("/dup/first/sub/second", 200, "dup:second"),
      ("/map/k1/v2", 200, "map:k1=v2"),
    ],
  )
  .await;
  for bad in ["/num/not-a-number", "/pair/ok/bad", "/opt/abc", "/role/superuser", "/extra/a/1/c"] {
    let r = send_get(&srv, bad).await;
    assert!(r.status == 400 && r.text().contains("INVALID_PARAM"), "{bad}: {} {}", r.status, r.text());
  }
  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn request_decompression_codecs_extractors_stacked_overrides_and_security_bounds() {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct Payload {
    name: String,
    count: u32,
  }
  let comp = |enc, b: &[u8]| cordis_http::codec::compress_bytes(enc, b).unwrap();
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
      res.bytes(collect_stream(req.stream().await?).await);
      Ok(())
    })
    .unwrap();
  srv
    .on(&ctx, "POST", "/raw", |req, res| async move {
      res.bytes(req.raw_body_bytes().await?);
      Ok(())
    })
    .unwrap();
  srv
    .on_with_options(&ctx, "POST", "/opt-out", RouteOptions::new().with_request_decompression(false), |req, res| async move {
      res.bytes(req.body_bytes().await?);
      Ok(())
    })
    .unwrap();
  srv
    .on_with_options(&ctx, "POST", "/tiny-limit", RouteOptions::new().with_body_limit(BodyLimit::Bytes(128)), |req, res| async move {
      res.bytes(req.body_bytes().await?);
      Ok(())
    })
    .unwrap();

  let msg = b"hello transparent request decompression!".repeat(32);
  for enc in ALL_ENCS {
    let c = comp(enc, &msg);
    for path in ["/bytes", "/stream", "/string"] {
      let r = send(&srv, TestRequest::post(path).header("content-encoding", enc.as_str()).body(c.clone())).await;
      assert_eq!((r.status, r.body.as_slice()), (200, msg.as_slice()), "{path} {enc:?}");
    }
  }
  let rf =
    send(&srv, TestRequest::post("/form").header("content-type", "application/x-www-form-urlencoded").header("content-encoding", "gzip").body(comp(CompressionEncoding::Gzip, b"name=cordis&count=7")))
      .await;
  assert_eq!((rf.status, rf.text().as_str()), (200, "form:cordis:7"));
  let rp = send(
    &srv,
    TestRequest::post("/postcard").header("content-encoding", "zstd").body(comp(CompressionEncoding::Zstd, &cordis_http::to_postcard_bytes(&Payload { name: "cordis".into(), count: 7 }).unwrap())),
  )
  .await;
  assert_eq!((rp.status, rp.text().as_str()), (200, "pc:cordis:7"));
  #[cfg(feature = "json")]
  {
    let rj =
      send(&srv, TestRequest::post("/json").header("content-type", "application/json").header("content-encoding", "br").body(comp(CompressionEncoding::Br, br#"{"name":"cordis","count":7}"#))).await;
    assert_eq!((rj.status, rj.text().as_str()), (200, "json:cordis:7"));
  }
  let outer_br = comp(CompressionEncoding::Br, &comp(CompressionEncoding::Gzip, b"stacked-payload"));
  let r_stack = send(&srv, TestRequest::post("/string").header("content-encoding", "gzip, br").body(outer_br)).await;
  assert_eq!((r_stack.status, r_stack.text().as_str()), (200, "stacked-payload"));

  let gz_raw = comp(CompressionEncoding::Gzip, b"untouched");
  for path in ["/raw", "/opt-out"] {
    let r = send(&srv, TestRequest::post(path).header("content-encoding", "gzip").body(gz_raw.clone())).await;
    assert_eq!((r.status, r.body.as_slice()), (200, gz_raw.as_slice()));
  }
  let r_id = send(&srv, TestRequest::post("/string").header("content-encoding", "identity").body(b"plain-id".to_vec())).await;
  assert_eq!((r_id.status, r_id.text().as_str()), (200, "plain-id"));
  let r_415 = send(&srv, TestRequest::post("/bytes").header("content-encoding", "lz4").body(b"abc".to_vec())).await;
  assert_eq!((r_415.status, r_415.header("accept-encoding").as_deref()), (415, Some("gzip, deflate, br, zstd")));

  let small_bomb = comp(CompressionEncoding::Gzip, &vec![b'A'; 4096]);
  let ratio_bomb = comp(CompressionEncoding::Gzip, &vec![b'Z'; 200 * 1024]);
  assert!(small_bomb.len() < 128 && ratio_bomb.len() * 100 < 200 * 1024);
  for (path, ce, body, status, code) in [
    ("/bytes", "gzip", b"not-valid-gzip".to_vec(), 400, "INVALID_CONTENT_ENCODING"),
    ("/bytes", "gzip, gzip, gzip, gzip, gzip", gz_raw, 400, "INVALID_CONTENT_ENCODING"),
    ("/tiny-limit", "gzip", small_bomb, 413, "PAYLOAD_TOO_LARGE"),
    ("/bytes", "gzip", ratio_bomb, 413, "PAYLOAD_TOO_LARGE"),
  ] {
    let r = send(&srv, TestRequest::post(path).header("content-encoding", ce).body(body)).await;
    assert!(r.status == status && r.text().contains(code), "{path} {ce}: {} {}", r.status, r.text());
  }
  dispose(&ctx).await;

  let (ctx2, srv2) = start_with(|c| {
    c.compression = cordis_server::CompressionConfig::disabled();
    c.request_decompression = RequestDecompressionConfig { enabled: true, encodings: vec![CompressionEncoding::Gzip], max_decompression_ratio: 100, max_layers: 4 };
  })
  .await;
  srv2.handle(&ctx2, "POST", "/only-gz", |body: String| async move { body }).unwrap();
  let r_dis = send(&srv2, TestRequest::post("/only-gz").header("content-encoding", "br").body(comp(CompressionEncoding::Br, b"nope"))).await;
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
      res.bytes(req.body_bytes().await?);
      Ok(())
    })
    .unwrap();

  let forged_zstd: Vec<u8> = [&0xFD2F_B528u32.to_le_bytes()[..], &[0xA0], &(1u32 << 30).to_le_bytes(), &[0x11, 0x00, 0x00], b"hi"].concat();
  assert_eq!(forged_zstd.len(), 14);
  for path in ["/bounded", "/tiny"] {
    let r = send(&srv, TestRequest::post(path).header("content-encoding", "zstd").body(forged_zstd.clone())).await;
    let body = r.text();
    assert!(matches!(r.status, 400 | 413) && (body.contains("PAYLOAD_TOO_LARGE") || body.contains("INVALID_CONTENT_ENCODING")), "{path}: {} {body}", r.status);
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn automatic_options_exact_dynamic_custom_star_explicit_acl_and_cors() {
  let (ctx, srv) = start_no_comp().await;
  for (m, p, b) in
    [("GET", "/exact", "ok"), ("POST", "/exact", "ok"), ("PUT", "/items/:id", "ok"), ("PURGE", "/cache/:key", "ok"), ("GET", "/explicit", "get"), ("OPTIONS", "/explicit", "custom-options")]
  {
    text_route(&srv, &ctx, m, p, b);
  }
  for (path, status, body, allow) in [
    ("/exact", 204, "", Some("GET, HEAD, OPTIONS, POST")),
    ("/items/42", 204, "", Some("OPTIONS, PUT")),
    ("/cache/k1", 204, "", Some("OPTIONS, PURGE")),
    ("/explicit", 200, "custom-options", None),
    ("/does-not-exist", 404, "", None),
    ("*", 204, "", Some("GET, HEAD, OPTIONS, POST, PUT")),
  ] {
    let r = send(&srv, TestRequest::options(path)).await;
    assert_eq!(r.status, status, "OPTIONS {path}");
    if !body.is_empty() {
      assert_eq!(r.text(), body);
    } else if status == 204 {
      assert!(r.body.is_empty());
    }
    if allow.is_some() || status == 404 {
      assert_eq!(r.header("allow").as_deref(), allow);
    }
  }
  let star_inj = srv.inject(Request::options("*")).await;
  assert_eq!((star_inj.status, star_inj.headers.get_joined("allow").as_deref()), (204, Some("GET, HEAD, OPTIONS, POST, PUT")));
  dispose(&ctx).await;

  #[cfg(feature = "acl")]
  {
    let (acl_ctx, acl_srv) = start_no_comp().await;
    acl::register(&acl_ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["allowed.example".into()])), deny_hosts: vec![] }).unwrap();
    text_route(&acl_srv, &acl_ctx, "GET", "/secret", "ok");
    let blocked = send(&acl_srv, TestRequest::options("/secret").header("host", "evil.example")).await;
    assert_eq!((blocked.status, blocked.header("allow")), (404, None));
    let allowed = send(&acl_srv, TestRequest::options("/secret").header("host", "allowed.example")).await;
    assert_eq!((allowed.status, allowed.body.is_empty(), allowed.header("allow").as_deref()), (204, true, Some("GET, HEAD, OPTIONS")));
    dispose(&acl_ctx).await;
  }
  #[cfg(feature = "cors")]
  {
    let (cors_ctx, cors_srv) = start_no_comp().await;
    cors::register(&cors_ctx, CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), ..CorsConfig::default() }).unwrap();
    text_route(&cors_srv, &cors_ctx, "POST", "/submit", "ok");
    let pre = send(&cors_srv, TestRequest::options("/submit").header("origin", "https://app.example").header("access-control-request-method", "POST")).await;
    assert_eq!((pre.status, pre.header("access-control-allow-origin").as_deref()), (204, Some("https://app.example")));
    let plain_opt = send(&cors_srv, TestRequest::options("/submit")).await;
    assert_eq!((plain_opt.status, plain_opt.header("allow").as_deref()), (204, Some("OPTIONS, POST")));
    dispose(&cors_ctx).await;
  }
}

#[tokio::test]
async fn streaming_raw_body_bytes_enforces_body_limit_before_buffering() {
  use std::sync::Arc;
  use tokio::io::AsyncWriteExt;
  use tokio::sync::Notify;

  let entered = Arc::new(Notify::new());
  let (ctx, srv) = start_with(|c| {
    c.compression = cordis_server::CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(64);
  })
  .await;
  let entered_r = Arc::clone(&entered);
  srv
    .post_async(&ctx, "/raw", move |req, res| {
      let e = Arc::clone(&entered_r);
      async move {
        e.notify_one();
        res.bytes(req.raw_body_bytes().await?);
        Ok(())
      }
    })
    .unwrap();

  let head = b"POST /raw HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
  // Case 1: 32 + 32 == 64 succeeds
  let mut s1 = open_raw(&srv, &[head.as_slice(), b"20\r\n", &[b'a'; 32], b"\r\n"].concat()).await;
  timed(entered.notified(), "case 1").await;
  s1.write_all(&[b"20\r\n".as_slice(), &[b'b'; 32], b"\r\n0\r\n\r\n"].concat()).await.unwrap();
  s1.flush().await.unwrap();
  assert_eq!(read_keep_alive_response(&mut s1).await, (200, [[b'a'; 32].as_slice(), &[b'b'; 32]].concat()));

  // Cases 2 & 3: exceeding 64 bytes triggers immediate 413 without terminator
  for (first, second) in
    [([b"20\r\n".as_slice(), &[b'x'; 32], b"\r\n"].concat(), [b"28\r\n".as_slice(), &[b'y'; 40], b"\r\n"].concat()), (Vec::new(), [b"41\r\n".as_slice(), &[b'z'; 65], b"\r\n"].concat())]
  {
    let mut s = open_raw(&srv, &[head.as_slice(), &first].concat()).await;
    timed(entered.notified(), "case overflow").await;
    s.write_all(&second).await.unwrap();
    s.flush().await.unwrap();
    let (st, body) = read_keep_alive_response(&mut s).await;
    assert!(st == 413 && String::from_utf8_lossy(&body).contains("PAYLOAD_TOO_LARGE"));
  }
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
    assert_eq!(parse_ip(raw), Some(ip(expected)), "{raw:?}");
  }
  for invalid in [
    "", "   ", "\t", "\"\"", "\u{00a0}127.0.0.1", "127.0.0.1\u{00a0}", "\n127.0.0.1", "127.0.0.1\r", "01.2.3.4", "127.0.0.01", "256.0.0.1", "1.2.3", "1.2.3.4.5", "127.0.0.1:", "127.0.0.1:65536",
    "127.0.0.1:+80", "127.0.0.1:80abc", "[127.0.0.1]", "[127.0.0.1]:80", "[::1", "::1]", "[]", "[::1]extra", "[::1]:", "[::1]:65536", "[::1]:+80", "[::1]:80extra", "[::1]:abc", "[::1][::2]",
    "[fe80::1%1]:8080", "fe80::1%1", "1::2::3", "2001:db8:::1", "2001:db8::gggg",
  ] {
    assert_eq!(parse_ip(invalid), None, "{invalid:?}");
  }
  let matcher = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]).compile();
  assert_eq!(matcher.resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9:1234, [::ffff:10.0.0.2]:8080")), ip("203.0.113.9"));
  assert_eq!(matcher.resolve_client_ip(ip("127.0.0.1"), Some("203.0.113.9, [fe80::1%1]:8080, 10.0.0.2")), ip("10.0.0.2"));
}

#[tokio::test]
async fn error_json_wire_format_escapes_special_chars_for_problem_details_and_legacy() {
  use crate::common::expected_error_ct;
  use cordis_server::{ErrorFormat, HttpError, ServerError};
  let tricky = "bad \"quote\" \\slash\\\x08\x0c\n\r\t\x00\x1f café 🚀";
  #[cfg(feature = "json")]
  let escaped = r#"bad \"quote\" \\slash\\\b\f\n\r\t\u0000\u001f café 🚀"#;
  for (format, expose) in [(ErrorFormat::ProblemDetails, false), (ErrorFormat::Legacy, true)] {
    let ct = expected_error_ct(format);
    let (ctx, srv) = in_mem(ServerConfig { error_format: format, expose_internal_errors: expose, ..no_comp_cfg() });
    get_sync(&srv, &ctx, "/with-code", move |_, _| Err(HttpError::new(422, Some(tricky)).with_code("E\"\\1\n").into()));
    get_sync(&srv, &ctx, "/no-code", |_, _| Err(HttpError::new(404, Some("plain not found")).into()));
    get_sync(&srv, &ctx, "/internal", |_, _| Err(ServerError::internal("secret\t\"boom\"")));
    #[cfg(feature = "json")]
    {
      let (exp1, exp2, exp3) = match format {
        ErrorFormat::ProblemDetails => (
          format!(r#"{{"type":"about:blank","title":"Unprocessable Entity","status":422,"detail":"{escaped}","code":"E\"\\1\n"}}"#),
          r#"{"type":"about:blank","title":"Not Found","status":404,"detail":"plain not found"}"#,
          r#"{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"Internal Server Error","code":"INTERNAL_ERROR"}"#,
        ),
        ErrorFormat::Legacy => (
          format!(r#"{{"status":422,"message":"{escaped}","code":"E\"\\1\n"}}"#),
          r#"{"status":404,"message":"plain not found"}"#,
          r#"{"status":500,"message":"secret\t\"boom\"","code":"INTERNAL_ERROR"}"#,
        ),
      };
      for (p, st, exp) in [("/with-code", 422, exp1.as_str()), ("/no-code", 404, exp2), ("/internal", 500, exp3)] {
        let r = srv.inject(Request::get(p)).await;
        assert_eq!((r.status, r.headers.get("content-type")), (st, Some(ct)));
        assert_eq!(r.into_text().await.unwrap(), exp);
      }
    }
    #[cfg(not(feature = "json"))]
    {
      use crate::common::{DecodedLegacyError, DecodedProblemDetailsError};
      use cordis_integrity::codec::decode_postcard_bounded;
      for (p, st, exp_title, exp_msg, exp_code) in [
        ("/with-code", 422u16, "Unprocessable Entity", tricky, Some("E\"\\1\n")),
        ("/no-code", 404, "Not Found", "plain not found", None),
        ("/internal", 500, "Internal Server Error", if expose { "secret\t\"boom\"" } else { "Internal Server Error" }, Some("INTERNAL_ERROR")),
      ] {
        let r = srv.inject(Request::get(p)).await;
        assert_eq!((r.status, r.headers.get("content-type")), (st, Some(ct)));
        let raw = r.bytes().await.unwrap();
        match format {
          ErrorFormat::Legacy => {
            assert_eq!(decode_postcard_bounded::<DecodedLegacyError>(&raw).unwrap(), DecodedLegacyError { status: st, message: exp_msg.into(), code: exp_code.map(str::to_owned) })
          }
          ErrorFormat::ProblemDetails => assert_eq!(
            decode_postcard_bounded::<DecodedProblemDetailsError>(&raw).unwrap(),
            DecodedProblemDetailsError { kind: "about:blank".into(), title: exp_title.into(), status: st, detail: exp_msg.into(), code: exp_code.map(str::to_owned) }
          ),
        }
      }
    }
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
  let inner = Arc::new(|State(app): State<AppTag>, Extension(tag): Extension<MwTag>, req: Request| async move {
    let (hdr, cookie, body) = (req.header("x-mw").unwrap_or_default().into_owned(), req.cookies().get("sid").cloned().unwrap_or_default(), req.body_bytes().await?);
    Ok::<_, cordis_server::ServerError>(format!("state={};ext={};hdr={hdr};cookie={cookie};len={};head={};tail={}", app.0, tag.0, body.len(), body[0] as char, body[body.len() - 1] as char))
  });
  server
    .post(
      &ctx,
      "/stream",
      async_middleware(move |req, res, _| {
        let h = Arc::clone(&inner);
        async move {
          assert_eq!(req.cookies().get("sid").map(String::as_str), Some("old"));
          req.insert_ext(MwTag("mw-ext"));
          h.call(req.with_header("x-mw", "injected").with_header("cookie", "sid=new"), res).await
        }
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let mut payload = vec![b'a'; 70 * 1024];
  payload[0] = b'S';
  *payload.last_mut().unwrap() = b'E';
  let resp = send(&server, TestRequest::post("/stream").header("cookie", "sid=old").body(payload)).await;
  assert_eq!((resp.status, resp.text()), (200, format!("state=prod-state;ext=mw-ext;hdr=injected;cookie=new;len={};head=S;tail=E", 70 * 1024)));

  let orig = Request::post("/buf").with_body(b"original".to_vec());
  let mutated = orig.clone().with_body(b"changed".to_vec());
  assert_eq!((orig.body_bytes().await.unwrap().as_ref(), mutated.body_bytes().await.unwrap().as_ref()), (b"original".as_slice(), b"changed".as_slice()));
  let req = Request::get("/c").with_header("cookie", "k=v1");
  assert_eq!(req.cookies().get("k").map(String::as_str), Some("v1"));
  assert_eq!(req.with_header("cookie", "k=v2").cookies().get("k").map(String::as_str), Some("v2"));
  dispose(&ctx).await;
}

#[tokio::test]
async fn route_check_bail_returns_405_and_auto_options() {
  use cordis_server::{RouteKind, RouteOptions, async_middleware};
  let (ctx, srv) = in_mem(no_comp_cfg());
  for (m, p, b) in [
    ("GET", "/items", "get-items"),
    ("POST", "/items", "post-items"),
    ("GET", "/dyn/:id", "get-dyn"),
    ("POST", "/dyn/:id", "post-dyn"),
    ("OPTIONS", "/opt", "explicit-opt"),
    ("POST", "/opt", "post-opt"),
    ("POST", "/pass", "post-pass"),
  ] {
    text_route(&srv, &ctx, m, p, b);
  }
  srv.get(&ctx, "/pass", async_middleware(|_, _, _| async { Ok(None) }), RouteOptions::new()).unwrap();

  let bail_get_and_opt = on_route_check(&ctx, |p| {
    let RouteKind::Http { ref method } = p.route.kind;
    let is_pass = matches!(&p.route.pattern, cordis_server::RoutePatternDescriptor::Pattern { full_pattern, .. } if full_pattern == "/pass");
    Ok((!is_pass && (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("OPTIONS"))).then_some(true))
  });
  for req in [Request::get("/items"), Request::get("/dyn/42")] {
    let r = srv.inject(req).await;
    assert_eq!((r.status, r.headers.get("allow")), (405, Some("OPTIONS, POST")));
  }
  text_route(&srv, &ctx, "GET", "/items", "get-items-2");
  let r_multi = srv.inject(Request::get("/items")).await;
  assert_eq!((r_multi.status, r_multi.headers.get("allow")), (405, Some("OPTIONS, POST")));
  let r_opt = srv.inject(Request::options("/opt")).await;
  assert_eq!((r_opt.status, r_opt.headers.get("allow")), (204, Some("OPTIONS, POST")));
  assert!(r_opt.bytes().await.unwrap().is_empty());
  assert_eq!(srv.inject(Request::get("/pass")).await.status, 404);
  drop(bail_get_and_opt);
  let _bail_all = on_route_check(&ctx, |_| Ok(Some(true)));
  assert_eq!(srv.inject(Request::get("/items")).await.status, 404);
  dispose(&ctx).await;
}

#[tokio::test]
async fn zero_body_limit_rejects_non_empty_buffered_and_streamed_and_restores_override_guard() {
  use cordis_server::{BodyLimit, RouteOptions, async_handler, async_middleware};
  use futures_util::StreamExt;

  let (ctx, srv) = in_mem({
    let mut c = no_comp_cfg();
    c.body_limit = BodyLimit::Bytes(0);
    c
  });
  srv
    .on(&ctx, "POST", "/buf", |req, res| async move {
      let b = req.body_bytes().await?;
      res.text(format!("len={}", b.len()));
      Ok(())
    })
    .unwrap();
  srv
    .on(&ctx, "POST", "/stream", |req, res| async move {
      let mut s = req.stream().await?;
      let mut n = 0usize;
      while let Some(c) = s.next().await {
        n += c?.len();
      }
      res.text(format!("len={n}"));
      Ok(())
    })
    .unwrap();
  srv
    .post(
      &ctx,
      "/unlimited",
      async_handler(|req, res| async move {
        let b = req.body_bytes().await?;
        res.text(format!("len={}", b.len()));
        Ok(())
      }),
      RouteOptions::new().with_body_limit(BodyLimit::Unlimited),
    )
    .unwrap();

  // Empty bodies are allowed under BodyLimit::Bytes(0).
  let r_empty_buf = srv.inject(Request::post("/buf")).await;
  assert_eq!((r_empty_buf.status, r_empty_buf.into_text().await.unwrap().as_str()), (200, "len=0"));
  let r_empty_stream = srv.inject(Request::post("/stream")).await;
  assert_eq!((r_empty_stream.status, r_empty_stream.into_text().await.unwrap().as_str()), (200, "len=0"));

  // Non-empty buffered and streamed bodies are rejected with 413 under BodyLimit::Bytes(0).
  assert_eq!(srv.inject(Request::post("/buf").with_body(b"x".to_vec())).await.status, 413);
  assert_eq!(srv.inject(Request::post("/stream").with_body(b"x".to_vec())).await.status, 413);
  // Route override to Unlimited succeeds even when server default is Bytes(0).
  let r_unlim = srv.inject(Request::post("/unlimited").with_body(b"hello".to_vec())).await;
  assert_eq!((r_unlim.status, r_unlim.into_text().await.unwrap().as_str()), (200, "len=5"));

  // Direct Request::with_body_limit(BodyLimit::Bytes(0)) enforces 0 bytes.
  let direct_zero = Request::post("/direct").with_body_limit(BodyLimit::Bytes(0)).with_body(b"a".to_vec());
  assert!(matches!(direct_zero.body_bytes().await, Err(cordis_server::ServerError::Http(ref h)) if h.status == 413));
  let direct_empty = Request::post("/direct").with_body_limit(BodyLimit::Bytes(0));
  assert!(direct_empty.body_bytes().await.unwrap().is_empty());
  dispose(&ctx).await;

  // TCP streamed body + RequestOverrideGuard restoration test.
  let (ctx2, srv2) = start_with(|c| {
    c.workers = Some(1);
    c.compression = cordis_server::CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(32);
  })
  .await;
  srv2
    .post(
      &ctx2,
      "/zero-route",
      async_handler(|req, res| async move {
        let mut s = req.stream().await?;
        let mut n = 0usize;
        while let Some(c) = s.next().await {
          n += c?.len();
        }
        res.text(format!("len={n}"));
        Ok(())
      }),
      RouteOptions::new().with_body_limit(BodyLimit::Bytes(0)),
    )
    .unwrap();
  // First route sets Bytes(0), calls next(), then second route (default 32 bytes) reads body.
  // After second route returns, first route's guard still holds Bytes(0), and after chain finishes,
  // global on_send/caller sees restored limit. We also test guard drop by having first route
  // pass through without reading, and a sibling fallback with Bytes(0) that does NOT finalize.
  srv2.post(&ctx2, "/restore-chain", async_middleware(|_req, _res, next| async move { next.run().await }), RouteOptions::new().with_body_limit(BodyLimit::Bytes(0))).unwrap();
  srv2
    .post(
      &ctx2,
      "/restore-chain",
      async_handler(|req, res| async move {
        let b = req.body_bytes().await?;
        res.text(format!("restored={}", b.len()));
        Ok(())
      }),
      RouteOptions::new(),
    )
    .unwrap();
  // Middleware verifies limit is restored after route with Bytes(0) completes without reading body.
  srv2
    .wrap(&ctx2, |req, res, next| async move {
      let out = next.run().await?;
      if req.path() == "/mw-after-zero" {
        let b = req.body_bytes().await?;
        res.text(format!("after={}", b.len()));
      }
      Ok(out)
    })
    .unwrap();
  srv2
    .post(
      &ctx2,
      "/mw-after-zero",
      async_handler(|_req, res| async move {
        res.text("inner");
        Ok(())
      }),
      RouteOptions::new().with_body_limit(BodyLimit::Bytes(0)),
    )
    .unwrap();

  let r_tcp_zero_nonempty = send(&srv2, TestRequest::post("/zero-route").body(vec![b'z'; 128 * 1024])).await;
  assert_eq!(r_tcp_zero_nonempty.status, 413);
  let r_tcp_zero_empty = send(&srv2, TestRequest::post("/zero-route")).await;
  assert_eq!((r_tcp_zero_empty.status, r_tcp_zero_empty.text().as_str()), (200, "len=0"));
  let r_chain = send(&srv2, TestRequest::post("/restore-chain").body(b"12345".to_vec())).await;
  assert_eq!((r_chain.status, r_chain.text().as_str()), (200, "restored=5"));
  let r_mw_after = send(&srv2, TestRequest::post("/mw-after-zero").body(b"123456".to_vec())).await;
  assert_eq!((r_mw_after.status, r_mw_after.text().as_str()), (200, "after=6"));
  dispose(&ctx2).await;
}

#[tokio::test]
async fn if_none_match_quote_aware_etag_parsing_and_static_files_304() {
  use cordis_server::{Headers, http::is_fresh};

  let mk = |inm: &str| {
    let mut h = Headers::new();
    h.set("if-none-match", inm);
    h
  };

  // Strong and weak quoted ETags containing commas.
  assert!(is_fresh(&mk(r#""v1,2""#), Some(r#""v1,2""#), None));
  assert!(is_fresh(&mk(r#"W/"a,b""#), Some(r#""a,b""#), None));
  assert!(is_fresh(&mk(r#""a,b""#), Some(r#"W/"a,b""#), None));
  assert!(!is_fresh(&mk(r#""v1,2""#), Some(r#""v1""#), None));
  assert!(!is_fresh(&mk(r#""v1,2""#), Some(r#""2""#), None));

  // Multi-ETag lists with mixed commas, weak prefixes, and HTTP OWS.
  assert!(is_fresh(&mk(" \"x,1\" ,\t W/\"a,b,c\" , \"z\" "), Some(r#""a,b,c""#), None));
  assert!(is_fresh(&mk(r#""first,tag", "second,tag""#), Some(r#""second,tag""#), None));
  assert!(!is_fresh(&mk(r#""first,tag", "second,tag""#), Some(r#""tag""#), None));

  // Trailing and repeated commas.
  assert!(is_fresh(&mk(r#",, "a,b" , ,"#), Some(r#""a,b""#), None));
  assert!(!is_fresh(&mk(",,,"), Some(""), None));

  // Wildcard '*'.
  assert!(is_fresh(&mk("*"), Some(r#""any,etag""#), None));
  assert!(is_fresh(&mk(" * "), None, None));

  // Malformed unclosed quotes must not panic or produce false matches.
  assert!(!is_fresh(&mk(r#""unclosed,etag"#), Some(r#""unclosed,etag"#), None));
  assert!(!is_fresh(&mk(r#""a", "unclosed, "b""#), Some(r#""b""#), None));
  assert!(is_fresh(&mk(r#""a,1", "unclosed"#), Some(r#""a,1""#), None));

  #[cfg(feature = "static-files")]
  {
    let app = StaticApp::with_opts("etag-304-test", &[("hello.txt", b"hello static 304")], std::sync::Arc::new(HookedLocalFs::new()), no_comp_cfg(), |_| {}).await;
    let first = send_get(&app.server, "/hello.txt").await;
    assert_eq!(first.status, 200);
    let etag = first.header("etag").expect("static file etag");
    let cond_list = format!(r#""other,1", {etag}, W/"another,2""#);
    let second = send(&app.server, TestRequest::get("/hello.txt").header("if-none-match", cond_list)).await;
    assert_eq!(second.status, 304);
    app.dispose().await;
  }
}

#[tokio::test]
async fn route_group_layered_scoped_state_and_from_ref_derivation() {
  use cordis_server::{FromRef, RouteOptions, ServerError, State, async_middleware};

  #[derive(Clone, Debug, PartialEq, Eq)]
  struct Tenant(&'static str);
  #[derive(Clone, Debug, PartialEq, Eq)]
  struct GlobalTag(&'static str);
  #[derive(Clone, Debug, PartialEq, Eq)]
  struct AppConfig {
    auth_key: &'static str,
    rate_policy: &'static str,
  }
  #[derive(Clone, Debug, PartialEq, Eq)]
  struct AuthConfig(&'static str);
  #[derive(Clone, Debug, PartialEq, Eq)]
  struct RatePolicy(&'static str);

  impl FromRef<AppConfig> for AuthConfig {
    fn from_ref(input: &AppConfig) -> Self {
      Self(input.auth_key)
    }
  }
  impl FromRef<AppConfig> for RatePolicy {
    fn from_ref(input: &AppConfig) -> Self {
      Self(input.rate_policy)
    }
  }

  let (ctx, srv) = in_mem(no_comp_cfg());
  srv.with_state(GlobalTag("global-v0")).with_state(AppConfig { auth_key: "global-auth", rate_policy: "global-rate" }).derive_state::<AppConfig, AuthConfig>().unwrap();

  // Sibling groups with distinct values of the same type `Tenant`.
  let v1 = srv
    .group(&ctx, "/v1")
    .with_state(Tenant("v1"))
    .pre_handler(|req, res| async move {
      if let Some(t) = req.state::<Tenant>() {
        res.set_header("x-pre-tenant", t.0);
      }
      Ok(None)
    })
    .on_send(|req, res| async move {
      if let Some(t) = req.state::<Tenant>() {
        res.set_header("x-send-tenant", t.0);
      }
      Ok(())
    });
  let v2 = srv.group(&ctx, "/v2").with_state(Tenant("v2"));

  v1.handle("GET", "/info", |State(t): State<Tenant>, State(g): State<GlobalTag>, State(a): State<AuthConfig>| async move { format!("{}:{}:{}", t.0, g.0, a.0) }).unwrap();
  v1.fallback_async(|req, res| async move {
    let t = req.state::<Tenant>().map_or("none", |v| v.0);
    res.status(404).text(format!("fb:{t}"));
    Ok(())
  })
  .unwrap();
  v1.on_error(|_err, req, res| async move {
    let t = req.state::<Tenant>().map_or("none", |v| v.0);
    res.status(418).text(format!("err:{t}"));
    Ok(())
  })
  .unwrap();
  v1.get_async("/boom", |_req, _res| async move { Err(ServerError::bad_request("fail")) }).unwrap();

  v2.handle("GET", "/info", |State(t): State<Tenant>, State(g): State<GlobalTag>| async move { format!("{}:{}", t.0, g.0) }).unwrap();

  // Nested group: inherits parent state, derives sub-state via FromRef, shadows RatePolicy in child.
  let api = srv.group(&ctx, "/api").with_state(AppConfig { auth_key: "api-auth", rate_policy: "api-rate" }).derive_state::<AppConfig, AuthConfig>().unwrap().with_state(RatePolicy("parent-rate"));
  let child = api.group("/child").with_state(RatePolicy("child-rate"));

  api
    .on("GET", "/parent", |req, res| async move {
      let auth = req.state::<AuthConfig>().unwrap().0;
      let rate = req.state::<RatePolicy>().unwrap().0;
      let derived_rate = req.state_from::<AppConfig, RatePolicy>().unwrap().0;
      let global = req.state::<GlobalTag>().unwrap().0;
      assert!(req.has_state::<AuthConfig>() && req.has_state::<GlobalTag>() && !req.has_state::<Tenant>());
      res.text(format!("{auth}|{rate}|{derived_rate}|{global}"));
      Ok(())
    })
    .unwrap();
  child
    .on("GET", "/check", |req, res| async move {
      let auth = req.state::<AuthConfig>().unwrap().0;
      let rate = req.state::<RatePolicy>().unwrap().0;
      let derived_auth = req.state_from::<AppConfig, AuthConfig>().unwrap().0;
      let global = req.state::<GlobalTag>().unwrap().0;
      res.text(format!("{auth}|{rate}|{derived_auth}|{global}"));
      Ok(())
    })
    .unwrap();

  // `next()` chain isolation: group A calls next(), must not leak Tenant("chain-a") to unscoped or group B route.
  let chain_a = srv.group(&ctx, "/chain").with_state(Tenant("chain-a"));
  let chain_b = srv.group(&ctx, "/chain").with_state(Tenant("chain-b"));
  chain_a
    .get(
      "/step",
      async_middleware(|req, res, next| async move {
        res.set_header("x-first", req.state::<Tenant>().map_or("none", |t| t.0));
        next.run().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  chain_b
    .get(
      "/step",
      async_middleware(|req, res, next| async move {
        res.set_header("x-second", req.state::<Tenant>().map_or("none", |t| t.0));
        next.run().await
      }),
      RouteOptions::new(),
    )
    .unwrap();
  srv
    .get(
      &ctx,
      "/chain/step",
      async_middleware(|req, res, _next| async move {
        let seen = req.state::<Tenant>().map_or("none", |t| t.0);
        res.text(format!("third={seen}"));
        Ok(None)
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Global route must not see any group-scoped Tenant.
  srv
    .get_async(&ctx, "/global", |req, res| async move {
      res.batch(|b| {
        b.set_header("x-batch", "ok").text(format!("has_tenant={}:auth={}", req.has_state::<Tenant>(), req.state::<AuthConfig>().unwrap().0));
      });
      assert!(res.is_finalized());
      Ok(())
    })
    .unwrap();

  let r_v1 = srv.inject(Request::get("/v1/info")).await;
  assert_eq!((r_v1.status, r_v1.headers.get("x-pre-tenant"), r_v1.headers.get("x-send-tenant")), (200, Some("v1"), Some("v1")));
  assert_eq!(r_v1.into_text().await.unwrap(), "v1:global-v0:global-auth");
  let r_v2 = srv.inject(Request::get("/v2/info")).await;
  assert_eq!((r_v2.status, r_v2.into_text().await.unwrap().as_str()), (200, "v2:global-v0"));
  let r_fb = srv.inject(Request::get("/v1/missing")).await;
  assert_eq!((r_fb.status, r_fb.into_text().await.unwrap().as_str()), (404, "fb:v1"));
  let r_err = srv.inject(Request::get("/v1/boom")).await;
  assert_eq!((r_err.status, r_err.into_text().await.unwrap().as_str()), (418, "err:v1"));

  let r_parent = srv.inject(Request::get("/api/parent")).await;
  assert_eq!((r_parent.status, r_parent.into_text().await.unwrap().as_str()), (200, "api-auth|parent-rate|api-rate|global-v0"));
  let r_child = srv.inject(Request::get("/api/child/check")).await;
  assert_eq!((r_child.status, r_child.into_text().await.unwrap().as_str()), (200, "api-auth|child-rate|api-auth|global-v0"));

  let r_chain = srv.inject(Request::get("/chain/step")).await;
  assert_eq!((r_chain.status, r_chain.headers.get("x-first"), r_chain.headers.get("x-second")), (200, Some("chain-a"), Some("chain-b")));
  assert_eq!(r_chain.into_text().await.unwrap(), "third=none");

  let r_global = srv.inject(Request::get("/global")).await;
  assert_eq!((r_global.status, r_global.headers.get("x-batch")), (200, Some("ok")));
  assert_eq!(r_global.into_text().await.unwrap(), "has_tenant=false:auth=global-auth");

  dispose(&ctx).await;
}

#[tokio::test]
async fn derive_state_fails_fast_and_scoped_error_hooks_preserve_params_and_isolation() {
  use cordis_server::{FromRef, ServerError};

  #[derive(Clone)]
  struct MissingOuter;
  #[derive(Clone)]
  struct DerivedFromMissing;
  impl FromRef<MissingOuter> for DerivedFromMissing {
    fn from_ref(_: &MissingOuter) -> Self {
      Self
    }
  }
  #[derive(Clone)]
  struct ServerOuter(&'static str);
  #[derive(Clone)]
  struct DerivedFromServer(&'static str);
  impl FromRef<ServerOuter> for DerivedFromServer {
    fn from_ref(outer: &ServerOuter) -> Self {
      Self(outer.0)
    }
  }
  #[derive(Clone)]
  struct ScopeTag(&'static str);

  let (ctx, srv) = in_mem(no_comp_cfg());
  let missing_name = std::any::type_name::<MissingOuter>();

  // 1. Server::derive_state and RouteGroup::derive_state fail fast naming the missing Outer type.
  assert_internal_err(srv.derive_state::<MissingOuter, DerivedFromMissing>(), missing_name);
  assert_internal_err(srv.group(&ctx, "/missing").derive_state::<MissingOuter, DerivedFromMissing>(), missing_name);

  // 2. RouteGroup::derive_state resolves Outer from Server when absent on RouteGroup.
  srv.with_state(ServerOuter("from-server"));
  let derived_grp = srv.group(&ctx, "/derived").derive_state::<ServerOuter, DerivedFromServer>().unwrap();
  derived_grp
    .get_async("/check", |req, res| async move {
      res.text(req.state::<DerivedFromServer>().unwrap().0);
      Ok(())
    })
    .unwrap();
  let r = srv.inject(Request::get("/derived/check")).await;
  assert_eq!((r.status, r.into_text().await.unwrap().as_str()), (200, "from-server"));

  // 3. RouteGroup::on_error reads matched path params on single-match routes (with and without scoped state),
  //    and scoped on_error hooks are isolated from global Server::on_error (no scoped state leak).
  let trace = TraceLog::new();
  let t_global = trace.clone();
  srv
    .on_error(&ctx, move |_err, req, res| {
      let t = t_global.clone();
      async move {
        let leaked = req.state::<ScopeTag>().map_or("none", |s| s.0);
        let id = req.param("id").unwrap_or("none");
        t.push(format!("global:tag={leaked}:id={id}"));
        res.status(502).text(format!("global:tag={leaked}:id={id}"));
        Ok(())
      }
    })
    .unwrap();

  let handled_grp = srv.group(&ctx, "/items").with_state(ScopeTag("items-scope"));
  handled_grp.get_async("/:id", |_req, _res| async move { Err(ServerError::bad_request("item-err")) }).unwrap();
  let t_items = trace.clone();
  handled_grp
    .on_error(move |_err, req, res| {
      let t = t_items.clone();
      async move {
        let tag = req.state::<ScopeTag>().map_or("none", |s| s.0);
        let id = req.param("id").unwrap_or("none");
        t.push(format!("scoped:tag={tag}:id={id}"));
        res.status(418).text(format!("scoped:tag={tag}:id={id}"));
        Ok(())
      }
    })
    .unwrap();

  // Bubbling scoped hook (does not finalize) -> global on_error runs and must NOT see ScopeTag.
  let bubble_grp = srv.group(&ctx, "/bubble").with_state(ScopeTag("bubble-scope"));
  bubble_grp.get_async("/:id", |_req, _res| async move { Err(ServerError::bad_request("bubble-err")) }).unwrap();
  let t_bubble = trace.clone();
  bubble_grp
    .on_error(move |_err, req, _res| {
      let t = t_bubble.clone();
      async move {
        let tag = req.state::<ScopeTag>().map_or("none", |s| s.0);
        let id = req.param("id").unwrap_or("none");
        t.push(format!("bubble-scoped:tag={tag}:id={id}"));
        Ok(())
      }
    })
    .unwrap();

  // Outside group prefix -> only global on_error runs.
  srv.get_async(&ctx, "/plain/:id", |_req, _res| async move { Err(ServerError::bad_request("plain-err")) }).unwrap();

  trace.clear();
  let r_item = srv.inject(Request::get("/items/42")).await;
  assert_eq!((r_item.status, r_item.into_text().await.unwrap().as_str()), (418, "scoped:tag=items-scope:id=42"));
  assert_eq!(trace.snapshot(), vec!["scoped:tag=items-scope:id=42"]);

  trace.clear();
  let r_bubble = srv.inject(Request::get("/bubble/99")).await;
  assert_eq!((r_bubble.status, r_bubble.into_text().await.unwrap().as_str()), (502, "global:tag=none:id=99"));
  assert_eq!(trace.snapshot(), vec!["bubble-scoped:tag=bubble-scope:id=99", "global:tag=none:id=99"]);

  trace.clear();
  let r_plain = srv.inject(Request::get("/plain/7")).await;
  assert_eq!((r_plain.status, r_plain.into_text().await.unwrap().as_str()), (502, "global:tag=none:id=7"));
  assert_eq!(trace.snapshot(), vec!["global:tag=none:id=7"]);

  dispose(&ctx).await;
}

#[tokio::test]
async fn server_route_check_event_sees_scoped_state_across_dispatch_paths() {
  use cordis_server::ServerRouteCheckEvent;
  #[derive(Clone)]
  struct CheckScope(&'static str);

  let (ctx, srv) = in_mem(no_comp_cfg());
  let seen = TraceLog::new();
  let s = seen.clone();
  let _hook = ctx
    .on_default::<ServerRouteCheckEvent, _>(move |p| {
      let tag = p.req.state::<CheckScope>().map_or("none", |v| v.0);
      let id = p.req.param("id").unwrap_or("-");
      s.push(format!("{tag}:{}:{id}", p.req.path()));
      Ok(Some(tag == "blocked"))
    })
    .unwrap();

  // Single-match route with scoped state
  let allowed = srv.group(&ctx, "/ok").with_state(CheckScope("allowed"));
  allowed
    .get_async("/:id", |req, res| async move {
      res.text(format!("ok:{}", req.param("id").unwrap_or("-")));
      Ok(())
    })
    .unwrap();

  // Blocked group (single-match) + fallback with scoped state
  let blocked = srv.group(&ctx, "/deny").with_state(CheckScope("blocked"));
  blocked
    .get_async("/:id", |_req, res| async move {
      res.text("should-not-run");
      Ok(())
    })
    .unwrap();
  let fb_grp = srv.group(&ctx, "/deny").with_state(CheckScope("fb-allowed"));
  fb_grp
    .fallback_async(|req, res| async move {
      res.status(404).text(format!("fb:{}", req.state::<CheckScope>().map_or("none", |v| v.0)));
      Ok(())
    })
    .unwrap();

  // Multi-match chain: first bailed by scoped state, second allowed
  let chain_deny = srv.group(&ctx, "/multi").with_state(CheckScope("blocked"));
  chain_deny
    .get_async("/item", |_req, res| async move {
      res.text("deny");
      Ok(())
    })
    .unwrap();
  let chain_ok = srv.group(&ctx, "/multi").with_state(CheckScope("chain-ok"));
  chain_ok
    .get_async("/item", |req, res| async move {
      res.text(req.state::<CheckScope>().unwrap().0);
      Ok(())
    })
    .unwrap();

  // Unscoped route sees "none"
  srv
    .get_async(&ctx, "/unscoped", |_req, res| async move {
      res.text("unscoped");
      Ok(())
    })
    .unwrap();

  seen.clear();
  let r1 = srv.inject(Request::get("/ok/12")).await;
  assert_eq!((r1.status, r1.into_text().await.unwrap().as_str()), (200, "ok:12"));
  assert_eq!(seen.snapshot(), vec!["allowed:/ok/12:12"]);

  seen.clear();
  let r2 = srv.inject(Request::get("/deny/55")).await;
  assert_eq!((r2.status, r2.into_text().await.unwrap().as_str()), (404, "fb:fb-allowed"));
  assert_eq!(seen.snapshot(), vec!["blocked:/deny/55:55", "fb-allowed:/deny/55:-"]);

  seen.clear();
  let r3 = srv.inject(Request::get("/multi/item")).await;
  assert_eq!((r3.status, r3.into_text().await.unwrap().as_str()), (200, "chain-ok"));
  assert_eq!(seen.snapshot(), vec!["blocked:/multi/item:-", "chain-ok:/multi/item:-"]);

  seen.clear();
  let r4 = srv.inject(Request::get("/unscoped")).await;
  assert_eq!((r4.status, r4.into_text().await.unwrap().as_str()), (200, "unscoped"));
  assert_eq!(seen.snapshot(), vec!["none:/unscoped:-"]);

  // Other-methods / 405 path also passes scoped state to ServerRouteCheckEvent
  seen.clear();
  let r5 = srv.inject(Request::post("/ok/12")).await;
  assert_eq!((r5.status, r5.headers.get("allow")), (405, Some("GET, HEAD, OPTIONS")));
  assert_eq!(seen.snapshot(), vec!["allowed:/ok/12:12"]);

  dispose(&ctx).await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn http2_early_reject_and_response_strip_forbidden_connection_headers() {
  let (ctx, srv, cert_pem) = start_h2_server(|cfg| {
    cfg.max_header_bytes = 256;
  })
  .await;
  srv
    .get_async(&ctx, "/hop", |_req, res| async move {
      res.set_header("connection", "keep-alive, x-custom-hop").set_header("keep-alive", "timeout=5").set_header("x-custom-hop", "should-strip").set_header("x-safe", "keep-me").text("h2-ok");
      Ok(())
    })
    .unwrap();

  let url = format!("https://127.0.0.1:{}", srv.port());
  let (ok_status, ok_safe, ok_conn, ok_ka, ok_custom, ok_body, rej_status, rej_conn) = run_h2_client(cert_pem, move |client| async move {
    let ok = client.get(format!("{url}/hop")).send().await.unwrap();
    let ok_status = ok.status().as_u16();
    let ok_safe = ok.headers().get("x-safe").and_then(|v| v.to_str().ok()).map(str::to_owned);
    let ok_conn = ok.headers().get("connection").is_some();
    let ok_ka = ok.headers().get("keep-alive").is_some();
    let ok_custom = ok.headers().get("x-custom-hop").is_some();
    let ok_body = String::from_utf8(ok.body().await.unwrap().to_vec()).unwrap();

    let big_hdr = "a".repeat(400);
    let rej = client.get(format!("{url}/hop")).header("x-huge", big_hdr).send().await.unwrap();
    let rej_status = rej.status().as_u16();
    let rej_conn = rej.headers().get("connection").is_some();
    (ok_status, ok_safe, ok_conn, ok_ka, ok_custom, ok_body, rej_status, rej_conn)
  })
  .await;

  assert_eq!(ok_status, 200);
  assert_eq!(ok_safe.as_deref(), Some("keep-me"));
  assert!(!ok_conn, "HTTP/2 response must strip connection header");
  assert!(!ok_ka, "HTTP/2 response must strip keep-alive header");
  assert!(!ok_custom, "HTTP/2 response must strip Connection-nominated hop-by-hop header");
  assert_eq!(ok_body, "h2-ok");

  assert_eq!(rej_status, 431);
  assert!(!rej_conn, "HTTP/2 early 431 rejection must omit connection header");

  dispose(&ctx).await;
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn single_file_disallowed_precompressed_sibling_falls_back_to_uncompressed() {
  use cordis_core::Context;
  use cordis_fs::{Fs, LocalFs};
  use cordis_server::{CompressionConfig, NamedFile, SendFileOptions, Server, static_files::DotfilesPolicy};
  use std::sync::Arc;

  let tmp = TempDir::new("single-file-pre-fb");
  let base = tmp.path();
  let root = base.join("root");
  std::fs::create_dir_all(&root).unwrap();
  std::fs::write(base.join("outside.br"), b"OUTSIDE_SECRET").unwrap();
  std::fs::write(root.join(".hidden.gz"), b"HIDDEN_SECRET").unwrap();
  std::fs::write(root.join("hello.txt"), b"PLAIN_TEXT").unwrap();
  std::os::unix::fs::symlink(base.join("outside.br"), root.join("hello.txt.br")).unwrap();
  std::os::unix::fs::symlink(root.join(".hidden.gz"), root.join("hello.txt.gz")).unwrap();

  let ctx = Context::new();
  let fs = Arc::new(Fs::new());
  let _m = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let srv = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();

  let fs1 = Arc::clone(&fs);
  let root1 = root.to_string_lossy().into_owned();
  srv
    .get_async(&ctx, "/send", move |req, res| {
      let (fs, root) = (Arc::clone(&fs1), root1.clone());
      async move {
        let opts = SendFileOptions::new().with_root(root).with_precompressed(true).with_dotfiles(DotfilesPolicy::Deny);
        res.send_file(&req, &fs, "hello.txt", &opts).await?;
        Ok(())
      }
    })
    .unwrap();

  let fs2 = Arc::clone(&fs);
  let root2 = root.to_string_lossy().into_owned();
  srv
    .get_async(&ctx, "/named", move |req, res| {
      let (fs, root) = (Arc::clone(&fs2), root2.clone());
      async move {
        let opts = SendFileOptions::new().with_root(root).with_precompressed(true).with_dotfiles(DotfilesPolicy::Ignore);
        let nf = NamedFile::open_for_request(&req, &fs, "hello.txt", opts).await?;
        res.send(nf)?;
        Ok(())
      }
    })
    .unwrap();

  for path in ["/send", "/named"] {
    for ae in ["br", "gzip", "br, gzip"] {
      let r = srv.inject(Request::get(path).with_header("accept-encoding", ae)).await;
      assert_eq!(r.status, 200, "path={path} ae={ae}");
      assert_eq!(r.headers.get("content-encoding"), None, "path={path} ae={ae}");
      assert_eq!(r.into_text().await.unwrap(), "PLAIN_TEXT", "path={path} ae={ae}");
    }
  }
  dispose(&ctx).await;
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn static_files_atomic_symlink_root_swap_serves_new_release() {
  use cordis_core::Context;
  use cordis_fs::{Fs, LocalFs};
  use cordis_server::{
    CompressionConfig, Server,
    static_files::{self, StaticConfig},
  };
  use std::sync::Arc;

  let tmp = TempDir::new("static-atomic-swap");
  let v1 = tmp.path().join("v1");
  let v2 = tmp.path().join("v2");
  let current = tmp.path().join("current");
  let next_link = tmp.path().join("current.next");
  std::fs::create_dir_all(&v1).unwrap();
  std::fs::create_dir_all(&v2).unwrap();
  std::fs::write(v1.join("app.txt"), b"release-v1").unwrap();
  std::fs::write(v2.join("app.txt"), b"release-v2").unwrap();
  std::os::unix::fs::symlink(&v1, &current).unwrap();

  let ctx = Context::new();
  let fs = Fs::new();
  let _m = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let srv = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();
  static_files::register(&ctx, StaticConfig { root: current.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let r1 = srv.inject(Request::get("/app.txt")).await;
  assert_eq!((r1.status, r1.into_text().await.unwrap().as_str()), (200, "release-v1"));

  // Atomic symlink swap: current -> v2; the very next request must serve v2 immediately with zero delay
  std::os::unix::fs::symlink(&v2, &next_link).unwrap();
  std::fs::rename(&next_link, &current).unwrap();

  let r2 = srv.inject(Request::get("/app.txt")).await;
  assert_eq!((r2.status, r2.into_text().await.unwrap().as_str()), (200, "release-v2"));
  dispose(&ctx).await;
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn static_files_renamed_symlink_target_preserves_inode_without_stale_404() {
  use cordis_core::Context;
  use cordis_fs::{Fs, LocalFs};
  use cordis_server::{
    CompressionConfig, Server,
    static_files::{self, StaticConfig},
  };
  use std::os::unix::fs::MetadataExt;
  use std::sync::Arc;

  let tmp = TempDir::new("static-rename-same-ino");
  let dir_a = tmp.path().join("dir_a");
  let dir_b = tmp.path().join("dir_b");
  let current = tmp.path().join("current");
  let next_link = tmp.path().join("current.next");
  std::fs::create_dir_all(&dir_a).unwrap();
  std::fs::write(dir_a.join("hello.txt"), b"before-rename").unwrap();
  std::os::unix::fs::symlink(&dir_a, &current).unwrap();
  let orig_id = {
    let m = std::fs::metadata(&dir_a).unwrap();
    (m.dev(), m.ino())
  };

  let ctx = Context::new();
  let fs = Fs::new();
  let _m = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let srv = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();
  static_files::register(&ctx, StaticConfig { root: current.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let r1 = srv.inject(Request::get("/hello.txt")).await;
  assert_eq!((r1.status, r1.into_text().await.unwrap().as_str()), (200, "before-rename"));

  // Rename target directory (preserving (dev, ino) on Unix) and retarget symlink.
  std::fs::rename(&dir_a, &dir_b).unwrap();
  std::os::unix::fs::symlink(&dir_b, &next_link).unwrap();
  std::fs::rename(&next_link, &current).unwrap();
  let renamed_id = {
    let m = std::fs::metadata(&current).unwrap();
    (m.dev(), m.ino())
  };
  assert_eq!(orig_id, renamed_id, "renaming directory must preserve (dev, ino)");

  std::fs::write(dir_b.join("after.txt"), b"after-rename").unwrap();
  let r2 = srv.inject(Request::get("/hello.txt")).await;
  assert_eq!((r2.status, r2.into_text().await.unwrap().as_str()), (200, "before-rename"));
  let r3 = srv.inject(Request::get("/after.txt")).await;
  assert_eq!((r3.status, r3.into_text().await.unwrap().as_str()), (200, "after-rename"));
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_memory_fs_not_polluted_by_host_paths() {
  use cordis_core::Context;
  use cordis_fs::{Fs, MemoryFs};
  use cordis_server::{
    CompressionConfig, Server,
    static_files::{self, StaticConfig},
  };
  use std::sync::Arc;
  use url::Url;

  let tmp = TempDir::new("static-memory-fs-isolation");
  let host_v1 = tmp.path().join("v1");
  let host_root = tmp.path().join("root");
  std::fs::create_dir_all(&host_v1).unwrap();
  std::fs::write(host_v1.join("host-only.txt"), b"HOST_SECRET").unwrap();
  #[cfg(unix)]
  std::os::unix::fs::symlink(&host_v1, &host_root).unwrap();
  #[cfg(not(unix))]
  std::fs::create_dir_all(&host_root).unwrap();

  let base_url = Url::from_directory_path(tmp.path()).unwrap();
  let mem_v1 = base_url.join("v1/").unwrap();
  let mem_v2 = base_url.join("v2/").unwrap();
  let mem_root = base_url.join("root").unwrap();
  let mem_next = base_url.join("root.next").unwrap();

  let ctx = Context::new();
  let fs = Fs::new();
  let _m = fs.mount("file:///", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all(mem_v1.clone()).await.unwrap();
  fs.mkdir_all(mem_v2.clone()).await.unwrap();
  fs.write_file(mem_v1.join("app.txt").unwrap(), "mem-v1").await.unwrap();
  fs.write_file(mem_v2.join("app.txt").unwrap(), "mem-v2").await.unwrap();
  fs.symlink("v1", mem_root.clone()).await.unwrap();

  let fs = Arc::new(fs);
  ctx.provide(Arc::clone(&fs)).unwrap();
  let srv = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();
  static_files::register(&ctx, StaticConfig { root: host_root.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let r1 = srv.inject(Request::get("/app.txt")).await;
  assert_eq!((r1.status, r1.into_text().await.unwrap().as_str()), (200, "mem-v1"));
  let r_host = srv.inject(Request::get("/host-only.txt")).await;
  assert_eq!(r_host.status, 404, "host filesystem files must not leak through MemoryFs");

  // Retarget virtual symlink inside MemoryFs without touching host_root on disk.
  fs.symlink("v2", mem_next.clone()).await.unwrap();
  fs.rename(mem_next, mem_root).await.unwrap();

  let r2 = srv.inject(Request::get("/app.txt")).await;
  assert_eq!((r2.status, r2.into_text().await.unwrap().as_str()), (200, "mem-v2"));
  dispose(&ctx).await;
}

#[tokio::test]
async fn server_start_failure_does_not_leak_service_registration() {
  use cordis_core::Context;
  use cordis_server::Server;

  let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  let port = occupied.local_addr().unwrap().port();
  let ctx = Context::new();
  let cfg = ServerConfig { host: "127.0.0.1".into(), port, ..ServerConfig::default() };
  let err = Server::start(&ctx, cfg).await;
  assert_internal_err(err, "no port");
  assert!(ctx.get_named::<Server>("std:server").is_none(), "failed Server::start must not leave std:server registered");
  drop(occupied);
  dispose(&ctx).await;
}

#[tokio::test]
async fn typed_handler_verb_shortcuts_on_server_and_group() {
  use cordis_core::Context;
  use cordis_server::{Headers, Path, RouteHooks, Server};

  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

  srv.get_handler(&ctx, "/g/:id", |Path(id): Path<String>| async move { format!("get:{id}") }).unwrap();
  srv.post_handler(&ctx, "/p", || async { "post" }).unwrap();
  srv.put_handler(&ctx, "/u", || async { "put" }).unwrap();
  srv.patch_handler(&ctx, "/pa", || async { "patch" }).unwrap();
  srv.delete_handler(&ctx, "/d", || async { "delete" }).unwrap();
  srv.head_handler(&ctx, "/h", || async { "head" }).unwrap();
  srv.options_handler(&ctx, "/o", || async { "options" }).unwrap();
  srv.all_handler(&ctx, "/a", || async { "all" }).unwrap();
  srv
    .handle_with_hooks(
      &ctx,
      "GET",
      "/hooked",
      RouteOptions::new(),
      RouteHooks::new().on_send(|_req, res| async move {
        res.set_header("x-hook", "yes");
        Ok(())
      }),
      || async { "hooked-ok" },
    )
    .unwrap();

  let grp = srv.group(&ctx, "/api");
  grp.get_handler("/items/:id", |Path(id): Path<String>| async move { format!("grp-get:{id}") }).unwrap();
  grp.post_handler("/items", || async { "grp-post" }).unwrap();

  assert_eq!(srv.inject(Request::get("/g/42")).await.into_text().await.unwrap(), "get:42");
  assert_eq!(srv.inject(Request::post("/p")).await.into_text().await.unwrap(), "post");
  assert_eq!(srv.inject(Request::put("/u")).await.into_text().await.unwrap(), "put");
  assert_eq!(srv.inject(Request::patch("/pa")).await.into_text().await.unwrap(), "patch");
  assert_eq!(srv.inject(Request::delete("/d")).await.into_text().await.unwrap(), "delete");
  assert_eq!(srv.inject(Request::new("HEAD", "/h", Headers::new(), None, BodyLimit::default())).await.status, 200);
  assert_eq!(srv.inject(Request::new("OPTIONS", "/o", Headers::new(), None, BodyLimit::default())).await.into_text().await.unwrap(), "options");
  assert_eq!(srv.inject(Request::post("/a")).await.into_text().await.unwrap(), "all");
  let hk = srv.inject(Request::get("/hooked")).await;
  assert_eq!((hk.status, hk.headers.get("x-hook")), (200, Some("yes")));
  assert_eq!(hk.into_text().await.unwrap(), "hooked-ok");
  assert_eq!(srv.inject(Request::get("/api/items/7")).await.into_text().await.unwrap(), "grp-get:7");
  assert_eq!(srv.inject(Request::post("/api/items")).await.into_text().await.unwrap(), "grp-post");
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_uses_nonce_generator_redacts_errors_and_preserves_shell_meta() {
  use cordis_core::Context;
  use cordis_server::{CompressionConfig, Server};
  use cordis_ssr::{RenderOptions, ResponseMeta, SsrError, h};

  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();

  // 1. Custom nonce_generator is honored in set_html_stream_with_options and set_html_stream_prepared.
  srv
    .get_async(&ctx, "/custom-nonce-stream", |_req, res| async move {
      let opts = RenderOptions::new().with_nonce_generator(|| Ok("customGenNonce_123".into()));
      res.set_html_stream_with_options(h("p").text("ok"), opts);
      Ok(())
    })
    .unwrap();
  srv
    .get_async(&ctx, "/custom-nonce-prepared", |_req, res| async move {
      let opts = RenderOptions::new().with_nonce_generator(|| Ok("preparedGenNonce_456".into()));
      res.set_html_stream_prepared(h("p").text("ok"), opts).await?;
      Ok(())
    })
    .unwrap();

  // 2. Failing nonce_generator returns redacted 500 with X-Content-Type-Options: nosniff.
  srv
    .get_async(&ctx, "/failing-nonce", |_req, res| async move {
      let opts = RenderOptions::new().with_nonce_generator(|| Err(SsrError::from("SECRET_INTERNAL_RNG_FAILURE")));
      res.set_html_stream_with_options(h("p").text("never"), opts);
      Ok(())
    })
    .unwrap();

  // 3. ResponseMeta mutated during streaming shell (on_shell_ready) is preserved before sealing.
  srv
    .get_async(&ctx, "/shell-meta", |_req, res| async move {
      let meta = ResponseMeta::new();
      let shell_meta = meta.clone();
      let opts = RenderOptions::new().with_response_meta(meta.clone()).with_on_shell_ready(move || {
        assert!(shell_meta.set_status(202));
        assert!(shell_meta.insert_header("x-shell-header", "from-shell"));
      });
      res.set_html_stream_with_options(h("p").text("shell-body"), opts);
      assert!(meta.is_sealed());
      Ok(())
    })
    .unwrap();

  let r1 = srv.inject(Request::get("/custom-nonce-stream")).await;
  assert_eq!(r1.status, 200);
  assert_eq!(
    r1.headers.get("content-security-policy"),
    Some("script-src 'nonce-customGenNonce_123' 'strict-dynamic'; style-src 'nonce-customGenNonce_123' 'self'; object-src 'none'; base-uri 'none'")
  );

  let r2 = srv.inject(Request::get("/custom-nonce-prepared")).await;
  assert_eq!(r2.status, 200);
  assert_eq!(
    r2.headers.get("content-security-policy"),
    Some("script-src 'nonce-preparedGenNonce_456' 'strict-dynamic'; style-src 'nonce-preparedGenNonce_456' 'self'; object-src 'none'; base-uri 'none'")
  );

  let r3 = srv.inject(Request::get("/failing-nonce")).await;
  assert_eq!(r3.status, 500);
  assert_eq!(r3.headers.get("x-content-type-options"), Some("nosniff"));
  let body3 = r3.into_text().await.unwrap();
  assert_eq!(body3, "Internal Server Error");
  assert!(!body3.contains("SECRET_INTERNAL_RNG_FAILURE"));

  let r4 = srv.inject(Request::get("/shell-meta")).await;
  assert_eq!(r4.status, 202);
  assert_eq!(r4.headers.get("x-shell-header"), Some("from-shell"));
  assert_eq!(r4.into_text().await.unwrap(), "<p>shell-body</p>");

  dispose(&ctx).await;
}

#[cfg(unix)]
#[test]
fn public_bind_unix_listener_helper_binds_and_cleans_up() {
  use std::os::unix::fs::PermissionsExt;

  let dir = TempDir::new("pub-uds-helper");
  let sock = dir.join("helper.sock");
  let sock_str = sock.to_str().unwrap();
  let (listener, cleanup) = cordis_server::server::unix_socket::bind_unix_listener(sock_str, Some(0o600)).unwrap();
  assert!(sock.exists());
  assert_eq!(std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);
  assert!(cleanup.id().is_some());
  drop(listener);
  drop(cleanup);
  assert!(!sock.exists());
}

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_strictly_validates_origins_methods_and_exposed_headers_fail_closed() {
  let (ctx, _srv) = in_mem(no_comp_cfg());
  let bad_values = ["bad\r\nX-Injected: 1", "bad\nval", "bad\rval", "bad\0val", "bad\tval", "bad\x01val", "bad\x7fval", "bad\u{00e9}"];

  // OriginPolicy::Exact rejects empty string and invalid bytes fail-closed
  assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::Exact(String::new()), ..CorsConfig::default() }), "origin");
  for bad in bad_values {
    let origin = format!("https://app.example/{bad}");
    assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::Exact(origin.clone()), ..CorsConfig::default() }), "origin");
    assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::List(vec![origin.clone()]), ..CorsConfig::default() }), "origin");
    assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::List(vec!["https://good.example".into(), origin]), ..CorsConfig::default() }), "origin");
  }
  assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::List(vec![String::new()]), ..CorsConfig::default() }), "origin");
  assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::List(vec!["https://good.example".into(), String::new()]), ..CorsConfig::default() }), "origin");

  // methods and exposed_headers reject invalid bytes in both register and register_with_origin
  for bad in bad_values {
    let bad_methods = CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), methods: vec!["GET".into(), bad.into()], ..CorsConfig::default() };
    assert_internal_err(cors::register(&ctx, bad_methods.clone()), "methods");
    assert_internal_err(cors::register_with_origin(&ctx, bad_methods, |_, _| true), "methods");

    let bad_exposed = CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), exposed_headers: vec!["x-trace".into(), bad.into()], ..CorsConfig::default() };
    assert_internal_err(cors::register(&ctx, bad_exposed.clone()), "exposed_headers");
    assert_internal_err(cors::register_with_origin(&ctx, bad_exposed, |_, _| true), "exposed_headers");
  }
  dispose(&ctx).await;

  // Empty OriginPolicy::List(vec![]) compiles to CompiledOrigin::Never without error
  let (ctx_empty_list, srv_empty_list) = in_mem(no_comp_cfg());
  cors::register(&ctx_empty_list, CorsConfig { origin: OriginPolicy::List(vec![]), ..CorsConfig::default() }).unwrap();
  ok_route(&srv_empty_list, &ctx_empty_list, "/api");
  let (st, h, _) = inject_req(&srv_empty_list, "GET", "/api", &[("origin", "https://any.example")], b"").await;
  assert_eq!((st, h.get("access-control-allow-origin")), (200, None));
  assert!(h.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case("origin")));
  dispose(&ctx_empty_list).await;

  // Empty methods and exposed_headers slices succeed without error
  let (ctx_empty_hdrs, srv_empty_hdrs) = in_mem(no_comp_cfg());
  cors::register(&ctx_empty_hdrs, CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), methods: vec![], exposed_headers: vec![], ..CorsConfig::default() }).unwrap();
  ok_route(&srv_empty_hdrs, &ctx_empty_hdrs, "/api");
  let (st, h, _) = inject_req(&srv_empty_hdrs, "OPTIONS", "/api", &[("origin", "https://app.example"), ("access-control-request-method", "POST")], b"").await;
  assert_eq!((st, h.get("access-control-allow-origin"), h.get("access-control-allow-methods"), h.get("access-control-expose-headers")), (204, Some("https://app.example"), None, None));
  dispose(&ctx_empty_hdrs).await;

  // Valid multi-origin list, methods, and exposed_headers succeed and emit exact headers
  let (ctx_ok, srv_ok) = in_mem(no_comp_cfg());
  cors::register(
    &ctx_ok,
    CorsConfig {
      origin: OriginPolicy::List(vec!["https://a.example".into(), "https://b.example".into()]),
      methods: vec!["GET".into(), "POST".into()],
      exposed_headers: vec!["x-req-id".into(), "x-rate-limit".into()],
      ..CorsConfig::default()
    },
  )
  .unwrap();
  ok_route(&srv_ok, &ctx_ok, "/api");
  let (st, h, _) = inject_req(&srv_ok, "OPTIONS", "/api", &[("origin", "https://b.example"), ("access-control-request-method", "POST")], b"").await;
  assert_eq!(
    (st, h.get("access-control-allow-origin"), h.get("access-control-allow-methods"), h.get("access-control-expose-headers")),
    (204, Some("https://b.example"), Some("GET, POST"), Some("x-req-id, x-rate-limit"))
  );
  let (st2, h2, _) = inject_req(&srv_ok, "GET", "/api", &[("origin", "https://unlisted.example")], b"").await;
  assert_eq!((st2, h2.get("access-control-allow-origin")), (200, None));
  dispose(&ctx_ok).await;
}

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_rejects_wildcard_and_malformed_origins_in_exact_and_list() {
  let (ctx, _srv) = in_mem(no_comp_cfg());

  // Wildcard and whitespace-padded wildcard in Exact and List (including mixed lists)
  for wildcard in ["*", " * ", "\t*\n"] {
    // With credentials: true -> existing wildcard credentials error
    assert_internal_err(
      cors::register(&ctx, CorsConfig { origin: OriginPolicy::Exact(wildcard.into()), credentials: true, ..CorsConfig::default() }),
      "CORS credentials cannot be combined with wildcard origin '*'",
    );
    assert_internal_err(
      cors::register(&ctx, CorsConfig { origin: OriginPolicy::List(vec![wildcard.into()]), credentials: true, ..CorsConfig::default() }),
      "CORS credentials cannot be combined with wildcard origin '*'",
    );
    assert_internal_err(
      cors::register(&ctx, CorsConfig { origin: OriginPolicy::List(vec!["https://good.example".into(), wildcard.into()]), credentials: true, ..CorsConfig::default() }),
      "CORS credentials cannot be combined with wildcard origin '*'",
    );

    // With credentials: false -> invalid CORS origin error
    assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::Exact(wildcard.into()), credentials: false, ..CorsConfig::default() }), "invalid CORS origin");
    assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::List(vec![wildcard.into()]), credentials: false, ..CorsConfig::default() }), "invalid CORS origin");
    assert_internal_err(
      cors::register(&ctx, CorsConfig { origin: OriginPolicy::List(vec!["https://good.example".into(), wildcard.into()]), credentials: false, ..CorsConfig::default() }),
      "invalid CORS origin",
    );
  }

  // Malformed origins: paths, trailing slash, queries, fragments, userinfo, "null", non-http(s)
  let malformed = [
    "null", "https://a.example/", "https://a.example/path", "https://a.example?q=1", "https://a.example#frag", "https://user:pass@a.example", "https://user@a.example", "ftp://a.example", "a.example",
    " https://a.example", "https://a.example ",
  ];
  for bad in malformed {
    for credentials in [false, true] {
      assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::Exact(bad.into()), credentials, ..CorsConfig::default() }), "invalid CORS origin");
      assert_internal_err(cors::register(&ctx, CorsConfig { origin: OriginPolicy::List(vec![bad.into()]), credentials, ..CorsConfig::default() }), "invalid CORS origin");
      assert_internal_err(
        cors::register(&ctx, CorsConfig { origin: OriginPolicy::List(vec!["https://good.example".into(), bad.into()]), credentials, ..CorsConfig::default() }),
        "invalid CORS origin",
      );
    }
  }
  dispose(&ctx).await;
}

#[cfg(feature = "json")]
#[tokio::test]
async fn http_json_facade_roundtrips_and_edge_cases() {
  use cordis_server::{HttpResponseData, Response, ServerError};

  #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
  struct Payload {
    id: u64,
    tags: Vec<String>,
  }

  let sample = Payload { id: 42, tags: vec!["alpha".into(), "beta".into()] };

  // Request::with_json -> Request::json round-trip.
  let req = Request::post("/items").with_json(&sample).expect("Request::with_json");
  assert_eq!(req.header_first("content-type"), Some("application/json"));
  let decoded: Payload = req.json().await.expect("Request::json");
  assert_eq!(decoded, sample);

  // Invalid JSON request body returns 400 INVALID_JSON.
  let bad_req = Request::post("/items").with_header("content-type", "application/json").with_body(b"{not-json".to_vec());
  let err = bad_req.json::<Payload>().await.unwrap_err();
  assert!(matches!(err, ServerError::Http(ref e) if e.status == 400 && e.code.as_deref() == Some("INVALID_JSON")), "unexpected error: {err:?}");

  // Payload limit enforced before JSON decode.
  let huge_req = Request::post("/items").with_body_limit(BodyLimit::Bytes(4)).with_json(&sample).expect("with_json");
  let lim_err = huge_req.json::<Payload>().await.unwrap_err();
  assert!(matches!(lim_err, ServerError::Http(ref e) if e.status == 413 && e.code.as_deref() == Some("PAYLOAD_TOO_LARGE")), "unexpected error: {lim_err:?}");

  // Response::json and HttpResponseData::json round-trips.
  let res = Response::new();
  res.json(&sample).expect("Response::json");
  let data = res.finalize();
  assert_eq!(data.headers.get("content-type"), Some("application/json"));
  let res_decoded: Payload = data.into_json().await.expect("HttpResponseData::into_json");
  assert_eq!(res_decoded, sample);

  let data2 = HttpResponseData::json(201, &sample).expect("HttpResponseData::json");
  assert_eq!(data2.status, 201);
  assert_eq!(data2.into_json::<Payload>().await.expect("into_json"), sample);

  // Invalid JSON response body fails cleanly.
  let bad_res = HttpResponseData::new(200, b"{\"id\":\"wrong-type\"}".to_vec());
  assert!(bad_res.into_json::<Payload>().await.is_err());

  // SSE json_data formats through the JSON facade.
  let ev = cordis_server::sse::SseEvent::new().event("update").expect("event").json_data(&sample).expect("SseEvent::json_data");
  let wire = String::from_utf8(ev.into_bytes().to_vec()).expect("utf8 SSE frame");
  assert!(wire.contains("event: update\n"));
  assert!(wire.contains(r#"data: {"id":42,"tags":["alpha","beta"]}"#));

  // Serialization errors fail cleanly across all JSON serialization entry points.
  let bad_map = BTreeMap::from([((1u8, 2u8), "v")]);
  assert!(Request::post("/x").with_json(&bad_map).is_err());
  assert!(Response::new().json(&bad_map).is_err());
  assert!(HttpResponseData::json(200, &bad_map).is_err());
  assert!(cordis_server::sse::SseEvent::new().json_data(&bad_map).is_err());
}

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_rejects_malformed_ports_including_ipv6() {
  let (ctx, srv) = in_mem(no_comp_cfg());
  let _cors = cors::register(&ctx, CorsConfig { origin: OriginPolicy::Reflect, ..CorsConfig::default() }).unwrap();
  srv.handle(&ctx, "GET", "/ping", || async { "pong" }).unwrap();

  for valid in ["https://example.com", "https://example.com:8443", "http://127.0.0.1:3000", "http://[::1]", "http://[::1]:8080"] {
    let resp = srv.inject(Request::get("/ping").with_header("origin", valid)).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.headers.get("access-control-allow-origin"), Some(valid), "expected valid origin {valid:?} to be reflected");
  }

  for invalid in [
    "https://example.com:", "https://example.com:abc", "https://example.com:99999", "https://example.com:000080", "http://127.0.0.1:", "http://[::1]:", "http://[::1]:abc", "http://[::1]:99999",
    "http://[::1]:000080", "http://[::1]extra", "http://[]",
  ] {
    let resp = srv.inject(Request::get("/ping").with_header("origin", invalid)).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.headers.get("access-control-allow-origin"), None, "malformed origin {invalid:?} must be rejected");
  }
}

#[tokio::test]
async fn etag_middleware_weak_strong_304_412_no_store_streaming_and_schema() {
  use cordis_server::etag::{self, EtagConfig};

  // Schema validation for etag config.
  let schema = config_schema();
  let valid_etag =
    cfg_obj(vec![("etag", cfg_obj(vec![("enabled", ConfigValue::Bool(true)), ("weak", ConfigValue::Bool(false)), ("min_size", ConfigValue::Int(16)), ("max_size", ConfigValue::Int(1024))]))]);
  assert!(schema.validate(&valid_etag).is_ok());
  assert!(schema.validate(&cfg_obj(vec![("etag", ConfigValue::Null)])).is_ok());
  assert!(schema.validate(&cfg_obj(vec![("etag", cfg_obj(vec![("unknown_field", ConfigValue::Bool(true))]))])).is_err());

  // 1. Default (weak) ETag middleware.
  let (ctx, srv) = in_mem(no_comp_cfg());
  let _etag = etag::register(&ctx, EtagConfig::default()).unwrap();
  srv.handle(&ctx, "GET", "/hello", || async { "hello-etag" }).unwrap();
  srv.handle(&ctx, "GET", "/preset", || async { ([("etag", "\"manual-etag\"")], "manual-body") }).unwrap();
  srv.handle(&ctx, "GET", "/nostore", || async { ([("cache-control", "private, no-store")], "secret-body") }).unwrap();
  srv.handle(&ctx, "GET", "/nocontent", || async { cordis_server::StatusCode::NO_CONTENT }).unwrap();
  srv.handle(&ctx, "POST", "/submit", || async { "posted" }).unwrap();
  srv
    .get(
      &ctx,
      "/stream",
      cordis_server::async_handler(|_, res| async move {
        let s = futures_util::stream::iter(vec![Ok(Bytes::from_static(b"chunked"))]);
        res.stream(Box::pin(s));
        Ok(())
      }),
      RouteOptions::default(),
    )
    .unwrap();

  let r = srv.inject(Request::get("/hello")).await;
  assert_eq!(r.status, 200);
  let weak_tag = r.headers.get("etag").expect("expected generated weak ETag").to_owned();
  assert!(weak_tag.starts_with("W/\"") && weak_tag.ends_with('"'), "unexpected weak ETag format: {weak_tag}");
  assert_eq!(weak_tag, etag::compute_etag(b"hello-etag", true));
  assert_eq!(r.into_text().await.unwrap(), "hello-etag");

  // If-None-Match matching returns 304 Not Modified with empty body and ETag preserved.
  let r304 = srv.inject(Request::get("/hello").with_header("if-none-match", &weak_tag)).await;
  assert_eq!(r304.status, 304);
  assert_eq!(r304.headers.get("etag"), Some(weak_tag.as_str()));
  assert!(r304.bytes().await.unwrap().is_empty());

  // Existing ETag is preserved.
  let r_preset = srv.inject(Request::get("/preset")).await;
  assert_eq!(r_preset.headers.get("etag"), Some("\"manual-etag\""));

  // Cache-Control: no-store skips ETag.
  let r_ns = srv.inject(Request::get("/nostore")).await;
  assert_eq!(r_ns.headers.get("etag"), None);

  // 204, POST, 404, and streaming responses skip ETag.
  assert_eq!(srv.inject(Request::get("/nocontent")).await.headers.get("etag"), None);
  assert_eq!(srv.inject(Request::post("/submit")).await.headers.get("etag"), None);
  assert_eq!(srv.inject(Request::get("/missing")).await.headers.get("etag"), None);
  assert_eq!(srv.inject(Request::get("/stream")).await.headers.get("etag"), None);

  // 2. Strong ETag with min_size / max_size bounds and If-Match 412.
  let (ctx2, srv2) = in_mem(no_comp_cfg());
  let _etag2 = etag::register(&ctx2, EtagConfig::new().with_weak(false).with_min_size(5).with_max_size(Some(20))).unwrap();
  srv2.handle(&ctx2, "GET", "/small", || async { "tiny" }).unwrap();
  srv2.handle(&ctx2, "GET", "/mid", || async { "medium-body" }).unwrap();
  srv2.handle(&ctx2, "GET", "/big", || async { "this body is definitely over twenty bytes" }).unwrap();

  assert_eq!(srv2.inject(Request::get("/small")).await.headers.get("etag"), None);
  assert_eq!(srv2.inject(Request::get("/big")).await.headers.get("etag"), None);

  let r_mid = srv2.inject(Request::get("/mid")).await;
  let strong_tag = r_mid.headers.get("etag").expect("expected strong ETag").to_owned();
  assert!(strong_tag.starts_with('"') && !strong_tag.starts_with("W/"));
  assert_eq!(strong_tag, etag::compute_etag(b"medium-body", false));

  let r412 = srv2.inject(Request::get("/mid").with_header("if-match", "\"wrong\"")).await;
  assert_eq!(r412.status, 412);
  assert!(r412.bytes().await.unwrap().is_empty());

  // 3. Disabled ETag middleware is a no-op.
  let (ctx3, srv3) = in_mem(no_comp_cfg());
  let _etag3 = etag::register(&ctx3, EtagConfig::new().with_enabled(false)).unwrap();
  srv3.handle(&ctx3, "GET", "/off", || async { "no-etag" }).unwrap();
  assert_eq!(srv3.inject(Request::get("/off")).await.headers.get("etag"), None);

  // 4. RFC 9110 restrictions: do not hash 205 Reset Content, 206 Partial Content slices, or empty HEAD bodies.
  let (ctx4, srv4) = in_mem(no_comp_cfg());
  let _etag4 = etag::register(&ctx4, EtagConfig::new()).unwrap();
  srv4
    .get(
      &ctx4,
      "/reset",
      cordis_server::async_handler(|_, res| async move {
        res.status(205).text("");
        Ok(())
      }),
      RouteOptions::default(),
    )
    .unwrap();
  srv4
    .get(
      &ctx4,
      "/partial",
      cordis_server::async_handler(|_, res| async move {
        res.status(206).set_header("content-range", "bytes 0-3/10").text("abcd");
        Ok(())
      }),
      RouteOptions::default(),
    )
    .unwrap();
  srv4
    .on(&ctx4, "HEAD", "/empty-head", |_, res| async move {
      res.status(200).bytes(Bytes::new());
      Ok(())
    })
    .unwrap();
  srv4.handle(&ctx4, "GET", "/shared-head", || async { "shared-body" }).unwrap();

  assert_eq!(srv4.inject(Request::get("/reset")).await.headers.get("etag"), None, "205 Reset Content must not receive auto-generated ETag");
  assert_eq!(srv4.inject(Request::get("/partial")).await.headers.get("etag"), None, "206 Partial Content slice must not receive auto-generated ETag");
  assert_eq!(srv4.inject(Request::head("/empty-head")).await.headers.get("etag"), None, "empty HEAD response must not receive auto-generated ETag");
  // Shared GET/HEAD handler with a real body still produces the same ETag on HEAD as on GET.
  let get_etag = srv4.inject(Request::get("/shared-head")).await.headers.get("etag").expect("GET ETag").to_owned();
  let head_resp = srv4.inject(Request::head("/shared-head")).await;
  assert_eq!(head_resp.headers.get("etag"), Some(get_etag.as_str()));
}

#[tokio::test]
async fn server_max_concurrent_requests_sheds_load_with_503() {
  use std::sync::Arc;
  use tokio::sync::Notify;

  // 1. In-memory inject path with max_concurrent_requests = 1.
  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let (entered_h, release_h) = (Arc::clone(&entered), Arc::clone(&release));

  let (ctx, srv) = in_mem(no_comp_cfg().with_max_concurrent_requests(1));
  srv
    .get(
      &ctx,
      "/hold",
      cordis_server::async_handler(move |_, res| {
        let (entered, release) = (Arc::clone(&entered_h), Arc::clone(&release_h));
        async move {
          entered.notify_one();
          release.notified().await;
          res.text("held-ok");
          Ok(())
        }
      }),
      RouteOptions::default(),
    )
    .unwrap();
  srv.handle(&ctx, "GET", "/fast", || async { "fast-ok" }).unwrap();

  let srv_bg = srv.clone();
  let first = tokio::spawn(async move { srv_bg.inject(Request::get("/hold")).await });
  entered.notified().await;

  // Second concurrent request is immediately shed with 503 Service Unavailable.
  let shed = srv.inject(Request::get("/fast")).await;
  assert_eq!(shed.status, 503);
  assert!(!shed.force_close, "503 load shedding must not force-close keep-alive/H2 connections");
  assert_eq!(shed.into_text().await.unwrap(), "Service Unavailable");

  // Releasing the first request restores capacity with no counter leak.
  release.notify_one();
  let first_resp = first.await.unwrap();
  assert_eq!(first_resp.status, 200);
  assert_eq!(first_resp.into_text().await.unwrap(), "held-ok");

  let after = srv.inject(Request::get("/fast")).await;
  assert_eq!(after.status, 200);
  assert_eq!(after.into_text().await.unwrap(), "fast-ok");
  ctx.fiber().dispose().await.unwrap();

  // 2. Live TCP path with max_concurrent_requests = 1.
  let entered2 = Arc::new(Notify::new());
  let release2 = Arc::new(Notify::new());
  let (entered2_h, release2_h) = (Arc::clone(&entered2), Arc::clone(&release2));

  let (ctx2, srv2) = start_with(|c| {
    c.compression.enabled = false;
    c.max_concurrent_requests = 1;
  })
  .await;
  srv2
    .get(
      &ctx2,
      "/hold",
      cordis_server::async_handler(move |_, res| {
        let (entered, release) = (Arc::clone(&entered2_h), Arc::clone(&release2_h));
        async move {
          entered.notify_one();
          release.notified().await;
          res.text("tcp-held-ok");
          Ok(())
        }
      }),
      RouteOptions::default(),
    )
    .unwrap();
  srv2.handle(&ctx2, "GET", "/fast", || async { "tcp-fast-ok" }).unwrap();

  let srv2_bg = srv2.clone();
  let first_tcp = tokio::spawn(async move { send_get(&srv2_bg, "/hold").await });
  entered2.notified().await;

  let shed_tcp = send_get(&srv2, "/fast").await;
  assert_eq!(shed_tcp.status(), 503);
  assert_eq!(shed_tcp.text(), "Service Unavailable");

  release2.notify_one();
  let first_tcp_resp = first_tcp.await.unwrap();
  assert_eq!(first_tcp_resp.status(), 200);
  assert_eq!(first_tcp_resp.text(), "tcp-held-ok");

  let after_tcp = send_get(&srv2, "/fast").await;
  assert_eq!(after_tcp.status(), 200);
  assert_eq!(after_tcp.text(), "tcp-fast-ok");

  ctx2.fiber().dispose().await.unwrap();
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn etag_middleware_compression_ordering_consistent_304_vary_and_if_match_412() {
  use cordis_server::CompressionConfig;
  use cordis_server::etag::{self, EtagConfig};

  let payload = "compressible-etag-payload-".repeat(20);
  let strong_tag = etag::compute_etag(payload.as_bytes(), false);
  let weak_tag = etag::compute_etag(payload.as_bytes(), true);
  assert!(strong_tag.starts_with('"') && !strong_tag.starts_with("W/"));
  assert_eq!(weak_tag, format!("W/{strong_tag}"));

  // 1. Strong ETag configured + compression enabled.
  let comp = CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() };
  let (ctx, srv) = in_mem(ServerConfig { compression: comp.clone(), ..ServerConfig::default() });
  let _etag = etag::register(&ctx, EtagConfig::new().with_weak(false)).unwrap();
  let body1 = payload.clone();
  srv
    .handle(&ctx, "GET", "/doc", move || {
      let body = body1.clone();
      async move { body }
    })
    .unwrap();
  let body2 = payload.clone();
  srv
    .handle(&ctx, "GET", "/no-transform", move || {
      let body = body2.clone();
      async move { ([("cache-control", "no-transform")], body) }
    })
    .unwrap();

  // Compressed 200 emits weak ETag + Content-Encoding: gzip + Vary: Accept-Encoding.
  let r200_gz = srv.inject(Request::get("/doc").with_header("accept-encoding", "gzip")).await;
  assert_eq!(r200_gz.status, 200);
  assert_eq!(r200_gz.headers.get("content-encoding"), Some("gzip"));
  assert_eq!(r200_gz.headers.get("etag"), Some(weak_tag.as_str()));
  assert!(r200_gz.headers.get_joined("vary").is_some_and(|v| v.contains("Accept-Encoding")));

  // Conditional GET with Accept-Encoding: gzip returns 304 with the SAME weak ETag and Vary: Accept-Encoding.
  let r304_gz = srv.inject(Request::get("/doc").with_header("accept-encoding", "gzip").with_header("if-none-match", &weak_tag)).await;
  assert_eq!(r304_gz.status, 304);
  assert_eq!(r304_gz.headers.get("etag"), Some(weak_tag.as_str()));
  assert!(r304_gz.headers.get_joined("vary").is_some_and(|v| v.contains("Accept-Encoding")));
  assert!(r304_gz.bytes().await.unwrap().is_empty());

  // Strong If-Match MUST fail with 412 against a compressed response whose emitted ETag is weak (RFC 9110 §13.1.1).
  let r412_gz = srv.inject(Request::get("/doc").with_header("accept-encoding", "gzip").with_header("if-match", &strong_tag)).await;
  assert_eq!(r412_gz.status, 412);
  assert_eq!(r412_gz.headers.get("etag"), Some(weak_tag.as_str()));
  assert!(r412_gz.bytes().await.unwrap().is_empty());

  // Uncompressed GET still emits strong ETag, succeeds on strong If-Match, and omits Vary on 304.
  let r200_plain = srv.inject(Request::get("/doc")).await;
  assert_eq!(r200_plain.status, 200);
  assert_eq!(r200_plain.headers.get("content-encoding"), None);
  assert_eq!(r200_plain.headers.get("etag"), Some(strong_tag.as_str()));

  let r200_if_match = srv.inject(Request::get("/doc").with_header("if-match", &strong_tag)).await;
  assert_eq!(r200_if_match.status, 200);
  assert_eq!(r200_if_match.headers.get("etag"), Some(strong_tag.as_str()));

  let r304_plain = srv.inject(Request::get("/doc").with_header("if-none-match", &strong_tag)).await;
  assert_eq!(r304_plain.status, 304);
  assert_eq!(r304_plain.headers.get("etag"), Some(strong_tag.as_str()));
  assert_eq!(r304_plain.headers.get("vary"), None);

  // Cache-Control: no-transform suppresses compression, so strong ETag and strong If-Match succeed.
  let r_nt = srv.inject(Request::get("/no-transform").with_header("accept-encoding", "gzip").with_header("if-match", &strong_tag)).await;
  assert_eq!(r_nt.status, 200);
  assert_eq!(r_nt.headers.get("content-encoding"), None);
  assert_eq!(r_nt.headers.get("etag"), Some(strong_tag.as_str()));

  ctx.fiber().dispose().await.unwrap();

  // 2. Default weak ETag configured + compression enabled still emits Vary: Accept-Encoding on 304.
  let (ctx2, srv2) = in_mem(ServerConfig { compression: comp, ..ServerConfig::default() });
  let _etag2 = etag::register(&ctx2, EtagConfig::default()).unwrap();
  let body3 = payload.clone();
  srv2
    .handle(&ctx2, "GET", "/weak", move || {
      let body = body3.clone();
      async move { body }
    })
    .unwrap();

  let r304_weak = srv2.inject(Request::get("/weak").with_header("accept-encoding", "gzip").with_header("if-none-match", &weak_tag)).await;
  assert_eq!(r304_weak.status, 304);
  assert_eq!(r304_weak.headers.get("etag"), Some(weak_tag.as_str()));
  assert!(r304_weak.headers.get_joined("vary").is_some_and(|v| v.contains("Accept-Encoding")));

  ctx2.fiber().dispose().await.unwrap();
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn etag_middleware_head_get_parity_with_compression_and_if_match() {
  use cordis_server::CompressionConfig;
  use cordis_server::etag::{self, EtagConfig};

  let payload = "compressible-head-get-etag-parity-".repeat(20);
  let strong_tag = etag::compute_etag(payload.as_bytes(), false);
  let weak_tag = etag::compute_etag(payload.as_bytes(), true);

  let comp = CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() };
  let (ctx, srv) = in_mem(ServerConfig { compression: comp, ..ServerConfig::default() });
  let _etag = etag::register(&ctx, EtagConfig::new().with_weak(false)).unwrap();
  let body = payload.clone();
  srv
    .handle(&ctx, "GET", "/doc", move || {
      let body = body.clone();
      async move { body }
    })
    .unwrap();

  // With Accept-Encoding: gzip, HEAD and GET must emit the exact same weak ETag
  let get_gz = srv.inject(Request::get("/doc").with_header("accept-encoding", "gzip")).await;
  let head_gz = srv.inject(Request::head("/doc").with_header("accept-encoding", "gzip")).await;
  assert_eq!(get_gz.status, 200);
  assert_eq!(head_gz.status, 200);
  assert_eq!(get_gz.headers.get("etag"), Some(weak_tag.as_str()));
  assert_eq!(head_gz.headers.get("etag"), get_gz.headers.get("etag"));
  assert!(head_gz.bytes().await.unwrap().is_empty());

  // Conditional HEAD with Accept-Encoding: gzip matches GET behavior (304 + Vary on If-None-Match, 412 on strong If-Match)
  let head_304 = srv.inject(Request::head("/doc").with_header("accept-encoding", "gzip").with_header("if-none-match", &weak_tag)).await;
  assert_eq!(head_304.status, 304);
  assert_eq!(head_304.headers.get("etag"), Some(weak_tag.as_str()));
  assert!(head_304.headers.get_joined("vary").is_some_and(|v| v.contains("Accept-Encoding")));

  let head_412 = srv.inject(Request::head("/doc").with_header("accept-encoding", "gzip").with_header("if-match", &strong_tag)).await;
  assert_eq!(head_412.status, 412);
  assert_eq!(head_412.headers.get("etag"), Some(weak_tag.as_str()));

  // Without Accept-Encoding, HEAD and GET both emit the strong ETag and succeed on If-Match
  let get_plain = srv.inject(Request::get("/doc")).await;
  let head_plain = srv.inject(Request::head("/doc")).await;
  assert_eq!(get_plain.status, 200);
  assert_eq!(head_plain.status, 200);
  assert_eq!(get_plain.headers.get("etag"), Some(strong_tag.as_str()));
  assert_eq!(head_plain.headers.get("etag"), get_plain.headers.get("etag"));

  let head_if_match = srv.inject(Request::head("/doc").with_header("if-match", &strong_tag)).await;
  assert_eq!(head_if_match.status, 200);
  assert_eq!(head_if_match.headers.get("etag"), Some(strong_tag.as_str()));

  let get_if_match = srv.inject(Request::get("/doc").with_header("if-match", head_plain.headers.get("etag").unwrap())).await;
  assert_eq!(get_if_match.status, 200);
  assert_eq!(get_if_match.headers.get("etag"), Some(strong_tag.as_str()));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn server_local_addr_reports_bound_tcp_addr_and_none_otherwise() {
  use cordis_core::Context;
  use cordis_server::Server;
  use std::net::{IpAddr, Ipv4Addr};

  let (mem_ctx, mem_srv) = in_mem(ServerConfig::default());
  assert_eq!(mem_srv.local_addr(), None);
  dispose(&mem_ctx).await;

  let tcp_ctx = Context::new();
  let tcp_cfg = ServerConfig { host: "127.0.0.1".into(), port: 0, ..ServerConfig::default() };
  let tcp_srv = Server::start(&tcp_ctx, tcp_cfg).await.expect("start tcp server");
  let addr = tcp_srv.local_addr().expect("tcp server should expose local_addr");
  assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
  assert_ne!(addr.port(), 0);
  assert_eq!(addr.port(), tcp_srv.port());
  tcp_srv.close().await;
  dispose(&tcp_ctx).await;

  #[cfg(unix)]
  {
    let dir = TempDir::new("local-addr-uds");
    let sock = dir.join("srv.sock");
    let sock_str = sock.to_str().unwrap().to_owned();
    let uds_ctx = Context::new();
    let uds_srv = Server::start(&uds_ctx, ServerConfig::default().with_unix_socket(&sock_str)).await.expect("start unix socket server");
    assert_eq!(uds_srv.local_addr(), None);
    assert_eq!(uds_srv.port(), 0);
    uds_srv.close().await;
    dispose(&uds_ctx).await;
  }
}
