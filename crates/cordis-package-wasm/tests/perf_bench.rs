#![forbid(unsafe_code)]
#![cfg(all(feature = "host", feature = "wasi-http", any(feature = "bridges", feature = "wasi-cloud"), not(target_arch = "wasm32")))]

#[path = "../../../tests/common_cfg_val.rs"]
pub(crate) mod common_cfg_val;

#[path = "../../../tests/common_wat.rs"]
pub(crate) mod common_wat;

#[allow(dead_code, unused_macros, unused_imports)]
#[path = "suite/common.rs"]
mod common;

use common::{PluginSpec, WasiHttpWatSpec, build_wasi_http_responder_wasm, compile_plugin, compile_wasi_http_component, default_loader, escape_wat_bytes};
use cordis_core::Context;
#[cfg(feature = "bridges")]
use cordis_core::Inject;
#[cfg(feature = "bridges")]
use cordis_package_wasm::encode_postcard;
use cordis_package_wasm::manifest::{WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmManifestLimits, WasmPluginManifest, WasmWasiPolicy};
use cordis_package_wasm::signature::manifest_canonical_digest;
use cordis_package_wasm::wire::codec::{decode_bounded, encode_bounded};
#[cfg(feature = "bridges")]
use cordis_package_wasm::wire::services::env::EnvGetRequest;
use cordis_package_wasm::wire::services::kv::KvGetRequest;
use cordis_package_wasm::{
  CompileOptions, ComponentOptions, KvStore, OutboundHostMatcher, VariablesStore, WasiHttpIncomingRequestData, WasmPluginObserver, WasmResourceLimits, WasmRpcCallerContext, WasmSource,
  WasmTrustPolicy, Wire, validate_fs_root,
};
use cordis_spec::{ConfigObject, ConfigValue};
#[cfg(feature = "bridges")]
use std::collections::HashSet;
use std::hint::black_box;
use std::sync::Arc;
use url::Url;

#[path = "../../../tests/common_bench.rs"]
mod common_bench;
use common_bench::bench_async;

fn bench_sync<F: FnMut()>(name: &str, iters: usize, f: F) -> f64 {
  common_bench::bench_pipe_compact(name, 7, 5, 0, iters, f)
}

fn build_echo_plugin_wasm() -> Vec<u8> {
  // Echoes incoming `on-call` payload back without growing memory on repeated calls (resets bump).
  compile_plugin(
    "bench-echo",
    PluginSpec {
      pages: 4,
      bump_start: 4096,
      on_event: "(global.set $bump (i32.const 4096)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)",
      on_call: r#"
        (global.set $bump (i32.const 4096))
        (i32.store (i32.const 256) (i32.const 0))
        (i32.store (i32.const 260) (local.get $payload_ptr))
        (i32.store (i32.const 264) (local.get $payload_len))
        (i32.const 256)
      "#,
      ..Default::default()
    },
  )
}

#[cfg(feature = "bridges")]
fn build_host_call_plugin_wasm(service: &str, method: &str, req_bytes: &[u8]) -> Vec<u8> {
  let svc_esc = escape_wat_bytes(service.as_bytes());
  let meth_esc = escape_wat_bytes(method.as_bytes());
  let req_esc = escape_wat_bytes(req_bytes);
  let defs = format!(
    r#"
    (data (i32.const 1024) "{svc_esc}")
    (data (i32.const 1280) "{meth_esc}")
    (data (i32.const 1536) "{req_esc}")
  "#
  );
  let bump_start = ((1536 + req_bytes.len() + 4095) & !4095).max(4096);
  let on_call = format!(
    r#"
    (call $host_call
      (i32.const 1024) (i32.const {})
      (i32.const 1280) (i32.const {})
      (i32.const 1536) (i32.const {})
      (i32.const 512))
    (i32.store (i32.const 256) (i32.const 0))
    (i32.store (i32.const 260) (i32.load (i32.const 516)))
    (i32.store (i32.const 264) (i32.load (i32.const 520)))
    (i32.const 256)
  "#,
    service.len(),
    method.len(),
    req_bytes.len()
  );
  compile_plugin("bench-host-call", PluginSpec { pages: 128, bump_start, host_call: true, defs: &defs, on_call: &on_call, ..Default::default() })
}

fn build_host_emit_plugin_wasm(topic: &str, payload: &[u8]) -> Vec<u8> {
  let topic_esc = escape_wat_bytes(topic.as_bytes());
  let payload_esc = escape_wat_bytes(payload);
  let defs = format!(
    r#"
    (data (i32.const 1024) "{topic_esc}")
    (data (i32.const 1536) "{payload_esc}")
  "#
  );
  let on_call = format!(
    r#"
    (call $host_emit
      (i32.const 1024) (i32.const {})
      (i32.const 1536) (i32.const {})
      (i32.const 512))
    (i32.store (i32.const 256) (i32.const 0))
    (i32.store (i32.const 260) (i32.const 0))
    (i32.store (i32.const 264) (i32.const 0))
    (i32.const 256)
  "#,
    topic.len(),
    payload.len()
  );
  compile_plugin("bench-host-emit", PluginSpec { pages: 64, bump_start: 4096, host_emit: true, defs: &defs, on_call: &on_call, ..Default::default() })
}

#[cfg(feature = "wasi-http")]
fn build_wasi_http_bench_wasm() -> Vec<u8> {
  build_wasi_http_responder_wasm(200, "ok-response-payload-0123456789abcdef", &[("content-type", "application/octet-stream"), ("x-bench-header", "cordis-wasm-r2"), ("x-request-id", "req-0123456789")])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "performance benchmark harness; run with --release -- --ignored --nocapture"]
async fn run_all_benchmarks() {
  println!("=== cordis-package-wasm --release benchmarks (median ns/op) ===");

  // 1. Compile cache hit (in-memory bytes)
  let echo_wasm = build_echo_plugin_wasm();
  let loader = default_loader();
  let _ = loader.compile(WasmSource::bytes("bench-echo", echo_wasm.clone()), CompileOptions::new()).await.expect("warm compile");
  bench_async("compile_cache_hit_bytes", 2_000, || {
    let loader = &loader;
    let bytes = echo_wasm.clone();
    async move {
      let c = loader.compile(WasmSource::bytes("bench-echo", bytes), CompileOptions::new()).await.expect("cached compile");
      black_box(c);
    }
  })
  .await;

  // 2. Mount echo plugin for pool acquire/release & RPC benchmarks
  let ctx = Context::new();
  let obs = WasmPluginObserver::new();
  let comp = loader.load_bytes("bench-echo", echo_wasm.clone(), ComponentOptions::new().with_observer(obs.clone())).await.expect("load echo");
  let fiber = ctx.use_component(comp).expect("mount echo");
  fiber.await_active().await.expect("active echo");
  let handle = obs.latest_handle().expect("handle");

  bench_async("instance_pool_acquire_release_noop", 5_000, || {
    let h = &handle;
    async move {
      h.call_event_bytes("bench.ping", b"hi").await.expect("event");
    }
  })
  .await;

  // 3. Host -> WASM RPC (small 32B, medium 4KiB, bulk 64KiB)
  let small_payload = vec![0xABu8; 32];
  let medium_payload = vec![0xCDu8; 4 * 1024];
  let bulk_payload = vec![0xEFu8; 64 * 1024];

  bench_async("rpc_host_to_guest_small_32b", 5_000, || {
    let h = &handle;
    let p = &small_payload;
    async move {
      let out = h.call_service_bytes("echo", "run", p).await.expect("rpc small");
      black_box(out);
    }
  })
  .await;

  bench_async("rpc_host_to_guest_medium_4k", 3_000, || {
    let h = &handle;
    let p = &medium_payload;
    async move {
      let out = h.call_service_bytes("echo", "run", p).await.expect("rpc med");
      black_box(out);
    }
  })
  .await;

  bench_async("rpc_host_to_guest_bulk_64k", 1_000, || {
    let h = &handle;
    let p = &bulk_payload;
    async move {
      let out = h.call_service_bytes("echo", "run", p).await.expect("rpc bulk");
      black_box(out);
    }
  })
  .await;

  fiber.dispose().await.expect("dispose echo");

  // 4. Instance pool eviction/recycling (max_invocations_per_instance = 1)
  let recycle_limits = WasmResourceLimits { max_invocations_per_instance: Some(1), ..WasmResourceLimits::default() };
  let recycle_loader = cordis_package_wasm::WasmPluginLoader::new(recycle_limits).expect("recycle loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let r_ctx = Context::new();
  let r_obs = WasmPluginObserver::new();
  let r_comp = recycle_loader.load_bytes("bench-recycle", echo_wasm.clone(), ComponentOptions::new().with_observer(r_obs.clone())).await.expect("load recycle");
  let r_fiber = r_ctx.use_component(r_comp).expect("mount recycle");
  r_fiber.await_active().await.expect("active recycle");
  let r_handle = r_obs.latest_handle().expect("recycle handle");

  bench_async("instance_pool_eviction_recycle", 100, || {
    let h = &r_handle;
    async move {
      h.call_event_bytes("bench.recycle", b"x").await.expect("recycle call");
    }
  })
  .await;
  r_fiber.dispose().await.expect("dispose recycle");

  // 5. Guest -> Host service bridge RPC (KV get & Env get)
  #[cfg(feature = "bridges")]
  {
    let kv_store = KvStore::new();
    kv_store.set("main".to_owned(), "hot_key".to_owned(), b"hot_value_payload_0123456789".to_vec(), None).expect("seed kv");
    let kv_req_bytes = encode_postcard(&KvGetRequest { store: "main".to_owned(), key: "hot_key".to_owned() }).expect("enc kv");
    let kv_wasm = build_host_call_plugin_wasm("kv", "get", &kv_req_bytes);
    let kv_ctx = Context::new();
    let _kv_reg = kv_ctx.provide_named("kv", Arc::new(cordis_package_wasm::bridges::kv_rpc_service(kv_store.clone()))).expect("provide kv");
    let kv_loader = default_loader().with_allowed_inject(["kv"]).with_allowed_kv_stores(["main"]);
    let kv_obs = WasmPluginObserver::new();
    let kv_comp = kv_loader.load_bytes("bench-kv-rpc", kv_wasm, ComponentOptions::new().with_inject(Inject::from_names(["kv"])).with_observer(kv_obs.clone())).await.expect("load kv rpc");
    let kv_fiber = kv_ctx.use_component(kv_comp).expect("mount kv rpc");
    kv_fiber.await_active().await.expect("active kv rpc");
    let kv_handle = kv_obs.latest_handle().expect("kv handle");

    bench_async("rpc_guest_to_host_kv_get", 3_000, || {
      let h = &kv_handle;
      async move {
        let out = h.call_service_bytes("bench", "kv_get", &[]).await.expect("kv rpc");
        black_box(out);
      }
    })
    .await;
    kv_fiber.dispose().await.expect("dispose kv");

    let env_req_bytes = encode_postcard(&EnvGetRequest { key: "APP_ENV".to_owned() }).expect("enc env");
    let env_wasm = build_host_call_plugin_wasm("env", "get", &env_req_bytes);
    let env_ctx = Context::new();
    let allow_env: HashSet<String> = ["APP_ENV".to_owned(), "LOG_LEVEL".to_owned(), "REGION".to_owned()].into_iter().collect();
    let _env_reg =
      env_ctx.provide_named("env", Arc::new(cordis_package_wasm::bridges::env_rpc_service_with_keys(allow_env, |k| (k == "APP_ENV").then(|| "production".to_owned())))).expect("provide env");
    let env_loader = default_loader().with_allowed_inject(["env"]).with_allowed_env(["APP_ENV"]);
    let env_obs = WasmPluginObserver::new();
    let env_comp = env_loader.load_bytes("bench-env-rpc", env_wasm, ComponentOptions::new().with_inject(Inject::from_names(["env"])).with_observer(env_obs.clone())).await.expect("load env rpc");
    let env_fiber = env_ctx.use_component(env_comp).expect("mount env rpc");
    env_fiber.await_active().await.expect("active env rpc");
    let env_handle = env_obs.latest_handle().expect("env handle");

    bench_async("rpc_guest_to_host_env_get", 3_000, || {
      let h = &env_handle;
      async move {
        let out = h.call_service_bytes("bench", "env_get", &[]).await.expect("env rpc");
        black_box(out);
      }
    })
    .await;
    env_fiber.dispose().await.expect("dispose env");
  }

  // 6. Guest -> Host emit event & Wire publish fanout
  {
    let emit_wasm = build_host_emit_plugin_wasm("bench.topic", b"event-payload-0123456789");
    let emit_ctx = Context::new();
    let emit_loader = default_loader().with_allowed_events(["bench.topic"]);
    let emit_obs = WasmPluginObserver::new();
    let emit_comp = emit_loader.load_bytes("bench-emit", emit_wasm, ComponentOptions::new().with_observer(emit_obs.clone())).await.expect("load emit");
    let emit_fiber = emit_ctx.use_component(emit_comp).expect("mount emit");
    emit_fiber.await_active().await.expect("active emit");
    let emit_handle = emit_obs.latest_handle().expect("emit handle");

    bench_async("rpc_guest_to_host_emit_event", 3_000, || {
      let h = &emit_handle;
      async move {
        let out = h.call_service_bytes("bench", "emit", &[]).await.expect("emit");
        black_box(out);
      }
    })
    .await;

    let wire = Wire::for_context(&emit_ctx).expect("wire");
    bench_sync("wire_publish_no_subs", 50_000, || {
      let n = wire.publish(&emit_ctx, "bench.topic", b"payload".to_vec(), 0).expect("pub");
      black_box(n);
    });
    emit_fiber.dispose().await.expect("dispose emit");
  }

  // 7. Capability / OutboundHostMatcher compile & lookup
  {
    let patterns = ["https://api.example.com", "https://auth.example.com:8443", "http://internal.service.local:8080", "*.cdn.example.org", "https://*.storage.cloud.net", "metrics.corp.io"];
    bench_sync("capability_outbound_host_compile", 10_000, || {
      let m = OutboundHostMatcher::compile(patterns).expect("compile matcher");
      black_box(m);
    });
    let matcher = OutboundHostMatcher::compile(patterns).expect("matcher");
    let urls: Vec<Url> = [
      "https://api.example.com/v1/items", "https://img.cdn.example.org/a.png", "https://bucket1.storage.cloud.net/obj", "http://evil.attacker.com/exfil", "https://auth.example.com:8443/token",
      "http://api.example.com/downgrade",
    ]
    .into_iter()
    .map(|u| Url::parse(u).expect("url"))
    .collect();
    bench_sync("capability_outbound_host_check", 100_000, || {
      let mut allowed = 0u32;
      for u in &urls {
        allowed += u32::from(matcher.is_allowed(u));
      }
      black_box(allowed);
    });
  }

  // 8. Manifest validation, canonical digest, fs_root, & config schema validation
  {
    let mut schema = WasmConfigSchema::new().with_strict(true);
    schema.fields.insert("endpoint".to_owned(), WasmConfigFieldSchema::required(WasmConfigFieldType::String));
    schema.fields.insert("retries".to_owned(), WasmConfigFieldSchema::optional(WasmConfigFieldType::Int).with_default(ConfigValue::Int(3)));
    schema.fields.insert("enabled".to_owned(), WasmConfigFieldSchema::required(WasmConfigFieldType::Bool));
    let manifest = WasmPluginManifest::new("bench-plugin")
      .with_inject(["kv", "http", "logger", "env"])
      .with_allowed_events(["order.created", "order.updated", "user.login"])
      .with_allowed_outbound_hosts(["https://api.example.com", "*.cdn.example.org"])
      .with_allowed_env(["APP_ENV", "LOG_LEVEL"])
      .with_allowed_kv_stores(["main", "cache"])
      .with_allowed_variables(["feature_x"])
      .with_allowed_provides(["custom.svc"])
      .with_fs_root("plugins/bench-plugin/data")
      .with_limits(WasmManifestLimits { max_memory_bytes: Some(16 * 1024 * 1024), ..Default::default() })
      .with_wasi(WasmWasiPolicy::bounded_logger().with_env("APP_ENV", "prod"))
      .with_config_schema(schema.clone());
    let cfg_obj = ConfigValue::Object(ConfigObject::from_entries(vec![
      ("endpoint".to_owned(), ConfigValue::String("https://api.example.com".to_owned())),
      ("retries".to_owned(), ConfigValue::Int(5)),
      ("enabled".to_owned(), ConfigValue::Bool(true)),
    ]));

    bench_sync("manifest_validate_and_digest", 10_000, || {
      manifest.validate().expect("validate");
      let d = manifest_canonical_digest(&manifest);
      let r = validate_fs_root("plugins/bench-plugin/data").expect("fs_root");
      schema.validate_config_value("bench-plugin", Some(&cfg_obj)).expect("cfg");
      black_box((d, r));
    });
  }

  // 9. Postcard wire codec encode/decode bounded
  {
    let req = KvGetRequest { store: "main_store".to_owned(), key: "user:123456:profile".to_owned() };
    let encoded = encode_bounded(&req, 64 * 1024).expect("enc");
    bench_sync("wire_codec_encode_decode", 100_000, || {
      let b = encode_bounded(&req, 64 * 1024).expect("enc");
      let d: KvGetRequest = decode_bounded(&encoded, 64 * 1024).expect("dec");
      black_box((b, d));
    });
    let payload_64k = vec![0x5Au8; 64 * 1024];
    bench_sync("wire_codec_encode_bounded_64k", 5_000, || {
      let b = encode_bounded(black_box(&payload_64k), 1024 * 1024).expect("enc 64k");
      debug_assert_eq!(b.capacity(), b.len());
      black_box(b);
    });
    // 9b. HttpHeaders small (4 headers) and large (24 headers) ops
    let small_pairs: Vec<(String, String)> =
      vec![("Content-Type".into(), "application/json".into()), ("X-Request-Id".into(), "req-0123456789".into()), ("Accept".into(), "*/*".into()), ("User-Agent".into(), "cordis-bench/2.0".into())];
    let large_pairs: Vec<(String, String)> = (0..24).map(|i| (format!("X-Bench-Header-{i:02}"), format!("value-{i:02}"))).collect();
    bench_sync("http_headers_small_4_ops", 50_000, || {
      let mut h = cordis_package_wasm::wire::services::http::HttpHeaders::from_pairs(small_pairs.clone());
      h.append("X-Extra", "1");
      let a = h.get("content-type").is_some();
      let b = h.get("X-Request-Id").is_some();
      let c = h.get("x-missing").is_some();
      let n = h.iter().count();
      black_box((a, b, c, n, h));
    });
    bench_sync("http_headers_large_24_ops", 10_000, || {
      let mut h = cordis_package_wasm::wire::services::http::HttpHeaders::from_pairs(large_pairs.clone());
      h.append("X-Extra", "1");
      let a = h.get("x-bench-header-00").is_some();
      let b = h.get("X-Bench-Header-15").is_some();
      let c = h.get("x-missing").is_some();
      let n = h.iter().count();
      black_box((a, b, c, n, h));
    });
  }

  // 10. KvStore & VariablesStore hot operations
  {
    let kv = KvStore::new();
    for i in 0..64 {
      kv.set("main".to_owned(), format!("k{i:03}"), vec![b'v'; 64], None).expect("seed");
    }
    let batch_keys: Vec<String> = (0..16).map(|i| format!("k{i:03}")).collect();
    bench_sync("kv_store_hot_ops", 20_000, || {
      let v = kv.get_shared("main", "k010");
      let gv = kv.get_versioned_shared("main", "k010");
      kv.set("main".to_owned(), "k010".to_owned(), vec![b'x'; 64], None).expect("set");
      let deleted = kv.delete("main", "nonexistent");
      let many = kv.get_many_bounded("main", &batch_keys, 64 * 1024).expect("many");
      black_box((v, gv, deleted, many));
    });

    let vars = VariablesStore::new();
    for i in 0..32 {
      vars.set(format!("var_{i:02}"), format!("value_{i:02}"));
    }
    let caller = WasmRpcCallerContext::host();
    bench_sync("variables_store_list_keys", 20_000, || {
      let keys = vars.list_keys(&caller);
      black_box(keys);
    });

    // 10b. KvStore snapshot export/import and list_keys_bounded
    let snap_kv = KvStore::new();
    for s in 0..4 {
      let store = format!("store_{s}");
      for i in 0..128 {
        snap_kv.set(store.clone(), format!("key_{i:04}"), vec![b'a' + (s as u8); 256], None).expect("seed snap");
      }
    }
    bench_sync("kv_store_snapshot_export", 500, || {
      let snap = snap_kv.export_snapshot().expect("export");
      black_box(snap);
    });
    let exported_snap = snap_kv.export_snapshot().expect("export once");
    let target_kv = KvStore::new();
    bench_sync("kv_store_snapshot_import", 500, || {
      target_kv.import_snapshot(&exported_snap).expect("import");
    });
    bench_sync("kv_store_list_keys_bounded", 2_000, || {
      let keys = snap_kv.list_keys_bounded("store_0", None, 64 * 1024).expect("list");
      black_box(keys);
    });
  }

  // 10c. Hot-cache signed WASM load (Strict trust policy + signed manifest)
  {
    let kp = cordis_integrity::MlDsa65Keypair::generate().expect("keygen");
    let ts = cordis_package_wasm::TrustStore::new().with_key(kp.public_key().clone());
    let signed_loader = default_loader().with_trust_store(ts).with_trust_policy(WasmTrustPolicy::Strict);
    let mut signed_manifest = WasmPluginManifest::new("bench-signed-echo");
    let env = cordis_package_wasm::sign_wasm_artifact(kp.secret_key(), &echo_wasm, Some("bench-signed-echo".into()), Some(&signed_manifest)).expect("sign");
    signed_manifest.signature = Some(env);
    let _ = signed_loader.load_bytes("bench-signed-echo", echo_wasm.clone(), ComponentOptions::new().with_manifest(signed_manifest.clone())).await.expect("warm signed load");
    bench_async("hot_cache_signed_wasm_load", 200, || {
      let l = &signed_loader;
      let bytes = echo_wasm.clone();
      let m = signed_manifest.clone();
      async move {
        let comp = l.load_bytes("bench-signed-echo", bytes, ComponentOptions::new().with_manifest(m)).await.expect("signed load");
        black_box(comp);
      }
    })
    .await;
  }

  // 11. WASI HTTP proxy round-trip (real Wasmtime wasi:http/proxy@0.2.0)
  #[cfg(feature = "wasi-http")]
  {
    let http_wasm = build_wasi_http_bench_wasm();
    let h_ctx = Context::new();
    let h_obs = WasmPluginObserver::new();
    let h_comp = loader.load_bytes("bench-wasi-http", http_wasm, ComponentOptions::new().with_observer(h_obs.clone())).await.expect("load wasi-http");
    let h_fiber = h_ctx.use_component(h_comp).expect("mount wasi-http");
    h_fiber.await_active().await.expect("active wasi-http");
    let h_handle = h_obs.latest_handle().expect("wasi-http handle");

    bench_async("wasi_http_proxy_roundtrip", 1_500, || {
      let h = &h_handle;
      async move {
        let req = WasiHttpIncomingRequestData {
          method: "POST".to_owned(),
          scheme: Some("https".to_owned()),
          authority: Some("api.example.com".to_owned()),
          path_with_query: Some("/v1/bench?a=1".to_owned()),
          headers: vec![
            ("Content-Type".to_owned(), b"application/octet-stream".to_vec()),
            ("X-Trace-Id".to_owned(), b"trace-0123456789abcdef".to_vec()),
            ("Accept".to_owned(), b"*/*".to_vec()),
            ("User-Agent".to_owned(), b"cordis-bench/2.0".to_vec()),
          ],
          body: b"request-body-0123456789".to_vec(),
        };
        let resp = h.handle_wasi_http_request(req).await.expect("wasi-http handle");
        black_box(resp);
      }
    })
    .await;
    h_fiber.dispose().await.expect("dispose wasi-http");
  }

  // 12. Full plugin lifecycle (mount + apply + dispose)
  {
    let compiled = loader.compile(WasmSource::bytes("bench-lifecycle", echo_wasm), CompileOptions::new()).await.expect("compile").expect("some");
    bench_async("plugin_lifecycle_mount_dispose", 100, || {
      let loader = &loader;
      let compiled = compiled.clone();
      async move {
        let l_ctx = Context::new();
        let comp = loader.into_component(compiled, ComponentOptions::new()).expect("into_component");
        let fiber = l_ctx.use_component(comp).expect("mount");
        fiber.await_active().await.expect("active");
        fiber.dispose().await.expect("dispose");
      }
    })
    .await;
  }
}

#[cfg(feature = "wasi-http")]
fn build_sdk_bench_component(crate_name: &str, lib_rs: &str) -> Vec<u8> {
  use std::path::Path;
  use std::process::Command;

  assert!(common::has_wasm32_wasip2_target(), "wasm32-wasip2 target is required");
  let sdk_path = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("crates dir").join("cordis-package-sdk");
  let target_tmp = common::TempDir::new("cordis-wasm-sdk-perf-bench-target");
  let target_dir = target_tmp.path().to_path_buf();

  let dir = common::TempDir::new(crate_name);
  let src_dir = dir.path().join("src");
  std::fs::create_dir_all(&src_dir).expect("mkdir src");
  let cargo_toml = format!(
    "[workspace]\n[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\ncrate-type = [\"cdylib\"]\n[dependencies]\ncordis-package-sdk = {{ path = {:?}, features = [\"wasi-http\"] }}\n",
    sdk_path
  );
  std::fs::write(dir.path().join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");
  std::fs::write(src_dir.join("lib.rs"), lib_rs).expect("write lib.rs");

  let status = Command::new("cargo")
    .args(["build", "--release", "--manifest-path"])
    .arg(dir.path().join("Cargo.toml"))
    .args(["--target", "wasm32-wasip2", "--target-dir"])
    .arg(&target_dir)
    .status()
    .expect("spawn cargo build for sdk perf bench guest");
  assert!(status.success(), "cargo build failed for {crate_name}: {status}");
  let wasm_name = format!("{}.wasm", crate_name.replace('-', "_"));
  std::fs::read(target_dir.join("wasm32-wasip2").join("release").join(wasm_name)).expect("read compiled wasm32-wasip2 bench component")
}

#[cfg(feature = "wasi-http")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "performance benchmark harness; run with --release -- --ignored --nocapture"]
async fn run_wasi_http_perf_benchmarks() {
  use cordis_package_wasm::WasiHttpStreamingIncomingRequest;
  use futures_util::{StreamExt, stream};

  println!("=== cordis-package-wasm WASI HTTP --release benchmarks (median ns/op) ===");

  // 1. WASI HTTP header lookup: 10 headers vs 64 headers (10 lookups per request)
  let hdr_lookup_wasm = compile_wasi_http_component(
    "bench-hdr-lookup",
    WasiHttpWatSpec {
      data: r#"
        (data (i32.const 1024) "x-hdr-00") (data (i32.const 1040) "x-hdr-03")
        (data (i32.const 1056) "x-hdr-05") (data (i32.const 1072) "x-hdr-07")
        (data (i32.const 1088) "x-hdr-09") (data (i32.const 1104) "X-Hdr-02")
        (data (i32.const 1120) "X-Hdr-04") (data (i32.const 1136) "x-missing-1")
        (data (i32.const 1152) "x-missing-2") (data (i32.const 1168) "x-hdr-01")
      "#,
      imports: &["req-headers", "fields-has", "fields-drop", "fields-new", "resp-new", "resp-set-status", "outparam-set"],
      body: r#"
        (local $hdrs i32) (local $resp i32)
        (local.set $hdrs (call $req-headers (local.get $req)))
        (drop (call $fields-has (local.get $hdrs) (i32.const 1024) (i32.const 8)))
        (drop (call $fields-has (local.get $hdrs) (i32.const 1040) (i32.const 8)))
        (drop (call $fields-has (local.get $hdrs) (i32.const 1056) (i32.const 8)))
        (drop (call $fields-has (local.get $hdrs) (i32.const 1072) (i32.const 8)))
        (drop (call $fields-has (local.get $hdrs) (i32.const 1088) (i32.const 8)))
        (drop (call $fields-has (local.get $hdrs) (i32.const 1104) (i32.const 8)))
        (drop (call $fields-has (local.get $hdrs) (i32.const 1120) (i32.const 8)))
        (drop (call $fields-has (local.get $hdrs) (i32.const 1136) (i32.const 11)))
        (drop (call $fields-has (local.get $hdrs) (i32.const 1152) (i32.const 11)))
        (drop (call $fields-has (local.get $hdrs) (i32.const 1168) (i32.const 8)))
        (call $fields-drop (local.get $hdrs))
        (local.set $resp (call $resp-new (call $fields-new)))
        (drop (call $resp-set-status (local.get $resp) (i32.const 200)))
        (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
      "#,
      ..Default::default()
    },
  );
  let ctx = Context::new();
  let loader = common::permissive_loader(WasmResourceLimits { max_payload_bytes: 2 * 1024 * 1024, max_inbound_stream_bytes: 2 * 1024 * 1024, max_host_calls: Some(2_000), ..Default::default() });
  let (f_hdr, h_hdr) = common::mount_loaded(&ctx, &loader, "bench-hdr-lookup", hdr_lookup_wasm).await.expect("mount hdr");
  let headers_10: Vec<(String, Vec<u8>)> = (0..10).map(|i| (format!("X-Hdr-{i:02}"), format!("val-{i:02}").into_bytes())).collect();
  let headers_64: Vec<(String, Vec<u8>)> = (0..64).map(|i| (format!("X-Hdr-{i:02}"), format!("val-{i:02}").into_bytes())).collect();

  bench_async("wasi_http_header_lookup_10", 1_000, || {
    let h = &h_hdr;
    let hdrs = headers_10.clone();
    async move {
      let req =
        WasiHttpIncomingRequestData { method: "GET".into(), scheme: Some("http".into()), authority: Some("localhost".into()), path_with_query: Some("/".into()), headers: hdrs, body: Vec::new() };
      let resp = h.handle_wasi_http_request(req).await.expect("hdr10");
      black_box(resp);
    }
  })
  .await;

  bench_async("wasi_http_header_lookup_64", 1_000, || {
    let h = &h_hdr;
    let hdrs = headers_64.clone();
    async move {
      let req =
        WasiHttpIncomingRequestData { method: "GET".into(), scheme: Some("http".into()), authority: Some("localhost".into()), path_with_query: Some("/".into()), headers: hdrs, body: Vec::new() };
      let resp = h.handle_wasi_http_request(req).await.expect("hdr64");
      black_box(resp);
    }
  })
  .await;
  f_hdr.dispose().await.expect("dispose hdr");

  // 2. Real SDK guest: 512 KiB buffered vs streaming + 1 MiB response writing
  let sdk_payload_wasm = build_sdk_bench_component(
    "sdk-perf-payload-guest",
    r#"
use cordis_package_sdk::wasi_http::{HttpHandler, Request, Response};

struct PayloadHandler;
impl HttpHandler for PayloadHandler {
  type Response = Response;
  fn handle(req: Request) -> Response {
    let size = if req.path() == "/1m" { 1024 * 1024 } else { 512 * 1024 };
    Response::bytes(vec![0x5Au8; size])
  }
}
cordis_package_sdk::export_http_handler!(PayloadHandler);
"#,
  );
  let (f_pay, h_pay) = common::mount_loaded(&ctx, &loader, "sdk-perf-payload", sdk_payload_wasm).await.expect("mount payload");

  bench_async("wasi_http_buffered_512k", 100, || {
    let h = &h_pay;
    async move {
      let req = WasiHttpIncomingRequestData {
        method: "GET".into(),
        scheme: Some("http".into()),
        authority: Some("localhost".into()),
        path_with_query: Some("/512k".into()),
        headers: Vec::new(),
        body: Vec::new(),
      };
      let resp = h.handle_wasi_http_request(req).await.expect("buf 512k");
      assert_eq!(resp.body.len(), 512 * 1024);
      black_box(resp);
    }
  })
  .await;

  bench_async("wasi_http_streaming_512k", 100, || {
    let h = &h_pay;
    async move {
      let req = WasiHttpStreamingIncomingRequest {
        method: "GET".into(),
        scheme: Some("http".into()),
        authority: Some("localhost".into()),
        path_with_query: Some("/512k".into()),
        headers: Vec::new(),
        body: Box::pin(stream::empty()),
        trailers: None,
        max_body_bytes: 2 * 1024 * 1024,
        between_bytes_timeout: None,
      };
      let mut resp = h.handle_wasi_http_request_streaming(req).await.expect("stream 512k");
      let mut total = 0usize;
      while let Some(c) = resp.body.next().await {
        total += c.expect("chunk").len();
      }
      assert_eq!(total, 512 * 1024);
      black_box(total);
    }
  })
  .await;

  bench_async("wasi_http_sdk_write_1m", 60, || {
    let h = &h_pay;
    async move {
      let req = WasiHttpIncomingRequestData {
        method: "GET".into(),
        scheme: Some("http".into()),
        authority: Some("localhost".into()),
        path_with_query: Some("/1m".into()),
        headers: Vec::new(),
        body: Vec::new(),
      };
      let resp = h.handle_wasi_http_request(req).await.expect("buf 1m");
      assert_eq!(resp.body.len(), 1024 * 1024);
      black_box(resp);
    }
  })
  .await;

  f_pay.dispose().await.expect("dispose payload");
}

#[cfg(all(feature = "bridge-ssr", feature = "bridge-template"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "performance benchmark harness; run with --release -- --ignored --nocapture"]
async fn bench_ssr_template_helper() {
  use cordis_package_wasm::bridges::ssr::{SsrBridge, ssr_rpc_service};
  use cordis_package_wasm::wire::services::SERVICE_SSR;
  use cordis_package_wasm::wire::services::ssr::{RegisterTemplateHelperRequest, RenderTemplateRequest, RenderTemplateResponse, TemplateValue};
  use cordis_template::TemplateService;

  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::new());
  tpl_svc.register_template("bench/page.cordis", "<p>{greet(\"world\")}</p>").expect("register template");
  let _tp = ctx.provide(Arc::clone(&tpl_svc)).expect("provide template");
  let ctx = ctx.intercept::<TemplateService>(cordis_template::TemplateInterceptMeta { namespace: Some("bench".into()) });
  let bridge = SsrBridge::new();
  let rpc = Arc::new(ssr_rpc_service(bridge));
  let _sp = ctx.provide_named(SERVICE_SSR, Arc::clone(&rpc)).expect("provide ssr");

  let loader = default_loader().with_allowed_inject([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]);
  let reg_greet = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "greet".into(), event_name: "on_greet".into() }).expect("enc reg");
  let greet_reply = encode_postcard(&TemplateValue::String("HELLO_BENCH".into())).expect("enc reply");
  let defs = format!(
    r#"(data (i32.const 1024) "{svc}") (data (i32.const 1056) "register_template_helper") (data (i32.const 1280) "{reg}") (data (i32.const 2048) "{rep}")"#,
    svc = escape_wat_bytes(SERVICE_SSR.as_bytes()),
    reg = escape_wat_bytes(&reg_greet),
    rep = escape_wat_bytes(&greet_reply),
  );
  let apply = format!(
    "(call $host_call (i32.const 1024) (i32.const {svc_len}) (i32.const 1056) (i32.const 24) (i32.const 1280) (i32.const {reg_len}) (i32.const 512)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)",
    svc_len = SERVICE_SSR.len(),
    reg_len = reg_greet.len(),
  );
  let on_call = format!("(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const {})) (i32.const 256)", greet_reply.len(),);
  let greet_wasm = compile_plugin("bench-ssr-helper", PluginSpec { pages: 64, bump_start: 4096, host_call: true, defs: &defs, apply: &apply, on_call: &on_call, ..Default::default() });
  let comp =
    loader.load_bytes("bench-ssr-helper", greet_wasm, ComponentOptions::new().with_inject(Inject::from_names([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]))).await.expect("load helper");
  let fiber = ctx.use_component(comp).expect("mount helper");
  fiber.await_active().await.expect("active helper");

  let host_caller = WasmRpcCallerContext::host().with_context(ctx.clone());
  let req_bytes = encode_postcard(&RenderTemplateRequest { template_id: "page.cordis".into(), props: Vec::new() }).expect("enc render");
  // Warm up
  let warm = rpc.call_with_context(&host_caller, "render_template", req_bytes.clone()).await.expect("warm render");
  let warm_resp: RenderTemplateResponse = cordis_package_wasm::decode_postcard(&warm).expect("dec warm");
  assert_eq!(warm_resp.html, "<p>HELLO_BENCH</p>");

  bench_async("ssr_template_helper_render", 2_000, || {
    let rpc = &rpc;
    let caller = &host_caller;
    let payload = req_bytes.clone();
    async move {
      let out = rpc.call_with_context(caller, "render_template", payload).await.expect("render");
      black_box(out);
    }
  })
  .await;

  fiber.dispose().await.expect("dispose helper");
}

#[cfg(feature = "bridges")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "performance benchmark harness; run with --release -- --ignored --nocapture"]
async fn bench_kv_rpc_paths() {
  use cordis_package_wasm::PostcardWalBackend;
  use cordis_package_wasm::wire::services::kv::{KvDeleteRequest, KvSetRequest};

  println!("=== cordis-package-wasm KV RPC --release benchmarks (median ns/op) ===");

  let kv_store = KvStore::new();
  kv_store.set("main".to_owned(), "small_key".to_owned(), b"small_value_0123456789abcdef".to_vec(), None).expect("seed small");
  kv_store.set("main".to_owned(), "large_key".to_owned(), vec![0xABu8; 4 * 1024], None).expect("seed large");

  let wal_dir = common::TempDir::new("bench-kv-wal");
  let wal_path = wal_dir.path().join("kv.wal");
  let wal_store = KvStore::new().with_backend(Arc::new(PostcardWalBackend::open(&wal_path).expect("open wal"))).expect("attach wal");

  let ctx = Context::new();
  let _kv_reg = ctx.provide_named("kv", Arc::new(cordis_package_wasm::bridges::kv_rpc_service(kv_store.clone()))).expect("provide kv");
  let _wal_reg = ctx.provide_named("kv_wal", Arc::new(cordis_package_wasm::bridges::kv_rpc_service(wal_store.clone()))).expect("provide kv_wal");
  let loader = default_loader().with_allowed_inject(["kv", "kv_wal"]).with_allowed_kv_stores(["main", "wal"]);

  let mount_kv_caller = |name: &str, service: &str, method: &str, req: &[u8]| {
    let wasm = build_host_call_plugin_wasm(service, method, req);
    let loader = loader.clone();
    let ctx = ctx.clone();
    let name = name.to_owned();
    let service = service.to_owned();
    async move {
      let obs = WasmPluginObserver::new();
      let comp = loader.load_bytes(&name, wasm, ComponentOptions::new().with_inject(Inject::from_names([service.as_str()])).with_observer(obs.clone())).await.expect("load kv bench");
      let fiber = ctx.use_component(comp).expect("mount kv bench");
      fiber.await_active().await.expect("active kv bench");
      (fiber, obs.latest_handle().expect("handle"))
    }
  };

  let get_small_req = encode_postcard(&KvGetRequest { store: "main".into(), key: "small_key".into() }).expect("enc");
  let (f, h) = mount_kv_caller("kv-get-small", "kv", "get", &get_small_req).await;
  bench_async("kv_rpc_get_small", 3_000, || {
    let h = &h;
    async move {
      black_box(h.call_service_bytes("bench", "run", &[]).await.expect("get small"));
    }
  })
  .await;
  f.dispose().await.expect("dispose");

  let get_large_req = encode_postcard(&KvGetRequest { store: "main".into(), key: "large_key".into() }).expect("enc");
  let (f, h) = mount_kv_caller("kv-get-large", "kv", "get", &get_large_req).await;
  bench_async("kv_rpc_get_large_4k", 200, || {
    let h = &h;
    async move {
      black_box(h.call_service_bytes("bench", "run", &[]).await.expect("get large"));
    }
  })
  .await;
  f.dispose().await.expect("dispose");

  let set_small_req = encode_postcard(&KvSetRequest { store: "main".into(), key: "write_small".into(), value: vec![0x5Au8; 32] }).expect("enc");
  let (f, h) = mount_kv_caller("kv-set-small", "kv", "set", &set_small_req).await;
  bench_async("kv_rpc_set_mem_small", 3_000, || {
    let h = &h;
    async move {
      black_box(h.call_service_bytes("bench", "run", &[]).await.expect("set small"));
    }
  })
  .await;
  f.dispose().await.expect("dispose");

  let set_large_req = encode_postcard(&KvSetRequest { store: "main".into(), key: "write_large".into(), value: vec![0x5Au8; 16 * 1024] }).expect("enc");
  let (f, h) = mount_kv_caller("kv-set-large", "kv", "set", &set_large_req).await;
  bench_async("kv_rpc_set_mem_large_16k", 1_500, || {
    let h = &h;
    async move {
      black_box(h.call_service_bytes("bench", "run", &[]).await.expect("set large"));
    }
  })
  .await;
  f.dispose().await.expect("dispose");

  let del_mem_req = encode_postcard(&KvDeleteRequest { store: "main".into(), key: "missing_key".into() }).expect("enc");
  let (f, h) = mount_kv_caller("kv-del-mem", "kv", "delete", &del_mem_req).await;
  bench_async("kv_rpc_delete_mem", 3_000, || {
    let h = &h;
    async move {
      black_box(h.call_service_bytes("bench", "run", &[]).await.expect("del mem"));
    }
  })
  .await;
  f.dispose().await.expect("dispose");

  let del_wal_req = encode_postcard(&KvDeleteRequest { store: "wal".into(), key: "missing_key".into() }).expect("enc");
  let (f, h) = mount_kv_caller("kv-del-wal", "kv_wal", "delete", &del_wal_req).await;
  bench_async("kv_rpc_delete_wal", 500, || {
    let h = &h;
    async move {
      black_box(h.call_service_bytes("bench", "run", &[]).await.expect("del wal"));
    }
  })
  .await;
  f.dispose().await.expect("dispose");
}

#[cfg(feature = "bridges")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "performance benchmark harness; run with --release -- --ignored --nocapture"]
async fn bench_fs_bridge_paths() {
  use cordis_fs::Fs;
  use cordis_package_wasm::bridges::{WasmFsScope, fs_rpc_service};
  use cordis_package_wasm::wire::fs::{MkdirRequest, StatRequest, WriteFileRequest};
  use std::sync::atomic::{AtomicU64, Ordering};

  println!("=== cordis-package-wasm FS bridge --release benchmarks (median ns/op) ===");

  let dir = common::TempDir::new("bench-fs-bridge");
  let sub_dir = dir.path().join("sub").join("dir");
  std::fs::create_dir_all(&sub_dir).expect("mkdir sub");
  std::fs::write(sub_dir.join("existing.txt"), b"initial-content").expect("seed existing");
  std::fs::write(dir.path().join("overwrite.txt"), b"initial-overwrite").expect("seed overwrite");

  let root_url = Url::from_directory_path(dir.path()).expect("root url");
  let local_fs = Fs::new();
  let _mount = local_fs.mount(root_url.as_str(), Arc::new(cordis_fs::LocalFs::new())).expect("mount local fs");
  let scope = WasmFsScope::new_async(local_fs, root_url).await.expect("scope");
  let rpc = fs_rpc_service(scope);

  let host_caller = WasmRpcCallerContext::host();
  let untrimmed_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_fs_root(Some("  sub/dir  ".to_owned()));

  // Warm up untrimmed caller cache once.
  let stat_req = encode_postcard(&StatRequest { path: "existing.txt".into() }).expect("enc stat");
  let _ = rpc.call_with_context(&untrimmed_caller, "stat", stat_req.clone()).await.expect("warm untrimmed");

  let create_seq = AtomicU64::new(0);
  bench_async("fs_rpc_write_file_create", 300, || {
    let rpc = &rpc;
    let caller = &host_caller;
    let id = create_seq.fetch_add(1, Ordering::Relaxed);
    let payload = encode_postcard(&WriteFileRequest { path: format!("created_{id}.txt"), data: b"hello-world-payload".to_vec() }).expect("enc");
    async move {
      black_box(rpc.call_with_context(caller, "write_file", payload).await.expect("create"));
    }
  })
  .await;

  let overwrite_payload = encode_postcard(&WriteFileRequest { path: "overwrite.txt".into(), data: b"overwritten-payload".to_vec() }).expect("enc");
  bench_async("fs_rpc_write_file_overwrite", 500, || {
    let rpc = &rpc;
    let caller = &host_caller;
    let payload = overwrite_payload.clone();
    async move {
      black_box(rpc.call_with_context(caller, "write_file", payload).await.expect("overwrite"));
    }
  })
  .await;

  let mkdir_seq = AtomicU64::new(0);
  bench_async("fs_rpc_mkdir", 300, || {
    let rpc = &rpc;
    let caller = &host_caller;
    let id = mkdir_seq.fetch_add(1, Ordering::Relaxed);
    let payload = encode_postcard(&MkdirRequest { path: format!("dir_{id}"), recursive: false }).expect("enc");
    async move {
      black_box(rpc.call_with_context(caller, "mkdir", payload).await.expect("mkdir"));
    }
  })
  .await;

  let root_stat_req = encode_postcard(&StatRequest { path: "overwrite.txt".into() }).expect("enc");
  bench_async("fs_rpc_stat", 2_000, || {
    let rpc = &rpc;
    let caller = &host_caller;
    let payload = root_stat_req.clone();
    async move {
      black_box(rpc.call_with_context(caller, "stat", payload).await.expect("stat"));
    }
  })
  .await;

  bench_async("fs_rpc_stat_untrimmed_fs_root", 2_000, || {
    let rpc = &rpc;
    let caller = &untrimmed_caller;
    let payload = stat_req.clone();
    async move {
      black_box(rpc.call_with_context(caller, "stat", payload).await.expect("stat untrimmed"));
    }
  })
  .await;

  let mem_fs = Fs::new();
  let _mem_mount = mem_fs.mount("mem:///", Arc::new(cordis_fs::MemoryFs::new())).expect("mount mem fs");
  mem_fs.mkdir_all(Url::parse("mem:///sandbox/sub/dir/").expect("url")).await.expect("mkdir mem");
  mem_fs.write_file(Url::parse("mem:///sandbox/sub/dir/existing.txt").expect("url"), b"initial-content".to_vec()).await.expect("seed mem");
  let mem_scope = WasmFsScope::new_async(mem_fs, Url::parse("mem:///sandbox/").expect("url")).await.expect("mem scope");
  let mem_rpc = fs_rpc_service(mem_scope);
  let _ = mem_rpc.call_with_context(&untrimmed_caller, "stat", stat_req.clone()).await.expect("warm mem untrimmed");
  bench_async("fs_rpc_mem_stat_untrimmed_fs_root", 5_000, || {
    let rpc = &mem_rpc;
    let caller = &untrimmed_caller;
    let payload = stat_req.clone();
    async move {
      black_box(rpc.call_with_context(caller, "stat", payload).await.expect("mem stat untrimmed"));
    }
  })
  .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "performance benchmark harness; run with --release -- --ignored --nocapture"]
async fn bench_http_header_boundary_paths() {
  use cordis_package_wasm::WasmTraceContext;
  use cordis_package_wasm::wire::services::http::{HttpRequest, HttpResponse};

  println!("=== cordis-package-wasm HTTP header boundary --release benchmarks (median ns/op) ===");

  let pairs_24: Vec<(String, String)> = (0..24).map(|i| (format!("X-Bench-Header-{i:02}"), format!("value-{i:02}"))).collect();
  let byte_pairs_24: Vec<(String, Vec<u8>)> = pairs_24.iter().map(|(k, v)| (k.clone(), v.as_bytes().to_vec())).collect();
  let mut trace_ctx = WasmTraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").expect("traceparent");
  trace_ctx.tracestate = Some("vendor=abc,tier=edge".to_owned());

  // 1. Trace context header injection into 24-header Vec<(String, Vec<u8>)>
  bench_sync("trace_inject_into_bytes_24", 50_000, || {
    let mut hdrs = byte_pairs_24.clone();
    trace_ctx.inject_into_bytes(&mut hdrs);
    black_box(hdrs);
  });

  // 2. HttpRequest DTO header upsert/remove/validate (24 headers)
  let base_req = HttpRequest::post("https://api.example.com/v1/items").headers(pairs_24.clone());
  bench_sync("http_request_dto_upsert_validate_24", 20_000, || {
    let req = base_req.clone().set_header("X-Bench-Header-12", "updated").set_header("X-New-Header", "added").remove_header("X-Bench-Header-05");
    req.validate_headers().expect("valid");
    black_box(req);
  });

  // 3. HttpResponse DTO header lookups (24 headers, 8 lookups per op)
  let encoded_resp = encode_bounded(&HttpRequest::post("https://api.example.com/v1/items").headers(pairs_24.clone()), 64 * 1024).expect("enc req");
  let sample_resp: HttpResponse = {
    let mut raw = Vec::new();
    let pairs = pairs_24.clone();
    let resp_wire = (200u16, pairs, b"ok".to_vec());
    raw.extend_from_slice(&encode_bounded(&resp_wire, 64 * 1024).expect("enc resp"));
    decode_bounded(&raw, 64 * 1024).expect("dec resp")
  };
  bench_sync("http_response_dto_lookup_24", 50_000, || {
    let a = sample_resp.header("x-bench-header-00");
    let b = sample_resp.header("X-Bench-Header-11");
    let c = sample_resp.header("x-bench-header-23");
    let d = sample_resp.header("x-missing-1");
    let e = sample_resp.header("x-missing-2");
    let f = sample_resp.header("x-bench-header-19");
    let g = sample_resp.header("X-Bench-Header-07");
    let h = sample_resp.header("x-bench-header-15");
    black_box((a, b, c, d, e, f, g, h));
  });

  // 4. HttpRequest wire decode + validate (24 headers)
  bench_sync("http_request_wire_decode_validate_24", 10_000, || {
    let req: HttpRequest = decode_bounded(&encoded_resp, 64 * 1024).expect("dec");
    req.validate_headers().expect("valid");
    black_box(req);
  });
}

#[cfg(feature = "wasi-cloud")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "performance benchmark harness; run with --release -- --ignored --nocapture"]
async fn bench_wasi_blobstore_paths() {
  use cordis_package_wasm::{BlobBackend, BlobObjectId, BlobStore, FsBlobBackend};

  println!("=== cordis-package-wasm WASI Blobstore --release benchmarks (median ns/op) ===");

  // 1. FsBlobBackend O(1) move_object on 1 MiB file across containers
  let move_dir = common::TempDir::new("bench-blob-move");
  let fs_move = FsBlobBackend::open(move_dir.path()).expect("open fs move");
  fs_move.create_container("a").expect("create a");
  fs_move.create_container("b").expect("create b");
  {
    let mut w = fs_move.begin_write("a", "blob.bin").expect("begin write");
    w.write_chunk(&vec![0x5Au8; 1024 * 1024]).expect("write 1m");
    w.finish().expect("finish 1m");
  }
  let id_a = BlobObjectId { container: "a".into(), object: "blob.bin".into() };
  let id_b = BlobObjectId { container: "b".into(), object: "blob.bin".into() };
  bench_sync("blob_fs_move_object_1m_roundtrip", 1_000, || {
    fs_move.move_object(&id_a, &id_b).expect("move a->b");
    fs_move.move_object(&id_b, &id_a).expect("move b->a");
  });

  // 2. FsBlobReadStream 256 KiB streaming read with scratch buffer reuse
  let read_dir = common::TempDir::new("bench-blob-read");
  let fs_read = FsBlobBackend::open(read_dir.path()).expect("open fs read");
  fs_read.create_container("r").expect("create r");
  {
    let mut w = fs_read.begin_write("r", "payload.bin").expect("begin write");
    w.write_chunk(&vec![0xA5u8; 256 * 1024]).expect("write 256k");
    w.finish().expect("finish 256k");
  }
  bench_sync("blob_fs_stream_read_256k", 1_000, || {
    let mut stream = fs_read.open_read("r", "payload.bin", 0, u64::MAX).expect("open read");
    let mut total = 0usize;
    while let Some(chunk) = stream.read_chunk(64 * 1024).expect("read chunk") {
      total += chunk.len();
    }
    black_box(total);
  });

  // 3. MemoryBlobBackend inline control-plane lookup
  let mem_store = BlobStore::new();
  mem_store.create_container("m").expect("create m");
  {
    let mut w = mem_store.begin_write("m", "k").expect("begin write");
    w.write_chunk(b"hello").expect("write");
    w.finish().expect("finish");
  }
  bench_sync("blob_mem_has_object_inline", 100_000, || {
    let exists = mem_store.has_object("m", "k").expect("has_object");
    black_box(exists);
  });

  // 4. MemoryBlobBackend zero-copy Bytes streaming read (1 MiB & 16 MiB)
  let mem_1m = vec![0x3Cu8; 1024 * 1024];
  {
    let mut w = mem_store.begin_write("m", "one_mib.bin").expect("begin 1m");
    w.write_chunk(&mem_1m).expect("write 1m");
    w.finish().expect("finish 1m");
  }
  bench_sync("blob_mem_stream_read_bytes_1m", 1_000, || {
    let mut stream = mem_store.open_read("m", "one_mib.bin", 0, u64::MAX).expect("open 1m");
    let mut total = 0usize;
    while let Some(chunk) = stream.read_chunk_bytes(256 * 1024).expect("read bytes") {
      total += chunk.len();
    }
    black_box(total);
  });

  // 5. FsBlobBackend streaming read_chunk_bytes (1 MiB) and concurrent multi-container streaming writes
  {
    let mut w = fs_read.begin_write("r", "one_mib.bin").expect("begin fs 1m");
    for chunk in mem_1m.chunks(64 * 1024) {
      w.write_chunk(chunk).expect("write fs 1m chunk");
    }
    w.finish().expect("finish fs 1m");
  }
  bench_sync("blob_fs_stream_read_bytes_1m", 500, || {
    let mut stream = fs_read.open_read("r", "one_mib.bin", 0, u64::MAX).expect("open fs 1m");
    let mut total = 0usize;
    while let Some(chunk) = stream.read_chunk_bytes(256 * 1024).expect("read fs bytes") {
      total += chunk.len();
    }
    black_box(total);
  });

  let conc_dir = common::TempDir::new("bench-blob-conc-write");
  let fs_conc = Arc::new(FsBlobBackend::open(conc_dir.path()).expect("open fs conc"));
  for c in ["c0", "c1", "c2", "c3"] {
    fs_conc.create_container(c).expect("create conc container");
  }
  let write_chunk = vec![0x7Eu8; 64 * 1024];
  bench_sync("blob_fs_concurrent_4_container_write_256k", 100, || {
    std::thread::scope(|s| {
      for idx in 0..4usize {
        let b = Arc::clone(&fs_conc);
        let chunk = &write_chunk;
        s.spawn(move || {
          let c = format!("c{idx}");
          let mut w = b.begin_write(&c, "out.bin").expect("begin conc");
          for _ in 0..4 {
            w.write_chunk(chunk).expect("write conc");
          }
          w.finish().expect("finish conc");
        });
      }
    });
  });

  // 6. FsBlobBackend batch delete_objects (64 objects) and container clear (128 objects)
  let batch_dir = common::TempDir::new("bench-blob-batch-del");
  let fs_batch = FsBlobBackend::open(batch_dir.path()).expect("open fs batch");
  fs_batch.create_container("del").expect("create del");
  let del_names: Vec<String> = (0..64).map(|i| format!("o-{i:03}.bin")).collect();
  let mut del_samples = Vec::with_capacity(5);
  for _ in 0..5 {
    for name in &del_names {
      let mut w = fs_batch.begin_write("del", name).expect("w");
      w.write_chunk(b"x").expect("c");
      w.finish().expect("f");
    }
    let start = std::time::Instant::now();
    fs_batch.delete_objects("del", &del_names).expect("batch delete");
    del_samples.push(start.elapsed().as_nanos() as f64);
  }
  del_samples.sort_by(|a, b| a.total_cmp(b));
  println!("BENCH|blob_fs_delete_objects_64|{:.1}", del_samples[del_samples.len() / 2]);

  fs_batch.create_container("clr").expect("create clr");
  let clr_names: Vec<String> = (0..128).map(|i| format!("c-{i:03}.bin")).collect();
  let mut clr_samples = Vec::with_capacity(5);
  for _ in 0..5 {
    for name in &clr_names {
      let mut w = fs_batch.begin_write("clr", name).expect("w");
      w.write_chunk(b"x").expect("c");
      w.finish().expect("f");
    }
    let start = std::time::Instant::now();
    fs_batch.clear("clr").expect("clear 128");
    clr_samples.push(start.elapsed().as_nanos() as f64);
  }
  clr_samples.sort_by(|a, b| a.total_cmp(b));
  println!("BENCH|blob_fs_clear_128|{:.1}", clr_samples[clr_samples.len() / 2]);
}

#[test]
#[ignore = "performance benchmark harness; run with --release -- --ignored --nocapture"]
fn run_inspect_and_sql_benchmarks() {
  use cordis_package_wasm::{SqlBackend, SqlColumn, SqlExecuteResult, SqlFuture, SqlQuotaConfig, SqlRowSet, SqlStore, SqlValue, inspect_wasm_component};

  // 1. Cached component inspection (no link check & with link check)
  let echo_wasm = build_echo_plugin_wasm();
  let _ = inspect_wasm_component(None, &echo_wasm, true).expect("warm inspect");
  bench_sync("inspect_component_cached_no_link", 50, || {
    let r = inspect_wasm_component(None, &echo_wasm, false).expect("inspect no-link");
    black_box(r);
  });
  bench_sync("inspect_component_cached_with_link", 50, || {
    let r = inspect_wasm_component(None, &echo_wasm, true).expect("inspect with-link");
    black_box(r);
  });

  // 2. SQL 1000-row x 10-column query + parameterized execute via SqlStore
  struct BenchSqlBackend {
    big_rows: SqlRowSet,
  }
  impl SqlBackend for BenchSqlBackend {
    fn open<'a>(&'a self, _db: &'a str) -> SqlFuture<'a, String> {
      Box::pin(async { Ok("c1".to_owned()) })
    }
    fn close_connection<'a>(&'a self, _id: &'a str) -> SqlFuture<'a, ()> {
      Box::pin(async { Ok(()) })
    }
    fn query<'a>(&'a self, _id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlRowSet> {
      let rs = self.big_rows.clone();
      Box::pin(async move { Ok(rs) })
    }
    fn execute<'a>(&'a self, _id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlExecuteResult> {
      Box::pin(async { Ok(SqlExecuteResult { rows_affected: 1, last_insert_id: Some(1) }) })
    }
    fn begin<'a>(&'a self, _id: &'a str) -> SqlFuture<'a, String> {
      Box::pin(async { Ok("t1".to_owned()) })
    }
    fn tx_query<'a>(&'a self, _id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlRowSet> {
      let rs = self.big_rows.clone();
      Box::pin(async move { Ok(rs) })
    }
    fn tx_execute<'a>(&'a self, _id: &'a str, _sql: &'a str, _params: &'a [SqlValue]) -> SqlFuture<'a, SqlExecuteResult> {
      Box::pin(async { Ok(SqlExecuteResult { rows_affected: 1, last_insert_id: Some(1) }) })
    }
    fn commit<'a>(&'a self, _id: &'a str) -> SqlFuture<'a, ()> {
      Box::pin(async { Ok(()) })
    }
    fn rollback<'a>(&'a self, _id: &'a str) -> SqlFuture<'a, ()> {
      Box::pin(async { Ok(()) })
    }
  }

  let columns: Vec<SqlColumn> = (0..10).map(|i| SqlColumn { name: format!("c{i}"), type_name: "text".to_owned() }).collect();
  let rows: Vec<Vec<SqlValue>> = (0..1000).map(|r| (0..10).map(|c| if c % 2 == 0 { SqlValue::S64((r * 10 + c) as i64) } else { SqlValue::Text(format!("val-{r}-{c}")) }).collect()).collect();
  let backend = Arc::new(BenchSqlBackend { big_rows: SqlRowSet { columns, rows } });
  let store = SqlStore::with_quotas(backend, SqlQuotaConfig::default().with_max_result_rows(2000).with_max_result_bytes(2 * 1024 * 1024));
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
  let conn = rt.block_on(store.open("bench")).expect("open");
  let params = vec![SqlValue::Text("alice".into()), SqlValue::S64(42), SqlValue::Bool(true), SqlValue::F64(12.5)];

  bench_sync("sql_store_query_1000x10_rows", 200, || {
    let rs = rt.block_on(store.query(&conn, "SELECT * FROM t WHERE a = ?1", &params)).expect("query");
    black_box(rs);
  });
  bench_sync("sql_store_execute_4_params", 2_000, || {
    let ex = rt.block_on(store.execute(&conn, "INSERT INTO t VALUES (?1, ?2, ?3, ?4)", &params)).expect("exec");
    black_box(ex);
  });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "performance benchmark harness; run with --release -- --ignored --nocapture"]
async fn run_composed_wit_benchmarks() {
  use common::{GUEST_LIFTS_AND_EXPORT_WAT, OK_UNIT_WAT, mem_mod_wat};
  use cordis_package_wasm::WasmComponentDependency;

  let leaf_wasm = wat::parse_str(
    r#"(component
      (core module $m
        (func (export "base-val") (result i32) (i32.const 20))
      )
      (core instance $i (instantiate $m))
      (func $base_val (result u32) (canon lift (core func $i "base-val")))
      (instance $exp (export "base-val" (func $base_val)))
      (export "acme:bench/base@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse leaf");

  let mid_wasm = wat::parse_str(
    r#"(component
      (import "acme:bench/base@0.1.0" (instance $base
        (export "base-val" (func (result u32)))
      ))
      (alias export $base "base-val" (func $base_val_f))
      (core func $c_base_val (canon lower (func $base_val_f)))
      (core module $m
        (import "b" "base-val" (func $base_val (result i32)))
        (func (export "add-base") (param $x i32) (result i32)
          (i32.add (call $base_val) (local.get $x)))
      )
      (core instance $i (instantiate $m (with "b" (instance (export "base-val" (func $c_base_val))))))
      (func $add_base (param "x" u32) (result u32) (canon lift (core func $i "add-base")))
      (instance $exp (export "add-base" (func $add_base)))
      (export "acme:bench/math@0.1.0" (instance $exp))
    )"#,
  )
  .expect("parse mid");

  let mem = mem_mod_wat(32, 4096, "");
  let root_wasm = wat::parse_str(format!(
    r#"(component
      (import "acme:bench/math@0.1.0" (instance $math
        (export "add-base" (func (param "x" u32) (result u32)))
      ))
      (alias export $math "add-base" (func $add_base_f))
      (core func $c_add_base (canon lower (func $add_base_f)))
      {mem}
      (core module $guest
        (import "m" "memory" (memory 1))
        (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "math" "add-base" (func $add_base (param i32) (result i32)))
        (func $ok_unit (result i32) {OK_UNIT_WAT})
        (func (export "apply") (param i32 i32) (result i32) (call $ok_unit))
        (func (export "on-event") (param i32 i32 i32 i32) (result i32) (call $ok_unit))
        (func (export "dispose"))
        (func (export "on-call") (param i32 i32 i32 i32) (param $p_ptr i32) (param $p_len i32) (result i32)
          (local $i i32)
          (local $acc i32)
          (local $iters i32)
          (local.set $iters (if (result i32) (i32.gt_u (local.get $p_len) (i32.const 0)) (then (i32.load8_u (local.get $p_ptr))) (else (i32.const 1))))
          (loop $lp
            (local.set $acc (i32.add (local.get $acc) (call $add_base (local.get $i))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $lp (i32.lt_u (local.get $i) (local.get $iters)))
          )
          (i32.store (i32.const 2048) (local.get $acc))
          (i32.store8 (i32.const 512) (i32.const 0))
          (i32.store (i32.const 516) (i32.const 2048))
          (i32.store (i32.const 520) (i32.const 4))
          (i32.const 512))
      )
      (core instance $impl_inst (instantiate $guest
        (with "m" (instance $mem_inst))
        (with "math" (instance (export "add-base" (func $c_add_base))))
      ))
      {GUEST_LIFTS_AND_EXPORT_WAT}
    )"#
  ))
  .expect("parse root");

  let loader = default_loader().with_dependency(WasmComponentDependency::new("leaf", leaf_wasm)).with_dependency(WasmComponentDependency::new("mid", mid_wasm));
  let ctx = Context::new();
  let obs = WasmPluginObserver::new();
  let comp = loader.load_bytes("bench-composed", root_wasm, ComponentOptions::new().with_observer(obs.clone())).await.expect("load composed");
  let fiber = ctx.use_component(comp).expect("mount composed");
  fiber.await_active().await.expect("active composed");
  let handle = obs.latest_handle().expect("composed handle");

  let one = [1u8];
  let thirty_two = [32u8];
  bench_async("composed_wit_call_2_hops", 1_500, || {
    let h = &handle;
    async move {
      let out = h.call_service_bytes("bench", "math", &one).await.expect("call 1");
      black_box(out);
    }
  })
  .await;
  bench_async("composed_wit_call_64_hops", 300, || {
    let h = &handle;
    async move {
      let out = h.call_service_bytes("bench", "math", &thirty_two).await.expect("call 32");
      black_box(out);
    }
  })
  .await;
  fiber.dispose().await.expect("dispose composed");
}
