#![forbid(unsafe_code)]
#![cfg(all(feature = "host", feature = "wasi-http", any(feature = "bridges", feature = "wasi-cloud"), not(target_arch = "wasm32")))]

#[allow(dead_code, unused_macros, unused_imports)]
#[path = "suite/common.rs"]
mod common;

use common::{PluginSpec, WasiHttpWatSpec, compile_plugin, compile_wasi_http_component, default_loader, escape_wat_bytes};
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
#[cfg(feature = "bridges")]
use std::sync::Arc;
use std::time::Instant;
use url::Url;

const ROUNDS: usize = 7;

fn median_ns(mut samples: Vec<f64>) -> f64 {
  samples.sort_by(f64::total_cmp);
  samples[samples.len() / 2]
}

fn bench_sync<F: FnMut()>(name: &str, iters: usize, mut f: F) -> f64 {
  for _ in 0..(iters / 10).max(5) {
    f();
  }
  let mut samples = Vec::with_capacity(ROUNDS);
  for _ in 0..ROUNDS {
    let start = Instant::now();
    for _ in 0..iters {
      f();
    }
    samples.push(start.elapsed().as_nanos() as f64 / iters as f64);
  }
  let med = median_ns(samples);
  println!("BENCH|{name}|{med:.1}");
  med
}

async fn bench_async<F, Fut>(name: &str, iters: usize, mut f: F) -> f64
where
  F: FnMut() -> Fut,
  Fut: std::future::Future<Output = ()>,
{
  for _ in 0..(iters / 10).max(3) {
    f().await;
  }
  let mut samples = Vec::with_capacity(ROUNDS);
  for _ in 0..ROUNDS {
    let start = Instant::now();
    for _ in 0..iters {
      f().await;
    }
    samples.push(start.elapsed().as_nanos() as f64 / iters as f64);
  }
  let med = median_ns(samples);
  println!("BENCH|{name}|{med:.1}");
  med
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
  compile_plugin("bench-host-call", PluginSpec { pages: 64, bump_start: 4096, host_call: true, defs: &defs, on_call: &on_call, ..Default::default() })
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
  let data = r#"
    (data (i32.const 1024) "content-type") (data (i32.const 1040) "application/octet-stream")
    (data (i32.const 1080) "x-bench-header") (data (i32.const 1100) "cordis-wasm-r2")
    (data (i32.const 1120) "x-request-id") (data (i32.const 1140) "req-0123456789")
    (data (i32.const 1200) "ok-response-payload-0123456789abcdef")
  "#;
  let body = r#"
    (local $hdrs i32) (local $resp i32) (local $body i32) (local $stream i32)
    (local.set $hdrs (call $fields-new))
    (call $fields-append (local.get $hdrs) (i32.const 1024) (i32.const 12) (i32.const 1040) (i32.const 24) (i32.const 2048))
    (call $fields-append (local.get $hdrs) (i32.const 1080) (i32.const 14) (i32.const 1100) (i32.const 14) (i32.const 2048))
    (call $fields-append (local.get $hdrs) (i32.const 1120) (i32.const 12) (i32.const 1140) (i32.const 14) (i32.const 2048))
    (local.set $resp (call $resp-new (local.get $hdrs)))
    (drop (call $resp-set-status (local.get $resp) (i32.const 200)))
    (call $resp-body (local.get $resp) (i32.const 2048))
    (local.set $body (i32.load (i32.const 2052)))
    (call $body-write (local.get $body) (i32.const 2048))
    (local.set $stream (i32.load (i32.const 2052)))
    (call $stream-write (local.get $stream) (i32.const 1200) (i32.const 36) (i32.const 2048))
    (call $stream-drop (local.get $stream))
    (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 2048))
    (call $outparam-set (local.get $out) (i32.const 0) (local.get $resp) (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
  "#;
  compile_wasi_http_component(
    "bench-wasi-http",
    WasiHttpWatSpec {
      data,
      imports: &["fields-new", "fields-append", "resp-new", "resp-set-status", "resp-body", "body-write", "body-finish", "outparam-set", "stream-write", "stream-drop"],
      body,
      ..Default::default()
    },
  )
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
    let signed_loader = default_loader().with_trust_store(ts).with_trust_policy(cordis_package_wasm::WasmTrustPolicy::Strict);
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
