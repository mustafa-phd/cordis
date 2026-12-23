#![forbid(unsafe_code)]

use std::path::Path;

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::testing::TestHarness;

const POLYGLOT_EXAMPLES: &[&str] = &["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-js", "wasm-plugin-python", "wasm-plugin-ts"];

const STALE_WIT_MARKERS: &[&str] = &["cordis:plugin@0.2.0", "interface lifecycle", "on-http-request", "on-fs-watch", "on-ssr-head", "on-ssr-slot"];

#[test]
fn rpc_env_list_invokes_list_keys_method() {
  let harness = TestHarness::new();
  harness.register_typed_service::<(), env::EnvListResponse, _>(SERVICE_ENV, "list_keys", |()| Ok(env::EnvListResponse { keys: vec![String::from("APP_ENV"), String::from("LOG_LEVEL")] }));

  let keys = rpc::env::list().unwrap();
  assert_eq!(keys, vec![String::from("APP_ENV"), String::from("LOG_LEVEL")]);
}

#[test]
fn rpc_env_list_rejects_legacy_list_only_host() {
  let harness = TestHarness::new();
  harness.register_typed_service::<(), env::EnvListResponse, _>(SERVICE_ENV, "list", |()| Ok(env::EnvListResponse { keys: vec![String::from("LEGACY")] }));

  let err = rpc::env::list().unwrap_err();
  assert!(err.contains("list_keys"), "expected rpc::env::list to call \"list_keys\", got error: {err}");
}

#[test]
fn rpc_env_get_and_variables_list_contract() {
  let harness = TestHarness::new();
  harness.register_typed_service::<env::EnvGetRequest, env::EnvGetResponse, _>(SERVICE_ENV, "get", |req| Ok(env::EnvGetResponse { value: (req.key == "APP_ENV").then(|| String::from("prod")) }));
  harness.register_typed_service::<(), variables::VariableListKeysResponse, _>(SERVICE_VARIABLES, "list_keys", |()| Ok(variables::VariableListKeysResponse { keys: vec![String::from("tenant")] }));

  assert_eq!(rpc::env::get("APP_ENV").unwrap(), Some(String::from("prod")));
  assert_eq!(rpc::env::get("MISSING").unwrap(), None);
  assert_eq!(rpc::variables::list().unwrap(), vec![String::from("tenant")]);
}

#[test]
fn rpc_kv_increment_and_list_keys_prefix_contract() {
  let harness = TestHarness::new();
  harness.register_service(SERVICE_KV, |method, payload| match method {
    "increment" => {
      let req: kv::KvIncrementRequest = decode(payload).map_err(|e| e.to_string())?;
      assert_eq!(req.store, "counters");
      assert_eq!(req.key, "hits");
      assert_eq!(req.delta, 5);
      assert_eq!(req.ttl_ms, Some(60_000));
      encode(&kv::KvIncrementResponse { value: 42 }).map_err(|e| e.to_string())
    }
    "list_keys_prefix" => {
      let req: kv::KvListKeysPrefixRequest = decode(payload).map_err(|e| e.to_string())?;
      assert_eq!(req.store, "cache");
      assert_eq!(req.prefix, "user:");
      encode(&kv::KvListKeysResponse { keys: vec![String::from("user:1"), String::from("user:2")] }).map_err(|e| e.to_string())
    }
    other => Err(format!("unknown kv method \"{other}\"")),
  });

  assert_eq!(rpc::kv::increment("counters", "hits", 5, Some(60_000)).unwrap(), 42);
  assert_eq!(rpc::kv::list_keys_prefix("cache", "user:").unwrap(), vec![String::from("user:1"), String::from("user:2")]);
}

#[test]
fn rpc_ssr_slot_provider_register_and_unregister_contract() {
  let harness = TestHarness::new();
  harness.register_service(SERVICE_SSR, |method, payload| match method {
    "register_slot_provider" => {
      let req: ssr::RegisterSlotProviderRequest = decode(payload).map_err(|e| e.to_string())?;
      let slot_id = match (&req.slot_name[..], &req.source, req.priority) {
        ("sidebar", ssr::SlotProviderSource::Text(text), 10) if text == "hello" => 7,
        ("footer", ssr::SlotProviderSource::Event(cb), -1) if cb == "render_footer" => 8,
        _ => return Err(format!("unexpected slot provider request: {req:?}")),
      };
      encode(&ssr::RegisterSlotProviderResponse { slot_id }).map_err(|e| e.to_string())
    }
    "unregister_slot_provider" => {
      let req: ssr::UnregisterSlotProviderRequest = decode(payload).map_err(|e| e.to_string())?;
      encode(&ssr::UnregisterSlotProviderResponse { removed: req.slot_id == 7 }).map_err(|e| e.to_string())
    }
    other => Err(format!("unknown ssr method \"{other}\"")),
  });

  assert_eq!(rpc::ssr::register_slot_provider("sidebar", ssr::SlotProviderSource::Text(String::from("hello")), 10).unwrap(), 7);
  assert_eq!(rpc::ssr::register_slot_provider("footer", ssr::SlotProviderSource::Event(String::from("render_footer")), -1).unwrap(), 8);
  assert!(rpc::ssr::unregister_slot_provider(7).unwrap());
  assert!(!rpc::ssr::unregister_slot_provider(99).unwrap());
}

#[test]
fn rpc_timer_cron_and_named_methods_contract() {
  let harness = TestHarness::new();
  let sample_info = timer::NamedTimerInfo {
    name: String::from("nightly"),
    timer_id: 12,
    kind: timer::NamedTimerKind::Cron { expression: String::from("0 0 * * *"), utc_offset_secs: 3600 },
    next_run_utc_ms: Some(1_700_000_000_000),
    paused: false,
    last_run_utc_ms: Some(1_699_913_600_000),
    run_count: 3,
    skipped_count: 1,
    running: false,
  };
  let info_for_mock = sample_info.clone();

  harness.register_service(SERVICE_TIMER, move |method, payload| match method {
    "schedule_cron" => {
      let req: timer::ScheduleCronRequest = decode(payload).map_err(|e| e.to_string())?;
      assert_eq!(req.expression, "*/5 * * * *");
      assert_eq!(req.utc_offset_secs, 0);
      assert_eq!(req.event_name, "tick:cron");
      assert_eq!(req.payload, vec![1, 2, 3]);
      encode(&timer::ScheduleTimerResponse { timer_id: 11 }).map_err(|e| e.to_string())
    }
    "schedule_named" => {
      let req: timer::ScheduleNamedTimerRequest = decode(payload).map_err(|e| e.to_string())?;
      assert_eq!(req.name, "nightly");
      assert_eq!(req.kind, timer::NamedTimerKind::Cron { expression: String::from("0 0 * * *"), utc_offset_secs: 3600 });
      assert_eq!(req.policy, timer::ConflictPolicy::Replace);
      assert_eq!(req.event_name, "job:nightly");
      assert_eq!(req.payload, vec![9]);
      encode(&timer::ScheduleTimerResponse { timer_id: 12 }).map_err(|e| e.to_string())
    }
    "cancel_named" => {
      let req: timer::NamedTimerRequest = decode(payload).map_err(|e| e.to_string())?;
      encode(&timer::CancelTimerResponse { cancelled: req.name == "nightly" }).map_err(|e| e.to_string())
    }
    "pause_named" => {
      let req: timer::NamedTimerRequest = decode(payload).map_err(|e| e.to_string())?;
      encode(&timer::PauseNamedTimerResponse { paused: req.name == "nightly" }).map_err(|e| e.to_string())
    }
    "resume_named" => {
      let req: timer::NamedTimerRequest = decode(payload).map_err(|e| e.to_string())?;
      encode(&timer::ResumeNamedTimerResponse { resumed: req.name == "nightly" }).map_err(|e| e.to_string())
    }
    "get_named" => {
      let req: timer::NamedTimerRequest = decode(payload).map_err(|e| e.to_string())?;
      encode(&timer::GetNamedTimerResponse { info: (req.name == "nightly").then(|| info_for_mock.clone()) }).map_err(|e| e.to_string())
    }
    "list_named" => {
      let (): () = decode(payload).map_err(|e| e.to_string())?;
      encode(&timer::ListNamedTimersResponse { timers: vec![info_for_mock.clone()] }).map_err(|e| e.to_string())
    }
    other => Err(format!("unknown timer method \"{other}\"")),
  });

  assert_eq!(
    rpc::timer::schedule_cron(&timer::ScheduleCronRequest { expression: String::from("*/5 * * * *"), utc_offset_secs: 0, event_name: String::from("tick:cron"), payload: vec![1, 2, 3] }).unwrap(),
    11
  );
  assert_eq!(
    rpc::timer::schedule_named(&timer::ScheduleNamedTimerRequest {
      name: String::from("nightly"),
      kind: timer::NamedTimerKind::Cron { expression: String::from("0 0 * * *"), utc_offset_secs: 3600 },
      policy: timer::ConflictPolicy::Replace,
      event_name: String::from("job:nightly"),
      payload: vec![9],
    })
    .unwrap(),
    12
  );
  assert!(rpc::timer::pause_named("nightly").unwrap());
  assert!(!rpc::timer::pause_named("unknown").unwrap());
  assert!(rpc::timer::resume_named("nightly").unwrap());
  assert_eq!(rpc::timer::get_named("nightly").unwrap(), Some(sample_info.clone()));
  assert_eq!(rpc::timer::get_named("unknown").unwrap(), None);
  assert_eq!(rpc::timer::list_named().unwrap(), vec![sample_info]);
  assert!(rpc::timer::cancel_named("nightly").unwrap());
  assert!(!rpc::timer::cancel_named("unknown").unwrap());
}

#[test]
fn polyglot_examples_match_canonical_wit_byte_for_byte() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let examples_dir = manifest_dir.parent().expect("examples directory");
  let repo_root = examples_dir.parent().expect("repository root");

  let canonical_path = repo_root.join("crates/cordis-package-wasm/wit/plugin.wit");
  let canonical_bytes = std::fs::read(&canonical_path).expect("read canonical crates/cordis-package-wasm/wit/plugin.wit");
  let canonical_text = std::str::from_utf8(&canonical_bytes).expect("canonical WIT must be valid UTF-8");
  assert!(canonical_text.contains("package cordis:plugin@1.0.0;"));
  assert!(canonical_text.contains("world plugin {"));

  let shared_wit_path = examples_dir.join("wit/cordis-plugin.wit");
  let actual_bytes = std::fs::read(&shared_wit_path).unwrap_or_else(|e| panic!("failed to read {}: {e}", shared_wit_path.display()));
  assert_eq!(actual_bytes, canonical_bytes, "{} must be byte-identical to {}", shared_wit_path.display(), canonical_path.display());

  let actual_text = std::str::from_utf8(&actual_bytes).expect("example WIT must be valid UTF-8");
  for marker in STALE_WIT_MARKERS {
    assert!(!actual_text.contains(marker), "{} contains stale 0.2.0 symbol {marker:?}", shared_wit_path.display());
  }

  for example in POLYGLOT_EXAMPLES {
    let dup_wit_path = examples_dir.join(example).join("wit/cordis-plugin.wit");
    assert!(!dup_wit_path.exists(), "{} should use shared examples/wit/cordis-plugin.wit instead of a duplicate copy", dup_wit_path.display());
  }
}

#[test]
fn examples_have_no_stale_0_2_0_references() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let examples_dir = manifest_dir.parent().expect("examples directory");

  let files_to_check = [
    "wasm-plugin/Cargo.toml", "wasm-plugin/README.md", "wasmtime-plugin/README.md", "wasm-plugin-c/README.md", "wasm-plugin-c/src/plugin.c", "wasm-plugin-cpp/README.md",
    "wasm-plugin-cpp/src/plugin.cpp", "wasm-plugin-go/README.md", "wasm-plugin-go/main.go", "wasm-plugin-js/README.md", "wasm-plugin-js/src/plugin.js", "wasm-plugin-python/README.md",
    "wasm-plugin-python/app.py", "wasm-plugin-python/pyproject.toml", "wasm-plugin-ts/README.md", "wasm-plugin-ts/src/plugin.ts",
  ];

  for rel in files_to_check {
    let path = examples_dir.join(rel);
    let content = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    assert!(!content.contains("0.2.0"), "{} still references 0.2.0", path.display());
    assert!(!content.contains("lifecycle.on-event"), "{} still references lifecycle.on-event", path.display());
  }
}
