#![forbid(unsafe_code)]

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::testing::TestHarness;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DemoConfig {
  prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoReq {
  text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EchoRes {
  reply: String,
}

struct DemoPlugin;

impl CordisPlugin for DemoPlugin {
  type Config = DemoConfig;

  fn apply(config: Self::Config) -> Result<(), String> {
    let prefix = config.prefix;
    log(HostLogLevel::Info, "demo plugin starting");
    on("ping", |msg: String| {
      let _ = emit("pong", &msg);
      Ok(())
    })
    .map_err(|e| e.to_string())?;
    provide("demo", move |method, payload| match method {
      "echo" => {
        let req: EchoReq = decode(payload).map_err(|e| e.to_string())?;
        let res = EchoRes { reply: format!("{prefix}:{}", req.text) };
        encode(&res).map_err(|e| e.to_string())
      }
      other => Err(format!("unknown method {other}")),
    })
    .map_err(|e| e.to_string())?;
    on_dispose(|| {
      log(HostLogLevel::Info, "demo plugin disposed");
    });
    Ok(())
  }
}

export_plugin!(DemoPlugin);

#[test]
fn byte_bus_plugin_lifecycle_and_rpc_round_trip() {
  let harness = TestHarness::new();
  harness.register_typed_service::<kv::KvGetRequest, kv::KvGetResponse, _>(SERVICE_KV, "get", |req| Ok(kv::KvGetResponse { value: Some(format!("val:{}", req.key).into_bytes()) }));

  harness.apply::<DemoPlugin>(&DemoConfig { prefix: String::from("hi") }).unwrap();
  assert!(harness.subscriptions().iter().any(|t| t == "ping"));
  assert!(harness.provided_services().iter().any(|s| s == "demo"));

  harness.on_event::<DemoPlugin, _>("ping", &"hello").unwrap();
  assert_eq!(harness.emitted().len(), 1);
  assert_eq!(harness.emitted()[0].0, "pong");
  assert_eq!(decode::<String>(&harness.emitted()[0].1).unwrap(), "hello");

  let res: EchoRes = harness.on_call::<DemoPlugin, _, _>("demo", "echo", &EchoReq { text: String::from("world") }).unwrap();
  assert_eq!(res.reply, "hi:world");

  let kv_val = rpc::kv::get("default", "k1").unwrap();
  assert_eq!(kv_val, Some(b"val:k1".to_vec()));

  harness.dispose::<DemoPlugin>();
  assert_eq!(harness.logs().len(), 2);
}
