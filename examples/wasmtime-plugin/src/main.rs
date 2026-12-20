#![forbid(unsafe_code)]

use std::sync::Arc;

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_wasm_host::{
    decode_postcard, encode_postcard, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver,
    WasmRpcService,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GreetingRequest {
    name: String,
    count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GreetingReply {
    message: String,
    count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PingEvent {
    sequence: u32,
    note: String,
}

/// Minimal `cordis:plugin@0.1.0` WebAssembly Component Model guest in WAT.
///
/// - Imports `cordis:plugin/service@0.1.0` (`call`, `has-service`).
/// - Exports `cordis:plugin/lifecycle@0.1.0` (`init`, `on-event`, `dispose`).
/// - During `init(config)`, forwards the binary `postcard`-encoded `config` bytes to
///   host service `"greeter"` method `"greet"` and returns the host's `postcard` response.
/// - During `on-event(_name, payload)`, echoes the binary `postcard` payload back to the host.
/// - During `dispose()`, completes cleanly with `Ok(())`.
const GREETER_PLUGIN_WAT: &str = r#"
(component
  (import "cordis:plugin/service@0.1.0" (instance $svc
    (export "call" (func (param "service-name" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string)))))
    (export "has-service" (func (param "service-name" string) (result bool)))
  ))

  (core module $mem_mod
    (memory (export "memory") 2)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32)
      (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (alias export $svc "call" (func $svc_call))
  (core func $core_svc_call (canon lower (func $svc_call) (memory $memory) (realloc $realloc)))

  (core module $impl_mod
    (import "env" "memory" (memory 2))
    (import "env" "svc_call" (func $svc_call (param i32 i32 i32 i32 i32 i32 i32)))

    (data (i32.const 64) "greeter")
    (data (i32.const 192) "greet")

    (func (export "init") (param $cfg_ptr i32) (param $cfg_len i32) (result i32)
      (call $svc_call
        (i32.const 64) (i32.const 7)
        (i32.const 192) (i32.const 5)
        (local.get $cfg_ptr) (local.get $cfg_len)
        (i32.const 256)
      )
      (i32.const 256)
    )

    (func (export "on-event") (param $ev_ptr i32) (param $ev_len i32) (param $payload_ptr i32) (param $payload_len i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (local.get $payload_ptr))
      (i32.store (i32.const 264) (local.get $payload_len))
      (i32.const 256)
    )

    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance
      (export "memory" (memory $memory))
      (export "svc_call" (func $core_svc_call))
    ))
  ))

  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_on_event (param "event-name" string) (param "payload" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "on-event") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )

  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "on-event" (func $lifted_on_event))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@0.1.0" (instance $lifecycle_inst))
)
"#;

async fn run_plugin_demo() -> Result<(GreetingReply, PingEvent), Box<dyn std::error::Error>> {
    let ctx = Context::new();

    // 1. Provide a capability-scoped host RPC service speaking binary postcard.
    let greeter = Arc::new(WasmRpcService::new_sync("greeter", |method, payload| {
        if method != "greet" {
            return Err(format!("unknown method: {method}"));
        }
        let req: GreetingRequest = decode_postcard(&payload).map_err(|err| err.to_string())?;
        let reply = GreetingReply {
            message: format!("Hello from Wasmtime host, {}!", req.name),
            count: req.count.saturating_add(1),
        };
        encode_postcard(&reply).map_err(|err| err.to_string())
    }));
    ctx.provide_named("greeter", greeter)?;

    // 2. Compile the cordis:plugin@0.1.0 component and bind it to a Cordis Component.
    let loader = WasmPluginLoader::with_defaults()?;
    let compiled = loader.compile_bytes("greeter-plugin", GREETER_PLUGIN_WAT.as_bytes())?;
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from(["greeter"]),
        Some(observer.clone()),
    );

    // 3. Pass postcard-encoded configuration and activate the plugin fiber.
    let plugin_config = WasmPluginConfig::from_value(&GreetingRequest {
        name: "Cordis".to_owned(),
        count: 41,
    })?;
    let fiber = ctx.components().use_component_with(
        component,
        Arc::new(plugin_config),
        FiberOptions::default(),
    )?;

    let snapshot = fiber.settle().await;
    if snapshot != FiberSnapshot::Active || fiber.state() != FiberState::Active {
        return Err(format!("plugin fiber failed to activate: {snapshot:?}").into());
    }

    // 4. Decode the binary postcard result returned by `lifecycle.init`.
    let handle = observer
        .latest_handle()
        .ok_or("expected plugin handle to be recorded")?;
    let init_reply: GreetingReply = handle.decode_init_output()?;

    // 5. Invoke `lifecycle.on-event` with a binary postcard payload.
    let ping = PingEvent {
        sequence: 1,
        note: "postcard-round-trip".to_owned(),
    };
    let event_bytes = handle.call_event("ping", encode_postcard(&ping)?).await?;
    let echoed_ping: PingEvent = decode_postcard(&event_bytes)?;

    // 6. Dispose the plugin fiber and verify the Wasmtime store is deterministically dropped.
    fiber.dispose().await?;
    if !observer.drop_tracker().all_dropped() {
        return Err("expected Wasmtime store to drop on fiber disposal".into());
    }

    Ok((init_reply, echoed_ping))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (init_reply, echoed_ping) = run_plugin_demo().await?;
    println!("Plugin init reply: {init_reply:?}");
    println!("Plugin event echo: {echoed_ping:?}");
    println!("Plugin fiber disposed and Wasmtime store dropped cleanly.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn runs_wasmtime_plugin_lifecycle_with_postcard_rpc() {
        let (init_reply, echoed_ping) = run_plugin_demo()
            .await
            .expect("wasmtime plugin demo succeeds");

        assert_eq!(
            init_reply,
            GreetingReply {
                message: "Hello from Wasmtime host, Cordis!".to_owned(),
                count: 42,
            }
        );
        assert_eq!(
            echoed_ping,
            PingEvent {
                sequence: 1,
                note: "postcard-round-trip".to_owned(),
            }
        );
    }

    #[tokio::test]
    async fn enforces_inject_capability_scoping() {
        let ctx = Context::new();
        let greeter = Arc::new(WasmRpcService::new_sync("greeter", |_method, _payload| {
            encode_postcard(&"ok").map_err(|err| err.to_string())
        }));
        ctx.provide_named("greeter", greeter).unwrap();

        let loader = WasmPluginLoader::with_defaults().unwrap();
        let compiled = loader
            .compile_bytes("unauthorized-greeter", GREETER_PLUGIN_WAT.as_bytes())
            .unwrap();
        // Omit "greeter" from Inject to verify the host denies the capability call.
        let component = loader.into_component(compiled, Inject::empty());

        let fiber = ctx
            .components()
            .use_component_with(
                component,
                Arc::new(WasmPluginConfig::empty()),
                FiberOptions::default(),
            )
            .unwrap();

        let snapshot = fiber.settle().await;
        assert_eq!(fiber.state(), FiberState::Failed);
        match snapshot {
            FiberSnapshot::Failed { reason } => {
                assert!(
                    reason.contains("capability denied"),
                    "expected capability denied error, got: {reason}"
                );
            }
            other => panic!("expected Failed snapshot, got: {other:?}"),
        }
    }
}
