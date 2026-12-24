#![forbid(unsafe_code)]

use cordis_example_wasmtime_plugin::{DemoConfigMode, build_demo_config, build_demo_wire_config, parse_demo_args, run_plugin_demo_with_config};
use cordis_package_wasm::WasmPluginConfig;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let args = parse_demo_args(std::env::args().skip(1))?;
  let (plugin_config, expected_greeting) = match args.config_mode {
    DemoConfigMode::Raw => (build_demo_config("Welcome"), "Welcome, Cordis!"),
    DemoConfigMode::Wire => (build_demo_wire_config("Hola"), "Hola, Cordis!"),
    DemoConfigMode::Empty => (WasmPluginConfig::empty(), "Hello, Cordis!"),
  };
  let (local_reply, rpc_reply) = run_plugin_demo_with_config(args.profile, plugin_config).await?;
  if local_reply.greeting != expected_greeting {
    return Err(format!("unexpected plugin greeting: got {:?}, expected {:?}", local_reply.greeting, expected_greeting).into());
  }
  println!("Resource profile: {}", args.profile);
  println!("Plugin local reply: {local_reply:?}");
  println!("Plugin host RPC reply: {rpc_reply:?}");
  println!("Plugin fiber disposed and Wasmtime store dropped cleanly.");
  Ok(())
}
