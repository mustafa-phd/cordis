#![forbid(unsafe_code)]

use cordis_example_wasmtime_plugin::{parse_profile_args, run_plugin_demo};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let profile = parse_profile_args(std::env::args().skip(1))?;
    let (local_reply, rpc_reply) = run_plugin_demo(profile).await?;
    println!("Resource profile: {profile}");
    println!("Plugin local reply: {local_reply:?}");
    println!("Plugin host RPC reply: {rpc_reply:?}");
    println!("Plugin fiber disposed and Wasmtime store dropped cleanly.");
    Ok(())
}
