#![cfg(not(target_arch = "wasm32"))]

#[cfg(any(
    feature = "ssr-bridge",
    all(
        feature = "http-bridge",
        feature = "ssr-bridge",
        feature = "package-manager-bridge"
    )
))]
mod bridges_and_ssr;
mod harness;
mod server_and_fs;
mod wat_fixture;
mod wit_v2;
mod wit_v2_typed;
