---
description: Author multi-language WebAssembly Component Model plugins (cordis:plugin@0.1.0) targeting wasm32-wasip2 with binary postcard framing and FIPS 204 ML-DSA-65 signing.
---

# WebAssembly Component Model Plugins

Cordis enforces a **WASM-only external plugin policy**. Native dynamic libraries (`.node`, `.so`, `.dylib`, `.dll`) are rejected by `WasmPluginLoader` so every external plugin runs inside a capability-scoped Wasmtime Component Model sandbox with deterministic resource limits and post-quantum signature verification.

Any language that compiles to the WebAssembly Component Model (WASI Preview 2 / `wasm32-wasip2`) can author Cordis plugins against the versioned WIT contract [`crates/cordis-package-wasm/wit/cordis-plugin.wit`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-package-wasm/wit/cordis-plugin.wit).

## Runnable Examples & Offline Scaffolder

Scaffold a self-contained offline plugin starter in your language of choice using `create-cordis`:

```bash
cargo run -p create-cordis -- my-rust-plugin   --template wasm-plugin        --yes
cargo run -p create-cordis -- my-c-plugin      --template wasm-plugin-c      --yes
cargo run -p create-cordis -- my-go-plugin     --template wasm-plugin-go     --yes
cargo run -p create-cordis -- my-python-plugin --template wasm-plugin-python --yes
cargo run -p create-cordis -- my-js-plugin     --template wasm-plugin-js     --yes
```

Every scaffolded WASM template embeds `wit/cordis-plugin.wit` directly from `crates/cordis-package-wasm/wit/cordis-plugin.wit` at compile time so the guest contract stays in sync with the host.

Complete standalone examples in this repository:

- [`examples/wasm-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin) — Rust (`cordis-package-sdk`, `wasm32-wasip2`)
- [`examples/wasm-plugin-c`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-c) — C (`wit-bindgen c`, `wasi-sdk`)
- [`examples/wasm-plugin-go`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-go) — Go (TinyGo `-target=wasip2`, `wit-bindgen-go`)
- [`examples/wasm-plugin-python`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-python) — Python (`componentize-py`)
- [`examples/wasm-plugin-js`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-js) — JavaScript / TypeScript (`jco componentize`)
- [`examples/wasmtime-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasmtime-plugin) — Native Rust Wasmtime host (`cordis-package-wasm`) with strict ML-DSA-65 verification

See also the [Rust Quickstart](../rust-quickstart.md).

## The `cordis:plugin@0.1.0` WIT Contract

Every Cordis plugin targets the `plugin` world in `crates/cordis-package-wasm/wit/cordis-plugin.wit`:

```wit
package cordis:plugin@0.1.0;

interface lifecycle {
    init: func(config: list<u8>) -> result<list<u8>, string>;
    on-event: func(event-name: string, payload: list<u8>) -> result<list<u8>, string>;
    dispose: func() -> result<_, string>;
}

world plugin {
    import service;
    import events;
    import fs;
    export lifecycle;
}
```

- **`import service`**: Invoke capability-scoped host RPC services declared in `Inject` (`service.call`, `service.has-service`).
- **`import events`**: Emit and subscribe to allowlisted binary event topics (`events.emit`, `events.subscribe`, `events.unsubscribe`).
- **`import fs`**: Virtual filesystem access strictly mediated through `cordis-fs`.
- **`export lifecycle`**: Required guest entrypoints (`init`, `on-event`, `dispose`).

## Binary `postcard` Framing (Zero JSON Across WIT)

All payloads crossing the WIT boundary (`list<u8>`) use compact, deterministic binary **`postcard`** encoding — never JSON strings:

- **Strings**: unsigned LEB128 varint byte length followed by UTF-8 bytes.
- **Unsigned integers (`u32`, `u64`)**: unsigned LEB128 varint.
- **Structs**: fields serialized sequentially in declaration order with no field names or tags.

For example, the shared demo contract across `examples/wasm-plugin*` and `examples/wasmtime-plugin`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginConfig {
    pub greeting: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRequest {
    pub name: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginResponse {
    pub greeting: String,
    pub count: u32,
    pub plugin: String,
}
```

## Authoring by Language

### Rust (`cordis-package-sdk` + `wasm32-wasip2`)

Prerequisites: Rust `1.100.1` (pinned in `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the `wasm32-wasip2` target (`rustup target add wasm32-wasip2`).

```toml
[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
cordis-package-sdk = "0.1.0"
postcard = { version = "1.2.0", features = ["alloc"] }
serde = { version = "1.0.230", features = ["derive"] }
```

```rust
#![forbid(unsafe_code)]

use cordis_package_sdk::prelude::*;

fn apply(config: PluginConfig) -> Result<(), String> {
    let greeting = config.greeting;
    on_reply("request", move |req: PluginRequest| {
        Ok(PluginResponse {
            greeting: format!("{greeting}, {}!", req.name.trim()),
            count: req.count.saturating_add(1),
            plugin: "my-rust-plugin".to_string(),
        })
    })?;
    on_reply("host_greet", |req: PluginRequest| {
        call_service::<PluginRequest, PluginResponse>("greeter", "greet", &req)
            .map_err(|err| err.to_string())
    })?;
    Ok(())
}

plugin!(PluginConfig, apply);
```

Build and test:

```bash
cargo test --locked --manifest-path examples/wasm-plugin/Cargo.toml --all-targets
cargo build --locked --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 --release
```

### C (`wit-bindgen` + `wasi-sdk`)

Generate C bindings from `wit/cordis-plugin.wit` and compile with `wasi-sdk` targeting `wasm32-wasip2`:

```bash
wit-bindgen c wit --world plugin --out-dir gen
"${WASI_SDK_PATH}/bin/clang" --target=wasm32-wasip2 -O2 -mexec-model=reactor \
  -Igen src/plugin.c gen/plugin.c gen/plugin_component_type.o \
  -o build/cordis_example_wasm_plugin_c.wasm
```

See [`examples/wasm-plugin-c`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-c) for the complete C `postcard` codec and `Makefile`.

### Go (TinyGo `-target=wasip2` + `wit-bindgen-go`)

Generate Go Component Model bindings and compile with TinyGo `>=0.34`:

```bash
wit-bindgen-go generate --world plugin --out internal/gen ./wit
tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin \
  -o build/cordis_example_wasm_plugin_go.wasm .
```

See [`examples/wasm-plugin-go`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-go).

### Python (`componentize-py`)

Package a Python `Lifecycle` implementation into a WASI Preview 2 component:

```bash
componentize-py -d wit -w plugin bindings .
componentize-py -d wit -w plugin componentize app \
  -o build/cordis_example_wasm_plugin_python.wasm
```

See [`examples/wasm-plugin-python`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-python).

### JavaScript / TypeScript (`jco componentize`)

Compile an ESM module exporting `lifecycle` into a WASI Preview 2 component using `@bytecodealliance/jco` and `@bytecodealliance/componentize-js`:

```bash
npx jco componentize src/plugin.js --wit wit --world-name plugin \
  -o build/cordis_example_wasm_plugin_js.wasm
```

See [`examples/wasm-plugin-js`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-js).

## Signing & Strict Verification (ML-DSA-65 + BLAKE3)

`WasmPluginLoader::with_defaults()` enforces `WasmTrustPolicy::Strict` by default: every `.wasm` plugin must have a valid detached `<plugin>.wasm.sig` sidecar signed by a trusted FIPS 204 ML-DSA-65 key (over a domain-separated BLAKE3 digest of the `.wasm` bytes). Unsigned plugins are rejected with `WasmHostError::MissingSignature`.

Use [`crates/cordis-cli`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-cli) to generate keys, sign `.wasm` artifacts from any language, and verify signatures:

```bash
# 1. Generate a FIPS 204 ML-DSA-65 keypair (./cordis.ml-dsa-65.sk and ./cordis.ml-dsa-65.pk)
cargo run --locked -p cordis-cli -- keygen

# 2. Sign any compiled .wasm component to produce <plugin>.wasm.sig
cargo run --locked -p cordis-cli -- sign-wasm ./build/my_plugin.wasm --key ./cordis.ml-dsa-65.sk

# 3. Verify the detached signature against your trusted public key
cargo run --locked -p cordis-cli -- verify-wasm ./build/my_plugin.wasm --trust-key ./cordis.ml-dsa-65.pk

# 4. Run Cordis under strict verification with the trusted public key
cargo run --locked -p cordis-cli -- run --wasm ./build/my_plugin.wasm --trust-key ./cordis.ml-dsa-65.pk
```

## Testing Any Language's Component with `examples/wasmtime-plugin`

You can test any compiled `cordis:plugin@0.1.0` `.wasm` binary against the Rust Wasmtime host example by setting `CORDIS_WASM_PLUGIN_PATH`:

```bash
# Default Rust guest (compiles examples/wasm-plugin, signs with an ephemeral ML-DSA-65 keypair, and runs)
cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml

# Custom plugin compiled from C, Go, Python, or JS/TS
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-go/build/cordis_example_wasm_plugin_go.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml
```

## Workspace WASM Crates & Runtime Support

- [`crates/cordis-package-wasm`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-package-wasm) — Wasmtime Component Model host runtime with `cordis:plugin@0.1.0` WIT interfaces, `postcard` framing, ML-DSA-65 + BLAKE3 verification, and in-process `.wasm` hot reload.
- [`examples/cordis-package-sdk`](https://github.com/cordiverse/cordis/tree/main/examples/cordis-package-sdk) — Ergonomic Rust guest SDK targeting `wasm32-wasip2` with native `TestHarness` support.
- [`crates/cordis-cli`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-cli) — Native Rust `cordis` CLI (`run`, `dev`, `build`, `check`, `doctor`, `keygen`, `sign-wasm`, `verify-wasm`).
- [`crates/create-cordis`](https://github.com/cordiverse/cordis/tree/main/crates/create-cordis) — Offline scaffolder for `rust-app` and multi-language WASM Component Model plugins.
