---
description: Author multi-language WebAssembly Component Model plugins (cordis:plugin@0.2.0) across Rust, C, C++, Go, Python, JavaScript, and TypeScript targeting wasm32-wasip2 with typed config entries, binary postcard framing, and FIPS 204 ML-DSA-65 signing.
---

# WebAssembly Component Model Plugins

Cordis enforces a **WASM-only external plugin policy**. Native dynamic libraries (`.node`, `.so`, `.dylib`, `.dll`) are rejected by `WasmPluginLoader` so every external plugin runs inside a capability-scoped Wasmtime Component Model sandbox with deterministic resource limits, WASI isolation, and post-quantum signature verification.

Any language that compiles to the WebAssembly Component Model (WASI Preview 2 / `wasm32-wasip2`) can author Cordis plugins against the versioned `0.2.0` WIT contract [`crates/cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit).

## Runnable Examples & Offline Scaffolder

Scaffold a self-contained offline plugin starter in any of the five built-in preset languages (Rust, C, C++, Go, Python) using `cordis new` (alias `create`) or `cordis init` from the native Rust `cordis-cli` crate (no Node.js required for scaffolding):

```bash
cargo run -p cordis-cli -- new my-rust-plugin   --template wasm-plugin        --yes
cargo run -p cordis-cli -- new my-c-plugin      --template wasm-plugin-c      --yes
cargo run -p cordis-cli -- new my-cpp-plugin    --template wasm-plugin-cpp    --yes
cargo run -p cordis-cli -- new my-go-plugin     --template wasm-plugin-go     --yes
cargo run -p cordis-cli -- new my-python-plugin --template wasm-plugin-python --yes
```

Every scaffolded WASM template embeds `wit/cordis-plugin.wit` directly from `crates/cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit` at compile time so the guest contract stays in lockstep with the host. For other Component Model languages such as JavaScript or TypeScript, configure an explicit `build: [...]` command and `watch_extensions: [...]` in `cordis.yml`.

Complete standalone examples in this repository:

- [`examples/wasm-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin) — Rust (`cordis-package-sdk` `CordisPluginV2`, `wasm32-wasip2`)
- [`examples/wasm-plugin-c`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-c) — C (`wit-bindgen c`, `wasi-sdk`)
- [`examples/wasm-plugin-cpp`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-cpp) — C++20 (`wit-bindgen c`, `wasi-sdk` `clang++`)
- [`examples/wasm-plugin-go`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-go) — Go (TinyGo `-target=wasip2`, `wit-bindgen-go`)
- [`examples/wasm-plugin-python`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-python) — Python (`componentize-py`)
- [`examples/wasm-plugin-js`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-js) — JavaScript (`jco componentize` via explicit custom `build`)
- [`examples/wasm-plugin-ts`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-ts) — TypeScript (`tsc` + `jco componentize` via explicit custom `build`)
- [`examples/wasmtime-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasmtime-plugin) — Native Rust Wasmtime host (`cordis-package-wasm`) with `--profile <minimal|standard|polyglot>` and strict ML-DSA-65 verification

See also the [Rust Quickstart](../rust-quickstart.md).

## The `cordis:plugin@0.2.0` WIT Contract

Every Cordis plugin targets the `plugin` world in `crates/cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit`:

```wit
package cordis:plugin@0.2.0;

interface lifecycle {
    use types.{config-entry, http-request-envelope, http-response-envelope};
    use fs.{watch-event};
    use ssr.{page-info, head-element};

    init: func(config: list<config-entry>) -> result<list<u8>, string>;
    on-event: func(event-name: string, payload: list<u8>) -> result<list<u8>, string>;
    on-http-request: func(event-name: string, request: http-request-envelope) -> result<http-response-envelope, string>;
    on-fs-watch: func(event-name: string, event: watch-event) -> result<_, string>;
    on-ssr-head: func(event-name: string, page: page-info) -> result<list<head-element>, string>;
    on-ssr-slot: func(event-name: string, slot-name: string, props: list<config-entry>) -> result<string, string>;
    dispose: func() -> result<_, string>;
}

world plugin {
    import types;
    import service;
    import events;
    import fs;
    import http;
    import timer;
    import logger;
    import env;
    import server;
    import ssr;
    import kv;
    import variables;
    export lifecycle;
}
```

Key improvements in `0.2.0`:

- **Typed `config-entry` in `lifecycle.init`**: Configuration arrives as a typed `list<config-entry>` (`null-val`, `bool-val`, `int-val`, `float-val`, `string-val`, `array-val`, `object-val`) rather than raw bytes — eliminating hand-rolled config decoders in every language.
- **Typed bridge interfaces**: First-class WIT interfaces for `service`, `events`, `fs`, `http`, `kv`, and `ssr` alongside typed lifecycle callbacks (`on-http-request`, `on-fs-watch`, `on-ssr-head`, `on-ssr-slot`).
- **Binary `postcard` framing for custom event payloads**: Custom `on-event` / `service.call` / `events.emit` `list<u8>` payloads continue to use compact, deterministic binary `postcard` framing (unsigned LEB128 varints + UTF-8 strings) — never JSON strings.

## Resource Profiles & WASI Sandbox Policy

### `WasmResourceProfile`

`cordis-package-wasm` defines three resource profiles via `WasmResourceProfile` (configured in `cordis.yml` via `profile:` or on `WasmPluginLoader::with_profile(...)`):

| Profile    | Max Module Size | Linear Memory Limit | Init Fuel       | Run Fuel       | Intended Languages                                             |
| :--------- | :-------------- | :------------------ | :-------------- | :------------- | :------------------------------------------------------------- |
| `minimal`  | 32 MiB          | 16 MiB              | 10,000,000      | 10,000,000     | Tiny Rust / C micro-plugins                                    |
| `standard` | 32 MiB          | 64 MiB              | 100,000,000     | 10,000,000     | **Rust, C, C++, Go**                                           |
| `polyglot` | **64 MiB**      | **256 MiB**         | **500,000,000** | **25,000,000** | **Python (`componentize-py`), JS/TS (`jco` / StarlingMonkey)** |

Embedded-runtime components (CPython in `componentize-py`, SpiderMonkey/StarlingMonkey in `jco componentize`) commonly exceed 32 MiB on disk and require larger heap/fuel budgets during startup. All Python, JavaScript, and TypeScript templates default to `profile: polyglot` in `cordis.yml`.

### `WasmWasiPolicy`

By default, `WasmPluginLoader` attaches a deny-by-default WASI Preview 2 context (`WasmWasiPolicy::Minimal`):

- No inherited host environment variables, CLI arguments, stdin/stdout/stderr, host filesystem preopens, or raw network sockets.
- All external capabilities (KV, virtual filesystem, HTTP routes, host services, events, SSR) are mediated exclusively through the capability-scoped `cordis:plugin@0.2.0` WIT imports.
- Host integrators can explicitly opt in to diagnostic stdout/stderr capture or deterministic clock/randomness policies via `WasmWasiPolicy` when required by polyglot runtimes.

## Polyglot `cordis dev` & `cordis build` Workflow

Every scaffolded WASM plugin includes a `cordis.yml` with `source: .`, an explicit built-in `toolchain:` (`rust`, `c`, `cpp`, `go`, or `python`), and a matching `profile:` (`standard` or `polyglot`):

```yaml
- id: my-plugin
  name: ./build/my_plugin.wasm
  source: .
  toolchain: python
  profile: polyglot
  config:
    greeting: Hello from Cordis
```

For languages outside the five built-in presets (such as JavaScript or TypeScript), omit `toolchain` and configure an explicit `build` command plus `watch_extensions`:

```yaml
- id: my-js-plugin
  name: ./build/my_plugin.wasm
  source: .
  profile: polyglot
  build: ["npx", "jco", "componentize", "src/plugin.js", "--wit", "wit", "--world-name", "plugin", "-o", "build/my_plugin.wasm"]
  watch_extensions: ["js", "mjs", "wit"]
```

Use the unified `cordis` CLI across both built-in presets and custom build commands:

```bash
# Watch source files, rebuild the wasm32-wasip2 component, and hot-reload
cordis dev

# Build the component (and optionally sign with ML-DSA-65)
cordis build
cordis build --release --sign-key ./cordis.ml-dsa-65.sk

# Validate cordis.yml and host environment
cordis check
cordis doctor
```

## Authoring by Language

### Rust (`cordis-package-sdk` `CordisPluginV2` + `wasm32-wasip2`)

Prerequisites: Rust `1.100.1` (pinned in `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the `wasm32-wasip2` target (`rustup target add wasm32-wasip2`).

```rust
#![forbid(unsafe_code)]

use cordis_package_sdk::v2::{self, CordisPluginV2};
use cordis_package_sdk::{decode, encode, export_plugin_v2};
use serde::{Deserialize, Serialize};

fn default_greeting() -> String {
    "Hello".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct PluginConfig {
    #[serde(default = "default_greeting")]
    pub greeting: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRequest {
    pub name: String,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginResponse {
    pub greeting: String,
    pub count: u32,
    pub plugin: String,
}

pub struct MyPlugin;

impl CordisPluginV2 for MyPlugin {
    type Config = PluginConfig;

    fn init(config: Self::Config) -> Result<Vec<u8>, String> {
        let greeting = if config.greeting.trim().is_empty() {
            "Hello".to_string()
        } else {
            config.greeting.trim().to_string()
        };

        v2::on_reply("request", move |req: PluginRequest| {
            Ok(PluginResponse {
                greeting: format!("{greeting}, {}!", req.name.trim()),
                count: req.count.saturating_add(1),
                plugin: "my-rust-plugin".to_string(),
            })
        })
        .map_err(|err| err.to_string())?;
        v2::on_reply("host_greet", |req: PluginRequest| {
            let payload = encode(&req).map_err(|err| err.to_string())?;
            let reply_bytes = v2::service::call("greeter", "greet", &payload)?;
            decode::<PluginResponse>(&reply_bytes).map_err(|err| err.to_string())
        })
        .map_err(|err| err.to_string())?;
        Ok(Vec::new())
    }
}

export_plugin_v2!(MyPlugin);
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

See [`examples/wasm-plugin-c`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-c).

### C++ (`wit-bindgen` + `wasi-sdk` `clang++`)

Generate C ABI bindings from `wit/cordis-plugin.wit` and compile C++20 sources with `wasi-sdk` `clang++`:

```bash
wit-bindgen c wit --world plugin --out-dir gen
"${WASI_SDK_PATH}/bin/clang" --target=wasm32-wasip2 -O2 -c -Igen gen/plugin.c -o build/plugin_wit.o
"${WASI_SDK_PATH}/bin/clang++" --target=wasm32-wasip2 -std=c++20 -O2 -fno-exceptions \
  -mexec-model=reactor -Igen src/plugin.cpp build/plugin_wit.o gen/plugin_component_type.o \
  -o build/cordis_example_wasm_plugin_cpp.wasm
```

See [`examples/wasm-plugin-cpp`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-cpp).

### Go (TinyGo `-target=wasip2` + `wit-bindgen-go`)

Generate Go Component Model bindings into `internal/gen` (matching your `go.mod` module path) and compile with TinyGo `>=0.34`:

```bash
wit-bindgen-go generate --world plugin --out internal/gen ./wit
tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin \
  -o build/cordis_example_wasm_plugin_go.wasm .
```

See [`examples/wasm-plugin-go`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-go).

### Python (`componentize-py`)

Package a Python `Lifecycle` implementation into a WASI Preview 2 component (`profile: polyglot`):

```bash
componentize-py -d wit -w plugin bindings .
componentize-py -d wit -w plugin componentize app \
  -o build/cordis_example_wasm_plugin_python.wasm
```

See [`examples/wasm-plugin-python`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-python).

### JavaScript (`jco componentize` via custom `build`)

Compile an ESM module exporting `lifecycle` into a WASI Preview 2 component (`profile: polyglot`):

```bash
npx jco componentize src/plugin.js --wit wit --world-name plugin \
  -o build/cordis_example_wasm_plugin_js.wasm
```

Configure `cordis.yml` with an explicit `build` command and `watch_extensions` for `cordis build` and `cordis dev`:

```yaml
- id: wasm-plugin-js
  name: ./build/cordis_example_wasm_plugin_js.wasm
  source: .
  profile: polyglot
  build: ["npx", "jco", "componentize", "src/plugin.js", "--wit", "wit", "--world-name", "plugin", "-o", "build/cordis_example_wasm_plugin_js.wasm"]
  watch_extensions: ["js", "mjs", "wit"]
```

See [`examples/wasm-plugin-js`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-js).

### TypeScript (`tsc` + `jco componentize` via custom `build`)

Type-check and emit ESM JavaScript with `tsc` using `tsconfig.json`, then componentize with `jco` (`profile: polyglot`):

```bash
npx tsc
npx jco componentize dist/plugin.js --wit wit --world-name plugin \
  -o build/cordis_example_wasm_plugin_ts.wasm
```

Configure `cordis.yml` with an explicit `build` command (for example `npm run build`) and `watch_extensions` for `cordis build` and `cordis dev`:

```yaml
- id: wasm-plugin-ts
  name: ./build/cordis_example_wasm_plugin_ts.wasm
  source: .
  profile: polyglot
  build: ["npm", "run", "build"]
  watch_extensions: ["ts", "wit", "json"]
```

See [`examples/wasm-plugin-ts`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-ts).

## Signing & Strict Verification (ML-DSA-65 + BLAKE3)

`WasmPluginLoader::with_defaults()` and `WasmPluginLoader::with_profile(...)` enforce `WasmTrustPolicy::Strict` by default: every `.wasm` plugin must have a valid detached `<plugin>.wasm.sig` sidecar signed by a trusted FIPS 204 ML-DSA-65 key (over a domain-separated BLAKE3 digest of the `.wasm` bytes). Unsigned plugins are rejected with `WasmHostError::MissingSignature`.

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

You can test any compiled `cordis:plugin@0.2.0` `.wasm` binary against the Rust Wasmtime host example by setting `CORDIS_WASM_PLUGIN_PATH` and passing `--profile <minimal|standard|polyglot>`:

```bash
# Default Rust guest (compiles examples/wasm-plugin, signs with an ephemeral ML-DSA-65 keypair, and runs)
cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml

# C / C++ / Go component under the standard profile
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-go/build/cordis_example_wasm_plugin_go.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- --profile standard

# Python / JavaScript / TypeScript component under the polyglot profile (64 MiB module / 256 MiB memory / 500M init fuel / 25M run fuel)
CORDIS_WASM_PLUGIN_PATH=examples/wasm-plugin-python/build/cordis_example_wasm_plugin_python.wasm \
  cargo run --manifest-path examples/wasmtime-plugin/Cargo.toml -- --profile polyglot
```

## Workspace WASM Crates & Runtime Support

- [`crates/cordis-package-wasm`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-package-wasm) — Wasmtime Component Model host runtime with `cordis:plugin@0.2.0` WIT interfaces, `WasmWasiPolicy`, `WasmResourceProfile`, `postcard` framing, ML-DSA-65 + BLAKE3 verification, and in-process `.wasm` hot reload.
- [`examples/cordis-package-sdk`](https://github.com/cordiverse/cordis/tree/main/examples/cordis-package-sdk) — Ergonomic Rust guest SDK (`CordisPluginV2` / `export_plugin_v2!`) targeting `wasm32-wasip2` with native `TestHarness` support.
- [`crates/cordis-cli`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-cli) — Native Rust `cordis` CLI (`init`, `new`/`create`, `run`, `dev`, `build`, `check`, `doctor`, `keygen`, `sign-wasm`, `verify-wasm`), including offline scaffolding for `rust-app` and five built-in WASM Component Model plugin presets (Rust, C, C++, Go, Python), plus custom `build` steps for other languages.
