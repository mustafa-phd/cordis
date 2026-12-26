---
description: Author multi-language WebAssembly Component Model plugins (cordis:plugin@1.0.0) across Rust, C, C++, Go, Python, JavaScript, and TypeScript targeting wasm32-wasip2 with binary postcard framing and FIPS 204 ML-DSA-65 signing.
---

# WebAssembly Component Model Plugins

Cordis enforces a **WASM-only external plugin policy**. Native dynamic libraries (`.node`, `.so`, `.dylib`, `.dll`) are rejected by `WasmPluginLoader` so every external plugin runs inside a capability-scoped Wasmtime Component Model sandbox with deterministic resource limits, WASI isolation, and post-quantum signature verification.

Any language that compiles to the WebAssembly Component Model (WASI Preview 2 / `wasm32-wasip2`) can author Cordis plugins against the versioned `1.0.0` WIT contract [`crates/cordis-package-wasm/wit/plugin.wit`](https://github.com/mustafa-phd/cordis/blob/main/crates/cordis-package-wasm/wit/plugin.wit).

## Runnable Examples & Offline Scaffolder

Scaffold a self-contained offline Rust WebAssembly plugin starter using `cordis new` (alias `create`) or `cordis init` from the native Rust `cordis-cli` crate (no Node.js required for scaffolding):

```bash
# Cordis plugin (`cordis:plugin@1.0.0`, `cordis-package-sdk`, binary postcard)
cargo run -p cordis-cli -- new my-rust-plugin --template wasm-plugin --yes

# WASI HTTP proxy plugin (`wasi:http/proxy@0.2.0`, declarative HTTP routes)
cargo run -p cordis-cli -- new my-http-plugin --template wasi-http --yes

# WASI Cloud plugin (`cordis:wasi-cloud@0.1.0`, keyvalue/config/logging)
cargo run -p cordis-cli -- new my-cloud-plugin --template wasi-cloud --yes
```

Each built-in WASM template embeds its canonical WIT contract from `crates/cordis-package-wasm/wit/` at compile time so the guest contract stays in lockstep with the host:

- `wasm-plugin` — embeds `wit/cordis-plugin.wit` from `crates/cordis-package-wasm/wit/plugin.wit`.
- `wasi-http` (alias `wasi-http-plugin`) — embeds `wit/proxy.wit`, `wit/deps/clocks/clocks.wit`, and `wit/deps/io/io.wit` from `crates/cordis-package-wasm/wit/wasi-http/`.
- `wasi-cloud` (alias `wasi-cloud-plugin`) — embeds `wit/world.wit` and `wit/deps/{config-draft,config-rc1,keyvalue-draft,keyvalue-draft2,logging-draft}/*.wit` from `crates/cordis-package-wasm/wit/wasi-cloud/`.

Omitting `--template` defaults to `rust-app` (a native Rust `cordis-server` application). For other Component Model languages (C, C++, Go, Python, JavaScript, TypeScript, Zig, etc.), start from the reference projects under `examples/wasm-plugin-*` and configure an explicit `build: [...]` command and `watch_extensions: [...]` in `cordis.yml`.

Complete standalone examples in this repository:

- [`examples/wasm-plugin`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin) — Rust (`cordis-package-sdk` `CordisPlugin`, `wasm32-wasip2`, built-in `toolchain: rust` preset)
- [`examples/wasm-plugin-c`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-c) — C (`wit-bindgen c`, `wasi-sdk`)
- [`examples/wasm-plugin-cpp`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-cpp) — C++20 (`wit-bindgen c`, `wasi-sdk` `clang++`)
- [`examples/wasm-plugin-go`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-go) — Go (TinyGo `-target=wasip2`, `wit-bindgen-go`)
- [`examples/wasm-plugin-python`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-python) — Python (`componentize-py`)
- [`examples/wasm-plugin-js`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-js) — JavaScript (`jco componentize`)
- [`examples/wasm-plugin-ts`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-ts) — TypeScript (`tsc` + `jco componentize`)
- [`examples/wasmtime-plugin`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasmtime-plugin) — Native Rust Wasmtime host (`cordis-package-wasm`) with `--profile <minimal|standard|polyglot>` and strict ML-DSA-65 verification

See also the [Rust Quickstart](../rust-quickstart.md).

## The `cordis:plugin@1.0.0` WIT Contract

Every Cordis plugin targets the `plugin` world in `crates/cordis-package-wasm/wit/plugin.wit`:

```wit
package cordis:plugin@1.0.0;

interface host {
    enum level { trace, debug, info, warn, error }

    log: func(level: level, message: string);
    subscribe: func(topic: string) -> result<_, string>;
    emit: func(topic: string, payload: list<u8>) -> result<u32, string>;
    provide: func(service: string) -> result<_, string>;
    call: func(service: string, method: string, payload: list<u8>) -> result<list<u8>, string>;
}

interface guest {
    apply: func(config: list<u8>) -> result<_, string>;
    on-event: func(topic: string, payload: list<u8>) -> result<_, string>;
    on-call: func(service: string, method: string, payload: list<u8>) -> result<list<u8>, string>;
    dispose: func();
}

world plugin {
    import host;
    export guest;
}
```

Key properties of `1.0.0`:

- **Minimal byte-bus WIT surface**: Five host primitives (`log`, `subscribe`, `emit`, `provide`, `call`) and four guest entrypoints (`apply`, `on-event`, `on-call`, `dispose`) keep bindings tiny and uniform across every Component Model language.
- **Binary `postcard` framing everywhere**: Configuration passed to `guest.apply`, event payloads on `on-event` / `emit`, and host or plugin RPC payloads on `on-call` / `call` all use compact, deterministic binary `postcard` framing — never JSON strings.
- **Exporting the WIT contract**: Run `cordis wit export --version 1.0.0 --out ./wit/cordis-plugin.wit` to write the canonical `cordis:plugin@1.0.0` WIT contract for any guest language toolchain.
- **Capability-scoped host services**: Built-in host services (`fs`, `http`, `timer`, `logger`, `env`, `server`, `ssr`, `kv`, `variables`) are invoked through `host.call(service, method, payload)` with typed DTO wrappers in `cordis-package-sdk::rpc` — including bounded chunked filesystem RPCs (`read_file_range`, `write_stream_open`, `write_stream_chunk`, `write_stream_finish`, `write_stream_abort`) and inbound/duplex HTTP streaming RPCs (`register_inbound_streaming_route`, `register_duplex_streaming_route`, `request_body_read`, `request_body_close` with `HttpStreamingRequestEnvelope`). See [`crates/cordis-package-wasm/wit/wire-format.md`](https://github.com/mustafa-phd/cordis/blob/main/crates/cordis-package-wasm/wit/wire-format.md) for the complete binary wire specification.

## WASI HTTP (`wasi:http/proxy@0.2.0`) Components

In addition to `cordis:plugin@1.0.0` (`--world plugin`, the default), `cordis-package-wasm` supports standard WASI Preview 2 HTTP proxy components (`wasi:http/proxy@0.2.0`, WIT vendored in [`crates/cordis-package-wasm/wit/wasi-http/proxy.wit`](https://github.com/mustafa-phd/cordis/blob/main/crates/cordis-package-wasm/wit/wasi-http/proxy.wit)) when the `wasi-http` feature is enabled (on by default):

- **Automatic world detection**: `WasmPluginLoader::compile` inspects component exports and detects `WasmComponentWorld::WasiHttpProxy` (`wasi:http/incoming-handler@0.2.0`) vs `WasmComponentWorld::CordisPlugin` (`cordis:plugin/guest@1.0.0`).
- **Declarative `cordis.yml` build & server setup**: Configure `world: wasi-http` and declarative `routes:` on the plugin entry alongside `@cordisjs/server` (or override the world via `--world wasi-http` on `cordis build` / `cordis dev`). Each route entry can be a shorthand string (`"GET /health"`, `"* /api/*rest"`, or `"/hello"` defaulting to `GET`) or an object (`{ method, path, max_body_bytes }`), where `*` is normalized to `ALL`:

```yaml
- id: server
  name: '@cordisjs/server'
  config:
    host: 127.0.0.1
    port: 3000

- id: api-proxy
  name: ./target/wasm32-wasip2/release/api_proxy.wasm
  source: .
  toolchain: rust
  world: wasi-http
  profile: standard
  routes:
    - GET /health
    - method: '*'
      path: /api/*rest
      max_body_bytes: 1048576
```

- **Mounting WASI HTTP routes in a Rust host**: With `cordis-package-wasm` features `["host", "wasi-http", "bridge-server"]`, mount a loaded `WasmPluginHandle` onto `cordis-server` via `WasmHttpBridge::mount_wasi_http_route` (or dispatch directly via `handle_wasi_http_server_request` / `handle.handle_wasi_http_request(WasiHttpIncomingRequestData { ... })`). Outbound `wasi:http/outgoing-handler@0.2.0` calls are routed through `cordis-http` with SSRF and `allowed_outbound_hosts` enforcement.

```rust
use cordis_package_wasm::bridges::WasmHttpBridge;

// Mount a compiled WasiHttpProxy component handle on a cordis-server route:
let _route = bridge.mount_wasi_http_route(&ctx, "GET", "/wasi/hello", handle, 1024 * 1024)?;
```

## WASI Cloud (`cordis:wasi-cloud@0.1.0`) Host Bindings

When the `wasi-cloud` feature is enabled on `cordis-package-wasm` (on by default), the host linker also binds standard WASI Cloud interfaces declared in [`crates/cordis-package-wasm/wit/wasi-cloud/world.wit`](https://github.com/mustafa-phd/cordis/blob/main/crates/cordis-package-wasm/wit/wasi-cloud/world.wit) directly onto Cordis host stores so both `cordis:plugin@1.0.0` and `wasi:http/proxy@0.2.0` components can import them natively:

- **Runtime config (`VariablesStore`)**: `wasi:config/store@0.2.0-draft-2024-09-27` and `wasi:config/store@0.2.0-rc.1`
- **Key-value storage (`KvStore`)**: `wasi:keyvalue/store`, `wasi:keyvalue/atomics`, and `wasi:keyvalue/batch` (both `@0.2.0-draft` and `@0.2.0-draft2`)
- **Structured logging (`WasmLogSink`)**: `wasi:logging/logging@0.1.0-draft`

## Resource Profiles & WASI Sandbox Policy

### `WasmResourceProfile`

`cordis-package-wasm` defines three resource profiles via `WasmResourceProfile` (configured in `cordis.yml` via `profile:` or on `WasmPluginLoader::with_profile(...)`):

| Profile    | Max Module Size | Linear Memory Limit | Init Fuel       | Run Fuel       | Intended Languages                                             |
| :--------- | :-------------- | :------------------ | :-------------- | :------------- | :------------------------------------------------------------- |
| `minimal`  | 32 MiB          | 16 MiB              | 10,000,000      | 10,000,000     | Tiny Rust / C micro-plugins                                    |
| `standard` | 32 MiB          | 64 MiB              | 100,000,000     | 10,000,000     | **Rust, C, C++, Go**                                           |
| `polyglot` | **64 MiB**      | **256 MiB**         | **500,000,000** | **25,000,000** | **Python (`componentize-py`), JS/TS (`jco` / StarlingMonkey)** |

Embedded-runtime components (CPython in `componentize-py`, SpiderMonkey/StarlingMonkey in `jco componentize`) commonly exceed 32 MiB on disk and require larger heap/fuel budgets during startup. Configure `profile: polyglot` in `cordis.yml` for Python, JavaScript, and TypeScript plugins.

### `WasmWasiPolicy`

By default, `WasmPluginLoader` attaches a capability-scoped WASI Preview 2 context initialized with `WasmWasiPolicy::bounded_logger()`:

- Bounded diagnostic `stdout`/`stderr` capture is enabled by default (clamped to `WasmResourceLimits` line/buffer bounds), while inherited host environment variables, CLI arguments, clocks, host filesystem preopens, and raw network sockets remain denied.
- External capabilities (KV, virtual filesystem, HTTP routes, host services, events, SSR) are mediated through the capability-scoped `cordis:plugin@1.0.0` `host` WIT interface.
- Host integrators can pass `WasmWasiPolicy::new()` to drop `stdout`/`stderr` completely, or explicitly opt in to env vars, CLI args, clock access, and canonicalized preopened host directories via `WasmWasiPolicy` builders (`with_read_only_dir(host_path, guest_path)`, `with_read_write_dir(host_path, guest_path)`, or `with_preopened_dir(WasmWasiPreopenDir::...)`) when required by polyglot runtimes or WASI filesystem workloads. Preopened directories are canonicalized and verified to be existing directories on a blocking thread pool before mounting with the requested read-only or read-write permissions.

## `cordis dev` & `cordis build` Workflow

A scaffolded Rust WASM plugin includes a `cordis.yml` with `source: .`, the built-in `toolchain: rust` preset (aliases: `rs`, `cargo`, or `auto` to auto-detect `Cargo.toml`), and a matching `profile:` (`standard` or `polyglot`):

```yaml
- id: my-plugin
  name: ./target/wasm32-wasip2/release/my_plugin.wasm
  source: .
  toolchain: rust
  profile: standard
  config:
    greeting: Hello from Cordis
```

For non-Rust Component Model languages (C, C++, Go, Python, JavaScript, TypeScript, Zig, etc.) — or when overriding Rust's default build steps — configure an explicit `build: [...]` command plus `watch_extensions`:

```yaml
- id: my-custom-plugin
  name: ./build/my_plugin.wasm
  source: .
  profile: standard
  build: ['./scripts/build-wasm.sh', 'build/my_plugin.wasm']
  watch_extensions: ['zig', 'wit']
```

Use the unified `cordis` CLI across both the built-in Rust toolchain and custom build commands:

```bash
# Watch source files, rebuild the wasm32-wasip2 component, and hot-reload
cordis dev

# Build the component (and optionally sign with ML-DSA-65 or select WIT world)
cordis build
cordis build --release --sign-key ./cordis.ml-dsa-65.sk
cordis build --world wasi-http --release

# Watch and rebuild without running, or build and run (combine --watch --run for dev mode)
cordis build --watch
cordis build --run
cordis build --watch --run

# Validate cordis.yml and host environment
cordis check
cordis doctor
```

## Authoring by Language

### Rust (`cordis-package-sdk` `CordisPlugin` + `wasm32-wasip2`)

Prerequisites: Rust `1.100.1` (pinned in `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the `wasm32-wasip2` target (`rustup target add wasm32-wasip2`).

```rust
#![forbid(unsafe_code)]

use cordis_package_sdk::{CordisPlugin, call, decode, emit, encode, export_plugin, on_dispose, provide};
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

impl CordisPlugin for MyPlugin {
    type Config = PluginConfig;

    fn apply(config: Self::Config) -> Result<(), String> {
        let greeting = if config.greeting.trim().is_empty() {
            "Hello".to_string()
        } else {
            config.greeting.trim().to_string()
        };

        provide("example", move |method, payload| match method {
            "request" => {
                let req: PluginRequest = decode(payload).map_err(|err| err.to_string())?;
                let reply = PluginResponse {
                    greeting: format!("{greeting}, {}!", req.name.trim()),
                    count: req.count.saturating_add(1),
                    plugin: "my-rust-plugin".to_string(),
                };
                encode(&reply).map_err(|err| err.to_string())
            }
            "host_greet" => {
                let req: PluginRequest = decode(payload).map_err(|err| err.to_string())?;
                let reply: PluginResponse = call("greeter", "greet", &req)?;
                encode(&reply).map_err(|err| err.to_string())
            }
            other => Err(format!("unknown method: {other}")),
        })?;
        on_dispose(|| {
            let _ = emit("lifecycle:disposed", &"my-rust-plugin");
        });
        Ok(())
    }
}

export_plugin!(MyPlugin);
```

Build and test:

```bash
cargo test --manifest-path examples/wasm-plugin/Cargo.toml --all-targets
cargo build --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 --release
```

### C (`wit-bindgen` + `wasi-sdk`)

Generate C bindings from `../wit/cordis-plugin.wit` and compile with `wasi-sdk` targeting `wasm32-wasip2`:

```bash
wit-bindgen c ../wit --world plugin --out-dir gen
"${WASI_SDK_PATH}/bin/clang" --target=wasm32-wasip2 -O2 -mexec-model=reactor \
  -Igen src/plugin.c gen/plugin.c gen/plugin_component_type.o \
  -o build/cordis_example_wasm_plugin_c.wasm
```

See [`examples/wasm-plugin-c`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-c).

### C++ (`wit-bindgen` + `wasi-sdk` `clang++`)

Generate C ABI bindings from `../wit/cordis-plugin.wit` and compile C++20 sources with `wasi-sdk` `clang++`:

```bash
wit-bindgen c ../wit --world plugin --out-dir gen
"${WASI_SDK_PATH}/bin/clang" --target=wasm32-wasip2 -O2 -c -Igen gen/plugin.c -o build/plugin_wit.o
"${WASI_SDK_PATH}/bin/clang++" --target=wasm32-wasip2 -std=c++20 -O2 -fno-exceptions \
  -mexec-model=reactor -Igen src/plugin.cpp build/plugin_wit.o gen/plugin_component_type.o \
  -o build/cordis_example_wasm_plugin_cpp.wasm
```

See [`examples/wasm-plugin-cpp`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-cpp).

### Go (TinyGo `-target=wasip2` + `wit-bindgen-go`)

Generate Go Component Model bindings into `internal/gen` (matching your `go.mod` module path) and compile with TinyGo `>=0.34`:

```bash
wit-bindgen-go generate --world plugin --out internal/gen ../wit
tinygo build -target=wasip2 --wit-package ../wit --wit-world plugin \
  -o build/cordis_example_wasm_plugin_go.wasm .
```

See [`examples/wasm-plugin-go`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-go).

### Python (`componentize-py`)

Package a Python `Guest` implementation into a WASI Preview 2 component (`profile: polyglot`):

```bash
componentize-py -d ../wit -w plugin bindings .
componentize-py -d ../wit -w plugin componentize app \
  -o build/cordis_example_wasm_plugin_python.wasm
```

See [`examples/wasm-plugin-python`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-python).

### JavaScript (`jco componentize`)

Prerequisites: Node.js `>=20` and `jco` (`@bytecodealliance/jco` / `@bytecodealliance/componentize-js`, installed in the plugin directory or available on `PATH`).

Start from [`examples/wasm-plugin-js`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-js) and configure a custom `build` command and `watch_extensions` in `cordis.yml` with `profile: polyglot`:

```yaml
- id: my-js-plugin
  name: ./build/cordis_example_wasm_plugin_js.wasm
  source: .
  profile: polyglot
  build:
    [
      'jco',
      'componentize',
      'src/plugin.js',
      '--wit',
      '../wit',
      '--world-name',
      'plugin',
      '-o',
      'build/cordis_example_wasm_plugin_js.wasm',
    ]
  watch_extensions: ['js', 'mjs', 'cjs', 'wit']
  config:
    greeting: Hello
```

Manual build command:

```bash
jco componentize src/plugin.js --wit ../wit --world-name plugin \
  -o build/cordis_example_wasm_plugin_js.wasm
```

See [`examples/wasm-plugin-js`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-js).

### TypeScript (`tsc` + `jco componentize`)

Prerequisites: Node.js `>=20`, `typescript` (`tsc`), and `jco` (`@bytecodealliance/jco` / `@bytecodealliance/componentize-js`).

Start from [`examples/wasm-plugin-ts`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-ts) and configure a custom `build` command and `watch_extensions` in `cordis.yml` with `profile: polyglot`:

```yaml
- id: my-ts-plugin
  name: ./build/cordis_example_wasm_plugin_ts.wasm
  source: .
  profile: polyglot
  build:
    [
      'sh',
      '-c',
      'tsc && jco componentize dist/plugin.js --wit ../wit --world-name plugin -o build/cordis_example_wasm_plugin_ts.wasm',
    ]
  watch_extensions: ['ts', 'mts', 'cts', 'wit']
  config:
    greeting: Hello
```

Manual build commands:

```bash
tsc
jco componentize dist/plugin.js --wit ../wit --world-name plugin \
  -o build/cordis_example_wasm_plugin_ts.wasm
```

See [`examples/wasm-plugin-ts`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin-ts).

## Signing & Strict Verification (ML-DSA-65 + BLAKE3)

`WasmPluginLoader::with_defaults()` and `WasmPluginLoader::with_profile(...)` enforce `WasmTrustPolicy::Strict` by default: every `.wasm` plugin must have a valid detached `<plugin>.wasm.sig` sidecar signed by a trusted FIPS 204 ML-DSA-65 key (over a domain-separated BLAKE3 digest of the `.wasm` bytes). Unsigned plugins are rejected with `WasmHostError::MissingSignature`.

Use [`crates/cordis-cli`](https://github.com/mustafa-phd/cordis/tree/main/crates/cordis-cli) to generate keys, sign `.wasm` artifacts from any language, and verify signatures:

```bash
# 1. Generate a FIPS 204 ML-DSA-65 keypair (./cordis.ml-dsa-65.sk and ./cordis.ml-dsa-65.pk)
cargo run --locked -p cordis-cli -- keygen

# 2. Sign any compiled .wasm component to produce <plugin>.wasm.sig
cargo run --locked -p cordis-cli -- sign-wasm ./build/my_plugin.wasm --key ./cordis.ml-dsa-65.sk

# 3. Verify the detached signature against your trusted public key
cargo run --locked -p cordis-cli -- verify-wasm ./build/my_plugin.wasm --trust-key ./cordis.ml-dsa-65.pk

# 4. Run Cordis under strict verification (--trust-key accepts a .pk/.pub key, .trust.postcard trust store, or directory)
cargo run --locked -p cordis-cli -- run --wasm ./build/my_plugin.wasm --trust-key ./cordis.ml-dsa-65.pk

# Local development only: explicitly opt out of signature verification
cargo run --locked -p cordis-cli -- run --wasm ./build/my_plugin.wasm --allow-unsigned-wasm
```

## Testing Any Language's Component with `examples/wasmtime-plugin`

You can test any compiled `cordis:plugin@1.0.0` `.wasm` binary against the Rust Wasmtime host example by setting `CORDIS_WASM_PLUGIN_PATH` and passing `--profile <minimal|standard|polyglot>`:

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

- [`crates/cordis-package-wasm`](https://github.com/mustafa-phd/cordis/tree/main/crates/cordis-package-wasm) — Wasmtime Component Model host runtime with `cordis:plugin@1.0.0` WIT interfaces, `WasmWasiPolicy`, `WasmResourceProfile`, `postcard` framing, ML-DSA-65 + BLAKE3 verification, and in-process `.wasm` hot reload.
- [`crates/cordis-package-sdk`](https://github.com/mustafa-phd/cordis/tree/main/crates/cordis-package-sdk) — Ergonomic Rust guest SDK (`CordisPlugin` / `export_plugin!`) targeting `wasm32-wasip2`, supporting native Rust unit tests with `encode` and `decode` helpers alongside end-to-end testing with `examples/wasmtime-plugin`.
- [`crates/cordis-cli`](https://github.com/mustafa-phd/cordis/tree/main/crates/cordis-cli) — Native Rust `cordis` CLI (`init`, `new`/`create`, `run`, `dev`, `build`, `info`, `check`, `config`, `doctor`, `keygen`, `sign-wasm`, `sign-ledger`, `verify-ledger`, `verify-wasm`, `wit`, `schema`, `manifest`, `completions`), including offline scaffolding for `rust-app`, `wasm-plugin`, `wasi-http`, and `wasi-cloud`, built-in `toolchain: rust` / `auto` builds, plus custom `build: [...]` steps for other Component Model languages.
