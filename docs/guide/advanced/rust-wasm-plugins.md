---
description: Author multi-language WebAssembly Component Model plugins (cordis:plugin@1.0.0) across Rust, C, C++, Go, Python, JavaScript, and TypeScript targeting wasm32-wasip2 with binary postcard framing and FIPS 204 ML-DSA-65 signing.
---

# WebAssembly Component Model Plugins

Cordis enforces a **WASM-only external plugin policy**. Native dynamic libraries (`.node`, `.so`, `.dylib`, `.dll`) are rejected by `WasmPluginLoader` so every external plugin runs inside a capability-scoped Wasmtime Component Model sandbox with deterministic resource limits, WASI isolation, and post-quantum signature verification.

Any language that compiles to the WebAssembly Component Model (WASI Preview 2 / `wasm32-wasip2`) can author Cordis plugins against the versioned `1.0.0` WIT contract [`crates/cordis-package-wasm/wit/plugin.wit`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-package-wasm/wit/plugin.wit).

## Runnable Examples & Offline Scaffolder

Scaffold a self-contained offline plugin starter in any of the seven built-in preset languages (Rust, C, C++, Go, Python, JavaScript, TypeScript) using `cordis new` (alias `create`) or `cordis init` from the native Rust `cordis-cli` crate (no Node.js required for scaffolding):

```bash
cargo run -p cordis-cli -- new my-rust-plugin   --template wasm-plugin        --yes
cargo run -p cordis-cli -- new my-c-plugin      --template wasm-plugin-c      --yes
cargo run -p cordis-cli -- new my-cpp-plugin    --template wasm-plugin-cpp    --yes
cargo run -p cordis-cli -- new my-go-plugin     --template wasm-plugin-go     --yes
cargo run -p cordis-cli -- new my-python-plugin --template wasm-plugin-python --yes
cargo run -p cordis-cli -- new my-js-plugin     --template wasm-plugin-js     --yes
cargo run -p cordis-cli -- new my-ts-plugin     --template wasm-plugin-ts     --yes
```

Every scaffolded WASM template embeds `wit/cordis-plugin.wit` directly from `crates/cordis-package-wasm/wit/plugin.wit` at compile time so the guest contract stays in lockstep with the host. For Component Model languages outside the seven built-in presets, configure an explicit `build: [...]` command and `watch_extensions: [...]` in `cordis.yml`.

Complete standalone examples in this repository:

- [`examples/wasm-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin) — Rust (`cordis-package-sdk` `CordisPlugin`, `wasm32-wasip2`)
- [`examples/wasm-plugin-c`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-c) — C (`wit-bindgen c`, `wasi-sdk`)
- [`examples/wasm-plugin-cpp`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-cpp) — C++20 (`wit-bindgen c`, `wasi-sdk` `clang++`)
- [`examples/wasm-plugin-go`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-go) — Go (TinyGo `-target=wasip2`, `wit-bindgen-go`)
- [`examples/wasm-plugin-python`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-python) — Python (`componentize-py`)
- [`examples/wasm-plugin-js`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-js) — JavaScript (`jco componentize`, built-in `toolchain: javascript` preset)
- [`examples/wasm-plugin-ts`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-ts) — TypeScript (`tsc` + `jco componentize`, built-in `toolchain: typescript` preset)
- [`examples/wasmtime-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasmtime-plugin) — Native Rust Wasmtime host (`cordis-package-wasm`) with `--profile <minimal|standard|polyglot>` and strict ML-DSA-65 verification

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
- **Capability-scoped host services**: Built-in host services (`fs`, `http`, `timer`, `logger`, `env`, `server`, `ssr`, `kv`, `variables`) are invoked through `host.call(service, method, payload)` with typed DTO wrappers in `cordis-package-sdk::rpc`.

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

By default, `WasmPluginLoader` attaches a capability-scoped WASI Preview 2 context initialized with `WasmWasiPolicy::bounded_logger()`:

- Bounded diagnostic `stdout`/`stderr` capture is enabled by default (clamped to `WasmResourceLimits` line/buffer bounds), while inherited host environment variables, CLI arguments, clocks, host filesystem preopens, and raw network sockets remain denied.
- All external capabilities (KV, virtual filesystem, HTTP routes, host services, events, SSR) are mediated exclusively through the capability-scoped `cordis:plugin@1.0.0` `host` WIT interface.
- Host integrators can pass `WasmWasiPolicy::new()` to drop `stdout`/`stderr` completely, or explicitly configure env vars, CLI args, and clock access via `WasmWasiPolicy` builders when required by polyglot runtimes.

## Polyglot `cordis dev` & `cordis build` Workflow

Every scaffolded WASM plugin includes a `cordis.yml` with `source: .`, an explicit built-in `toolchain:` (`rust`, `c`, `cpp`, `go`, `python`, `javascript` / `js`, `typescript` / `ts`, or `auto` for automatic project-file detection), and a matching `profile:` (`standard` or `polyglot`):

```yaml
- id: my-plugin
  name: ./build/my_plugin.wasm
  source: .
  toolchain: python
  profile: polyglot
  config:
    greeting: Hello from Cordis
```

For languages outside the seven built-in presets (or when overriding a preset's default build steps), configure an explicit `build` command plus `watch_extensions`:

```yaml
- id: my-custom-plugin
  name: ./build/my_plugin.wasm
  source: .
  profile: standard
  build: ['./scripts/build-wasm.sh', 'build/my_plugin.wasm']
  watch_extensions: ['zig', 'wit']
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

Package a Python `Guest` implementation into a WASI Preview 2 component (`profile: polyglot`):

```bash
componentize-py -d wit -w plugin bindings .
componentize-py -d wit -w plugin componentize app \
  -o build/cordis_example_wasm_plugin_python.wasm
```

See [`examples/wasm-plugin-python`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-python).

### JavaScript (`toolchain: javascript` / `jco componentize`)

Prerequisites: Node.js `>=20` and `jco` (`@bytecodealliance/jco` / `@bytecodealliance/componentize-js`, installed via `npm install` or available on `PATH`).

Scaffold with `cordis new my-js-plugin --template wasm-plugin-js --yes`. The built-in `toolchain: javascript` preset (YAML alias: `js`; auto-detected when `package.json` is present without TypeScript sources) probes `src/plugin.js` (or `plugin`/`main`/`index`/`lib`/`app` with `.js`/`.mjs`), runs `jco componentize <entry> --wit <wit> --world-name <world> -o <output>`, and watches `package.json` plus `.js`, `.mjs`, `.cjs`, and `.wit` files:

```yaml
- id: my-js-plugin
  name: ./build/my_js_plugin.wasm
  source: .
  toolchain: javascript
  profile: polyglot
  config:
    greeting: Hello
```

Manual build command:

```bash
jco componentize src/plugin.js --wit wit --world-name plugin \
  -o build/cordis_example_wasm_plugin_js.wasm
```

See [`examples/wasm-plugin-js`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin-js).

### TypeScript (`toolchain: typescript` / `tsc` + `jco componentize`)

Prerequisites: Node.js `>=20`, `typescript` (`tsc`), and `jco` (`npm install`).

Scaffold with `cordis new my-ts-plugin --template wasm-plugin-ts --yes`. The built-in `toolchain: typescript` preset (YAML alias: `ts`; auto-detected from `tsconfig.json` or `.ts`/`.mts`/`.cts` sources) probes `src/plugin.ts` (or `plugin`/`main`/`index`/`lib`/`app` with `.ts`/`.mts`), runs `tsc` followed by `jco componentize dist/<stem>.js --wit <wit> --world-name <world> -o <output>`, and watches `package.json`, `tsconfig.json`, and `.ts`, `.mts`, `.cts`, and `.wit` files:

```yaml
- id: my-ts-plugin
  name: ./build/my_ts_plugin.wasm
  source: .
  toolchain: typescript
  profile: polyglot
  config:
    greeting: Hello
```

Manual build commands:

```bash
tsc
jco componentize dist/plugin.js --wit wit --world-name plugin \
  -o build/cordis_example_wasm_plugin_ts.wasm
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

- [`crates/cordis-package-wasm`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-package-wasm) — Wasmtime Component Model host runtime with `cordis:plugin@1.0.0` WIT interfaces, `WasmWasiPolicy`, `WasmResourceProfile`, `postcard` framing, ML-DSA-65 + BLAKE3 verification, and in-process `.wasm` hot reload.
- [`crates/cordis-package-sdk`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-package-sdk) — Ergonomic Rust guest SDK (`CordisPlugin` / `export_plugin!`) targeting `wasm32-wasip2`, supporting native Rust unit tests with `encode` and `decode` helpers alongside end-to-end testing with `examples/wasmtime-plugin`.
- [`crates/cordis-cli`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-cli) — Native Rust `cordis` CLI (`init`, `new`/`create`, `run`, `dev`, `build`, `info`, `check`, `config`, `doctor`, `keygen`, `sign-wasm`, `sign-ledger`, `verify-ledger`, `verify-wasm`, `wit`, `schema`, `manifest`, `completions`), including offline scaffolding for `rust-app` and seven built-in WASM Component Model plugin presets (Rust, C, C++, Go, Python, JavaScript, TypeScript), plus custom `build` steps for other languages.
