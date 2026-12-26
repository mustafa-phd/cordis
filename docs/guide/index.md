---
description: Get started with Cordis by scaffolding a project with cordis-cli (cordis new / cordis init), configuring cordis.yml, and running native Rust apps and WASM plugins.
---

# Getting Started

Cordis is a meta-framework of spatiotemporal composability. It organizes applications into contexts, fibers, services, and structured side effects (`ctx.effect()`) so every resource is tracked and cleaned up automatically when a component reloads or unloads.

::: warning Active Development
Cordis is under active development. The API is not yet stable and may change without notice.
:::

## Prerequisites

- **Rust `1.100.1`** (pinned in `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the **`wasm32-unknown-unknown`** and **`wasm32-wasip2`** targets.

See `AGENTS.md` in the repository root for the verification commands matching CI.

## Scaffold a Project

Start a new Cordis application or Rust WebAssembly plugin offline using `cordis-cli` (`cordis new`, alias `create`, or `cordis init`):

```bash
# Scaffold a native Rust Cordis server application (default: rust-app)
cargo run --locked -p cordis-cli -- new my-app --yes

# Or scaffold a Rust cordis:plugin@1.0.0 WebAssembly plugin (`wasm-plugin`)
cargo run --locked -p cordis-cli -- new my-plugin --template wasm-plugin --yes

# Or scaffold a WASI HTTP (`wasi-http`) or WASI Cloud (`wasi-cloud`) plugin
cargo run --locked -p cordis-cli -- new my-http-plugin --template wasi-http --yes
cargo run --locked -p cordis-cli -- new my-cloud-plugin --template wasi-cloud --yes
```

Omit `my-app` or `--template` to select the project name and template interactively from the offline catalog (`rust-app`, `wasm-plugin`, `wasi-http`, `wasi-cloud`). For polyglot WebAssembly plugins in C, C++, Go, Python, JavaScript, or TypeScript, start from the reference projects under `examples/wasm-plugin-*` and configure explicit `build: [...]` commands in `cordis.yml`.

## Running via `cordis.yml`

Declare built-in services (`@cordisjs/server`, `@cordisjs/http`, `@cordisjs/fs`, `@cordisjs/timer`, `@cordisjs/logger`, `@cordisjs/env`, `@cordisjs/ssr`, `@cordisjs/template`) and `.wasm` plugins in `cordis.yml`:

```yaml
- id: server
  name: '@cordisjs/server'
  config:
    host: 127.0.0.1
    port: 3000

- id: my-plugin
  name: ./target/wasm32-wasip2/release/my_plugin.wasm
  source: .
  toolchain: rust
  profile: standard
  config:
    greeting: Hello from Cordis
```

Build, sign, and run with `cordis-cli`:

```bash
# Generate an ML-DSA-65 signing keypair
cargo run --locked -p cordis-cli -- keygen

# Build and sign configured WASM plugins
cargo run --locked -p cordis-cli -- build --release --sign-key ./cordis.ml-dsa-65.sk

# Run with strict signature verification (override bind address via --port / --host / --listen)
cargo run --locked -p cordis-cli -- run ./cordis.yml --trust-key ./cordis.ml-dsa-65.pk
```

For full runnable starter projects in this repository, see:

- [`examples/rust-server`](https://github.com/mustafa-phd/cordis/tree/main/examples/rust-server) — Native Rust `1.100.1` (edition `2024`) HTTP server built on `cordis-server` (`ntex` + `tokio`) with fiber-scoped routes and binary `postcard` RPC.
- [`examples/wasm-plugin`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasm-plugin) — Standalone Rust `1.100.1` (edition `2024`) WASM Component Model plugin (`cordis:plugin@1.0.0`) targeting `wasm32-wasip2` with `cordis-package-sdk` (`CordisPlugin`) and binary `postcard`.
- [`examples/wasmtime-plugin`](https://github.com/mustafa-phd/cordis/tree/main/examples/wasmtime-plugin) — Standalone Wasmtime Component Model plugin host (`cordis-package-wasm`) implementing `cordis:plugin@1.0.0` with `--profile <minimal|standard|polyglot>` over binary `postcard`.

## Next Steps

- [Rust Quickstart](./rust-quickstart.md): build and run a native `cordis-server` HTTP server, `cordis-cli`, and a Wasmtime plugin.
- [Effects](./essentials/effects.md): learn how `ctx.effect()` handles side-effect lifecycles and automatic teardown.
- [HTTP Server](./essentials/http-server.md): build fiber-scoped HTTP routes with `cordis-server` and `cordis.yml`.
- [CLI Reference](./essentials/cli.md): full option tables for `cordis-cli` (`run`, `dev`, `build`, `wit`, `keygen`, `sign-wasm`, `verify-wasm`, `doctor`, and more).
- [Fiber](./advanced/fiber.md): explore fiber lifecycle states, dynamic configuration updates, and graceful shutdown.
- [WebAssembly Component Model Plugins](./advanced/rust-wasm-plugins.md): author `cordis:plugin@1.0.0`, `wasi:http/proxy@0.2.0`, and `cordis:wasi-cloud@0.1.0` components with `cordis-package-sdk`, binary `postcard`, and ML-DSA-65 signing.
- [API Reference](../reference/cordis/index.md): browse the core reference documentation for `Context`, `Fiber`, `Component`, and `Service`.
