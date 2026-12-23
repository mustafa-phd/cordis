---
description: Get started with Cordis by scaffolding a project with cordis-cli (cordis new / cordis init), installing cordis directly, or running an application from cordis.yml.
---

# Getting Started

Cordis is a meta-framework of spatiotemporal composability for TypeScript and JavaScript. It organizes applications into contexts, fibers, services, and structured side effects (`ctx.effect()`) so every resource is tracked and cleaned up automatically when a component reloads or unloads.

::: warning Active Development
Cordis is under active development. The API is not yet stable and may change without notice. Cordis is currently implemented in TypeScript and is undergoing an ongoing migration to Rust.
:::

## Prerequisites

### Native Rust CLI & Scaffolder (`cordis-cli`)

- **Rust `1.100.1`** (pinned in `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the **`wasm32-wasip2`** target (for WASM plugins).
- No Node.js or npm/Yarn installation is required to scaffold projects with `cordis new` / `cordis init` or run native Rust Cordis apps.

### Legacy Node.js / TypeScript Runtime (Optional)

If you are using the legacy TypeScript `cordis` package directly inside a Node.js project, you also need:

- **Node.js `>=22`** and **npm** or **Yarn**.

See `AGENTS.md` and `package.json` in the repository root for the current `cargo` and `yarn rust:*` verification commands matching CI.

## Scaffold a Project

The fastest way to start a new Cordis application or polyglot WebAssembly plugin is with the native Rust offline scaffolder in `cordis-cli` (`cordis new`, alias `create`, or `cordis init`):

```bash
# Scaffold a native Rust Cordis server application (default: rust-app)
cargo run -p cordis-cli -- new my-app --yes

# Or scaffold a cordis:plugin@0.2.0 WebAssembly plugin in Rust, C, C++, Go, Python, JavaScript, or TypeScript
cargo run -p cordis-cli -- new my-plugin --template wasm-plugin --yes
```

You can omit `my-app` or `--template` to pick the project name and template interactively from the built-in offline catalog (`rust-app`, `wasm-plugin`, `wasm-plugin-c`, `wasm-plugin-cpp`, `wasm-plugin-go`, `wasm-plugin-python`, `wasm-plugin-js`, `wasm-plugin-ts`). After scaffolding finishes, follow the printed commands (`cargo run`, `cordis dev`, `cordis build`) to start your project.

## Direct Installation

To use Cordis directly inside an existing Node.js or TypeScript project, install the `cordis` package:

```bash
npm install cordis
```

Or with Yarn:

```bash
yarn add cordis
```

### Creating a Context and Registering Effects

Create a root `Context` and register side effects with `ctx.effect()`. Returning a teardown function from the setup callback allows the effect to be reverted manually or when its owning component is disposed:

```ts twoslash
import { Context } from 'cordis'

const ctx = new Context()

const dispose = ctx.effect(() => {
  const timer = setInterval(() => {
    console.log('tick')
  }, 1000)
  return () => clearInterval(timer)
}, 'heartbeat')

dispose()
```

### Loading Components with `ctx.use()`

Components are functions, classes, or objects with an `apply()` method that receive `(ctx, config)`. Loading a component with `ctx.use()` returns a `Fiber` representing that live instantiation:

```ts twoslash
import { Context } from 'cordis'

function greeter(ctx: Context, config: { interval: number }) {
  ctx.effect(() => {
    const timer = setInterval(() => {
      console.log('hello from Cordis')
    }, config.interval)
    return () => clearInterval(timer)
  })
}

const ctx = new Context()
const fiber = ctx.use(greeter, { interval: 1000 })
await fiber

// Disposing the fiber automatically reverts every effect registered by `greeter`.
await fiber.dispose()
```

## Running via `cordis.yml`

The `cordis` package ships a `cordis` CLI binary that boots a `Context`, loads `@cordisjs/fs`, `@cordisjs/fs-node`, and `@cordisjs/include`, and reads component declarations from `./cordis.yml` in the current working directory.

Install the optional peer packages required by the CLI runner:

```bash
npm install cordis @cordisjs/fs @cordisjs/fs-node @cordisjs/include @cordisjs/spec
```

Create a `cordis.yml` file listing the components to load:

```yaml
- id: my-component
  name: ./my-component.js
  config:
    interval: 1000
```

Then run the application:

```bash
npx cordis ./cordis.yml
```

For full runnable starter projects in this repository, see:

- [`examples/rust-server`](https://github.com/cordiverse/cordis/tree/main/examples/rust-server) — Primary native Rust `1.100.1` (edition `2024`) HTTP server built on `cordis-server` (`ntex` + `tokio`) with fiber-scoped routes and binary `postcard` RPC.
- [`examples/wasm-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin) — Standalone Rust `1.100.1` (edition `2024`) WASM Component Model plugin (`cordis:plugin@0.2.0`) targeting `wasm32-wasip2` with `cordis-package-sdk` (`CordisPluginV2`) and binary `postcard`.
- [`examples/wasmtime-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasmtime-plugin) — Standalone Wasmtime Component Model plugin host (`cordis-package-wasm`) implementing `cordis:plugin@0.2.0` with `--profile <minimal|standard|polyglot>` over binary `postcard`.
- [`examples/http-api`](https://github.com/cordiverse/cordis/tree/main/examples/http-api) — Legacy Node.js `@cordisjs/server` HTTP API example with `cordis.yml`, route component, and ephemeral-port smoke test.

## Next Steps

- [Rust Quickstart](./rust-quickstart.md): build and run a native `cordis-server` HTTP server, `cordis-cli`, and a Wasmtime plugin without Node.js.
- [Effects](./essentials/effects.md): learn how `ctx.effect()` handles synchronous, asynchronous, and generator teardowns.
- [HTTP Server](./essentials/http-server.md): build HTTP and WebSocket routes with native Rust `cordis-server` (`examples/rust-server`) or the legacy Node.js `@cordisjs/server` (`examples/http-api`).
- [CLI Reference](./essentials/cli.md): exact usage for `npx cordis ./cordis.yml` and `@cordisjs/cli-cordis` (`run --watch --inspect --log-level --daemon`).
- [Fiber](./advanced/fiber.md): explore fiber lifecycle states, dynamic configuration updates, and graceful shutdown.
- [Rust & WASM Plugins](./advanced/rust-wasm-plugins.md): author WASM-only Rust `1.100.1` plugins with `cordis-package-sdk`, binary `postcard`, and `cordis-package-wasm`.
- [API Reference](../reference/cordis/index.md): browse the reference documentation for `Context`, `Fiber`, `Component`, `Service`, and `EventEmitter`.
