---
description: Get started with Cordis by scaffolding a project with create-cordis, installing cordis directly, or running an application from cordis.yml.
---

# Getting Started

Cordis is a meta-framework of spatiotemporal composability for TypeScript and JavaScript. It organizes applications into contexts, fibers, services, and structured side effects (`ctx.effect()`) so every resource is tracked and cleaned up automatically when a component reloads or unloads.

::: warning Active Development
Cordis is under active development. The API is not yet stable and may change without notice. Cordis is currently implemented in TypeScript and is undergoing an ongoing migration to Rust.
:::

## Prerequisites

### Application Users

- **Node.js `>=22`** (required by `create-cordis` and native ES modules).
- **npm** or **Yarn** as your package manager.

### Repository Contributors

If you are cloning the Cordis monorepo to build or test from source, you also need the Rust/WASM toolchain used to compile co-located package bindings (`packages/spec/wasm/cordis_config_core/` and `packages/package-manager/wasm/cordis_package_manager/`):

- **Rust `1.99.1`** (pinned in `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the **`wasm32-unknown-unknown`** target.
- **`wasm-bindgen-cli`** matching the `wasm-bindgen` version pinned in `Cargo.lock`.
- Run **`yarn wasm:build`** before `yarn build`, `yarn wasm:verify`, or `yarn test`.

See `AGENTS.md` in the repository root for the full local build and verification commands matching CI.

## Scaffold a Project

The fastest way to start a new Cordis application is with `create-cordis`, which downloads the default `@cordisjs/boilerplate` template and sets up your workspace:

```bash
npm create cordis my-app
```

Or with Yarn:

```bash
yarn create cordis my-app
```

You can omit `my-app` to enter the project name interactively. After scaffolding finishes, follow the printed commands to install dependencies and start the application.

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

- [`examples/http-api`](https://github.com/cordiverse/cordis/tree/main/examples/http-api) — Minimal `@cordisjs/server` HTTP API with `cordis.yml`, route component, and ephemeral-port smoke test.
- [`examples/rust-server`](https://github.com/cordiverse/cordis/tree/main/examples/rust-server) — Standalone native Rust `1.99.1` HTTP server built on `cordis-server` (`ntex` + `tokio`) with fiber-scoped routes and binary `postcard` RPC.
- [`examples/wasm-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin) — Standalone Rust `1.99.1` WASM-only plugin targeting `wasm32-unknown-unknown` with binary `postcard` and `serde-wasm-bindgen` round-trip tests.
- [`examples/wasmtime-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasmtime-plugin) — Standalone Wasmtime Component Model plugin host (`cordis-wasm-host`) implementing `cordis:plugin@0.1.0` over binary `postcard`.

## Next Steps

- [Rust Quickstart](./rust-quickstart.md): build and run a native `cordis-server` HTTP server, `cordis-cli-cordis`, and a Wasmtime plugin without Node.js.
- [Migrating from TypeScript to Rust](./migration/typescript-to-rust.md): side-by-side mapping of `@cordisjs/*` packages and APIs to native Rust crates.
- [Effects](./essentials/effects.md): learn how `ctx.effect()` handles synchronous, asynchronous, and generator teardowns.
- [HTTP Server](./essentials/http-server.md): build HTTP and WebSocket routes with `@cordisjs/server` and `examples/http-api`.
- [CLI Reference](./essentials/cli.md): exact usage for `npx cordis ./cordis.yml` and `@cordisjs/cli-cordis` (`run --watch --inspect --log-level --daemon`).
- [Fiber](./advanced/fiber.md): explore fiber lifecycle states, dynamic configuration updates, and graceful shutdown.
- [Rust & WASM Plugins](./advanced/rust-wasm-plugins.md): author WASM-only Rust `1.99.1` plugins with binary `postcard`, `serde-wasm-bindgen`, and `cordis-wasm-host`.
- [API Reference](../reference/cordis/index.md): browse the reference documentation for `Context`, `Fiber`, `Component`, `Service`, and `EventEmitter`.
