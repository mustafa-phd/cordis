<div align="center">
  <h1>Cordis</h1>
</div>

A Meta-Framework of Spatiotemporal Composability.

Cordis is a modular TypeScript framework built around contexts, fibers, services, and structured side-effect lifecycles (`ctx.effect()`), making component composition and teardown predictable across synchronous and asynchronous boundaries.

**Cordis is under active development. The API is not yet stable and may change without notice. Cordis is currently implemented in TypeScript and is undergoing an ongoing migration to Rust.**

## Quick Start

### Scaffold a new project

Requires Node.js `>=22`:

```bash
npm create cordis
# or
yarn create cordis
```

### Install directly

```bash
npm install cordis
# or
yarn add cordis
```

### Minimal HTTP API example

Register HTTP routes with [`@cordisjs/server`](https://github.com/cordiverse/cordis/tree/main/packages/server/core) and run declaratively via `cordis.yml`:

```js
// routes.mjs
import { Component } from 'cordis'

export default Component.define({
  name: 'example:http-api',
  inject: ['std:server'],
  apply(ctx) {
    ctx.std.server.get('/health', async (_req, res) => {
      res.json({ ok: true, service: 'cordis-http-api' })
    })
  },
})
```

```yaml
# cordis.yml
- id: server
  name: '@cordisjs/server'
  config:
    host: 127.0.0.1
    port: 3000

- id: routes
  name: ./routes.mjs
```

```bash
# Built-in cordis binary (passes config path directly)
npx cordis ./cordis.yml

# Or with @cordisjs/cli-cordis (supports hot reload, inspector, log level, and daemon mode)
cordis run ./cordis.yml --watch --inspect --log-level debug --daemon
```

See the complete runnable starters in [`examples/http-api`](https://github.com/cordiverse/cordis/tree/main/examples/http-api) and [`examples/wasm-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin), or run `yarn examples:smoke` from the repository root.

### Minimal effect example

```ts
import { Context } from 'cordis'

const ctx = new Context()

const dispose = ctx.effect(() => {
  const timer = setInterval(() => {
    console.log('tick')
  }, 1000)
  return () => clearInterval(timer)
}, 'heartbeat')

// Later, revert the side effect:
dispose()
```

## Documentation & Resources

- **Guides**: [Getting Started](https://github.com/cordiverse/cordis/blob/main/docs/guide/index.md) · [Effects](https://github.com/cordiverse/cordis/blob/main/docs/guide/essentials/effects.md) · [HTTP Server](https://github.com/cordiverse/cordis/blob/main/docs/guide/essentials/http-server.md) · [CLI](https://github.com/cordiverse/cordis/blob/main/docs/guide/essentials/cli.md) · [Fiber](https://github.com/cordiverse/cordis/blob/main/docs/guide/advanced/fiber.md) · [Rust & WASM Plugins](https://github.com/cordiverse/cordis/blob/main/docs/guide/advanced/rust-wasm-plugins.md)
- **Runnable Examples**: [`examples/http-api`](https://github.com/cordiverse/cordis/tree/main/examples/http-api) · [`examples/wasm-plugin`](https://github.com/cordiverse/cordis/tree/main/examples/wasm-plugin)
- **API Reference**: [cordis](https://github.com/cordiverse/cordis/blob/main/docs/reference/cordis/index.md)
- **Paper**: _A Programming Paradigm for Spatiotemporal Composability_ [[arXiv](https://arxiv.org/abs/2608.25512)] [[repository](https://github.com/cordiverse/paper)]

## Workspace Architecture

Cordis is a hybrid monorepo combining TypeScript/Yarn packages in `packages/` with Rust crates in `crates/`. Selected crates (`cordis-config-core` and `cordis-package-manager`) compile to WebAssembly via `yarn wasm:build` and emit co-located bindings into `packages/spec/wasm/cordis_config_core/` and `packages/package-manager/wasm/cordis_package_manager/`.

### TypeScript Packages (`packages/`)

| Package                                                                                                | Description                                                                 |
| ------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------- |
| [`cordis`](https://github.com/cordiverse/cordis/tree/main/packages/core)                               | Core runtime (`Context`, `Fiber`, `Component`, `Service`, and events)       |
| [`create-cordis`](https://github.com/cordiverse/cordis/tree/main/packages/create)                      | Interactive CLI scaffolder for new Cordis applications                      |
| [`@cordisjs/cli`](https://github.com/cordiverse/cordis/tree/main/packages/cli)                         | Command-line registration, parsing, and execution service (`std:cli`)       |
| [`@cordisjs/cli-cordis`](https://github.com/cordiverse/cordis/tree/main/packages/cli-cordis)           | Cordis application runner commands (`run`, `--version`, daemon supervision) |
| [`@cordisjs/env`](https://github.com/cordiverse/cordis/tree/main/packages/env)                         | Environment variables service (`std:env`)                                   |
| [`@cordisjs/fs`](https://github.com/cordiverse/cordis/tree/main/packages/fs/core)                      | Virtual filesystem service (`std:fs`)                                       |
| [`@cordisjs/fs-conformance`](https://github.com/cordiverse/cordis/tree/main/packages/fs/conformance)   | Conformance test suite for filesystem providers                             |
| [`@cordisjs/fs-memory`](https://github.com/cordiverse/cordis/tree/main/packages/fs/memory)             | In-memory filesystem provider for `@cordisjs/fs`                            |
| [`@cordisjs/fs-node`](https://github.com/cordiverse/cordis/tree/main/packages/fs/node)                 | Node.js filesystem provider for `@cordisjs/fs`                              |
| [`@cordisjs/group`](https://github.com/cordiverse/cordis/tree/main/packages/group)                     | Entry group plugin for declarative component collections                    |
| [`@cordisjs/hmr`](https://github.com/cordiverse/cordis/tree/main/packages/hmr)                         | Transactional hot module replacement and WASM reload coordination           |
| [`@cordisjs/http`](https://github.com/cordiverse/cordis/tree/main/packages/http)                       | HTTP client service (`std:http`)                                            |
| [`@cordisjs/http-socks`](https://github.com/cordiverse/cordis/tree/main/packages/http-socks)           | SOCKS proxy agent support for `@cordisjs/http`                              |
| [`@cordisjs/include`](https://github.com/cordiverse/cordis/tree/main/packages/include)                 | Declarative configuration loader (`cordis.yml`)                             |
| [`@cordisjs/logger`](https://github.com/cordiverse/cordis/tree/main/packages/logger)                   | Structured logging service (`std:logger`)                                   |
| [`@cordisjs/logger-console`](https://github.com/cordiverse/cordis/tree/main/packages/logger-console)   | Console logger exporter for `@cordisjs/logger`                              |
| [`@cordisjs/package-manager`](https://github.com/cordiverse/cordis/tree/main/packages/package-manager) | Package manager service backed by `cordis-package-manager` WASM             |
| [`@cordisjs/server`](https://github.com/cordiverse/cordis/tree/main/packages/server/core)              | HTTP and WebSocket server service (`std:server`)                            |
| [`@cordisjs/server-acl`](https://github.com/cordiverse/cordis/tree/main/packages/server/acl)           | Access control list middleware for `@cordisjs/server`                       |
| [`@cordisjs/server-echo`](https://github.com/cordiverse/cordis/tree/main/packages/server/echo)         | Echo routes for `@cordisjs/server`                                          |
| [`@cordisjs/server-proxy`](https://github.com/cordiverse/cordis/tree/main/packages/server/proxy)       | Reverse proxy for `@cordisjs/server`                                        |
| [`@cordisjs/server-static`](https://github.com/cordiverse/cordis/tree/main/packages/server/static)     | Static file server for `@cordisjs/server`                                   |
| [`@cordisjs/spec`](https://github.com/cordiverse/cordis/tree/main/packages/spec)                       | Declarative component specification host backed by `cordis-config-core`     |
| [`@cordisjs/timer`](https://github.com/cordiverse/cordis/tree/main/packages/timer)                     | Effect-managed timers and intervals                                         |
| [`@cordisjs/wasm-loader`](https://github.com/cordiverse/cordis/tree/main/packages/wasm-loader)         | Shared lazy loader for co-located `wasm-bindgen` artifacts                  |

### Rust Crates (`crates/`)

| Crate                                                                                                    | Description                                                                                 |
| -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| [`cordis-cli`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-cli)                         | Pure command-line parser, command registry, validator, and help renderer                    |
| [`cordis-cli-cordis`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-cli-cordis)           | Native Rust CLI and daemon process supervisor with length-prefixed `postcard` IPC           |
| [`cordis-config-core`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-config-core)         | Hybrid Rust/WASM config engine (YAML/JSON AST, 3-way journal reconciliation, group diffing) |
| [`cordis-core`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-core)                       | Native Rust core runtime with scoped handles, typed services, fibers, and event dispatch    |
| [`cordis-env`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-env)                         | Environment file loader (`.env` cascade, variable expansion, scoped process env)            |
| [`cordis-fs`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-fs)                           | Trait-based virtual filesystem core, path normalization, atomic writes, and watch routing   |
| [`cordis-fs-conformance`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-fs-conformance)   | Parameterized conformance test suite for `FsProvider` implementations                       |
| [`cordis-fs-local`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-fs-local)               | Native local filesystem provider on `tokio::fs` and `notify`                                |
| [`cordis-fs-memory`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-fs-memory)             | Zero-dependency in-memory virtual filesystem provider with revision versioning              |
| [`cordis-http`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-http)                       | Pure-Rust HTTP, WebSocket, SSE, and proxy client service (`std:http`) built on `ntex`       |
| [`cordis-http-socks`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-http-socks)           | Declarative SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h proxy descriptors for `cordis-http`        |
| [`cordis-logger`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-logger)                   | Structured logging service with ANSI palette hashing, printf formatting, and buffering      |
| [`cordis-package-manager`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-package-manager) | Pure-logic Rust + WASM core for `@cordisjs/package-manager`                                 |
| [`cordis-server`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-server)                   | Native Rust HTTP and WebSocket server on `ntex` with fiber-scoped routing                   |
| [`cordis-timer`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-timer)                     | Cancellation-scoped timeout, interval, throttle, and debounce timers                        |
| [`cordis-wasm-bridge`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-wasm-bridge)         | Shared WebAssembly host boundary `serde-wasm-bindgen` and `postcard` error helpers          |
| [`cordis-wasm-host`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-wasm-host)             | Wasmtime Component Model host runtime with versioned WIT interfaces and in-process reload   |
| [`create-cordis`](https://github.com/cordiverse/cordis/tree/main/crates/create-cordis)                   | Standalone Rust CLI scaffolder for Cordis applications                                      |

## Contributing & Local Development

Generated WASM bindings (`packages/*/wasm/`) are gitignored and must be built locally before running workspace tests. Contributors need Rust `1.99.1` (pinned in `rust-toolchain.toml`) with the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` matching `Cargo.lock`, then run `yarn wasm:build`.

See [`AGENTS.md`](https://github.com/cordiverse/cordis/blob/main/AGENTS.md) for the full local Rust/WASM build and CI verification workflow.
