---
description: Accurate CLI reference for the built-in cordis binary (packages/core/bin.js) and the @cordisjs/cli-cordis application runner and daemon supervisor.
---

# Command Line Interface (CLI)

Cordis provides two CLI layers depending on whether you want a minimal single-process launcher or full daemon supervision, hot reloading, and log-level control.

## 1. Built-in `cordis` Binary (`packages/core/bin.js`)

The `cordis` package ships a lightweight `cordis` executable that boots a `Context`, installs `@cordisjs/fs`, `@cordisjs/fs-node`, and `@cordisjs/include`, and loads a YAML configuration file.

`process.argv[2]` is treated directly as the **config file path** (defaulting to `./cordis.yml`). It does **not** take a `run` subcommand.

```bash
# Load ./cordis.yml from the current directory
npx cordis

# Load a specific configuration file (e.g. legacy Node.js HTTP API example)
npx cordis ./cordis.yml
npx cordis ./examples/http-api/cordis.yml
```

> For the primary native Rust HTTP server example, see [`examples/rust-server`](https://github.com/cordiverse/cordis/tree/main/examples/rust-server) (`cargo run --manifest-path examples/rust-server/Cargo.toml`).

::: tip Avoid `npx cordis run ./cordis.yml` with the built-in binary
Because `packages/core/bin.js` reads `process.argv[2]` as the configuration path, running `npx cordis run ./cordis.yml` looks for a file named `run` and exits with a missing-file error. Use `npx cordis ./cordis.yml` for the built-in binary, or use `@cordisjs/cli-cordis` when you want the `run` subcommand and supervisor flags.
:::

## 2. Application Runner (`@cordisjs/cli-cordis`)

[`@cordisjs/cli-cordis`](https://github.com/cordiverse/cordis/tree/main/packages/cli-cordis) registers the root `--version` option and the `run [url]` subcommand on `ctx.std.cli` (provided by `@cordisjs/cli`), adding worker supervision, file watching (`@cordisjs/hmr`), Node.js inspector forwarding, and daemon restart backoff.

### Commands and Flags

#### Root Command

| Option          | Description                                                |
| --------------- | ---------------------------------------------------------- |
| `-v, --version` | Print the installed `cordis` version (`cordis <version>`). |

#### `run [url]`

Start a Cordis application from the configured entry path, optionally overriding `config.path` with `[url]`:

| Option                | Description                                                                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-d, --daemon`        | Run under daemon supervision with IPC heartbeats and optional `autoRestart` (defaults to `config.daemon?.enabled`).                               |
| `-w, --watch`         | Watch files and enable hot reloading via `@cordisjs/include` and `@cordisjs/hmr` (defaults to `config.watch`).                                    |
| `--inspect [address]` | Forward `--inspect` (or `--inspect=<address>`) to the supervised worker process.                                                                  |
| `--log-level [level]` | Set minimum log verbosity level (`error`, `warn`, `info`, or `debug`).                                                                            |
| `--in-process`        | Run directly in the current process without spawning a supervised worker (required `--expose-internals` is not added automatically in this mode). |

Examples:

```bash
# Run using the configured entry path
cordis run

# Run a specific config with hot reload and debug logging
cordis run ./cordis.yml --watch --log-level debug

# Run under daemon supervision with Node.js inspector
cordis run ./cordis.yml --daemon --inspect 127.0.0.1:9229
```

### Daemon Supervision Options (`DaemonConfig`)

When configuring `@cordisjs/cli-cordis` programmatically, `config.daemon` supports heartbeat monitoring and exponential crash backoff:

| Property             | Type      | Default | Description                                                                                             |
| -------------------- | --------- | ------- | ------------------------------------------------------------------------------------------------------- |
| `enabled`            | `boolean` | `false` | Enable daemon supervision and IPC heartbeats.                                                           |
| `autoRestart`        | `boolean` | `false` | Automatically restart the worker on non-zero exit (exit `51` always restarts; `0` and `52` do not).     |
| `heartbeatInterval`  | `number`  | —       | Interval in milliseconds between worker heartbeat IPC messages.                                         |
| `heartbeatTimeout`   | `number`  | —       | Timeout in milliseconds before an unresponsive worker is killed with `SIGKILL`.                         |
| `exitTimeout`        | `number`  | `10000` | Maximum milliseconds to wait for `exit` listeners and fiber disposal before forcing exit.               |
| `restartDelay`       | `number`  | `1000`  | Initial delay in milliseconds before restarting a crashed worker.                                       |
| `maxRestartDelay`    | `number`  | `30000` | Maximum backoff delay in milliseconds between consecutive crash restarts.                               |
| `backoffMultiplier`  | `number`  | `2`     | Multiplier applied to the restart delay after each consecutive crash.                                   |
| `maxRestarts`        | `number`  | `5`     | Maximum crash restarts allowed within `crashWindow` before the supervisor stops.                        |
| `crashWindow`        | `number`  | `60000` | Sliding window in milliseconds used to count crash restarts against `maxRestarts`.                      |
| `stabilityThreshold` | `number`  | `30000` | Minimum uptime in milliseconds after `start` before the worker is considered stable and backoff resets. |

## Native Rust CLI (`cordis-cli-cordis`)

The Rust port in [`crates/cordis-cli-cordis`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-cli-cordis) implements `run [url]` (`-d/--daemon`, `-w/--watch`, `--log-level`, `--in-process`, and repeatable `--wasm <path>`) and daemon supervision semantics using length-prefixed binary `postcard` IPC instead of JSON environment variables.

- **Native runtime bootstrap**: Both supervised workers and `--in-process` mode initialize `cordis-core::Context`, mount `cordis-fs-local::LocalFs` at `file:///`, configure `cordis-wasm-host::WasmPluginLoader` with a workspace-scoped `WasmFsScope`, load declarative configuration via `cordis-include::Include`, and settle all fibers before emitting `IpcMessage::Start`.
- **WASM-only plugin loading (`--wasm`)**: Declarative `.wasm` plugins in `cordis.yml` receive binary `postcard`-encoded `config` bytes in `lifecycle.init`, and repeatable `--wasm <path>` flags preload additional `.wasm` modules. Missing/invalid configuration files and native dynamic libraries (`.node`, `.so`, `.dylib`, `.dll`, `.pyd`, `.sl`) fail fast before startup.
- **Hot reload (`-w, --watch`)**: Watches the entry config file to drive `Include::flush` + `Include::settle` on edits, and watches loaded `.wasm` artifacts via `cordis-fs::Watcher` to reload updated modules in place through `WasmPluginLoader::reload` (`ComponentRegistry::replace`) with clean Wasmtime `Store` disposal.
- Copy-pasteable commands: [Rust Quickstart](../rust-quickstart.md).
