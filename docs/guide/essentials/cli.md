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

# Load a specific configuration file
npx cordis ./cordis.yml
npx cordis ./config/cordis.yml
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

## Native Rust CLI (`cordis-cli`)

The native Rust CLI in [`crates/cordis-cli`](https://github.com/cordiverse/cordis/tree/main/crates/cordis-cli) provides global options (`-v, -V, --version`, `-C, --cwd <dir>`, `-q, --quiet`, `--color <auto|always|never>`, `-h, --help`) and daemon supervision using length-prefixed binary `postcard` IPC instead of JSON environment variables.

### `cordis-cli` Subcommands

| Command (Aliases)            | Usage                                                 | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ---------------------------- | ----------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `help` (`h`)                 | `cordis help [command]`                               | Display command help.                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `init`                       | `cordis init [dir] [options]`                         | Initialize a Cordis project in an existing or new directory (`-t/--template`, `-y/--yes`, `-f/--force`, `--ignore-existing`, `--git`, `--dry-run`).                                                                                                                                                                                                                                                                                                                               |
| `new` (`create`)             | `cordis new [name] [options]`                         | Create a new Cordis project from the offline template catalog (`rust-app`, `wasm-plugin`) with the same scaffold flags as `init`.                                                                                                                                                                                                                                                                                                                                                 |
| `run` (`start`)              | `cordis run [config] [options]`                       | Start a Cordis application (`--daemon`, `-w/--watch`, `--in-process`, `--log-file`, `--log-rotate`, `--log-max-files`, `--ledger-out`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--log-level`, `--log-format`, `--wasm-profile`, `--wasm`, `--wasm-manifest`, `--wasm-inject`, `--env-allow`, `--trust-key`, `--allow-unsigned-wasm`, `--allow-loopback-http`).                                                                      |
| `dev`                        | `cordis dev [config] [options]`                       | Build, watch, and run configured plugins in dev mode (`--debounce`, `--hmr-port`, `--no-hmr`, `--skip-build`, `-p/--plugin`, `--ledger-out`, `--target`, `--world`, `--release`, `-j/--jobs`, `--sign-key`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--log-level`, `--log-format`, `--wasm-profile`, `--wasm`, `--wasm-manifest`, `--wasm-inject`, `--env-allow`, `--trust-key`, `--allow-unsigned-wasm`, `--allow-loopback-http`). |
| `build`                      | `cordis build [config] [options]`                     | Build configured WASM plugins (`-p/--plugin`, `--target`, `--world`, `--release`, `-j/--jobs`, `--sign-key`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--json`).                                                                                                                                                                                                                                                                     |
| `info`                       | `cordis info [config] [options]`                      | Show runtime and config summary (`--log-level`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--json`, `--graph`).                                                                                                                                                                                                                                                                                                                       |
| `check` (`validate`)         | `cordis check [config] [options]`                     | Validate configuration and policies (`--wasm`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--json`, `--graph`).                                                                                                                                                                                                                                                                                                                        |
| `config`                     | `cordis config [config] [options]`                    | Inspect resolved configuration (`--format <yaml\|json\|postcard>`, `--key <path>`, `--origins`, `--diff <mode>`, `--reveal`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`).                                                                                                                                                                                                                                                               |
| `doctor`                     | `cordis doctor [config] [options]`                    | Run environment and integrity diagnostics (`--target`, `--wasm`, `--trust-key`, `--allow-unsigned-wasm`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--json`).                                                                                                                                                                                                                                                                         |
| `keygen`                     | `cordis keygen [options]`                             | Generate a FIPS 204 ML-DSA-65 signing keypair (`-s/--out-secret`, `-p/--out-public`, `-f/--force`).                                                                                                                                                                                                                                                                                                                                                                               |
| `sign-wasm`                  | `cordis sign-wasm <wasm> --key <sk>`                  | Sign a WASM component into a detached `.wasm.sig` sidecar (`-k/--key`, `-o/--out`, `--plugin-name`).                                                                                                                                                                                                                                                                                                                                                                              |
| `sign-ledger`                | `cordis sign-ledger <ledger> --key <sk>`              | Sign an integrity ledger checkpoint into a detached `<ledger>.sig` sidecar (`-k/--key`, `-o/--out`).                                                                                                                                                                                                                                                                                                                                                                              |
| `verify-ledger`              | `cordis verify-ledger <ledger> [options]`             | Verify an integrity ledger's hash chain and, when `--trust-key` is supplied, its detached ML-DSA-65 checkpoint signature (`--sig`, `--trust-key`).                                                                                                                                                                                                                                                                                                                                |
| `verify-wasm`                | `cordis verify-wasm <wasm> [options]`                 | Verify a detached ML-DSA-65 WASM signature (`--sig`, `--trust-key`, `--plugin-name`).                                                                                                                                                                                                                                                                                                                                                                                             |
| `wit`                        | `cordis wit [export] [options]`                       | Export the plugin WIT contract (`-v/--version`, `-o/--out`).                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `schema`                     | `cordis schema [options]`                             | Export config JSON Schema (`--service`, `--schema`, `-o/--out`).                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `manifest`                   | `cordis manifest <compile\|inspect\|validate> <path>` | Compile, inspect, or validate plugin manifests (`-o/--out`, `--json`).                                                                                                                                                                                                                                                                                                                                                                                                            |
| `completions` (`completion`) | `cordis completions <shell>`                          | Generate shell completions (`bash`, `zsh`, `fish`, `powershell`).                                                                                                                                                                                                                                                                                                                                                                                                                 |

### Runtime Behavior

- **Native runtime bootstrap**: Both supervised workers (`run_supervised_worker`) and `--in-process` mode (`run_in_process_with_env`) initialize `cordis-core::Context`, mount `cordis_fs::local::LocalFs` at `file:///`, configure `cordis-package-wasm::WasmPluginLoader` with a workspace-scoped `WasmFsScope`, load `.env` and declarative `cordis.yml` configuration via `WorkerConfig` and `load_cli_env_for_config`, and settle all fibers before emitting `IpcMessage::Start`.
- **Configuration & environment overrides (`--config`, `--env-prefix`, `--no-env-prefix`)**:
  - Repeatable `--config <key=val>` overrides dot-separated configuration keys (parsed as JSON with scalar coercion fallback) across `run`, `dev`, `build`, `info`, `check`, `config`, and `doctor`.
  - Prefixed environment variable overrides default to the `CORDIS` prefix; pass `--env-prefix <prefix>` to select a custom namespace or `--no-env-prefix` to disable prefixed environment overrides on `run`, `dev`, `build`, `info`, `check`, `config`, and `doctor` (mutually exclusive with a non-empty `--env-prefix`).
- **WASM-only plugin loading (`--wasm`)**: Declarative `.wasm` plugins in `cordis.yml` receive binary `postcard` configuration bytes in `cordis:plugin@1.0.0` `guest.apply`, and repeatable `--wasm <path>` flags preload additional `.wasm` modules. Missing/invalid configuration files and native dynamic libraries (`.node`, `.so`, `.dylib`, `.dll`, `.pyd`, `.sl`) fail fast before startup.
- **Integrity ledger export & verification (`--ledger-out`, `sign-ledger`, `verify-ledger`)**: Passing `--ledger-out <path>` on `cordis run` or `cordis dev` atomically persists the unified binary `postcard` integrity ledger on clean shutdown. Sign the ledger with `cordis sign-ledger <ledger> --key <sk>` (writing `<ledger>.sig` by default) and verify it with `cordis verify-ledger <ledger>` (hash-chain verification alone) or `cordis verify-ledger <ledger> --trust-key <pk>` (also verifying the detached ML-DSA-65 checkpoint signature, optionally overriding its path via `--sig <path>`).
- **Watch & hot reload (`cordis run --watch` vs. `cordis dev`)**:
  - `cordis run --watch` (`-w, --watch`) watches the entry config file (and mode overlays) to reconcile declarative configuration and re-settle fibers on edits, and watches `.env` files confined under the config directory to refresh the live environment and re-reconcile config.
  - `cordis dev` builds and watches configured plugin sources and runs `WasmHmr` (when built with the `hmr` feature and `--no-hmr` is not set) to watch and reload `.wasm` artifacts in place with clean Wasmtime `Store` disposal while serving HMR events on `--hmr-port`.
- Copy-pasteable commands: [Rust Quickstart](../rust-quickstart.md).
