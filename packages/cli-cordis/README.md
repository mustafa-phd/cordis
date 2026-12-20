# @cordisjs/cli-cordis

Commands and worker runner for starting [Cordis](https://github.com/cordiverse/cordis) applications.

## How It Relates to `@cordisjs/cli` and `@cordisjs/fs`

`@cordisjs/cli-cordis` is a Cordis component that injects `std:cli` (from `@cordisjs/cli`) and `std:fs` (from `@cordisjs/fs`):

- It registers application-runner commands on `ctx.std.cli`.
- It uses `ctx.std.fs.baseUrl` as the default `baseUrl` when launching a Cordis application worker.

## Installation

Install `@cordisjs/cli-cordis` alongside its peer dependencies:

```bash
npm install @cordisjs/cli-cordis @cordisjs/cli @cordisjs/fs @cordisjs/fs-node @cordisjs/include @cordisjs/logger @cordisjs/spec cordis
# or
yarn add @cordisjs/cli-cordis @cordisjs/cli @cordisjs/fs @cordisjs/fs-node @cordisjs/include @cordisjs/logger @cordisjs/spec cordis
```

## Usage

Register `Fs`, `NodeFs`, `Cli`, and `CliCordis` on a Cordis `Context`, then execute the CLI:

```ts
import { Context } from 'cordis'
import Fs from '@cordisjs/fs'
import NodeFs from '@cordisjs/fs-node'
import Cli from '@cordisjs/cli'
import CliCordis from '@cordisjs/cli-cordis'

const ctx = new Context()
await ctx.use(Fs)
await ctx.use(NodeFs)
await ctx.use(Cli, { name: 'cordis' })
await ctx.use(CliCordis, {
  path: './cordis.yml',
  daemon: { enabled: false },
})

await ctx.std.cli.executeArgv()
```

## Commands and Options

### Root Command (`''`)

| Option          | Description                                                |
| --------------- | ---------------------------------------------------------- |
| `-v, --version` | Print the installed `cordis` version (`cordis <version>`). |

### `run [url]`

Start a Cordis application from the configured entry path, optionally overriding `config.path` with `[url]`.

| Option                | Description                                                                                                                                                                                                      |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-d, --daemon`        | Run the application in daemon mode with IPC heartbeats and optional `autoRestart` (defaults to `config.daemon?.enabled`).                                                                                        |
| `-w, --watch`         | Watch files and enable hot reloading via `@cordisjs/include` and `@cordisjs/hmr` (defaults to `config.watch`).                                                                                                   |
| `--inspect [address]` | Enable the Node.js inspector in the supervised worker process (`--inspect` or `--inspect=<address>`).                                                                                                            |
| `--log-level [level]` | Set minimum log verbosity level (`error`, `warn`, `info`, or `debug`).                                                                                                                                           |
| `--in-process`        | Run directly in the current process without spawning a supervised worker. When `--expose-internals` is absent from `process.execArgv`, `cordis run` spawns a supervised worker by default unless this is passed. |

Examples:

```bash
# Run using the configured entry path
cordis run

# Run a specific configuration file
cordis run ./cordis.yml

# Watch files and enable hot reload with debug logging
cordis run ./cordis.yml --watch --log-level debug

# Run under daemon supervision with inspector enabled
cordis run ./cordis.yml --daemon --inspect 127.0.0.1:9229
```

## Worker `Config` Options

The `CliCordis` component and the `@cordisjs/cli-cordis/worker` `start(config)` function accept a `Config` object:

| Property      | Type           | Required | Description                                                                                                     |
| ------------- | -------------- | -------- | --------------------------------------------------------------------------------------------------------------- |
| `baseUrl`     | `string`       | No       | Base URL used to initialize `@cordisjs/fs` in the worker (defaults to `ctx.std.fs.baseUrl?.href`).              |
| `execArgv`    | `string[]`     | No       | Extra Node.js arguments passed when spawning a daemon worker (`--expose-internals` is appended automatically).  |
| `path`        | `string`       | Yes      | Entry configuration path passed to `@cordisjs/include`.                                                         |
| `daemon`      | `DaemonConfig` | No       | Daemon supervision options.                                                                                     |
| `prelude`     | `SpecConfig[]` | No       | Spec components loaded via `@cordisjs/spec` before the entry configuration.                                     |
| `exitTimeout` | `number`       | No       | Maximum milliseconds to wait for `exit` listeners and fiber disposal before forcing exit (defaults to `10000`). |
| `watch`       | `boolean`      | No       | Enable file watching and hot reloading via `@cordisjs/hmr` and `@cordisjs/include`.                             |
| `logLevel`    | `LogLevelName` | No       | Minimum log verbosity level (`'error'`, `'warn'`, `'info'`, or `'debug'`).                                      |

### `DaemonConfig`

| Property             | Type      | Description                                                                                                                                                                                  |
| -------------------- | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`            | `boolean` | Enable daemon supervision and IPC heartbeats.                                                                                                                                                |
| `autoRestart`        | `boolean` | Automatically restart the worker process on non-zero exit (exit code `51` always restarts; exit codes `0` and `52`, termination signals, and exits before startup completes do not restart). |
| `heartbeatInterval`  | `number`  | Interval in milliseconds between worker heartbeat IPC messages.                                                                                                                              |
| `heartbeatTimeout`   | `number`  | Timeout in milliseconds before the parent kills an unresponsive worker with `SIGKILL`.                                                                                                       |
| `exitTimeout`        | `number`  | Maximum time in milliseconds to wait for `exit` listeners and fiber disposal before forcing worker exit (defaults to `10000`).                                                               |
| `restartDelay`       | `number`  | Initial delay in milliseconds before restarting a crashed worker (defaults to `1000`).                                                                                                       |
| `maxRestartDelay`    | `number`  | Maximum backoff delay in milliseconds between crash restarts (defaults to `30000`).                                                                                                          |
| `backoffMultiplier`  | `number`  | Multiplier applied to the restart delay after each consecutive crash (defaults to `2`).                                                                                                      |
| `maxRestarts`        | `number`  | Maximum number of crash restarts allowed within `crashWindow` before the daemon exits (defaults to `5`).                                                                                     |
| `crashWindow`        | `number`  | Sliding window in milliseconds used to count crash restarts against `maxRestarts` (defaults to `60000`).                                                                                     |
| `stabilityThreshold` | `number`  | Minimum uptime in milliseconds after `start` before a worker is considered stable and backoff/crash state resets (defaults to `30000`).                                                      |

## Programmatic Worker Entry

To boot a Cordis application directly in the current process without going through the CLI command layer, import `start` from `@cordisjs/cli-cordis/worker`:

```ts
import { start, type Config } from '@cordisjs/cli-cordis/worker'

const config: Config = {
  path: './cordis.yml',
  daemon: { enabled: false },
}

await start(config)
```
