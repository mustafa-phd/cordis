---
description: Reference for the native Rust cordis CLI (crates/cordis-cli), covering scaffolding, server bind flags, WASM builds, trust policies, WIT export, and daemon supervision.
---

# Command Line Interface (CLI)

The native Rust CLI in [`crates/cordis-cli`](https://github.com/mustafa-phd/cordis/tree/main/crates/cordis-cli) provides the `cordis` binary, offline project scaffolding, declarative `cordis.yml` runtime execution, daemon supervision over length-prefixed binary `postcard` IPC, WASM plugin builds and HMR, and FIPS 204 ML-DSA-65 signing/verification.

## Global Options

| Option                          | Description                                            |
| ------------------------------- | ------------------------------------------------------ |
| `-v, -V, --version`             | Show the installed `cordis` version.                   |
| `-C, --cwd <dir>`               | Change working directory before executing the command. |
| `-q, --quiet`                   | Suppress routine informational output.                 |
| `--color <auto\|always\|never>` | Control ANSI color output.                             |
| `-h, --help`                    | Display command help.                                  |

## Subcommands

| Command (Aliases)            | Usage                                                                        | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ---------------------------- | ---------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `help` (`h`)                 | `cordis help [command]`                                                      | Display command help.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `init`                       | `cordis init [dir] [options]`                                                | Initialize a Cordis project in an existing or new directory (`-t/--template <rust-app\|wasm-plugin\|wasi-http\|wasi-cloud>`, `-y/--yes`, `-f/--force`, `--ignore-existing`, `--git`, `--dry-run`).                                                                                                                                                                                                                                                                                                                                                                      |
| `new` (`create`)             | `cordis new [name] [options]`                                                | Create a new Cordis project from the offline template catalog (`rust-app`, `wasm-plugin`, `wasi-http`, `wasi-cloud`) with the same scaffold flags as `init`.                                                                                                                                                                                                                                                                                                                                                                                                            |
| `run` (`start`)              | `cordis run [config] [options]`                                              | Start a Cordis application (`--daemon`, `-w/--watch`, `--in-process`, `--log-file`, `--log-rotate`, `--log-max-files`, `--port`, `--host`, `--listen`, `--ledger-out`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--log-level`, `--log-format`, `--wasm-profile`, `--wasm`, `--wasm-manifest`, `--wasm-inject`, `--dir`, `--env-allow`, `--variable`, `--kv-store`, `--trust-key`, `--trust-store`, `--allow-unsigned-wasm`, `--allow-loopback-http`).                                                                      |
| `dev`                        | `cordis dev [config] [options]`                                              | Build, watch, and run configured plugins in dev mode (`--debounce`, `--hmr-port`, `--no-hmr`, `--skip-build`, `--port`, `--host`, `--listen`, `-p/--plugin`, `--ledger-out`, `--target`, `--world`, `--release`, `-j/--jobs`, `--sign-key`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--log-level`, `--log-format`, `--wasm-profile`, `--wasm`, `--wasm-manifest`, `--wasm-inject`, `--dir`, `--env-allow`, `--variable`, `--kv-store`, `--trust-key`, `--trust-store`, `--allow-unsigned-wasm`, `--allow-loopback-http`). |
| `build`                      | `cordis build [config] [options]`                                            | Build configured WASM plugins (`-w/--watch`, `-r/--run`, `-p/--plugin`, `--target`, `--world <plugin\|wasi-http\|wasi-cloud>`, `--release`, `-j/--jobs`, `--sign-key`, `--provenance`, `--builder-id`, `--build-type`, `--trust-key`, `--trust-store`, `--allow-unsigned-wasm`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--json`).                                                                                                                                                                                        |
| `info`                       | `cordis info [config] [options]`                                             | Show runtime and config summary (`--log-level`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--json`, `--graph`).                                                                                                                                                                                                                                                                                                                                                                                                             |
| `check` (`validate`)         | `cordis check [config] [options]`                                            | Validate configuration and policies (`--wasm`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--json`, `--graph`).                                                                                                                                                                                                                                                                                                                                                                                                              |
| `config`                     | `cordis config [config] [options]`                                           | Inspect resolved configuration (`--format <yaml\|json\|postcard>`, `--key <path>`, `--origins`, `--diff <mode>`, `--reveal`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`).                                                                                                                                                                                                                                                                                                                                                     |
| `doctor`                     | `cordis doctor [config] [options]`                                           | Run environment and integrity diagnostics (`--target`, `--wasm`, `--trust-key`, `--trust-store`, `--allow-unsigned-wasm`, `--fix`, `--dry-run`, `-m/--mode`, `--env-file`, `--no-env`, `--env-prefix`, `--no-env-prefix`, `--config`, `--json`).                                                                                                                                                                                                                                                                                                                        |
| `keygen`                     | `cordis keygen [options]`                                                    | Generate a FIPS 204 ML-DSA-65 signing keypair (`-s/--out-secret`, `-p/--out-public`, `--role <wasm-plugin\|checkpoint\|root\|operational>`, `--out-trust-store`, `--encrypt`, `--password-stdin`, `-f/--force`, `--json`).                                                                                                                                                                                                                                                                                                                                              |
| `key`                        | `cordis key <inspect\|public-key\|passwd> [path] [options]`                  | Inspect ML-DSA-65 secret keys, derive public keys, or encrypt/rotate passphrases (`-k/--key`, `--key-env [var]`, `--password-stdin`, `--new-password-stdin`, `-o/--out`, `-f/--force`, `--json`).                                                                                                                                                                                                                                                                                                                                                                       |
| `sign-wasm`                  | `cordis sign-wasm <wasm> (--key <sk> \| --key-env)`                          | Sign a WASM component into a detached `.wasm.sig` sidecar and optional SLSA v1.0 DSSE `.wasm.intoto.json` provenance sidecar (`-k/--key`, `--key-env [var]`, `--password-stdin`, `-o/--out`, `--plugin-name`, `--manifest`, `--not-before`, `--expires-at`, `--provenance`, `--provenance-out`, `--builder-id`, `--build-type`, `--json`).                                                                                                                                                                                                                              |
| `sign-ledger`                | `cordis sign-ledger <ledger> (--key <sk> \| --key-env)`                      | Sign an integrity ledger checkpoint into a detached `<ledger>.sig` sidecar with optional C2SP witness cosignatures and tiled log export (`-k/--key`, `--key-env [var]`, `--password-stdin`, `-o/--out`, `--origin`, `--witness-key`, `--witness-name`, `--witness-store`, `--tile-dir`, `--json`).                                                                                                                                                                                                                                                                      |
| `verify-ledger`              | `cordis verify-ledger <ledger> [options]`                                    | Verify an integrity ledger's hash chain and, when `--trust-key` or `--trust-store` is supplied, its detached ML-DSA-65 checkpoint signature, C2SP witness quorum, and optional tiled log directory (`--sig`, `--trust-key`, `--trust-store`, `--origin`, `--min-witnesses`, `--witness-trust-key`, `--max-witness-skew`, `--tile-dir`, `--json`).                                                                                                                                                                                                                       |
| `verify-wasm`                | `cordis verify-wasm <wasm> [options]`                                        | Verify a detached ML-DSA-65 WASM signature and optional SLSA v1.0 DSSE provenance sidecar (`--sig`, `--trust-key`, `--trust-store`, `--plugin-name`, `--manifest`, `--provenance`, `--builder-id`, `--build-type`, `--json`).                                                                                                                                                                                                                                                                                                                                           |
| `inspect`                    | `cordis inspect <wasm> [options]`                                            | Inspect a WebAssembly Component Model artifact's detected world, BLAKE3 digest, WIT imports/exports, inferred capabilities, manifest diff, and optional Cordis host linker compatibility (`--json`, `--wit`, `--manifest`, `--check-link`).                                                                                                                                                                                                                                                                                                                             |
| `trust`                      | `cordis trust <inspect\|init\|add\|revoke\|rotate\|apply> <store> [options]` | Manage ML-DSA-65 `.trust.postcard` trust stores (`-p/--public-key`, `--role`, `--not-before`, `--key-expires-at`, `--signer-name`, `--key-id`, `-k/--root-key`, `--key-env`, `--new-root-key`, `--new-root-key-env`, `--password-stdin`, `--expires-at`, `--keep-old`, `--revoke-old`, `-u/--update`, `--now`, `-o/--out`, `-f/--force`, `--json`).                                                                                                                                                                                                                     |
| `wit`                        | `cordis wit [export] [options]`                                              | Export the `cordis:plugin@1.0.0`, `wasi:http/proxy@0.2.0`, or `cordis:wasi-cloud@0.1.0` WIT contract (`--world <plugin\|wasi-http\|wasi-cloud>`, `-v/--version`, `-o/--out`).                                                                                                                                                                                                                                                                                                                                                                                           |
| `schema`                     | `cordis schema [options]`                                                    | Export config JSON Schema (`--service <server\|http\|env\|template\|wasm-manifest>`, `--schema`, `-o/--out`).                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `manifest`                   | `cordis manifest <compile\|inspect\|validate> <path>`                        | Compile, inspect, or validate plugin manifests (`-o/--out`, `--json`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `completions` (`completion`) | `cordis completions <shell>`                                                 | Generate shell completions (`bash`, `zsh`, `fish`, `powershell`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |

## Common Workflows

### Server Bind Flags (`--port`, `--host`, `--listen`)

Override `@cordisjs/server` bind settings on `cordis run` and `cordis dev` without editing `cordis.yml`:

```bash
# Override host and port separately
cordis run ./cordis.yml --host 0.0.0.0 --port 8080

# Or set both with --listen (wrap IPv6 addresses in brackets)
cordis dev ./cordis.yml --listen 127.0.0.1:4000
cordis run ./cordis.yml --listen '[::1]:8080'
```

`--listen`, `--host`, and `--port` translate directly into `server.host` and `server.port` configuration overrides.

### Building, Watching & Running WASM Plugins (`cordis build` / `cordis dev`)

```bash
# One-shot release build and ML-DSA-65 signing
cordis build --release --sign-key ./cordis.ml-dsa-65.sk

# Build a WASI HTTP (wasi:http/proxy@0.2.0) component
cordis build --world wasi-http --release

# Build a WASI Cloud (cordis:wasi-cloud@0.1.0) component
cordis build --world wasi-cloud --release

# Watch plugin sources and rebuild on changes
cordis build --watch

# Build once and run the application in-process
cordis build --run

# Watch, rebuild, and hot-reload (equivalent to `cordis dev`)
cordis build --watch --run
```

### Trust Policy Flags (`--trust-key`, `--trust-store`, `--allow-unsigned-wasm`, `--sign-key`)

Strict ML-DSA-65 signature verification is enforced by default:

- `--trust-key <path>` (repeatable on `run`, `dev`, `build`, `doctor`, `verify-wasm`, `verify-ledger`) loads trusted ML-DSA-65 keys via `TrustStore::load_from_path`, accepting a single `.pk`/`.pub` public key file, a serialized `.trust.postcard` trust store, or a directory containing `.pk`/`.pub`/`.trust.postcard` files.
- `--trust-store <path>` (repeatable on `run`, `dev`, `build`, `doctor`, `verify-wasm`, `verify-ledger`) loads a serialized `.trust.postcard` trust store (merged with any `--trust-key` entries). Generate role-scoped trust stores with `cordis keygen --role <wasm-plugin|checkpoint|root|operational> --out-trust-store <path>` (non-`operational` roles emit a `.trust.postcard` file automatically).
- `--sign-key <path>` on `build` and `dev` signs compiled `.wasm` artifacts into detached `.wasm.sig` sidecars. On `dev` without `--sign-key` or `--allow-unsigned-wasm`, an ephemeral ML-DSA-65 dev keypair is generated and trusted for the session; on `build --run` and `dev`, public keys for configured signing keys are trusted automatically.
- `--manifest <path>` on `sign-wasm` and `verify-wasm` binds or verifies an explicit plugin manifest instead of relying on automatic sidecar manifest discovery.
- `--allow-unsigned-wasm` on `run`, `dev`, `build`, and `doctor` opts out of strict signature verification for local development only.

```bash
# Generate a role-scoped signing keypair and postcard trust store
cordis keygen --role wasm-plugin --out-trust-store ./cordis.trust.postcard
cordis build --release --sign-key ./cordis.ml-dsa-65.sk
cordis run ./cordis.yml --trust-store ./cordis.trust.postcard
# Or pass a public key file / directory of trusted keys:
cordis run ./cordis.yml --trust-key ./trusted-keys/
```

### Exporting the Plugin WIT Contract (`cordis wit`)

```bash
# Print cordis:plugin@1.0.0 WIT to stdout
cordis wit export

# Write to a file for guest bindings
cordis wit export --version 1.0.0 --out ./wit/cordis-plugin.wit

# Export the WASI HTTP proxy (wasi:http/proxy@0.2.0) WIT package tree
cordis wit export --world wasi-http --out ./wit

# Export the WASI Cloud (cordis:wasi-cloud@0.1.0) WIT package tree
cordis wit export --world wasi-cloud --out ./wit
```

## Runtime Behavior

- **Native runtime bootstrap**: Both supervised workers (`run_supervised_worker`) and `--in-process` mode (`run_in_process_with_env`) initialize `cordis_core::Context`, mount `cordis_fs::local::LocalFs` at `file:///`, configure `cordis_package_wasm::WasmPluginLoader`, load `.env` and declarative `cordis.yml` configuration via `WorkerConfig` and `load_cli_env_for_config`, and settle all fibers before emitting `IpcMessage::Start`.
- **Configuration & environment overrides (`--config`, `--env-prefix`, `--no-env-prefix`)**:
  - Repeatable `--config <key=val>` overrides dot-separated configuration keys (parsed as JSON with scalar coercion fallback) across `run`, `dev`, `build`, `info`, `check`, `config`, and `doctor`.
  - Prefixed environment variable overrides default to `CORDIS`; pass `--env-prefix <prefix>` to select a custom namespace or `--no-env-prefix` to disable them (mutually exclusive with a non-empty `--env-prefix`).
- **WASM-only plugin loading (`--wasm`)**: Declarative `.wasm` plugins in `cordis.yml` receive binary `postcard` configuration bytes in `cordis:plugin@1.0.0` `guest.apply`, and repeatable `--wasm <path>` flags preload additional `.wasm` components. Native dynamic libraries (`.node`, `.so`, `.dylib`, `.dll`, `.pyd`, `.sl`) fail fast before startup.
- **Integrity ledger export & verification (`--ledger-out`, `sign-ledger`, `verify-ledger`)**: Passing `--ledger-out <path>` on `cordis run` or `cordis dev` atomically persists the unified binary `postcard` integrity ledger on clean shutdown. Sign with `cordis sign-ledger <ledger> --key <sk>` and verify with `cordis verify-ledger <ledger> [--trust-key <path>] [--trust-store <path>] [--sig <path>]`.
- **Watch & hot reload (`cordis run --watch` vs. `cordis dev`)**:
  - `cordis run --watch` (`-w, --watch`) watches the entry config file (and mode overlays) and confined `.env` files to reconcile declarative configuration and re-settle fibers on edits.
  - `cordis dev` builds and watches configured plugin sources and runs `WasmHmr` (unless `--no-hmr` is set) to hot-reload `.wasm` artifacts in place with clean Wasmtime `Store` disposal, watch and invalidate configured templates (`TemplateCache`) for template hot reload, and serve HMR events on `--hmr-port`.
- See also: [Rust Quickstart](../rust-quickstart.md) and [WebAssembly Component Model Plugins](../advanced/rust-wasm-plugins.md).
