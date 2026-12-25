# cordis-cli

Native Rust CLI binary (`cordis`), declarative command parser, help renderer, shell completion generator, daemon supervisor, WASM dev HMR runner, configuration/include loader, and diagnostics toolkit for Cordis.

## Highlights

- `#![forbid(unsafe_code)]` with table-driven command parsing (`CMD_SPECS`), fuzzy suggestions, help rendering, and shell completions (`bash`, `zsh`, `fish`, `powershell`). All public library items are re-exported flat at the crate root.
- **Project scaffolding**: `cordis init` and `cordis new` (`create`) scaffold Rust apps, Rust `cordis:plugin@1.0.0` WASM plugins, and Rust `wasi:http/proxy` plugins offline (`rust-app`, `wasm-plugin`, `wasi-http`).
- **Runner, bind flags & daemon supervision**: `cordis run` (`start`) boots `NativeRuntime` in-process or under a Unix-socket supervisor using length-prefixed binary `postcard` IPC with heartbeat monitoring and restart backoff; `-w`/`--watch` watches config/overlay and confined `.env` files for live reload; `--port`, `--host`, and `--listen` override `server.host` and `server.port` on `run` and `dev`.
- **WASM plugin builds & dev HMR**: `cordis build` compiles and optionally ML-DSA-65 signs configured WASM plugins (`--sign-key`, `--world <plugin|wasi-http>`, built-in `auto`/`rust` toolchains and custom `build: [...]` commands), supporting `-w`/`--watch` for rebuild-on-change and `-r`/`--run` to run after building (`--watch --run` launches dev mode); `cordis dev` watches plugin sources and runs `WasmHmr` to rebuild and hot-reload `.wasm` artifacts in place with clean Wasmtime `Store` disposal.
- **Trust policy & integrity**: Strict ML-DSA-65 signature verification by default via repeatable `--trust-key <path>` (accepting a `.pk`/`.pub` key file, a `.trust.postcard` trust store, or a directory of trusted keys/stores) and repeatable `--trust-store <path>` (role-scoped postcard trust stores), or local-only `--allow-unsigned-wasm`; signing uses `--sign-key <path>` on `build`/`dev` (resolved relative to the current working directory) and `--key`/`-k <path>` (0600 secret key) on `sign-wasm`/`sign-ledger`, alongside `cordis keygen`, `cordis verify-wasm`, and `cordis verify-ledger`.
- **Configuration, WIT & diagnostics**: Declarative `cordis.yml` loading with `.env` loading/interpolation (`load_cli_env_for_config`, `EnvLoadOptions`), mode overlays, repeatable `--config key=val` overrides, `cordis config` / `cordis schema` (`run_config`, `run_schema`), `cordis wit [export]` (`--world <plugin|wasi-http>`, `-v/--version`, `-o/--out`), `cordis manifest`, `cordis info`, `cordis check` (`validate`), and `cordis doctor` (`--fix`, `--dry-run`).

## Usage & Verification

```bash
# Inspect commands and flags
cargo run --locked -p cordis-cli -- --help

# Lint and test
cargo clippy --locked -p cordis-cli --all-targets -- -D warnings
cargo test --locked -p cordis-cli --all-targets
```
