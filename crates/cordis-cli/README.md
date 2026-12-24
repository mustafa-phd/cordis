# cordis-cli

Native Rust CLI binary (`cordis`), declarative command parser, help renderer, shell completion generator, daemon supervisor, WASM dev HMR runner, configuration/include loader, and diagnostics toolkit for Cordis.

## Highlights

- `#![forbid(unsafe_code)]` with table-driven command parsing (`CMD_SPECS`), fuzzy suggestions, help rendering, and shell completions (`bash`, `zsh`, `fish`, `powershell`).
- **Project scaffolding**: `cordis init` and `cordis new` (`create`) scaffold Rust apps and Rust `cordis:plugin@1.0.0` WASM plugins offline (`rust-app`, `wasm-plugin`).
- **Runner & daemon supervision**: `cordis run` (`start`) boots `NativeRuntime` in-process or under a Unix-socket supervisor using length-prefixed binary `postcard` IPC with heartbeat monitoring and restart backoff; `-w`/`--watch` watches config/overlay and confined `.env` files for live reload.
- **WASM plugin builds & dev HMR**: `cordis build` compiles and optionally ML-DSA-65 signs configured WASM plugins (supporting built-in `auto`/`rust` toolchains and custom `build: [...]` commands); `cordis dev` watches plugin sources and runs `WasmHmr` to rebuild and hot-reload `.wasm` artifacts in place with clean Wasmtime `Store` disposal.
- **Configuration & environment loading**: Declarative `cordis.yml` loading with `.env` loading/interpolation (`load_cli_env_for_config`, `EnvLoadOptions`), mode overlays, repeatable `--config key=val` overrides, and `cordis config` / `cordis schema` (`run_config`, `run_schema`) inspection.
- **Diagnostics & integrity**: `cordis info`, `cordis check` (`validate`), `cordis doctor`, `cordis keygen`, `cordis sign-wasm`, `cordis verify-wasm`, `cordis sign-ledger`, `cordis verify-ledger`, `cordis wit`, and `cordis manifest`.

## Usage & Verification

```bash
# Inspect commands and flags
cargo run --locked -p cordis-cli -- --help

# Lint and test
cargo clippy --locked -p cordis-cli --all-targets -- -D warnings
cargo test --locked -p cordis-cli --all-targets
```
