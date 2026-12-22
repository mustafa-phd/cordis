# create-cordis

Offline Rust and WASM CLI scaffolder for Cordis applications and plugins.

## Highlights

- `#![forbid(unsafe_code)]`, zero `regex` dependencies, and zero network/npm dependencies.
- Built-in compile-time offline starter templates (each with a runnable `cordis.yml` for `cordis check`, `cordis doctor`, and `cordis run`):
  - `rust-app` (default): Rust `1.100.1` application using `ntex`, `tokio`, `serde`, `futures-util`, and `postcard`.
  - `wasm-plugin`: Rust Wasmtime WebAssembly Component Model plugin (`cordis:plugin@0.2.0`) using `cordis-package-sdk` (`CordisPluginV2`), `serde`, and binary `postcard` targeting `wasm32-wasip2`.
  - `wasm-plugin-c`: C WASI Preview 2 Component Model plugin (`cordis:plugin@0.2.0`) using `wit-bindgen`, `wasi-sdk`, and binary `postcard`.
  - `wasm-plugin-cpp`: C++ WASI Preview 2 Component Model plugin (`cordis:plugin@0.2.0`) using `wit-bindgen`, `wasi-sdk` (`clang++`), and binary `postcard`.
  - `wasm-plugin-go`: Go WASI Preview 2 Component Model plugin (`cordis:plugin@0.2.0`) using TinyGo (`-target=wasip2`) and binary `postcard`.
  - `wasm-plugin-python`: Python WASI Preview 2 Component Model plugin (`cordis:plugin@0.2.0`) using `componentize-py` and binary `postcard`.
  - `wasm-plugin-js`: JavaScript WASI Preview 2 Component Model plugin (`cordis:plugin@0.2.0`) using `jco componentize` and binary `postcard`.
  - `wasm-plugin-ts`: TypeScript WASI Preview 2 Component Model plugin (`cordis:plugin@0.2.0`) using `tsc` + `jco componentize` and binary `postcard`.
- Strict CLI flag validation: value-taking flags (`-t`/`--template`) require an explicit non-flag value and reject unknown template names with a non-zero exit code.
- Destructive overwrite protection: refuses to overwrite a non-empty current working directory or any ancestor directory (including via `--forced`, `--dry-run`, or interactive confirmation) while preserving safe scaffolding into an empty `.` or sibling/child directories.
- Safe non-interactive behavior: all inputs and prompts are resolved before creating or modifying the target directory. Stdin EOF or read errors exit non-zero with guidance to pass `--yes` or explicit flags, leaving no partial files on disk.

## Usage

```bash
# Scaffold the default Rust application offline (non-interactive)
cargo run -p create-cordis -- my-app --yes

# Scaffold a WASM-only Cordis plugin offline
cargo run -p create-cordis -- my-plugin --template wasm-plugin --yes

# Preview planned files without writing to disk
cargo run -p create-cordis -- my-app --template rust-app --dry-run
```

## CLI Flags

| Flag                                 | Description                                                                                                                                                                  |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-d, --dry-run`                      | Preview planned actions and files without writing to disk                                                                                                                    |
| `-f, --forced, --force, --overwrite` | Overwrite an existing target directory (preserving `.git`)                                                                                                                   |
| `-g, --git`                          | Initialize a git repository in the scaffolded project                                                                                                                        |
| `-h, --help`                         | Display help message and Cargo next steps                                                                                                                                    |
| `-t, --template <name>`              | Select built-in offline template (`rust-app`, `wasm-plugin`, `wasm-plugin-c`, `wasm-plugin-cpp`, `wasm-plugin-go`, `wasm-plugin-python`, `wasm-plugin-js`, `wasm-plugin-ts`) |
| `-v, --version`                      | Display version number                                                                                                                                                       |
| `-y, --yes`                          | Skip interactive prompts and use defaults (`cordis-app` / `rust-app`)                                                                                                        |

## Non-Interactive & Stdin EOF Behavior

- Pass `--yes` (and optionally `--template <name>` and a project name) in CI or scripted environments.
- If stdin reaches EOF before a required interactive prompt (project name, template selection, or overwrite confirmation) completes, `create-cordis` prints actionable guidance to `stderr`, exits with status `1`, and leaves the filesystem untouched.

## Verification

```bash
cargo fmt --all -- --check
cargo test --locked -p create-cordis --all-targets
cargo test --locked -p create-cordis --doc
cargo clippy --locked -p create-cordis --all-targets -- -D warnings
```
