<div align="center">
  <h1 id="cordis">Cordis</h1>
</div>

A Meta-Framework of Spatiotemporal Composability.

**Cordis is under active development. The API is not yet stable and may change without notice.**

- Paper: _A Programming Paradigm for Spatiotemporal Composability_ [[arXiv](https://arxiv.org/abs/2608.25512)] [[repository](https://github.com/cordiverse/paper)]
- Documentation: [cordis-primer](https://deepseek-harness.github.io/deepseek-harness/reference/cordis-primer)

## Rust & WASM Workspace Setup

This workspace targets **Rust `1.100.1`** (pinned in [`rust-toolchain.toml`](./rust-toolchain.toml)) with `rustfmt`, `clippy`, and the `wasm32-unknown-unknown` and `wasm32-wasip2` targets.

```bash
# Verify Rust toolchain and targets
rustc --version
rustup target list --installed

# Format check, lint, and test the CLI and scaffolder crate
cargo fmt --all -- --check
cargo clippy --locked -p cordis-cli --all-targets -- -D warnings
cargo test --locked -p cordis-cli --all-targets
```

## Quick Start with `cordis-cli`

Scaffold a new Rust application or WASM plugin offline using `cordis create` from [`crates/cordis-cli`](./crates/cordis-cli):

```bash
# Scaffold the default Rust application (`rust-app`) offline
cargo run -p cordis-cli -- create my-app --yes
cd my-app
cargo check
cargo test
cargo run

# Scaffold a Rust WASM-only plugin (`wasm-plugin`) offline
cargo run -p cordis-cli -- create my-plugin --template wasm-plugin --yes
cd my-plugin
cargo test
cargo build --target wasm32-wasip2 --release

# Or scaffold a polyglot WASM plugin in C, C++, Go, Python, JavaScript, or TypeScript
cargo run -p cordis-cli -- create my-c-plugin      --template wasm-plugin-c      --yes
cargo run -p cordis-cli -- create my-cpp-plugin    --template wasm-plugin-cpp    --yes
cargo run -p cordis-cli -- create my-go-plugin     --template wasm-plugin-go     --yes
cargo run -p cordis-cli -- create my-python-plugin --template wasm-plugin-python --yes
cargo run -p cordis-cli -- create my-js-plugin     --template wasm-plugin-js     --yes
cargo run -p cordis-cli -- create my-ts-plugin     --template wasm-plugin-ts     --yes
```

Run `cargo run -p cordis-cli -- create --help` for all options (`--template`, `--yes`, `--force`, `--ignore-existing`, `--git`, `--dry-run`).

## WASM Plugin Example (`examples/wasm-plugin`)

[`examples/wasm-plugin`](./examples/wasm-plugin) demonstrates a minimal WebAssembly Component Model (`cordis:plugin@1.0.0`) Cordis plugin using `cordis-package-sdk`, `serde`, and binary `postcard` with zero JSON wire serialization and zero `regex`:

```bash
# Run native unit tests
cargo test --manifest-path examples/wasm-plugin/Cargo.toml --all-targets

# Lint and build for wasm32-wasip2
cargo clippy --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 -- -D warnings
cargo build --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 --release
```
