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

# Format check, lint, and test the scaffolder crate
cargo fmt --all -- --check
cargo clippy --locked -p create-cordis --all-targets -- -D warnings
cargo test --locked -p create-cordis --all-targets
```

## Quick Start with `create-cordis`

Scaffold a new Rust application or WASM plugin offline using [`crates/create-cordis`](./crates/create-cordis):

```bash
# Scaffold the default Rust application (`rust-app`) offline
cargo run -p create-cordis -- my-app --yes
cd my-app
cargo check
cargo test
cargo run

# Scaffold a WASM-only plugin (`wasm-plugin`) offline
cargo run -p create-cordis -- my-plugin --template wasm-plugin --yes
cd my-plugin
cargo test
cargo build --target wasm32-wasip2 --release
```

Run `cargo run -p create-cordis -- --help` for all options (`--template`, `--dry-run`, `--forced`, `--git`, `--yes`).

## WASM Plugin Example (`examples/wasm-plugin`)

[`examples/wasm-plugin`](./examples/wasm-plugin) demonstrates a minimal WebAssembly Component Model (`cordis:plugin@0.1.0`) Cordis plugin using `cordis-package-sdk`, `serde`, and binary `postcard` with zero JSON wire serialization and zero `regex`:

```bash
# Run native unit tests
cargo test --locked --manifest-path examples/wasm-plugin/Cargo.toml --all-targets

# Lint and build for wasm32-wasip2
cargo clippy --locked --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 -- -D warnings
cargo build --locked --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 --release
```
