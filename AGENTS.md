# Repository Guidelines

This repository is incrementally migrating components to Rust alongside the existing TypeScript/Yarn workspace. Run the local verification commands below to match CI checks before opening a pull request.

## Prerequisites

- Rust `1.100.1` (pinned in `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the `wasm32-unknown-unknown` and `wasm32-wasip2` targets

## Yarn / TypeScript Verification

Matches `.github/workflows/build.yml`:

```bash
yarn format:check
yarn lint
yarn build core
yarn build
yarn typecheck
yarn examples:smoke
yarn test
```

To auto-format files before committing:

```bash
yarn format
```

## Rust Verification

After editing any `Cargo.toml` manifest, refresh the workspace and `e2e_guest` lockfiles (run in an environment with registry access or a populated Cargo cache; `yarn rust:lock:check` remains strictly `--locked`):

```bash
yarn rust:lock:sync
```

Matches `.github/workflows/rust.yml` (applicable whenever a `Cargo.toml` is present in the repository):

```bash
yarn rust:lock:check
yarn rust:test:no-sleep
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --workspace --all-features --all-targets -- -D warnings
cargo clippy --locked -p cordis-http --no-default-features --all-targets -- -D warnings
cargo clippy --locked -p cordis-fs --no-default-features --all-targets -- -D warnings
cargo clippy --locked -p cordis-cli --no-default-features --all-targets -- -D warnings
cargo clippy --locked -p cordis-package-sdk --no-default-features --all-targets -- -D warnings
cargo clippy --locked -p cordis-integrity --no-default-features --all-targets -- -D warnings
cargo clippy --locked -p cordis-integrity --all-targets -- -D warnings
cargo clippy --locked --workspace --target wasm32-unknown-unknown -- -D warnings
cargo check --locked --workspace --all-targets
cargo check --locked --workspace --all-features --all-targets
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --all-features --all-targets
cargo test --locked --workspace --doc
cargo test --locked --workspace --all-features --doc
cargo clippy --locked -p cordis-package-sdk --target wasm32-wasip2 -- -D warnings
cargo fmt --manifest-path examples/wasm-plugin/Cargo.toml -- --check
cargo clippy --manifest-path examples/wasm-plugin/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path examples/wasm-plugin/Cargo.toml --target wasm32-wasip2 -- -D warnings
cargo test --manifest-path examples/wasm-plugin/Cargo.toml --all-targets
cargo fmt --manifest-path examples/rust-server/Cargo.toml -- --check
cargo clippy --manifest-path examples/rust-server/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path examples/rust-server/Cargo.toml --all-targets
cargo fmt --manifest-path examples/wasmtime-plugin/Cargo.toml -- --check
cargo clippy --manifest-path examples/wasmtime-plugin/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path examples/wasmtime-plugin/Cargo.toml --all-targets
cargo fmt --manifest-path crates/cordis-package-wasm/tests/e2e_guest/Cargo.toml -- --check
cargo clippy --locked --manifest-path crates/cordis-package-wasm/tests/e2e_guest/Cargo.toml --all-targets -- -D warnings
cargo clippy --locked --manifest-path crates/cordis-package-wasm/tests/e2e_guest/Cargo.toml --target wasm32-wasip2 -- -D warnings
```
