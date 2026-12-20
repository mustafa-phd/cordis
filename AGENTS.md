# Repository Guidelines

This repository is incrementally migrating components to Rust alongside the existing TypeScript/Yarn workspace. Run the local verification commands below to match CI checks before opening a pull request.

## Prerequisites

- Rust `1.99.1` (pinned in `rust-toolchain.toml`) with `rustfmt`, `clippy`, and the `wasm32-unknown-unknown` target
- `wasm-bindgen-cli` matching the `wasm-bindgen` version pinned in `Cargo.lock`

## Yarn / TypeScript Verification

Matches `.github/workflows/build.yml` (`yarn wasm:build` is required before running `yarn test` or `yarn wasm:verify`):

```bash
yarn format:check
yarn lint
yarn wasm:build
yarn build core
yarn build
yarn typecheck
yarn wasm:verify
yarn test
```

To auto-format files before committing:

```bash
yarn format
```

## Rust Verification

Matches `.github/workflows/rust.yml` (applicable whenever a `Cargo.toml` is present in the repository):

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --workspace --target wasm32-unknown-unknown -- -D warnings
cargo check --locked --workspace --all-targets
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --doc
```
