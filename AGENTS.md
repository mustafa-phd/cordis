# Repository Guidelines

This repository is incrementally migrating components to Rust alongside the existing TypeScript/Yarn workspace. Run the local verification commands below to match CI checks before opening a pull request.

## Yarn / TypeScript Verification

Matches `.github/workflows/build.yml`:

```bash
yarn format:check
yarn lint
yarn build core
yarn build
yarn typecheck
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
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --target wasm32-unknown-unknown -- -D warnings
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test --workspace --doc
```
