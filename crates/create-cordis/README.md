# create-cordis

Standalone Rust CLI scaffolder for Cordis applications (Rust port of [`packages/create`](../../packages/create)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Built-in compile-time offline starter templates (`rust-server`, `wasm-plugin`, `ts-app`) with an interactive stdin picker when `--template` and `--yes` are omitted.
- CLI flags including `-d`/`--dry-run` preview mode, `-f`/`--forced`/`--force`/`--overwrite`, `--git`, `--help`, `--mirror`, `--pm`/`--package-manager`, `--prod`, `--ref`, `--skip-install`, `--template`, `--version`, and `--yes`.
- Remote npm registry resolution and template tarball downloads powered by `ntex::client::Client`, gzip/tar extraction, Yarn binary staging with shared caching, and `package.json` sanitization.

## Verification

```bash
cargo test --locked -p create-cordis --all-targets
```
