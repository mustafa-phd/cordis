# create-cordis

Standalone Rust CLI scaffolder for Cordis applications (Rust port of [`packages/create`](../../packages/create)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Full CLI flag parity (`--forced`, `--git`, `--help`, `--mirror`, `--pm`/`--package-manager`, `--prod`, `--ref`, `--skip-install`, `--template`, `--version`, `--yes`).
- Registry resolution and template tarball downloads powered by `ntex::client::Client`, gzip/tar extraction, Yarn binary staging with shared caching, and `package.json` sanitization.

## Verification

```bash
cargo test --locked -p create-cordis --all-targets
```
