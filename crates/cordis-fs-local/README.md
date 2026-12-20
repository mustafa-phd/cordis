# cordis-fs-local

Native local filesystem provider for Cordis (Rust port of [`@cordisjs/fs-node`](../../packages/fs/node)).

## Highlights

- Implements `cordis_fs::FsProvider` (`LocalFs`) on `tokio::fs` and `notify` for native targets.
- Gated with `#[cfg(not(target_arch = "wasm32"))]` so workspace-wide `wasm32-unknown-unknown` builds succeed cleanly.

## Verification

```bash
cargo test --locked -p cordis-fs-local --all-targets
```
