# cordis-fs-memory

Zero-dependency in-memory virtual filesystem provider for Cordis (Rust port of [`@cordisjs/fs-memory`](../../packages/fs/memory)).

## Highlights

- `#![forbid(unsafe_code)]`, compiles cleanly on both native and `wasm32-unknown-unknown`.
- Monotonic revision versioning, atomic-on-commit writes, and synchronous watcher notifications.

## Verification

```bash
cargo test --locked -p cordis-fs-memory --all-targets
```
