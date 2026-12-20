# cordis-core

Native Rust core runtime for Cordis (Rust port of [`cordis`](../../packages/core)).

## Highlights

- `#![forbid(unsafe_code)]`, compiles cleanly on native and `wasm32-unknown-unknown`.
- Replaces JavaScript `Proxy` and prototype-chain propagation with explicit `Scoped<T>` handles and `Arc`-linked immutable `Context` scope chains.
- Typed `ServiceRegistry`, 7-state `Fiber` lifecycle machine, `ComponentRegistry` (with in-place replacement), and `EventEmitter` (`emit`, `bail`, `cascade`).

## Verification

```bash
cargo test --locked -p cordis-core --all-targets
```
