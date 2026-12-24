# cordis-fs

Pure-Rust virtual filesystem core for Cordis (Rust port of [`@cordisjs/fs`](../../packages/fs/core)).

## Highlights

- `#![forbid(unsafe_code)]`, compiles cleanly on native and `wasm32-unknown-unknown`.
- Defines the `FsProvider` trait (15 core filesystem operations plus capability, watch, and path-resolution hooks), `Capabilities` / `SupportedOps`, all 14 `FsErrorCode` variants, URL/POSIX/Windows/UNC path normalization (`resolve_path`), and `WatchFilter` / `GlobMatcher`.
- `Fs` routing service with composed fallbacks for range reads, staged atomic writes, conditional versioning, and cross-mount copies, plus built-in `LocalFs` (`local` feature, including `safe_open` and path-confinement helpers) and `MemoryFs` (`memory` feature).

## Verification

```bash
cargo test --locked -p cordis-fs --all-targets
```
