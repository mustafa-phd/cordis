# cordis-fs

Pure-Rust virtual filesystem core for Cordis (Rust port of [`@cordisjs/fs`](../../packages/fs/core)).

## Highlights

- `#![forbid(unsafe_code)]`, compiles cleanly on native and `wasm32-unknown-unknown`.
- Defines the 13-method `FsProvider` trait, `Capabilities` flags, all 14 `FsErrorCode` variants, URL/POSIX/Windows/UNC path normalization, range slicing, and POSIX glob watch filters.
- `Fs` routing service with composed fallbacks for range reads, staged atomic writes, conditional versioning, and cross-mount copies.

## Verification

```bash
cargo test --locked -p cordis-fs --all-targets
```
