# Native Rust HTTP Server Example (`cordis-server`)

A minimal, standalone Rust `1.99.1` HTTP server built on `cordis-core` and `cordis-server` (`ntex` + `tokio`), demonstrating fiber-scoped routing, binary `postcard` RPC payloads, and graceful shutdown via `ctx.fiber().dispose()`.

## Prerequisites

- **Rust `1.99.1`** (pinned in the repository root `rust-toolchain.toml`) with `rustfmt` and `clippy`.

## Run Locally

Start the server from the repository root (binds to `127.0.0.1:3000`, or override with `PORT`):

```bash
cargo run --manifest-path examples/rust-server/Cargo.toml
```

Query the live endpoints in another terminal:

```bash
curl http://127.0.0.1:3000/health
# {"ok":true,"service":"cordis-rust-server"}

curl http://127.0.0.1:3000/hello/cordis
# Hello, cordis!
```

Press `Ctrl+C` to drain connections and shut down cleanly through `ctx.fiber().dispose().await`.

## Run Tests and Clippy

Verify the fiber-scoped route lifecycle, binary `postcard` round-trip (`POST /rpc/echo`), and clean server shutdown:

```bash
cargo test --manifest-path examples/rust-server/Cargo.toml --all-targets
cargo clippy --manifest-path examples/rust-server/Cargo.toml --all-targets -- -D warnings
```

## Related Guides

- [Rust Quickstart](../../docs/guide/rust-quickstart.md)
- [Migrating from TypeScript to Rust](../../docs/guide/migration/typescript-to-rust.md)
- [HTTP Server Guide](../../docs/guide/essentials/http-server.md)
