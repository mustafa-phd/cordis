# Legacy Node.js HTTP API Example (`@cordisjs/server`)

A legacy Node.js runnable HTTP API built with Cordis, `@cordisjs/server`, and declarative `cordis.yml` configuration.

> **Looking for the primary native Rust HTTP server example?** See [`examples/rust-server`](../rust-server/README.md) (`cargo run --manifest-path examples/rust-server/Cargo.toml`).

## Files

- `cordis.yml` — Declares `@cordisjs/server` (`127.0.0.1:3000`) and loads `./routes.mjs`.
- `routes.mjs` — Cordis component injecting `std:server` and registering `GET /health` and `GET /hello/:name`.
- `smoke.mjs` — Automated smoke test binding to ephemeral port `127.0.0.1:0`, querying live routes, asserting `200 OK` responses, and shutting down cleanly.

## Run Locally

From the repository root, build the TypeScript workspace packages first:

```bash
yarn build core
yarn build
```

Then start the HTTP API from this directory:

```bash
cd examples/http-api
npx cordis ./cordis.yml
```

Query the live endpoints in another terminal:

```bash
curl http://127.0.0.1:3000/health
# {"ok":true,"service":"cordis-http-api"}

curl http://127.0.0.1:3000/hello/cordis
# {"message":"Hello, cordis!"}
```

## Run Smoke Test

Run the self-contained smoke test (binds to `127.0.0.1:0` and exits cleanly):

```bash
node examples/http-api/smoke.mjs
```

Or run all repository example smoke tests from the root:

```bash
yarn examples:smoke
```

## Native Rust Counterpart (`cordis-server`)

The primary native Rust HTTP and WebSocket example lives in [`examples/rust-server`](../rust-server/README.md), backed by [`crates/cordis-server`](../../crates/cordis-server/README.md) on **`ntex`**, **`tokio`**, **`serde`**, and **`futures-util`** with fiber-scoped dynamic routing and binary `postcard` protocol envelopes for WASM plugins.
