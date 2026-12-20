# @cordisjs/wasm-loader

Shared lazy loader for co-located `wasm-bindgen` Node.js bindings in Cordis packages (`@cordisjs/spec`, `@cordisjs/package-manager`).

## Exports

- `createWasmLoader(options)` — Creates a cached lazy loader that searches co-located `wasm/<crate>/` paths and throws actionable errors when bindings have not been built yet.
- `WasmNotFoundError` — Thrown when no compiled `.wasm` binding artifact is found on disk (prompting `yarn wasm:build`).
- `WasmLoadError` — Thrown when an artifact exists on disk but fails to load or instantiate.

## Related

- Guide: [Rust & WASM Plugins](../../docs/guide/advanced/rust-wasm-plugins.md)
- Example: [`examples/wasm-plugin`](../../examples/wasm-plugin)
