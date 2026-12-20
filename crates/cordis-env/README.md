# cordis-env

Environment file loader for Cordis (Rust port of [`@cordisjs/env`](../../packages/env)).

## Highlights

- Four-file `.env` priority cascade (`.env`, `.env.local`, `.env.{mode}`, `.env.{mode}.local`) with `dotenv` parsing and variable expansion.
- Process environment precedence (including empty-string values) and a minimal `FileReader` trait for pure/WASM-compatible loading.
- Native-only `PopulateGuard` to mirror variables into `std::env` and restore unchanged values on drop.

## Verification

```bash
cargo test --locked -p cordis-env --all-targets
```
