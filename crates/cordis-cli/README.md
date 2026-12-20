# cordis-cli

Pure command-line parser, command registry, typed argument/option validator, and help renderer for Cordis (Rust port of [`@cordisjs/cli`](../../packages/cli)).

## Highlights

- `#![forbid(unsafe_code)]`, 100% pure core compatible with `wasm32-unknown-unknown`.
- `Input` trait (`StringInput`, `ArgvInput`) and built-in parameter types (`string`, `text`, `boolean`, `number`, `integer`, `posint`, `natural`, `date`).
- Option/argument parsing state machine with negative-number disambiguation, fuzzy command suggestions, and read-only help introspection.

## Verification

```bash
cargo test --locked -p cordis-cli --all-targets
```
