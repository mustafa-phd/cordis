# cordis-core

Native Rust core runtime for Cordis (Rust port of [`cordis`](../../packages/core)).

## Highlights

- `#![forbid(unsafe_code)]`, compiles cleanly on native and `wasm32-unknown-unknown`.
- Replaces JavaScript `Proxy` and prototype-chain propagation with explicit `Scoped<T>` handles and `Arc`-linked immutable `Context` scope chains.
- Typed `ServiceRegistry`, 7-state `Fiber` lifecycle machine, `ComponentRegistry` (with in-place replacement), and `EventEmitter` (`emit`, `bail`, `cascade`).
- Ergonomic `prelude`, `Plugin` trait + `Context::plugin*` mounting, `impl_service!`/`event_key!` macros, default-config components, and fiber-scoped `on_dispose*` / `on_update_config` hooks.

## Quick Start

```rust
use std::sync::Arc;
use cordis_core::prelude::*;

struct Greeter { prefix: String }
impl_service!(Greeter => "example:greeter");

#[derive(Default)]
struct GreeterConfig { prefix: String }

struct GreeterPlugin;
impl Plugin for GreeterPlugin {
  const NAME: &'static str = "greeter";
  type Config = GreeterConfig;

  fn provide(&self) -> Vec<String> {
    vec![Greeter::NAME.to_owned()]
  }

  fn apply(&self, ctx: Context, cfg: Arc<Self::Config>) -> Result<EffectOutput, CoreError> {
    ctx.provide_value(Greeter { prefix: cfg.prefix.clone() })?;
    Ok(EffectOutput::None)
  }
}
```

## Verification

```bash
cargo test --locked -p cordis-core --all-targets
```
