# cordis-core

Native Rust core runtime for Cordis (Rust port of [`cordis`](../../packages/core)).

## Highlights

- `#![forbid(unsafe_code)]`, compiles cleanly on native and `wasm32-unknown-unknown`.
- Replaces JavaScript `Proxy` and prototype-chain propagation with explicit `Scoped<T>` handles and `Arc`-linked immutable `Context` scope chains.
- Typed service lookup/registration (`Context::provide`, `provide_named`, `service`, `get_service`), 7-state `Fiber` lifecycle machine (`FiberState`), component mounting and in-place replacement (`Context::use_component`, `use_component_with`, `replace`, `try_replace`), and typed events (`on`, `emit`, `bail`, `cascade_async`).
- Ergonomic `prelude`, `Plugin` trait + `Context::plugin` / `plugin_with` / `plugin_with_options`, `impl_service!` / `event_key!` macros, `Inject` dependency declarations, and fiber-scoped `Context::effect` / `on_dispose` hooks.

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
    ctx.provide(Arc::new(Greeter { prefix: cfg.prefix.clone() }))?;
    Ok(EffectOutput::None)
  }
}
```

## Verification

```bash
cargo test --locked -p cordis-core --all-targets
```
