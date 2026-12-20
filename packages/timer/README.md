# @cordisjs/timer

Effect-managed timer service (`std:timer`) for Cordis providing `timeout`, `interval`, `throttle`, and `debounce` helpers that automatically cancel when the owning fiber is disposed.

## Installation

```bash
npm install @cordisjs/timer cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Timer from '@cordisjs/timer'

const ctx = new Context()
await ctx.use(Timer)

ctx.setInterval(() => {
  // Automatically cleared when ctx.fiber is disposed
}, 1000)
```

## Rust Counterpart

[`crates/cordis-timer`](../../crates/cordis-timer).
