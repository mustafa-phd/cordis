# @cordisjs/logger

Structured logging service (`std:logger`) for Cordis with severity levels (`error`, `warn`, `info`, `debug`), deterministic ANSI palette hashing, printf-style formatting, bounded ring buffering, and pluggable exporters.

## Installation

```bash
npm install @cordisjs/logger @cordisjs/logger-console cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Logger from '@cordisjs/logger'
import ConsoleExporter from '@cordisjs/logger-console'

const ctx = new Context()
await ctx.use(Logger)
await ctx.use(ConsoleExporter)

ctx.std.logger('app').info('server ready on port %d', 3000)
```

## Rust Counterpart

[`crates/cordis-logger`](../../crates/cordis-logger).
