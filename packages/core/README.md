<div align="center">
  <h1>Cordis</h1>
</div>

A Meta-Framework of Spatiotemporal Composability.

Cordis is a modular TypeScript framework built around contexts, fibers, services, and structured side-effect lifecycles (`ctx.effect()`), making component composition and teardown predictable across synchronous and asynchronous boundaries.

**Cordis is under active development. The API is not yet stable and may change without notice. Cordis is currently implemented in TypeScript and is undergoing an ongoing migration to Rust.**

## Quick Start

### Scaffold a new project

Requires Node.js `>=22`:

```bash
npm create cordis
# or
yarn create cordis
```

### Install directly

```bash
npm install cordis
# or
yarn add cordis
```

### Minimal example

```ts
import { Context } from 'cordis'

const ctx = new Context()

const dispose = ctx.effect(() => {
  const timer = setInterval(() => {
    console.log('tick')
  }, 1000)
  return () => clearInterval(timer)
}, 'heartbeat')

// Later, revert the side effect:
dispose()
```

## Documentation & Resources

- **Guide**: [Getting Started](https://github.com/cordiverse/cordis/blob/main/docs/guide/index.md) · [Effects](https://github.com/cordiverse/cordis/blob/main/docs/guide/essentials/effects.md) · [Fiber](https://github.com/cordiverse/cordis/blob/main/docs/guide/advanced/fiber.md)
- **API Reference**: [cordis](https://github.com/cordiverse/cordis/blob/main/docs/reference/cordis/index.md)
- **Paper**: _A Programming Paradigm for Spatiotemporal Composability_ [[arXiv](https://arxiv.org/abs/2608.25512)] [[repository](https://github.com/cordiverse/paper)]

## Packages

| Package                                                                                      | Description                                                                 |
| -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| [`cordis`](https://github.com/cordiverse/cordis/tree/main/packages/core)                     | Core runtime (`Context`, `Fiber`, `Component`, `Service`, and events)       |
| [`create-cordis`](https://github.com/cordiverse/cordis/tree/main/packages/create)            | Interactive CLI scaffolder for new Cordis applications                      |
| [`@cordisjs/cli`](https://github.com/cordiverse/cordis/tree/main/packages/cli)               | Command-line registration, parsing, and execution service (`std:cli`)       |
| [`@cordisjs/cli-cordis`](https://github.com/cordiverse/cordis/tree/main/packages/cli-cordis) | Cordis application runner commands (`run`, `--version`, daemon supervision) |
| [`@cordisjs/fs`](https://github.com/cordiverse/cordis/tree/main/packages/fs)                 | Virtual filesystem service (`std:fs`)                                       |
| [`@cordisjs/include`](https://github.com/cordiverse/cordis/tree/main/packages/include)       | Declarative configuration loader (`cordis.yml`)                             |
| [`@cordisjs/spec`](https://github.com/cordiverse/cordis/tree/main/packages/spec)             | Declarative component specification host                                    |
| [`@cordisjs/logger`](https://github.com/cordiverse/cordis/tree/main/packages/logger)         | Structured logging service (`std:logger`)                                   |
| [`@cordisjs/timer`](https://github.com/cordiverse/cordis/tree/main/packages/timer)           | Effect-managed timers and intervals                                         |
