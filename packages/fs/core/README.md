# @cordisjs/fs

Virtual filesystem service (`std:fs`) for Cordis providing URL-based mount routing, path normalization, range slicing, atomic writes, conditional versioning, and glob-filtered file watching.

## Installation

```bash
npm install @cordisjs/fs @cordisjs/fs-node cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Fs from '@cordisjs/fs'
import NodeFs from '@cordisjs/fs-node'

const ctx = new Context()
await ctx.use(Fs)
await ctx.use(NodeFs)

const text = await ctx.std.fs.readText('./cordis.yml')
```

## Providers & Testing

- [`@cordisjs/fs-node`](../node) — Local Node.js filesystem provider.
- [`@cordisjs/fs-memory`](../memory) — In-memory filesystem provider for tests and sandboxes.
- [`@cordisjs/fs-conformance`](../conformance) — Conformance test suite for custom `FsProvider` implementations.

## Rust Counterpart

[`crates/cordis-fs`](../../../crates/cordis-fs).
