# @cordisjs/env

Environment variables service (`std:env`) for Cordis that loads `.env` cascades through `@cordisjs/fs`, expands variable references, and merges with `process.env`.

## Installation

```bash
npm install @cordisjs/env @cordisjs/fs @cordisjs/fs-node cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Fs from '@cordisjs/fs'
import NodeFs from '@cordisjs/fs-node'
import Env from '@cordisjs/env'

const ctx = new Context()
await ctx.use(Fs)
await ctx.use(NodeFs)
await ctx.use(Env, { populate: false })

const apiKey = ctx.std.env.API_KEY
```

Loads `.env`, `.env.local`, `.env.{mode}`, and `.env.{mode}.local` in priority order with `process.env` taking precedence. Set `populate: true` to also mirror loaded variables into `process.env` while active.

## Rust Counterpart

[`crates/cordis-env`](../../crates/cordis-env).
