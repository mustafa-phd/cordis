# @cordisjs/include

Declarative configuration loader for Cordis (`cordis.yml` / JSON). Reads component specs through [`@cordisjs/fs`](../fs/core), reconciles edits via [`@cordisjs/spec`](../spec) and [`@cordisjs/group`](../group), and optionally watches configuration files for live updates.

## Installation

```bash
npm install @cordisjs/include @cordisjs/fs @cordisjs/fs-node @cordisjs/spec cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Fs from '@cordisjs/fs'
import NodeFs from '@cordisjs/fs-node'
import Include from '@cordisjs/include'

const ctx = new Context()
await ctx.use(Fs)
await ctx.use(NodeFs)
await ctx.use(Include, { path: './cordis.yml', watch: true })
```

See [`examples/http-api`](../../examples/http-api) for a complete runnable `cordis.yml` example.
