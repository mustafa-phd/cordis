# @cordisjs/fs-node

Node.js local filesystem `FsProvider` for [`@cordisjs/fs`](../core) supporting `file:` URLs, streaming reads/writes, symlinks, and directory watching.

## Installation

```bash
npm install @cordisjs/fs-node @cordisjs/fs cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Fs from '@cordisjs/fs'
import NodeFs from '@cordisjs/fs-node'

const ctx = new Context()
await ctx.use(Fs)
await ctx.use(NodeFs)
```

## Rust Counterpart

[`crates/cordis-fs-local`](../../../crates/cordis-fs-local).
