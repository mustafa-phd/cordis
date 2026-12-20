# @cordisjs/fs-memory

In-memory `FsProvider` for [`@cordisjs/fs`](../core) with monotonic revision versioning, atomic writes, and synchronous watch notifications.

## Installation

```bash
npm install @cordisjs/fs-memory @cordisjs/fs cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Fs from '@cordisjs/fs'
import MemoryFs from '@cordisjs/fs-memory'

const ctx = new Context()
await ctx.use(Fs)
await ctx.use(MemoryFs)
```

## Rust Counterpart

[`crates/cordis-fs-memory`](../../../crates/cordis-fs-memory).
