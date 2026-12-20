# @cordisjs/http-socks

SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h proxy protocol descriptors for [`@cordisjs/http`](../http).

## Installation

```bash
npm install @cordisjs/http-socks @cordisjs/http cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Http from '@cordisjs/http'
import HttpSocks from '@cordisjs/http-socks'

const ctx = new Context()
await ctx.use(Http)
await ctx.use(HttpSocks)
```

Registers `socks`, `socks4`, `socks4a`, `socks5`, and `socks5h` proxy resolvers on `ctx.std.http` with default port `1080` (RFC 1928), local DNS for `socks4`/`socks5`, and remote DNS for `socks4a`/`socks`/`socks5h`.

## Rust Counterpart

[`crates/cordis-http-socks`](../../crates/cordis-http-socks).
