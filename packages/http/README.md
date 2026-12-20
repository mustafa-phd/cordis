# @cordisjs/http

HTTP, WebSocket, and Server-Sent Events (SSE) client service (`std:http`) for Cordis with scoped configuration intercepts, retries, proxy resolvers, and `file:`/`data:` URL support.

## Installation

```bash
npm install @cordisjs/http cordis
# or
yarn add @cordisjs/http cordis
```

## Usage

```ts
import { Context } from 'cordis'
import Http from '@cordisjs/http'

const ctx = new Context()
await ctx.use(Http, { baseUrl: 'https://api.example.com' })

const data = await ctx.std.http.get('/status')
```

## Features

- Scoped `ctx.intercept('std:http', { baseUrl, headers, timeout, proxyAgent })` overrides.
- Automatic `Retry-After` and exponential backoff retry policies.
- WHATWG Server-Sent Events streaming via `parseEventStream`.
- Context-scoped WebSocket connections (`ctx.std.http.ws()`) that close cleanly when their owning fiber is disposed.
- Pluggable proxy protocols (see [`@cordisjs/http-socks`](../http-socks)).

## Rust Counterpart

[`crates/cordis-http`](../../crates/cordis-http) implements `std:http` natively on `ntex` and `futures-util`.
