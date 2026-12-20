# @cordisjs/server-proxy

Reverse proxy component for [`@cordisjs/server`](../core) backed by [`@cordisjs/http`](../../http).

## Installation

```bash
npm install @cordisjs/server-proxy @cordisjs/server @cordisjs/http cordis
```

## Configuration

- `target` — Upstream URL prefix (ending with `/`), scheme (such as `https:`), or empty string for any HTTP(S) URL.
- `isolateOrigin` — Filter incoming `Cookie`, strip `Set-Cookie`/`Clear-Site-Data`, and sandbox upstream responses.
- `requestHeaders` — Map upstream request header names to incoming request header names to forward.
