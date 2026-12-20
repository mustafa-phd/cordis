# @cordisjs/server-acl

Access control list (`Host` header validation) middleware component for [`@cordisjs/server`](../core).

## Installation

```bash
npm install @cordisjs/server-acl @cordisjs/server cordis
```

## Usage

Register `@cordisjs/server-acl` alongside `@cordisjs/server` to restrict allowed `Host` headers globally or per route via `Route.Options.allowedHosts`:

- `true` — Allow any `Host` header.
- `false` — Allow loopback hosts only (`localhost`, `127.0.0.1`, `::1`).
- `string[]` — Allow loopback hosts plus listed hostnames or domain suffixes.
