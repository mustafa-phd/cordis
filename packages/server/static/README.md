# @cordisjs/server-static

Static file server component for [`@cordisjs/server`](../core) backed by the [`@cordisjs/fs`](../../fs/core) virtual filesystem service.

## Installation

```bash
npm install @cordisjs/server-static @cordisjs/server @cordisjs/fs @cordisjs/fs-node cordis
```

## Configuration

- `root` — Root directory to serve, resolved against `ctx.std.fs.baseUrl`.
- `index` — Index filenames tried in order when serving a directory.
- `fallthrough` — Pass missing-file requests to the next route instead of returning `404`.
- `exclude` — Glob patterns relative to `root` to exclude from serving.
- `disposition` — Optional `Content-Disposition` mode (`'attachment'` or `'inline'`).
- `redirect` — Redirect directory requests without a trailing slash with HTTP `301`.
- `extensions` — Fallback file extensions appended when a requested path is not found.
