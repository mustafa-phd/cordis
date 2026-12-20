# @cordisjs/logger-console

Console log exporter for [`@cordisjs/logger`](../logger) with `node:util` object inspection (`%o` / `%O`), automatic terminal color detection, and configurable field redaction.

## Installation

```bash
npm install @cordisjs/logger-console @cordisjs/logger cordis
```

## Usage

Register `ConsoleExporter` on a `Context` that provides `std:logger` to stream formatted log records to stdout/stderr.
