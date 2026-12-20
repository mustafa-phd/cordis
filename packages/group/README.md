# @cordisjs/group

Declarative component group plugin for Cordis. Reconciles arrays of `SpecConfig` declarations using the WASM-backed `diffGroupViaWasm` engine from [`@cordisjs/spec`](../spec) so additions, removals, reorders, and config updates are applied incrementally.

## Installation

```bash
npm install @cordisjs/group @cordisjs/spec cordis
```

## Usage

Used directly or automatically by [`@cordisjs/include`](../include) when loading component lists from `cordis.yml`.
