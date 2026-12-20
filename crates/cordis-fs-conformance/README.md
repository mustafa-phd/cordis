# cordis-fs-conformance

Parameterized conformance test harness for any [`cordis-fs`](../cordis-fs) `FsProvider` implementation (Rust port of [`@cordisjs/fs-conformance`](../../packages/fs/conformance)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Ports all 14 `describe` suites (94 test cases) with capability-based parameterization; see [`TRACEABILITY.md`](./TRACEABILITY.md) for the 1-to-1 mapping.

## Verification

```bash
cargo test --locked -p cordis-fs-conformance --all-targets
```
