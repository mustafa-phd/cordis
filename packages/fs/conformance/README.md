# @cordisjs/fs-conformance

Parameterized Vitest conformance test suite for [`@cordisjs/fs`](../core) `FsProvider` implementations.

## Usage

Import the conformance harness in your provider test file and supply `setup(ctx)` (mounting your provider and returning an empty working directory URL) along with optional `capabilities` (`symlink`, `exclusive`, `conditional`, etc.).

## Rust Counterpart

[`crates/cordis-fs-conformance`](../../../crates/cordis-fs-conformance).
