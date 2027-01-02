# Root Workspace Manifests & `scripts/` Reference

Complete line-by-line reference documentation for the repository-root Rust workspace configuration (`Cargo.toml`, `rustfmt.toml`, `rust-toolchain.toml`) and the repository verification script (`scripts/rust-test-no-sleep.mjs`).

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

### Repository Root & `scripts/` File Tree

| Path                             | Lines | Role                                                                                                                                                         | Consumed / Invoked By                                                                                                                                                                              |
| -------------------------------- | ----: | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Cargo.toml`                     |    88 | Cargo workspace root: member glob, shared package metadata, workspace lints, dev/release profiles, and 45 centralized `[workspace.dependencies]` pins        | Cargo (`cargo build`/`test`/`clippy`/`fmt`), all 13 `crates/*/Cargo.toml`, `.github/workflows/rust.yml`, `.github/workflows/release.yml`, `examples/scripts/verify-wasm-plugin.sh`, `package.json` |
| `rustfmt.toml`                   |    11 | Workspace-wide `rustfmt` configuration (Edition 2024, 200-column max width, 2-space indent)                                                                  | `cargo fmt --all`, `package.json` (`rust:fmt`, `rust:fmt:check`), `.github/workflows/rust.yml`, `lefthook.yml`                                                                                     |
| `rust-toolchain.toml`            |     5 | Pinned Rust toolchain (`1.100.1`), components (`rustfmt`, `clippy`), and WASM targets (`wasm32-unknown-unknown`, `wasm32-wasip2`)                            | `rustup` locally; parsed via `awk` in `.github/workflows/rust.yml` and `.github/workflows/build.yml` to install the exact matching toolchain in CI                                                 |
| `scripts/rust-test-no-sleep.mjs` |   206 | Zero-dependency Node.js ESM static guardrail forbidding wall-clock `sleep()` calls in `crates/*/tests/**/*.rs` outside `#[tokio::test(start_paused = true)]` | `package.json` (`rust:test:no-sleep`), `lefthook.yml` (`pre-commit` hook `rust-test-no-sleep` on staged files), `.github/workflows/rust.yml` (`Enforce no wall-clock sleep in Rust tests`)         |

### Workspace Members (`members = ["crates/*"]`)

`Cargo.toml:3` expands to 13 workspace crates:

1. `crates/cordis-cli` — CLI binary (`cordis`) and library (`cordis_cli`), depends on all 12 sibling crates (several behind optional features).
2. `crates/cordis-core` — Context, fiber lifecycle, DI, events, and lock helpers.
3. `crates/cordis-fs` — Virtual filesystem, local/memory providers, path confinement, glob matching, and OS file watchers.
4. `crates/cordis-http` — Async HTTP client (TLS, compression, SSRF/redirect guards).
5. `crates/cordis-integrity` — ML-DSA-65 / ML-KEM-768 post-quantum crypto, BLAKE3, TUF-style trust store, `FxHashMap`/`FxHashSet`, and `cap-std` filesystem confinement primitives.
6. `crates/cordis-logger` — Structured logger, formats, file sinks, and rotation policies.
7. `crates/cordis-package-sdk` — Guest SDK (`CordisPlugin`, `wasi_http`, `wasi_cloud`, `services::*` RPC types). Notably does **not** inherit `[lints] workspace = true` because `wit-bindgen` macro expansion requires `unsafe` on `wasm32`.
8. `crates/cordis-package-wasm` — Wasmtime Component Model host, WASI Preview 2, manifest/signature verification, and RPC dispatch.
9. `crates/cordis-server` — `ntex`-based HTTP/SSE/WebSocket server, cookies, middleware, and TLS.
10. `crates/cordis-spec` — `ConfigValue`, `ConfigObject`, `PathSegment`, and `SchemaType`.
11. `crates/cordis-ssr` — Streaming HTML renderer, island hydration runtime, and slot registry.
12. `crates/cordis-template` — `.cordis` template compiler, cache, service, and `TemplateWatcher`.
13. `crates/cordis-timer` — Fiber-scoped timers, intervals, and debounce/throttle utilities.

### Cross-Tool Communication Flow

```text
rust-toolchain.toml ──(awk channel/components/targets)──► .github/workflows/{rust,build}.yml
                    └──(rustup auto-select)─────────────► local cargo / rustc / clippy / rustfmt

Cargo.toml ──([workspace.package], [workspace.lints], [workspace.dependencies])──► 13 crates/*/Cargo.toml
           └──([profile.dev.package.*], [profile.release])───────────────────────► cargo build / test / release

rustfmt.toml ──► cargo fmt --all ◄── lefthook.yml / package.json / .github/workflows/rust.yml

scripts/rust-test-no-sleep.mjs
  ├── CLI args (lefthook pre-commit `{staged_files}`) ──► scans passed `.rs` files
  └── No args (yarn rust:test:no-sleep / CI rust.yml) ──► walks `crates/*/tests/**/*.rs`
```

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `Cargo.toml` (Lines 1–88)

#### Workspace Header & Shared Package Metadata (Lines 1–10)

- **Lines 1–3 (`[workspace]`)**: `resolver = "3"` enables Rust 2024 MSRV-aware dependency resolution; `members = ["crates/*"]` discovers all 13 library/CLI crates while keeping `examples/*` and `crates/cordis-package-wasm/tests/e2e_guest` as standalone Cargo workspaces (so guest WASM builds do not pollute the host lockfile).
- **Lines 5–10 (`[workspace.package]`)**: Pins `version = "0.1.0"`, `edition = "2024"`, `rust-version = "1.100.1"`, `license = "MIT"`, and `repository = "https://github.com/mustafa-phd/cordis"`. Inherited via `*.workspace = true` by all 13 member crates.

#### Workspace Lints (Lines 12–17)

- **Lines 12–14 (`[workspace.lints.rust]`)**:
  - `unsafe_code = "forbid"` — enforces memory safety across the entire host workspace (inherited by 12 of 13 crates; `cordis-package-sdk` opts out locally for `wit-bindgen` on `wasm32`).
  - `unreachable_pub = "warn"` — prevents accidental `pub` visibility on items inside private modules.
- **Lines 16–17 (`[workspace.lints.clippy]`)**: `all = { level = "warn", priority = -1 }` enables the standard Clippy lint group at lower priority so individual crates can override specific lints if needed. CI enforces `-D warnings`.

#### Profiles (Lines 19–32)

- **Lines 19–26 (`[profile.dev.package.{cranelift-codegen,regalloc2,wasmtime}]`)**: Sets `opt-level = 2` on Wasmtime and its Cranelift compiler backend even in `dev` / `cargo test` builds. Without this, compiling WASM components in integration tests is ~10–20× slower.
- **Lines 28–32 (`[profile.release]`)**:
  - `lto = "thin"` & `codegen-units = 1` — maximizes cross-crate inlining and binary size reduction without full-LTO compile times.
  - `overflow-checks = true` — retains integer overflow traps in release builds as a defense-in-depth hardening measure.
  - `panic = "unwind"` — preserves stack unwinding so Wasmtime/server fiber boundaries and tests can catch panics cleanly.

#### `[workspace.dependencies]` Inventory & Exact Usage Map (Lines 34–87)

All 45 entries are actively used by at least one member crate (`http`, `log`, and `rustls-webpki` were added alongside `lexopt` and `strsim`; `form_urlencoded` was removed):

|  Line | Crate                 | Pin & Features                                                                                                                      | Used By (Workspace Member & Section)                                                                                                                                                                                                                                                  |
| ----: | --------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|    35 | `arc-swap`            | `"1"`                                                                                                                               | `cordis-core` (deps), `cordis-fs` (opt `local` deps), `cordis-logger` (deps), `cordis-template` (deps)                                                                                                                                                                                |
|    36 | `argon2`              | `"0.5"`, `default-features = false`, `["alloc"]`                                                                                    | `cordis-cli` (non-wasm deps — v2 encrypted key KDF)                                                                                                                                                                                                                                   |
|    37 | `base64`              | `"0.23"`, `default-features = false`, `["alloc"]`                                                                                   | `cordis-cli` (non-wasm deps), `cordis-http` (deps), `cordis-integrity` (opt `pqc`/`c2sp`/`attestation` deps), `cordis-server` (deps), `cordis-ssr` (opt `runtime` deps)                                                                                                               |
|    38 | `blake3`              | `"1.8.9"`, `default-features = false`                                                                                               | `cordis-integrity` (deps)                                                                                                                                                                                                                                                             |
|    39 | `brotli`              | `"9"`, `default-features = false`, `["std"]`                                                                                        | `cordis-http` (non-wasm deps)                                                                                                                                                                                                                                                         |
|    40 | `bytes`               | `"1"`                                                                                                                               | `cordis-http` (deps), `cordis-server` (deps), `cordis-ssr` (opt `runtime` deps)                                                                                                                                                                                                       |
|    41 | `cap-std`             | `"3"`                                                                                                                               | `cordis-fs` (non-wasm deps), `cordis-integrity` (non-wasm deps)                                                                                                                                                                                                                       |
|    42 | `chacha20poly1305`    | `"0.10"`, `default-features = false`, `["alloc"]`                                                                                   | `cordis-cli` (non-wasm deps — XChaCha20-Poly1305 secret key encryption), `cordis-server` (deps — `PrivateCookieKeyRing` AEAD), `cordis-ssr` (opt `runtime` deps — encrypted Server Island payloads)                                                                                   |
|    43 | `fast-glob`           | `"1.1"`                                                                                                                             | `cordis-fs` (deps)                                                                                                                                                                                                                                                                    |
|    44 | `fips203`             | `"0.5.0"`, `default-features = false`, `["ml-kem-768"]`                                                                             | `cordis-integrity` (deps + non-wasm deps)                                                                                                                                                                                                                                             |
|    45 | `fips204`             | `"0.5.2"`, `default-features = false`, `["ml-dsa-65"]`                                                                              | `cordis-integrity` (deps + non-wasm deps)                                                                                                                                                                                                                                             |
|    46 | `flate2`              | `"1.1"`                                                                                                                             | `cordis-http` (non-wasm deps)                                                                                                                                                                                                                                                         |
|    47 | `futures-util`        | `"0.3.34"`, `default-features = false`, `["std", "async-await"]`                                                                    | `cordis-cli` (non-wasm deps), `cordis-core`, `cordis-fs`, `cordis-http`, `cordis-package-wasm` (non-wasm deps), `cordis-server`, `cordis-ssr`, `cordis-template`                                                                                                                      |
|    48 | `getrandom`           | `"0.4"`                                                                                                                             | `cordis-cli` (non-wasm deps), `cordis-http` (non-wasm deps), `cordis-server` (non-wasm deps), `cordis-ssr` (opt `runtime` deps)                                                                                                                                                       |
|    49 | `http`                | `"1"`                                                                                                                               | `cordis-package-sdk` (opt `http` deps — `http` crate interop conversions)                                                                                                                                                                                                             |
|    50 | `httpdate`            | `"1"`                                                                                                                               | `cordis-http` (deps), `cordis-server` (deps)                                                                                                                                                                                                                                          |
|    51 | `lexopt`              | `"0.3"`                                                                                                                             | `cordis-cli` (non-wasm deps — CLI option parser)                                                                                                                                                                                                                                      |
|    52 | `log`                 | `"0.4"`, `features = ["std"]`                                                                                                       | `cordis-logger` (deps — `log` facade bridge)                                                                                                                                                                                                                                          |
|    53 | `memchr`              | `"2"`                                                                                                                               | `cordis-http` (deps), `cordis-ssr` (opt `runtime` deps)                                                                                                                                                                                                                               |
|    54 | `notify`              | `"8"`                                                                                                                               | `cordis-fs` (non-wasm deps)                                                                                                                                                                                                                                                           |
|    55 | `ntex`                | `"4.13.2"`, `default-features = false`                                                                                              | `cordis-http` (non-wasm deps), `cordis-server` (non-wasm deps)                                                                                                                                                                                                                        |
|    56 | `ntex-httparse`       | `"2.5.1"`                                                                                                                           | `cordis-http` (non-wasm deps)                                                                                                                                                                                                                                                         |
|    57 | `percent-encoding`    | `"2"`                                                                                                                               | `cordis-fs` (deps), `cordis-http` (deps), `cordis-server` (deps)                                                                                                                                                                                                                      |
|    58 | `postcard`            | `"1.2.0"`, `default-features = false`, `["alloc"]`                                                                                  | `cordis-integrity`, `cordis-logger`, `cordis-package-wasm`, `cordis-ssr` (deps); `cordis-cli`, `cordis-core`, `cordis-package-sdk`, `cordis-spec`, `cordis-timer` (dev-deps)                                                                                                          |
|    59 | `rcgen`               | `"0.14"`, `default-features = false`, `["aws_lc_rs", "pem"]`                                                                        | `cordis-server` (non-wasm dev-deps)                                                                                                                                                                                                                                                   |
|    60 | `rustix`              | `"1.1"`, `default-features = false`, `["fs"]`                                                                                       | `cordis-fs` (unix deps), `cordis-integrity` (unix deps)                                                                                                                                                                                                                               |
|    61 | `rustls`              | `"0.23"`, `default-features = false`, `["aws-lc-rs", "std", "tls12"]`                                                               | `cordis-http` (non-wasm deps)                                                                                                                                                                                                                                                         |
|    62 | `rustls-native-certs` | `"0.8"`                                                                                                                             | `cordis-http` (non-wasm deps)                                                                                                                                                                                                                                                         |
|    63 | `rustls-webpki`       | `"0.103"`, `default-features = false`, `["alloc"]`                                                                                  | `cordis-http` (opt `tls` non-wasm deps)                                                                                                                                                                                                                                               |
|    64 | `saphyr-parser`       | `"0.0.6"`                                                                                                                           | `cordis-cli` (non-wasm deps — YAML event parser)                                                                                                                                                                                                                                      |
|    65 | `serde`               | `"1.0.230"`, `default-features = false`, `["alloc", "derive"]`                                                                      | All 13 crates (deps)                                                                                                                                                                                                                                                                  |
|    66 | `serde_json`          | `"1"`, `default-features = false`, `["alloc"]`                                                                                      | `cordis-cli` (non-wasm opt deps + dev-deps), `cordis-http` (opt `json`), `cordis-integrity` (opt `attestation` + dev-deps), `cordis-logger` (opt `json` + dev-deps), `cordis-package-sdk` (opt `json`), `cordis-package-wasm` (opt `wasi-cloud` + dev-deps), `cordis-server` (opt `json`), `cordis-ssr` (opt `json` + dev-deps); `cordis-fs`, `cordis-template` (dev-deps) |
|    67 | `serde_urlencoded`    | `"0.7"`                                                                                                                             | `cordis-http` (deps), `cordis-server` (deps)                                                                                                                                                                                                                                          |
|    68 | `socket2`             | `"0.6.7"`, `features = ["all"]`                                                                                                     | `cordis-http` (non-wasm deps)                                                                                                                                                                                                                                                         |
|    69 | `strsim`              | `"0.11"`                                                                                                                            | `cordis-cli` (non-wasm deps — Levenshtein command/flag suggestions)                                                                                                                                                                                                                   |
|    70 | `tokio`               | `"1.54.2"`                                                                                                                          | `cordis-cli`, `cordis-core`, `cordis-fs`, `cordis-http`, `cordis-package-wasm`, `cordis-server`, `cordis-ssr`, `cordis-template`, `cordis-timer` (deps + dev-deps); `cordis-logger` (non-wasm dev-deps)                                                                               |
|    71 | `toml`                | `"1.2"`, `default-features = false`, `["parse", "serde"]`                                                                           | `cordis-cli` (non-wasm deps — Cargo.toml & Cargo.lock policy inspection)                                                                                                                                                                                                              |
|    72 | `url`                 | `"2.5"`                                                                                                                             | `cordis-cli` (non-wasm deps), `cordis-fs`, `cordis-http`, `cordis-package-wasm` (non-wasm deps), `cordis-server`; `cordis-template` (dev-deps)                                                                                                                                        |
|    73 | `webpki-roots`        | `"1.0"`                                                                                                                             | `cordis-http` (non-wasm deps)                                                                                                                                                                                                                                                         |
| 74–82 | `wasmtime`            | `"51.0.2"`, `default-features = false`, `["cranelift", "component-model", "async", "runtime", "std", "pooling-allocator", "cache"]` | `cordis-package-wasm` (non-wasm deps)                                                                                                                                                                                                                                                 |
|    83 | `wasmtime-wasi`       | `"51.0.2"`, `default-features = false`, `["p2"]`                                                                                    | `cordis-package-wasm` (non-wasm deps)                                                                                                                                                                                                                                                 |
|    84 | `wat`                 | `"1"`                                                                                                                               | `cordis-cli` (non-wasm dev-deps via `wat.workspace = true`), `cordis-package-wasm` (non-wasm dev-deps via `wat.workspace = true`)                                                                                                                                                     |
|    85 | `wit-bindgen`         | `"0.61.1"`, `default-features = false`, `["macros", "realloc"]`                                                                     | `cordis-package-sdk` (wasm32 deps)                                                                                                                                                                                                                                                    |
|    86 | `zeroize`             | `"1.9"`, `default-features = false`, `["alloc", "serde"]`                                                                           | `cordis-http`, `cordis-integrity`, `cordis-server` (deps)                                                                                                                                                                                                                             |
|    87 | `zstd`                | `"0.14.5"`                                                                                                                          | `cordis-http` (non-wasm deps)                                                                                                                                                                                                                                                         |

---

### 2.2 `rustfmt.toml` (Lines 1–11)

| Line | Setting                                     | Rationale                                                                                               |
| ---: | ------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
|    1 | `edition = "2024"`                          | Matches `[workspace.package].edition` so `rustfmt` parses Rust 2024 syntax (`let`-chains, `gen`, etc.). |
|    2 | `style_edition = "2024"`                    | Applies Rust 2024 formatting rules (consistent import sorting, etc.).                                   |
|    3 | `newline_style = "Unix"`                    | Enforces LF line endings across all OSes, matching `.oxfmtrc.json`.                                     |
|    4 | `max_width = 200`                           | Wide line budget to keep compact Rust expressions and match arms on single lines.                       |
|    5 | `tab_spaces = 2`                            | Compact 2-space indentation matching the JS/TS/YAML style in `.oxfmtrc.json`.                           |
|    6 | `use_small_heuristics = "Max"`              | Allows single-line structs, chains, and function calls up to `max_width`.                               |
|    7 | `fn_params_layout = "Compressed"`           | Packs multiple function parameters per line instead of one-per-line vertical expansion.                 |
|    8 | `use_field_init_shorthand = true`           | Rewrites `foo: foo` to `foo` in struct literals.                                                        |
|    9 | `use_try_shorthand = true`                  | Rewrites `try!(expr)` to `expr?`.                                                                       |
|   10 | `short_array_element_width_threshold = 200` | Allows array literals up to 200 chars to use compact horizontal layout.                                 |

---

### 2.3 `rust-toolchain.toml` (Lines 1–5)

- **Line 1–2 (`channel = "1.100.1"`)**: Pins the exact Rust compiler version matching `Cargo.toml:8` (`rust-version = "1.100.1"`).
- **Line 3 (`components = ["rustfmt", "clippy"]`)**: Ensures formatting and lint tooling are always installed with the toolchain.
- **Line 4 (`targets = ["wasm32-unknown-unknown", "wasm32-wasip2"]`)**: Installs both bare-metal WASM (for library/SDK checks) and WASI Preview 2 (for Component Model plugin compilation and tests).
- **CI Integration**: `.github/workflows/rust.yml` and `.github/workflows/build.yml` extract `channel`, `components`, and `targets` directly from `rust-toolchain.toml` using `awk`, keeping CI and local dev strictly in lockstep.

---

### 2.4 `scripts/rust-test-no-sleep.mjs` (Lines 1–206)

#### Imports & File Discovery (Lines 1–43)

- **Lines 1–2**: Imports only `node:fs` and `node:path` (zero npm dependencies, runs cleanly under bare `node`).
- **`collectRsFiles(dir, out)` (Lines 4–14)**: Recursively walks `dir`, appending normalized forward-slash paths (`split(path.sep).join('/')`) for every regular file ending in `.rs`. Returns early if `dir` does not exist.
- **`collectDefaultTestFiles()` (Lines 16–25)**: Iterates direct subdirectories of `crates/`, calls `collectRsFiles(crates/<crate>/tests, files)` for each, deduplicates via `Set`, and returns a deterministically sorted array.
- **`collectArgFiles(args)` (Lines 27–39)**: Uses `fs.statSync(target)` on each CLI argument; recurses with `collectRsFiles` if a directory is passed, or includes regular files directly.
- **CLI Argument Handling (Lines 41–43)**: Strips a leading `--` separator if passed (e.g., via `yarn rust:test:no-sleep -- file.rs`) and delegates to `collectArgFiles` or `collectDefaultTestFiles`.

#### Rust Source Stripper `stripRust(src)` (Lines 45–138)

Replaces all comments and string/char literals with spaces while preserving `\n` characters so line indices in `codeLines` match `rawLines` 1-to-1:

- **Line comments (`//...`, Lines 52–56)**: Replaces characters up to `\n` with spaces.
- **Nested block comments (`/* ... */`, Lines 57–74)**: Tracks `depth` to handle Rust's nested block comments (`/* /* */ */`), preserving `\n`.
- **Raw / byte-raw / C-raw strings (`r#"..."#`, `br#"..."#`, `cr#"..."#`, Lines 75–99)**: Checks that the prefix is not preceded by a word character (`!/\w/.test(src[i - 1])`), scans arbitrary `#` counts in a zero-alloc `while (src[k] === '#')` loop, and scans until the closing `"` + matching `#` count while preserving newlines.
- **Normal / byte / C string literals (`"..."`, Lines 100–115)**: Handles backslash escapes (`\"`, `\\`, line-continuation `\\\n`) and replaces interior characters with spaces while preserving newlines.
- **Char literals (`'a'`, `'\n'`, `'\''`, `'\x7f'`, `'\u{...}'`, Lines 116–131)**: Uses constant `Q = "'"` (line 45). For escaped char literals (`n === '\\'`), searches for the closing quote starting at `i + 3` (`src.indexOf(Q, i + 3)`) so `'\''` and `b'\''` are stripped cleanly while Rust lifetimes (`'a`, `'static`) remain untouched.

#### Main Scan Loop & Scope Tracking (Lines 140–205)

- **State per file (Lines 141–150)**: Splits `raw` and `stripRust(raw)` on `/\r?\n/`. Tracks `braceDepth`, `pendingPaused`, `pendingDepth`, `pausedDepth`, `attr`, and `attrDepth`.
- **Attribute & Brace State Machine (Lines 154–189)**:
  - On closing `]` (`attrDepth === 0`, lines 162–170): if `attr` matches `/^#\[\s*(?:::)?tokio::test\b/`, sets `pendingPaused = /\bstart_paused\s*=\s*true\b/.test(attr)` and `pendingDepth = braceDepth`. If it matches `/^#\[\s*(?:core::prelude::v1::)?test\b/`, clears `pendingPaused`.
  - On `{` (lines 178–184): if `pendingPaused && braceDepth === pendingDepth`, activates `pausedDepth = braceDepth` and `pausedOnLine = true` before incrementing `braceDepth`.
  - On `}` (lines 185–188): decrements `braceDepth` (clamped at 0); if `braceDepth <= pausedDepth`, exits paused scope (`pausedDepth = -1`).
- **Violation Detection (Lines 190–195)**:
  - Matches `/(?<![\w.])sleep\s*\(/` (excluding `fn sleep(`), always rejecting `thread::sleep(` and rejecting any other `sleep(` outside a paused `tokio::test` (`!pausedOnLine`).
- **Exit Behavior (Lines 199–205)**: Prints all violations to `stderr` with remediation guidance and exits with code `1` if `bad.length > 0`, otherwise exits `0`.

---

## Part 3 — Exaggerated / Redundant Code Findings

All three `scripts/rust-test-no-sleep.mjs` findings from the initial audit have been resolved on `main`:

- **Resolved**: Added `collectArgFiles` with `fs.statSync` directory recursion, replaced the 16-char raw-string slice/regex with a zero-alloc `while` loop supporting arbitrary `#` counts, and fixed escaped single-quote char literals (`'\''` / `b'\''`) by scanning from `i + 3`.
- **Note on `Cargo.toml` vs `crates/cordis-cli/Cargo.toml`**: `crates/cordis-cli/Cargo.toml` intentionally lists `serde_json` in both `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]` (optional via `json`) and `[dev-dependencies]` so `--no-default-features` tests can still parse `env_expansion_parity.json`.
