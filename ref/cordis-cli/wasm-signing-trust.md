# `crates/cordis-cli` — WASM Host, Signing & Trust Store Reference

Line-by-line reference documentation for `src/wasm_host/{mod,manifest,policy}.rs`, `src/signing/` (`mod.rs`, `keys.rs`, `policy.rs`, `wasm.rs`), and `src/trust.rs`.

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

| File                        | Lines | Role                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Communicates With                                                                                                                                            |
| --------------------------- | ----: | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `src/wasm_host/mod.rs`      |   321 | `WasmPluginTable`, `WasmPluginEntry`, `WasmDeclReloadContext`, `walk_config_objects`, `config_value_to_wire`, `wrap_component_with_wasi_http_routes`, and `pub mod wasm_bridges` (RPC adapters for `server`, `http`, `fs`, `ssr`, `template`, `kv`)                                                                                                                                                                                                                                     | Consumed by `src/include/spawn.rs`, `src/runtime/services.rs`, `src/hmr/reload.rs`, `src/dev/*`, `src/commands/*`                                            |
| `src/wasm_host/manifest.rs` |   597 | Declarative YAML manifest parser (`parse_decl_wasm_manifest`, `parse_decl_wasi_http_routes`), `load_wasm_manifest_file`, `load_confined_sidecar_manifest`, `resolve_wasm_manifest_from_preread`, `validate_decl_wasm_config`, `builtin_config_schema`, `server_service_config_schema`                                                                                                                                                                                                   | Uses `cordis_package_wasm`, `cordis_spec::SchemaType`, `src/yaml`; called by `include`, `hmr`, `builder`, `commands`                                         |
| `src/wasm_host/policy.rs`   |   433 | `ManifestCheckMode` (`Strict`/`Permissive`), `validate_manifest_policy`, `verify_wasm_bundle_envelope`, overlay immutability enforcement for signed/detached-sig artifacts, unverified-sidecar capability escalation guard                                                                                                                                                                                                                                                              | Enforces trust invariants for `include/spawn.rs`, `hmr/reload.rs`, `commands/doctor.rs`                                                                      |
| `src/signing/`              | 4 files | `KeyRole` (`Root`, `WasmPlugin`, `TrustAdmin`, `Any`), `PluginToolchain` (`Auto`, `Rust`), `PluginBuildConfig`, `BuildRunOptions`, `PluginPolicyError`, ML-DSA-65 `run_keygen`, `run_sign_wasm`, `run_verify_wasm`, `run_key_inspect`, `run_key_public`, `run_key_passwd`, v1/v2 encrypted secret key envelopes (Argon2id + XChaCha20-Poly1305), `load_secret_key`, `load_trust_store_from_paths_with_fallback`, `write_file_atomic`, `validate_wasm_plugin_path`, `validate_wit_world` | Uses `cordis_integrity`, `cordis_package_wasm`, `argon2`, `chacha20poly1305`, `getrandom`, `base64`; called by `main`, `builder`, `dev`, `trust`, `commands` |
| `src/trust.rs`              |   443 | TUF-style signed trust store operations: `run_trust_inspect`, `run_trust_add`, `run_trust_revoke`, `run_trust_rotate`, `run_trust_apply` (with monotonic version checks, role separation of duties, and atomic persistence)                                                                                                                                                                                                                                                             | Uses `cordis_integrity::SignedTrustStore`, `src/signing/` key loaders & `write_file_atomic`                                                                |

### Trust & Manifest Security Boundary

```text
cordis.yml decl + optional CLI --wasm-manifest/--wasm-inject + optional .manifest.postcard + optional .wasm.sig
        │
        ▼ (src/wasm_host/manifest.rs: confined sidecar IO, no symlinks escaping base)
   Preread bundle (wasm bytes, manifest bytes, sig bytes)
        │
        ▼ (src/wasm_host/policy.rs: ManifestCheckMode + WasmTrustPolicy)
   ├── Detached/embedded ML-DSA-65 signature present:
   │     • Verifies signature against TrustStore + plugin_name binding
   │     • Enforces overlay immutability (rejects inline/CLI widening or conflicting overrides)
   │     • Bare signed .wasm (no sidecar manifest) pins deny-all capability ceiling
   └── Unsigned (only allowed under WasmTrustPolicy::AllowUnsigned):
         • Merges inline/CLI manifest & inject overlays clamped to CLI WasmCapabilityCeiling
```

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/wasm_host/mod.rs` (Lines 1–321)

- **`WasmPluginTable`**: `Arc<Mutex<HashMap<PathBuf, WasmPluginEntry>>>` tracking all currently mounted declarative WASM plugins (path, `CoreComponent`, `Arc<WasmPluginManifest>`, `WasmPluginObserver`, optional `WasmDeclReloadContext`). Synced into `WasmHmr` by `src/dev/mod.rs::sync_hmr_wasm_plugins`.
- **`walk_config_objects(root, keys, visitor)`**: Generic recursive walker across `plugins` / `wasm_plugins` / `wasmPlugins` arrays and nested `cordis:group` blocks, passing `(decl, object, disabled)` to `visitor`. Reused by `src/commands/mod.rs` and `src/dev/watch.rs`.
- **`config_value_to_wire(val: &ConfigValue)`**: Validates and converts YAML `ConfigValue` into `cordis_package_wasm::WasmPluginConfig` wire bytes (`postcard`) before passing to `guest.apply`.
- **`wrap_component_with_wasi_http_routes(comp, observer, routes)`**: Wraps a `wasi:http/proxy` component so that when its fiber activates, every declared `{ method, path }` route is registered on `@cordisjs/server` and automatically unregistered on fiber disposal/HMR reload.
- **`pub mod wasm_bridges`**:
  - Implements host-side `WasmRpcService` bridges for `server` (route registration + streaming body close on host abort), `http` (outbound requests honoring `allow_loopback_http`), `fs` (confined virtual FS ops), `ssr` (`SsrBridge` slot registration with output-size caps and priority ordering), `template` (`render_template` with re-entrancy & slot resolution), and `kv` (`list_keys`/prefix enforcing caller `max_payload_bytes`).

### 2.2 `src/wasm_host/manifest.rs` (Lines 1–597) & `src/wasm_host/policy.rs` (Lines 1–433)

- **`parse_decl_wasm_manifest(decl)`**: Supports both snake_case and camelCase YAML keys (`allowed_provides`, `allowedProvides`, `max_provided_services`, `allowed_events`, `allowed_kv_stores`, `allowed_variables`, `config_schema`, `limits`, `wasi`, `inject`, `signature`), hex signature decoding, shorthand `config_schema` types, and strict rejection of unknown `limits`/`wasi` fields.
- **`load_confined_sidecar_manifest(wasm_path, base_dir)`**: Uses `cordis_package_wasm::manifest::sidecar_io` to read `.manifest.postcard` without following symlinks outside `base_dir`.
- **`builtin_config_schema(service: Option<&str>)`** & **`server_service_config_schema()`** (Lines 90–167): Supplies `SchemaType` definitions for `cordis schema` (root config and per-service schemas for `@cordisjs/{server,http,ssr,template,timer,fs,logger}`).
- **`policy.rs` Verification Rules**:
  - `verify_wasm_bundle_envelope(store, path, wasm_bytes, envelope, sidecar_manifest, expected_name, mode)`: Verifies ML-DSA-65 signature over WASM digest + canonical manifest digest + `plugin_name` binding. Rejects renamed artifacts, tampered manifests, or role-mismatched keys.
  - `validate_manifest_policy(loader, manifest)`: Enforces loader resource limits and capability ceilings.
  - Enforces that unverified sidecar manifests cannot escalate capabilities or `profile`, and detached-signature plugins reject conflicting inline/CLI overlays in both `Strict` and `Permissive` modes.

### 2.3 `src/signing/` (`mod.rs`, `keys.rs`, `policy.rs`, `wasm.rs`)

- **Key Roles & Separation of Duties**:
  - `KeyRole`: `Root`, `WasmPlugin`, `TrustAdmin`, `Any`. Ephemeral dev keys generated by `cordis dev` are scoped strictly to `WasmPlugin`.
- **Encrypted Secret Key Envelopes (v1 & v2)**:
  - **v2 (default for `--encrypt`)**: Argon2id KDF (`ARGON2_DEFAULT_M_COST`, `ARGON2_DEFAULT_T_COST`, `ARGON2_DEFAULT_P_COST`) + 24-byte random nonce + XChaCha20-Poly1305 AEAD with versioned AAD binding envelope header fields; varint-prefixed binary framing rejecting malformed/overlong prefixes.
  - **v1 (legacy read-compat)**: Supported on decrypt and transparently upgraded to v2 via `cordis key passwd`.
- **Key Sources & CI Ergonomics**:
  - `read_secret_key_source_bytes`: Supports file path, `-` (stdin), or `--key-env [ENV_VAR]` (default `CORDIS_SIGNING_KEY` / base64 or raw file bytes).
  - `resolve_passphrase`: Reads passphrase from `--password-stdin` or `CORDIS_KEY_PASSWORD` (`DEFAULT_KEY_PASSWORD_ENV`).
- **Commands**:
  - `run_keygen`: Generates ML-DSA-65 keypair, optionally encrypts secret key, writes `.sk` (`0o600` on Unix) and `.pk` atomically, and optionally bootstraps a role-scoped trust store (`--out-trust-store`).
  - `run_sign_wasm` & `run_verify_wasm`: Signs/verifies `.wasm` components (automatically binding confined sidecar `.manifest.postcard` and resolved `plugin_name`), writing `.wasm.sig` atomically.
  - `run_key_inspect`, `run_key_public`, `run_key_passwd`: Inspects key metadata/encryption version/key ID, derives `.pk` from `.sk`, and rotates passphrase (upgrading v1 → v2).
- **`write_file_atomic(dest, bytes, label)`**: Creates parent directories via `create_dir_all_nofollow`, writes to a sibling temp file with safe permissions, and atomically renames into place. Shared by `builder`, `commands/wit_schema.rs`, and `trust.rs`.
- **`validate_wasm_plugin_path` & `validate_wit_world`**: Rejects forbidden native library extensions (`.so`, `.dylib`, `.dll`, `.node`) and restricts `--world` to `SUPPORTED_WIT_WORLDS` (`plugin`, `wasi-http`, `wasi-cloud`).

### 2.4 `src/trust.rs` (Lines 1–443)

Implements offline/online TUF-style signed trust store lifecycle on top of `cordis_integrity::SignedTrustStore`:

- **`run_trust_inspect(path, json)`**: Decodes and summarizes trust store version, expiration, root/admin/plugin keys, and revoked key IDs.
- **`run_trust_add(opts)`**: Adds a public key with an explicit `KeyRole`, increments store version, signs with an authorized root/admin secret key, and writes atomically (validating before writing `--out`).
- **`run_trust_revoke(opts)`**: Revokes a key by hex key ID (rejecting self-lockout / malformed hex), increments version, re-signs, and writes atomically.
- **`run_trust_rotate(opts)`**: Atomically adds a replacement key and revokes the old key in a single version bump; rejects conflicting `--password-stdin` + `--key -`.
- **`run_trust_apply(opts)`**: Verifies a candidate signed trust store update against the currently trusted store (monotonic version, valid quorum/role signature, no rollback) before atomically replacing the target store file.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **`src/trust.rs:391–393` — Inline passphrase resolution duplicating `signing::resolve_passphrase`**
   - **Finding**: `trust.rs` manually checks `DEFAULT_KEY_PASSWORD_ENV` and `read_passphrase_stdin` inline instead of calling `crate::signing::resolve_passphrase`.
   - **Recommendation**: Make `signing::resolve_passphrase` `pub(crate)` and reuse it directly in `trust.rs`.

2. **`src/signing/keys.rs` — AEAD AAD construction & secret-key source labeling (resolved via `build_v2_aad`)**
   - **Finding**: `encrypt_secret_key_envelope` and `decrypt_secret_key_envelope` repeat the AAD argument assembly, and `secret_key_source_label` (lines 825–831) duplicates source-description formatting already computed in `read_secret_key_source_bytes` (lines 539–559).
   - **Recommendation**: Extract a small `build_v2_aad(header)` helper and return `(bytes, label)` directly from `read_secret_key_source_bytes`.

3. **`src/wasm_host/manifest.rs:90–167` — Hand-reconstructed `cordis-server` middleware schemas**
   - **Finding**: `server_service_config_schema()` manually mirrors `acl`, `cors`, `rate_limit`, `static_files`, and `tracing` config schemas from `cordis-server`, risking drift whenever `cordis-server` adds or renames a middleware option.
   - **Recommendation**: Move schema generation into `cordis-server` (or `cordis-spec`) and import it in `cordis-cli`.
