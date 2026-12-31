# `crates/cordis-integrity` — Attestation (`src/attestation/*`)

Covers all 6 files under `src/attestation/` (gated under `#[cfg(feature = "attestation")]`):
- `src/attestation/mod.rs` (421 lines)
- `src/attestation/dsse.rs` (228 lines)
- `src/attestation/in_toto.rs` (263 lines)
- `src/attestation/slsa.rs` (437 lines)
- `src/attestation/value.rs` (656 lines)
- `src/attestation/vsa.rs` (327 lines)

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

```text
src/attestation/
├── mod.rs      (421 lines) Dual-format serialize macro, strict base64 validator, bounded seeds, ledger anchoring
├── dsse.rs     (228 lines) DsseEnvelope, DsseSignature, dsse_pae, ML-DSA-65 signing/verification
├── in_toto.rs  (263 lines) InTotoStatement<P>, InTotoPredicate trait, ResourceDescriptor
├── slsa.rs     (437 lines) SlsaProvenanceV1, SlsaProvenancePolicy, RFC 3339 validator, verify_slsa_provenance_v1_at
├── value.rs    (656 lines) AttestationValue (lossless JSON/Postcard tree with exact JSON byte budget)
└── vsa.rs      (327 lines) SlsaVerificationSummaryV1, SlsaVsaPolicy, verify_slsa_vsa_v1_at
```

### Internal Data Flow
```text
DsseEnvelope (dsse.rs)
  ├── PAE: "DSSEv1 <type_len> <payloadType> <payload_len> <payload>"
  ├── ML-DSA-65 context: "cordis:integrity:dsse:v1" + TrustStore role/window/revocation
  └── payload -> InTotoStatement<P> (in_toto.rs)
        ├── subject: Vec<ResourceDescriptor> (requires >=1 digest, BLAKE3 artifact verification)
        └── predicate:
              ├── SlsaProvenanceV1 (slsa.rs) -> verified by SlsaProvenancePolicy (fail-closed)
              ├── SlsaVerificationSummaryV1 (vsa.rs) -> verified by SlsaVsaPolicy (fail-closed)
              └── AttestationValue (value.rs) -> externalParameters / internalParameters / annotations
  └── (cfg(feature = "ledger")) anchor_verified_{dsse_envelope, slsa_provenance, slsa_vsa} -> IntegrityLedger
```

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/attestation/mod.rs` (lines 1–421)
- **`impl_dual_format_serialize!` macro** (`24-64`):
  - Solves a classic Serde dual-format pitfall: JSON (`is_human_readable() == true`) omits `None` / empty `Vec` / empty `BTreeMap` fields to match official in-toto/SLSA JSON schemas, whereas Postcard (`is_human_readable() == false`) is positional and MUST serialize every field unconditionally.
- **Local Serde seeds** (`66-140`): `BoundedStrSeed` and `OptionSeed` (see Part 3 Finding 1).
- **Single-pass strict standard Base64 validator** (`142-212`):
  - `validate_standard_base64(input, max_decoded_bytes, kind)`: Validates length multiple of 4, alphabet (`A-Za-z0-9+/`), canonical trailing `=` padding, non-zero trailing pad bits (rejects malleable base64), and decoded byte limit — without allocating a decoded `Vec<u8>`.
- **Shared string/map validators** (`214-274`): `StrMapLimits`, `validate_str_bound`, `validate_str_map` (enforces entry count, non-empty keys, key byte limit, value byte limit).
- **Ledger anchoring (`#[cfg(feature = "ledger")]`)** (`276-421`):
  - `DSSE_ATTESTATION_LEDGER_KIND = "cordis.attestation.dsse.v1"`.
  - `anchor_verified_dsse_envelope`, `anchor_verified_slsa_provenance`, `anchor_verified_slsa_vsa`: Verify signature + policy first, then append `env.digest()` (which hashes only `payload_type` + decoded `payload`, making the ledger anchor invariant to signature reordering or junk signatures).

### 2.2 `src/attestation/dsse.rs` (lines 1–228)
- **Constants**: `DSSE_SIGNING_CONTEXT = b"cordis:integrity:dsse:v1"`, `MAX_DSSE_ENVELOPE_BYTES = 1 MiB`, `MAX_DSSE_PAYLOAD_BYTES = 512 KiB`, `MAX_DSSE_SIGNATURES = 16`, `MAX_DSSE_PAYLOAD_TYPE_BYTES = 256`, `MAX_DSSE_KEYID_BYTES = 64`.
- **`dsse_pae(payload_type, payload) -> Vec<u8>`**: Exact DSSE v1 Pre-Authentication Encoding (`DSSEv1 <len> <type> <len> <payload>`).
- **`DsseEnvelope`**:
  - `sign` / `sign_deterministic` / `sign_statement` / `sign_statement_deterministic`.
  - `verify_with_key` and `verify_with_trust_store_for_role_at` (supports multi-signature fallback: skips untrusted/malformed signatures and succeeds if any trusted signature with the required role verifies; preserves `RevokedKey`/`UnauthorizedRole`/`NotYetValid`/`Expired` if no signature succeeds).
  - `digest() -> Result<Blake3Hash, IntegrityError>`: Domain-separated BLAKE3 over `payload_type` + decoded `payload` (signature-independent).
  - `to_json` / `from_json` (enforces `MAX_DSSE_ENVELOPE_BYTES` before JSON parsing) and `decode_statement` / `decode_typed_statement`.

### 2.3 `src/attestation/in_toto.rs` (lines 1–263)
- **Constants**: `IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"`, `IN_TOTO_STATEMENT_V1_TYPE = "https://in-toto.io/Statement/v1"`, `MAX_IN_TOTO_SUBJECTS = 64`, `MAX_IN_TOTO_DIGESTS_PER_SUBJECT = 16`, `MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES = 64 KiB`, `MAX_IN_TOTO_DESCRIPTOR_URI_BYTES = 2048`, `MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS = 32`, `MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES = 128`, `MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES = 16 KiB`.
- **`ResourceDescriptor`**: `name`, `uri`, `digest: BTreeMap<String, String>`, `download_location`, `media_type`, `content` (base64), `annotations: Option<BTreeMap<String, AttestationValue>>`.
  - **Split validation**: `validate_digests()` (strict, for `subject` — requires non-empty `digest`) vs `validate_descriptor()` (for `resolvedDependencies`/`builderDependencies`/`byproducts` — requires at least one of `uri`, non-empty `digest`, or non-empty `content`).
  - Validates algorithm names (lowercase-initial ASCII alnum/camelCase like `gitCommit`, `dirHash`, `blake3`, `sha256`, `sha384`, `sha512`) and exact lowercase hex lengths per known algorithm.
  - `verify_blake3(artifact_bytes)`: Constant-time BLAKE3 comparison returning `DigestMismatch` on mismatch.
- **`InTotoStatement<P>` & `InTotoPredicate`**: Validates `_type`, non-empty unique subject names, bounded counts, and `verify_subject_blake3(name: Option<&str>, bytes)` (requires explicit name when statement has multiple subjects).

### 2.4 `src/attestation/slsa.rs` (lines 1–437)
- **Constants**: `SLSA_PROVENANCE_V1_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"`, `MAX_SLSA_PARAMETER_ENTRIES = 64`, `MAX_SLSA_PARAMETER_KEY_BYTES = 128`, `MAX_SLSA_PARAMETERS_BYTES = 64 KiB`.
- **RFC 3339 parser (`validate_rfc3339_timestamp`)** (`48-108`): Validates `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)` including leap-year day counts via calendar logic and offset bounds (`-23:59..=+23:59`).
- **Types**: `SlsaProvenanceV1`, `SlsaBuildDefinition`, `SlsaRunDetails`, `SlsaBuilder`, `SlsaBuildMetadata`.
- **`SlsaProvenancePolicy`** (`242-437`):
  - **Fail-closed by default**: Rejects if `allowed_builders` or `allowed_build_types` is empty unless explicitly opted out via `.allow_any_builder()` / `.allow_any_build_type()`.
  - Supports `require_source_uri`, `require_dependency_digest(uri, alg, hex)` (enforces `.all()` semantics across duplicate-URI descriptors to prevent split-entry bypasses), `require_builder_dependency_digest`, `require_builder_version`, `require_external_parameter`.
  - `verify_slsa_provenance_v1_at`: End-to-end DSSE verify -> typed statement decode -> subject BLAKE3 check -> policy verify.

### 2.5 `src/attestation/value.rs` (lines 1–656)
- **`AttestationValue`**: Lossless dual JSON/Postcard value enum (`Null`, `Bool(bool)`, `Int(i64)`, `Uint(u64)`, `Float(f64)`, `String(String)`, `Array(Vec<AttestationValue>)`, `Object(BTreeMap<String, AttestationValue>)`).
- **Hardening**:
  - `MAX_ATTESTATION_VALUE_DEPTH = 16`.
  - Rejects non-finite floats (`NaN`, `±Inf`) on construction, JSON conversion, and Postcard/JSON deserialization.
  - `validate_json_byte_budget(max_bytes, kind)`: Computes the exact UTF-8 JSON-encoded byte length (including escape sequences like `\u0000`, `\"`, `\\`, and decimal integer widths) *without* allocating a serialized JSON string, failing immediately if the budget is exceeded.
  - `try_from_json_object`: Converts `serde_json::Value::Object` into `BTreeMap<String, AttestationValue>` while enforcing depth and finiteness.

### 2.6 `src/attestation/vsa.rs` (lines 1–327)
- **Constants**: `SLSA_VSA_V1_PREDICATE_TYPE = "https://slsa.dev/verification_summary/v1"`, `MAX_VSA_VERIFIED_LEVELS = 16`, `MAX_VSA_LEVEL_BYTES = 128`, `MAX_VSA_DEPENDENCY_LEVELS = 64`, `MAX_VSA_RESOURCE_URI_BYTES = 2048`.
- **Types**: `SlsaVerificationSummaryV1` (`verifier`, `time_verified`, `resource_uri`, `policy`, `input_attestations`, `verification_result`, `verified_levels`, `dependency_levels`, `slsa_version`), `SlsaVsaVerifier`, `SlsaVsaPolicyRef`.
- **`SlsaVsaPolicy`**: Fail-closed verifier (`allowed_verifiers`, `required_policy_uri`, `required_resource_uri`, `required_levels`, `required_dependency_levels`, `require_passed_result`, `require_verifier_version`). `verify_slsa_vsa_v1_at` runs full DSSE + subject + policy verification.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **Duplicated `BoundedStrSeed` and `OptionSeed` in `src/attestation/mod.rs:66-140`**:
   - `src/error.rs:204-242` already defines `BoundedStrSeed`, and `src/trust_store/serde_wire.rs:60-78` already defines `OptionSeed`.
   - `src/attestation/mod.rs` re-implements both locally (~75 lines of boilerplate).
   - **Recommendation**: Reuse `crate::error::BoundedStrSeed` and promote `OptionSeed` to `crate::error` so all three modules share one implementation.

2. **Duplicated ASCII digit parser in `src/attestation/slsa.rs:34-46`**:
   - `parse_ascii_digits_u32(bytes: &[u8]) -> Option<u32>` duplicates `crate::ascii::parse_ascii_u64` (`src/ascii.rs:29-35`).
   - **Recommendation**: Replace with `crate::ascii::parse_ascii_u64(bytes).and_then(|v| u32::try_from(v).ok())` (or keep a 1-line wrapper).

3. **Stringly-typed branching in `validate_version_map` (`src/attestation/slsa.rs:110-127`)**:
   - `validate_version_map` takes `label: &'static str` and branches `if label == "SLSA builder.version"` three separate times to pick limits, even though `StrMapLimits` constants (`BUILDER_VERSION_LIMITS`, `VSA_VERIFIER_VERSION_LIMITS`) are already defined in the crate.
   - **Recommendation**: Accept `limits: &StrMapLimits` directly and delegate to `validate_str_map`, removing all string-equality branches.
