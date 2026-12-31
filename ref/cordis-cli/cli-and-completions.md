# `crates/cordis-cli` — CLI Parser & Shell Completions Reference

Line-by-line reference documentation for `src/cli/mod.rs` (417 lines), `src/cli/parse.rs` (298 lines), `src/cli/rt/mod.rs` (787 lines), `src/cli/rt/helpers.rs` (382 lines), and `src/completions.rs` (483 lines).

---

## Part 1 — Directory, File & Branch Hierarchy + Communication

| File                    | Lines | Role                                                                                                                                                                                                                                                                                                                        | Communicates With                                                                                                                               |
| ----------------------- | ----: | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/cli/mod.rs`        |   417 | Authoritative `CMD_SPECS` (22 commands), `OptionSpec` / `OptKind`, `Command` enum, per-command `*Options` structs, `ColorMode`, `CliOutputOptions`, `find_command`, `find_closest_match`, `show_command_list`, `show_command_help`                                                                                          | Re-exported by `src/lib.rs`; consumed by `src/main.rs`, `src/completions.rs`, `src/commands/*`, `src/builder/*`, `src/dev/*`, `src/scaffold.rs` |
| `src/cli/parse.rs`      |   298 | Global option extractor (`extract_global_options`), top-level `parse_args` router, flag/short-cluster tokenizer, `validate_wasm_build_target`, `validate_open_path`, `parse_cli_config_value`                                                                                                                               | Calls `src/cli/rt/*`; uses `cordis_spec::value::ConfigValue` and `src/yaml` scalar parser                                                       |
| `src/cli/rt/mod.rs`     |   787 | Per-command option parsers (`parse_run_like`, `parse_dev`, `parse_build`, `parse_check`, `parse_config`, `parse_doctor`, `parse_graph`, `parse_info`, `parse_init`, `parse_keygen`, `parse_key`, `parse_sign_wasm`, `parse_verify_wasm`, `parse_trust`, `parse_manifest`, `parse_wit`, `parse_schema`, `parse_completions`) | Calls `src/cli/rt/helpers.rs`, `src/config`, `src/signing`, `src/trust`, `src/scaffold`, `src/completions`                                      |
| `src/cli/rt/helpers.rs` |   382 | Shared flag-parsing helpers (env options, `--config key=val`, `--wasm`, `--trust-key`, `--log-rotate`, `--variable`, `discover_config_path` ancestor walk, `--key-env` lookahead)                                                                                                                                           | Uses `cordis_logger` rotation validation, `src/env::EnvLoadOptions`, `src/signing`                                                              |
| `src/completions.rs`    |   483 | Generates completion scripts for `Shell::{Bash, Zsh, Fish, PowerShell}` directly from `CMD_SPECS` and `GLOBAL_OPT_SPECS`                                                                                                                                                                                                    | Invoked by `cordis completions <shell>` via `src/main.rs`                                                                                       |

### Data Flow

```text
raw argv ─► extract_global_options() ─► GlobalOptions { cwd, output, help, version } + remaining argv
                                                │
                                                ▼
                                    parse_args(remaining, base_cfg)
                                      ├── resolves command via find_command() (or find_closest_match() hint)
                                      ├── expands short-flag clusters (-qw -> -q -w)
                                      └── dispatches to src/cli/rt/mod.rs::parse_*()
                                                │
                                                ▼
                                           Command enum ─► src/main.rs dispatch
```

---

## Part 2 — Dependencies, Functions, Constants, Interconnections & Line-by-Line Rationale

### 2.1 `src/cli/mod.rs` (Lines 1–417)

- **Types & Enums**:
  - `ColorMode` (`Auto`, `Always`, `Never`): `should_color_stdout()` / `should_color_stderr()` respect `NO_COLOR`, `CLICOLOR_FORCE`, and `std::io::IsTerminal`.
  - `CliOutputOptions { quiet: bool, verbose: bool, color: ColorMode }`: Threaded into `WorkerConfig::apply_output_log_level`, `BuildExec`, `DevExec`, `ScaffoldOptions`, and `main.rs`.
  - `GlobalOptions { cwd: Option<String>, output: CliOutputOptions, help: bool, version: bool }`.
  - `ConfigFormat` (`Yaml`, `Json`, `Postcard`), `GraphFormat` (`Dot`, `Mermaid`, `Postcard`), `ManifestAction` (`Compile`, `Inspect`, `Validate`), `KeyAction` (`Inspect`, `PublicKey`, `Passwd`), `TrustAction` (`Inspect`, `Add`, `Revoke`, `Rotate`, `Apply`).
  - Per-command option structs: `BuildOptions`, `DevOptions`, `CheckOptions`, `ConfigOptions`, `DoctorOptions`, `GraphOptions`, `InfoOptions`, `KeygenOptions`, `SignWasmOptions`, `VerifyWasmOptions`, `WitOptions`, `SchemaOptions`.
  - `Command` enum: 21 executable variants covering every subcommand plus `Help`, `CommandHelp(String)`, and `Version`.
- **Command Specification Table**:
  - `OptKind` (`Bool`, `Value(&'static str)`, `Enum(&'static [&'static str])`, `Path`, `Dir`) drives both help text and shell completion value hints.
  - `OptSpec { long, short, arg, kind, desc }` and `CmdSpec { name, aliases, summary, usage, args, opts, examples }`.
  - `GLOBAL_OPT_SPECS`: `-C/--cwd`, `-q/--quiet`, `-v/--verbose`, `--color`, `-h/--help`, `-V/--version`.
  - `CMD_SPECS` (Lines 357–380): 22 entries (index 0 = root `cordis` spec, indices 1..=21 = `run`, `start`, `dev`, `build`, `check`, `config`, `doctor`, `graph`, `info`, `init`, `keygen`, `key`, `sign-wasm`, `verify-wasm`, `trust`, `manifest`, `wit`, `schema`, `completions`, `help`, `version`), with aliases (`validate` → `check`, `create` → `init`, `completion` → `completions`, `sign` → `sign-wasm`, `verify` → `verify-wasm`).
- **Lookup & Help Functions**:
  - `cmd_index(name: &str) -> Option<usize>` (Lines 89–115): Fast `match` mapping canonical names and aliases to `CMD_SPECS` indices.
  - `find_command(name: &str) -> Option<&'static CmdSpec>`: Case-insensitive lookup via `cmd_index`.
  - `find_closest_match<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str>`: Computes Levenshtein edit distance (threshold `<= 2` or `<= len / 3`) for typo suggestions ("Did you mean ...?"). Also reused by `src/scaffold.rs:138`.
  - `show_command_list() -> String` and `show_command_help(name: &str) -> Option<String>`: Formats aligned usage, aliases, arguments, options, and examples from `CMD_SPECS`.

### 2.2 `src/cli/parse.rs` (Lines 1–298)

- **`extract_global_options(args: &[String]) -> Result<(GlobalOptions, Vec<String>), String>`**:
  - Single-pass scan stopping at `--` (preserving `--` and everything after it for subcommand/passthrough handling).
  - Recognizes `-C`/`--cwd`, `-q`/`--quiet`, `-v`/`--verbose`, `--color[=auto|always|never]`, `-h`/`--help`, `-V`/`--version`, plus clustered short flags (e.g., `-qv`).
  - Carefully skips values belonging to subcommand value-taking flags so `-v` or `-h` inside a flag value is not misread as a global flag.
  - Rejects conflicting `--quiet` + `--verbose`.
- **`parse_args(args: &[String], base_cfg: WorkerConfig) -> Result<Command, String>`**:
  - Handles empty args (defaults to `run` if `cordis.yml` is discovered, or `Help`), `--help`/`--version`, subcommand-first vs `help <cmd>`, unknown command error with `find_closest_match` suggestion.
  - Delegates each recognized subcommand to `src/cli/rt/mod.rs`.
- **Validators & Coercion**:
  - `validate_wasm_build_target(target: &str) -> Result<&str, String>`: Trims and enforces non-empty ASCII target triple (`[a-zA-Z0-9_-]`, no path separators or whitespace). Used by `src/builder/mod.rs` and `src/builder/validate.rs`.
  - `validate_open_path(raw: &str) -> Result<&str, String>`: Rejects NUL bytes, control chars, scheme-prefixed URLs, and protocol-relative `//` paths so `cordis dev --open <path>` cannot redirect off the local dev server origin.
  - `parse_cli_config_value(raw: &str) -> ConfigValue`: Tries `serde_json` (when `json` feature is enabled) for structured literals (`true`, `8080`, `["a","b"]`, `{"k":1}`), falling back to YAML scalar parsing (`src/yaml`) and finally raw string.

### 2.3 `src/cli/rt/mod.rs` (Lines 1–787) & `src/cli/rt/helpers.rs` (Lines 1–382)

- **`src/cli/rt/mod.rs`**:
  - Implements dedicated parsers for all 19 operational subcommands:
    - `parse_run_like` (`run`/`start`): `--daemon`, `-w/--watch`, `--in-process`, `--mode`, `--log-level`, `--log-format`, `--log-file`, `--log-rotate`, `--port`, `--host`, `--listen`, `--wasm`, `--wasm-profile`, `--wasm-manifest`, `--wasm-inject`, `--trust-key`, `--allow-unsigned-wasm`, `--allow-loopback-http`, `--variable`, `--ledger-out`, `--config`, `--env-file`, `--env-dir`, `--env-prefix`, `--no-env`, `--max-restarts`, `--restart-delay`.
    - `parse_dev`: Extends `run` flags with `--debounce`, `--hmr-port`, `--no-hmr`, `--strict-port`, `--open`, `--clear-screen`, `--skip-build`, plus build flags (`--target`, `--world`, `--release`, `-j/--jobs`, `-p/--plugin`, `--sign-key`).
    - `parse_build`: `--watch`, `--target`, `--world`, `--release`, `-j/--jobs`, `-p/--plugin`, `--sign-key`, `--allow-unsigned-wasm`, `--json`, plus env & `--config` overrides.
    - `parse_check`, `parse_config` (`--format`, `--key`, `--origins`, `--diff`, `--reveal`), `parse_doctor` (`--fix`, `--dry-run`, `--target`, `--trust-key`, `--allow-unsigned-wasm`, `--wasm`, `--json`), `parse_graph` (`--format`), `parse_info` (`--json`, `--log-level`).
    - `parse_init` (`--template`, `-f/--force`, `--ignore-existing`, `--dry-run`, `--git`, `-y/--yes`).
    - `parse_keygen` (`--out-secret`, `--out-public`, `--role`, `--out-trust-store`, `--encrypt`, `--password-stdin`, `--force`, `--json`), `parse_key` (`inspect`, `public-key`, `passwd`), `parse_sign_wasm`, `parse_verify_wasm`, `parse_trust` (`inspect`, `add`, `revoke`, `rotate`, `apply`).
    - `parse_manifest` (`compile`, `inspect`, `validate`), `parse_wit` (`export`, `--world`, `--version`, `--out`), `parse_schema` (`--service`, `--schema`, `--out`), `parse_completions` (`bash|zsh|fish|powershell`).
  - Validates mutually exclusive flag combinations early (e.g., `--password-stdin` with `--key -` stdin secret key, `--no-env` with `--env-file`, `--force` with `--ignore-existing`, `--host`/`--port` with `--listen`).
- **`src/cli/rt/helpers.rs`**:
  - `discover_config_path(start_dir: &Path) -> Option<PathBuf>`: Walks ancestor directories looking for regular files `cordis.yml` then `cordis.yaml` (skipping directories with those names).
  - `parse_key_val_pair(raw: &str, flag: &str)` for `--config key=value` and `--variable key=value`.
  - `parse_env_flag` shared across `run`, `dev`, `build`, `check`, `config`, `doctor`, `graph`, `info`.
  - `parse_key_env_lookahead`: Allows `--key-env` to take an optional explicit env-var name without greedily consuming lowercase positional arguments or hex key IDs (explicitly tested in `trust_and_encrypted_keys_tests.rs:650`).
  - `parse_listen_addr` (`host:port` / `[::1]:port` splitter) and `validate_log_rotate_spec` (delegates to `cordis_logger::RotationPolicy`).

### 2.4 `src/completions.rs` (Lines 1–483)

- **`Shell` enum (`Bash`, `Zsh`, `Fish`, `PowerShell`)**: `FromStr` accepts case-insensitive names (`bash`, `zsh`, `fish`, `powershell`, `pwsh`).
- **`generate_completions(shell: Shell) -> String`**:
  - Reads `CMD_SPECS` and `GLOBAL_OPT_SPECS` dynamically so newly added commands/flags automatically appear in generated scripts.
  - Emits shell-idiomatic completion functions (`_cordis` for Bash/Zsh, `complete -c cordis` rules for Fish, `Register-ArgumentCompleter` for PowerShell).
  - Handles subcommand-specific value completions (e.g., `OptKind::Enum` values, file/dir path completion for `OptKind::Path`/`OptKind::Dir`, nested subcommands for `key`, `trust`, `manifest`, `wit`).
  - `takes_value_for_cmd` (Line 253) computes which flags expect a following token so Bash/PowerShell completion cursors skip option arguments properly.

---

## Part 3 — Exaggerated / Redundant Code Findings

1. **`src/cli/mod.rs:89–115` vs `357–380` — Hardcoded `cmd_index` table duplicating `CMD_SPECS`**
   - **Finding**: `cmd_index` manually maps every command name and alias to hardcoded integer indices `0..=21` into `CMD_SPECS`. Adding, removing, or reordering any entry in `CMD_SPECS` silently breaks `cmd_index` if the two are not updated in lockstep.
   - **Recommendation**: Derive lookup directly by scanning `CMD_SPECS.iter().find(|s| s.name == n || s.aliases.contains(&n))` (22 entries is tiny — linear scan over 22 `&str` slices takes nanoseconds and eliminates index-drift bugs completely).

2. **`src/completions.rs:253` & `src/cli/parse.rs:88–99` — Duplicated option-value-taking metadata**
   - **Finding**: Both `extract_global_options` in `src/cli/parse.rs` and `takes_value_for_cmd` in `src/completions.rs` maintain separate logic to determine whether a flag consumes the next argv token.
   - **Recommendation**: Add a single helper method `OptSpec::takes_value(&self) -> bool { !matches!(self.kind, OptKind::Bool) }` on `OptSpec` in `src/cli/mod.rs` and query `CMD_SPECS` / `GLOBAL_OPT_SPECS` from both places.
