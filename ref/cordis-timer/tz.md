# `cordis-timer` — Timezone & TZif (`src/tz/`)

> Back to crate index: [`../cordis-timer.md`](../cordis-timer.md)

This module is feature-gated behind `#[cfg(feature = "cron-tz")]` in `src/lib.rs:53-54` and provides zero-dependency timezone resolution, DST transition evaluation, POSIX TZ string parsing, and TOCTOU-hardened system TZif v2/v3 parsing.

---

## 1. File Map & Internal Communication

| File             | Lines | Responsibility                                                                                                                                                                                  |
| ---------------- | ----- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/tz/mod.rs`  | 516   | Public DST policies (`DstGapPolicy`, `DstFoldPolicy`, `DstPolicy`), `DstTransition`, `DstRule`, `OffsetSegment`, `CronTimeZone`, built-in IANA fallback table, and POSIX TZ parser.             |
| `src/tz/tzif.rs` | 453   | `IanaZone(Arc<TzifZone>)`, TZif v2/v3 binary parser, IANA zone name validation, confined zoneinfo file opener (`O_NOFOLLOW` + symlink/path confinement), and bounded FIFO cache (`TZIF_CACHE`). |

**Communication flow**:

- `src/cron/mod.rs:100` re-exports `CronTimeZone`, `DstFoldPolicy`, `DstGapPolicy`, `DstPolicy`, `DstRule`, `DstTransition`, and `IanaZone`.
- `src/cron/next.rs` calls `CronTimeZone::segment_at_utc_cached` and `DstRule`/`IanaZone::max_offset_secs` + `segment_at_utc` for DST-aware cron stepping and `match_end_utc_secs`.
- `src/calendar/eval.rs` calls `CronTimeZone::segment_at_utc_cached` and `DstRule`/`IanaZone::segment_at_utc` for DST-aware local-to-UTC wall-clock conversion and exclusion-end computation.
- `src/tz/mod.rs` delegates `CronTimeZone::resolve_iana` and `CronTimeZone::parse` to `tzif::load_iana_zone` first (non-WASM), falling back to the built-in `lookup_iana_zone` table.

---

## 2. `crates/cordis-timer/src/tz/mod.rs`

### Imports & Constants

- **Internal imports**: `crate::cron::{CUM_DAYS, CronError, MAX_TIMEZONE_BYTES, SECS_PER_DAY, check_utc_offset, cron_err, de_bounded_string, days_in_month_leap, dow_from_days, is_leap_year}`, `crate::{civil_from_days, days_from_civil}`.
- **External imports**: `serde::{Deserialize, Deserializer, Serialize, Serializer}`, `std::{borrow::Cow, fmt, str::FromStr}`.
- **Submodule**: `mod tzif; pub use tzif::IanaZone;`.

### Types, Functions & Line-by-Line Rationale

- **DST Policies (`lines 10-37`)**:
  - `DstGapPolicy` (`Skip` [default], `ShiftForward`) — controls spring-forward non-existent local times (e.g., 02:30 during 02:00→03:00 jump).
  - `DstFoldPolicy` (`First` [default], `Second`) — controls fall-back repeated local times (e.g., 01:30 occurring twice during 02:00→01:00 fold).
  - `DstPolicy { gap: DstGapPolicy, fold: DstFoldPolicy }` — `const fn new(gap, fold)` + `Default`.

- **`DstTransition` (`lines 39-70`)**:
  - Variants: `MonthWeekDay { month: u8, week: u8, weekday: u8, time_secs: i32 }`, `Julian1 { day: u16, time_secs: i32 }` (1..=365 ignoring leap day), `Julian0 { day: u16, time_secs: i32 }` (0..=365 counting leap day).
  - `validate(&self)` (`lines 51-60`): enforces `month in 1..=12`, `week in 1..=5`, `weekday in 0..=6`, `day in 1..=365` / `0..=365`, and `time_secs in -604_800..=604_800` (±167h POSIX TZ extended transition range, matching RFC 8536).
  - `to_utc_secs(&self, year: i64, prev_offset_secs: i32) -> i64` (`lines 61-70`): converts the rule for `year` into a UTC epoch second using `days_from_civil(year, 1, 1)` + `CUM_DAYS` + `dow_from_days` + `prev_offset_secs` subtraction. For `MonthWeekDay`, `week == 5` selects the last matching weekday in the month (clamped when `day > dim` by subtracting 7).

- **`OffsetSegment` (`lines 72-78`)**:
  - `pub(crate) struct OffsetSegment { start_utc: i64, end_utc: i64, offset_secs: i32, prev_offset_secs: i32, next_offset_secs: i32 }`.
  - Represents a half-open UTC interval `[start_utc, end_utc)` with constant offset `offset_secs` and adjacent offsets `prev_offset_secs` / `next_offset_secs` so callers can detect spring-forward gaps (`offset > prev_offset`) and fall-back folds (`next_offset < offset`) in O(1) without a second lookup.

- **`DstRule` (`lines 80-175`)**:
  - Fields: `std_offset_secs: i32`, `dst_offset_secs: i32`, `dst_start: DstTransition`, `dst_end: DstTransition`.
  - `validate(&self)`: validates both offsets via `check_utc_offset`, both transitions via `DstTransition::validate`, and rejects `std_offset_secs == dst_offset_secs` (no-op DST rule).
  - `max_offset_secs(&self) -> i32`: returns `std_offset_secs.max(dst_offset_secs)` (used by `CronSchedule::next_utc_secs_segmented` to compute safe UTC jump lower bounds).
  - `is_well_separated(&self) -> bool` (`lines 100-112`): checks if both transitions have `time_secs in -86_400..=172_800` and are separated by at least 2 months (or non-adjacent months/days for Julian). When true, transitions in year `y` never cross into year `y-1` or `y+1`, enabling the O(1) fast path in `segment_at_utc`.
  - `segment_at_utc(&self, utc_secs: i64) -> Option<OffsetSegment>` (`lines 114-149`):
    - Fast path (`is_well_separated()`): computes `y = civil_from_days(div_euclid_pos(utc_secs, SECS_PER_DAY)).0`, evaluates `start(y)` and `end(y)`, handles both Northern Hemisphere (`start < end`) and Southern Hemisphere (`end < start`), and computes neighboring year's boundary for `start_utc`/`end_utc`.
    - Slow path (`segment_at_utc_slow`, `lines 151-175`): for extreme POSIX TZ transition times (up to ±167h) or adjacent transitions, collects all transitions across `[y-2..=y+2]`, sorts them, and finds the bracketing pair around `utc_secs`.

- **`CronTimeZone` (`lines 177-395`)**:
  - Variants: `Utc` (default), `FixedOffset(i32)`, `Dst(DstRule)`, `Iana(IanaZone)`.
  - Constructors & accessors: `fixed_offset`, `dst`, `iana` (returns `None` on invalid/unknown zone), `resolve_iana` (tries `tzif::load_iana_zone` first, then built-in `lookup_iana_zone`), `parse` (accepts UTC aliases, `+HH[:MM[:SS]]` / `-HH[:MM[:SS]]` / `UTC±...` / `GMT±...`, IANA names, and POSIX TZ strings via `parse_posix_tz`), `validate`, `std_offset_secs`, `is_fixed`, `segment_at_utc_cached`.
  - `FromStr` delegates to `Self::parse`.
  - **Wire Serialization (`lines 250-296`)**: `WireTimeZone` serializes `Iana(tz)` as `WireTimeZone::Iana(Cow::Borrowed(tz.name()))` (bounded on deserialize to `MAX_TIMEZONE_BYTES = 128` via `de_bounded_string`) and re-resolves via `CronTimeZone::resolve_iana` during deserialization. This avoids serializing megabytes of TZif transition tables while enforcing validation on every untrusted wire payload.

- **Built-in IANA Fallback Table (`lookup_iana_zone`, `lines 405-443`)**:
  - Hardcoded fallback `DstRule` and `FixedOffset` entries for common global zones (`America/New_York`, `America/Chicago`, `America/Denver`, `America/Los_Angeles`, `Europe/London`, `Europe/Berlin`/`Paris`/`Amsterdam`/`Madrid`/`Rome`, `Asia/Tokyo`, `Asia/Shanghai`/`Hong_Kong`/`Singapore`, `Asia/Kolkata`, `Australia/Sydney`, `Pacific/Auckland`, etc.) so WASM builds or minimal containers without `/usr/share/zoneinfo` still resolve major IANA zones.

- **POSIX TZ Parser (`parse_posix_tz`, `lines 445-516`)**:
  - Parses RFC 8536 / IEEE 1003.1 POSIX TZ footer strings: `STDoffset[DST[offset],start[/time],end[/time]]` (including angle-bracketed `<+08>-8` quoted abbreviations, sign inversion where POSIX `EST5` means UTC-5, optional DST offset defaulting to `std + 3600`, `Mm.w.d`, `Jn`, and `n` transitions, and `±HH[:MM[:SS]]` transition times).

---

## 3. `crates/cordis-timer/src/tz/tzif.rs`

### Imports & Constants

- **Internal imports**: `super::{DstRule, OffsetSegment, parse_posix_tz}`, `crate::cron::{CronError, MAX_TIMEZONE_BYTES, check_utc_offset, cron_err}`.
- **External imports**: `cordis_core::{FastMap, lock::lock}`, `std::{collections::VecDeque, fmt, fs, io::Read, path::*, sync::{Arc, LazyLock, Mutex}}` (+ `std::os::unix::fs::{MetadataExt, OpenOptionsExt}` on Unix).
- **Constants**:
  - `MAX_TZIF_BYTES = 65_536` (`line 11`): bounds file reads so a malicious/corrupt file cannot OOM the parser.
  - `MAX_CACHED_TZIF_ZONES = 1024`, `MAX_NEGATIVE_TZIF_ZONES = 1024` (`lines 12-13`): bounds positive and negative cache memory under untrusted zone name lookups.
  - `MAX_TZIF_SYMLINK_HOPS = 8`, `MAX_TZIF_PENDING_COMPONENTS = 64` (`lines 14-15`): prevents symlink loops and path-expansion DoS when resolving zoneinfo symlinks.
  - `ZONEINFO_DIRS`: `["/usr/share/zoneinfo", "/usr/lib/zoneinfo", "/etc/zoneinfo"]` (`line 16`).
  - `UNIX_O_NOFOLLOW`, `UNIX_ELOOP` (`lines 251-288`): per-OS/architecture raw `open(2)` flag and errno constants used to avoid pulling in `libc`.

### Types, Functions & Line-by-Line Rationale

- **`TzifZone` & `IanaZone` (`lines 18-92`)**:
  - `TzifZone` stores `name: Box<str>`, `transitions: Box<[i64]>` (strictly sorted UTC transition times), `offsets: Box<[i32]>` (length `transitions.len() + 1`: `offsets[0]` is pre-first-transition offset, `offsets[i + 1]` is offset starting at `transitions[i]`), `footer: Option<DstRule>` (for dates beyond the last explicit transition), `std_offset_secs: i32`, and `max_offset_secs: i32`.
  - `IanaZone(Arc<TzifZone>)`: `Clone`, `PartialEq`/`Eq` (compares `name` and transition/offset tables), `Debug`, `name()`, `std_offset_secs()`, `max_offset_secs()`, `segment_at_utc(utc_secs)`:
    - Uses `partition_point(|&t| t <= utc_secs)` (`O(log N)`) to locate the active segment.
    - When `utc_secs` is past the last explicit transition (`idx == transitions.len()`) and `footer` is `Some(rule)`, delegates to `rule.segment_at_utc(utc_secs)` and clamps `start_utc`/`prev_offset_secs` at the last explicit transition boundary so there is no discontinuity between table and footer.

- **TZif Binary Parser (`parse_tzif`, `lines 94-184`)**:
  - Validates magic `b"TZif"` and version (`b'2'`, `b'3'`, or `b'4'`; rejects v1-only files that lack 64-bit timestamps).
  - Skips the v1 32-bit header + body by computing exact v1 body byte length from header counts (`isutcnt`, `isstdcnt`, `leapcnt`, `timecnt`, `typecnt`, `charcnt`) with checked arithmetic.
  - Parses the v2/v3/v4 64-bit section: reads `timecnt` big-endian `i64` transitions, `timecnt` `u8` type indices, `typecnt` 6-byte `ttinfo` records (`i32` `utoff`, `u8` `isdst`, `u8` `desigidx`), validates strict monotonicity of transitions and offset bounds via `check_utc_offset`.
  - Parses the trailing `\n<POSIX-TZ>\n` footer via `parse_posix_tz` when non-empty.
  - Computes `std_offset_secs` from the footer (if present) or the last non-DST `ttinfo` entry, and `max_offset_secs` across all `offsets` and `footer`.

- **IANA Name Validation (`validate_iana_name`, `lines 186-211`)**:
  - Enforces non-empty, `<= MAX_TIMEZONE_BYTES`, 2 to 4 `/`-separated segments (rejects single-segment names or deep traversal), no leading/trailing `/`, no `.` or `..`, and only ASCII alphanumeric or `_`, `-`, `+` characters.

- **Confined Zoneinfo Loader (`resolve_confined_tzif_path`, `open_confined_tzif_file`, `read_tzif_file`, `lines 213-376`)**:
  - Security-hardened against symlink escape and TOCTOU races:
    1. Canonicalizes the zoneinfo root directory.
    2. Walks path components iteratively in a `VecDeque` (`resolve_confined_tzif_path`), calling `symlink_metadata` at each step; if a symlink is encountered, resolves relative or absolute targets (rejecting escapes outside `root` and capping at `MAX_TZIF_SYMLINK_HOPS = 8` and `MAX_TZIF_PENDING_COMPONENTS = 64`).
    3. On Unix, opens the resolved path with `O_NOFOLLOW` (`open_confined_tzif_file`), verifies `metadata().is_file()` and `(dev, ino)` match the pre-open `symlink_metadata`, and re-verifies `canonicalize(path).starts_with(root)`.
    4. Reads at most `MAX_TZIF_BYTES + 1` bytes via `Read::take`, rejecting oversized files.

- **Bounded FIFO Cache (`TZIF_CACHE`, `load_iana_zone`, `lines 378-453`)**:
  - `TzifCache` holds `positive: FastMap<Box<str>, IanaZone>` + `positive_order: VecDeque<Box<str>>` (max 1024) and `negative: FastMap<Box<str>, ()>` + `negative_order: VecDeque<Box<str>>` (max 1024), protected by `LazyLock<Mutex<TzifCache>>` (`cordis_core::lock::lock`).
  - Checks `TZDIR` env var first (only when `cfg!(not(target_arch = "wasm32"))`), then `ZONEINFO_DIRS`.
  - Caches negative misses to prevent repeated filesystem probes for unknown zone names, while evicting oldest entries FIFO when full.

---

## 4. Exaggerated / Redundant Code Findings (`src/tz/`)

1. **Duplicated UTC alias list (`src/tz/mod.rs:354`, `src/tz/mod.rs:366`, `src/tz/mod.rs:443`)**:
   - The exact pattern `matches!(..., "UTC" | "Etc/UTC" | "Etc/GMT" | "GMT" | "Z")` (or case-insensitive equivalent) appears three times across `CronTimeZone::resolve_iana`, `CronTimeZone::parse`, and `lookup_iana_zone`.
   - **Recommendation**: Extract a single `fn is_utc_alias(s: &str) -> bool` helper and call it from all three sites.
2. **Hand-maintained raw OS constants (`src/tz/tzif.rs:252-288`)**:
   - `UNIX_O_NOFOLLOW` and `UNIX_ELOOP` enumerate raw numeric values across Linux architectures (`mips`, `sparc`, `arm`/`aarch64`/`powerpc`, `x86_64`), macOS/BSD, Solaris/Illumos, and AIX. While intentional to keep `cordis-timer` free of a `libc` dependency, any unsupported Unix target silently falls back to `None` (disabling `O_NOFOLLOW`). Worth keeping in mind if `libc` is ever added or if new Unix targets are supported.
