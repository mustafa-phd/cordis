# `cordis-timer` — Cron Parser & O(1) Next-Run Calculator (`src/cron/`)

> Back to crate index: [`../cordis-timer.md`](../cordis-timer.md)

The `cron` module is a zero-dependency, WASM-compatible bitmask cron expression parser (5-, 6-, and 7-field formats plus `@` presets and Quartz extensions `L`, `LW`, `W`, `#`, `?`) and fast next-fire-time calculator supporting fixed UTC offsets and full DST/IANA timezones (`feature = "cron-tz"`).

---

## 1. File Map & Internal Communication

| File                | Lines | Responsibility                                                                                                                                                                                                                                                 |
| ------------------- | ----- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/cron/mod.rs`   | 264   | Constants, bounded serde helpers (`de_bounded_string`, `de_bounded_vec`), `CronError`, `ExprText` inline/heap string, `CronMasks`, `CronFastPath`, `CronSchedule`, serde `Wire`, and calendar math primitives.                                                 |
| `src/cron/parse.rs` | 359   | `CronSchedule::parse`, preset lookup, ASCII/Unicode field splitting, bitmask parsing (single, step, range, wrap-around, `L`/`LW`/`W`/`#`), impossible date rejection, and fast-path precomputation (`compute_uniform_period`, `uniform_recip`).                |
| `src/cron/next.rs`  | 403   | `next_utc_secs_after`, `next_utc_millis_after`, DST-segmented stepping (`next_utc_secs_segmented`), `match_end_utc_secs` (for exclusion calendars), O(1) uniform/single-TOD/DOW-only fast paths, and full calendar day-mask synthesis (`day_mask_with_start`). |

**Communication flow**:

- `src/lib.rs:55-58` re-exports `CronError`, `CronSchedule`, `MAX_CRON_EXPR_BYTES`, `MAX_CRON_FIELD_SEGMENTS`, `MAX_UTC_OFFSET_SECS`, `MIN_UTC_OFFSET_SECS`, and (under `cron-tz`) `MAX_TIMEZONE_BYTES` + `tz` types.
- `crates/cordis-package-wasm/src/bridges/timer.rs` uses `CronSchedule` directly in WASM builds.
- `src/calendar/eval.rs` calls `CronSchedule::match_end_utc_secs` and `next_utc_millis_after_cached` / `next_utc_millis_after`.
- `src/service/scheduler/task.rs` and `exec/mod.rs` call `CronSchedule::next_utc_millis_after` and `with_timezone`/`with_dst_policy`.

---

## 2. `crates/cordis-timer/src/cron/mod.rs`

### Constants (`lines 8-33`)

- `SECS_PER_DAY = 86_400`, `MIN_UTC_OFFSET_SECS = -43_200` (-12h), `MAX_UTC_OFFSET_SECS = 50_400` (+14h).
- `MAX_CRON_EXPR_BYTES = 1024`, `MAX_CRON_FIELD_SEGMENTS = 64`, `MAX_TIMEZONE_BYTES = 128` (`cron-tz`).
- Bitflag constants for `CronFastPath::flags`:
  - `DOM_WILD = 1`, `DOW_WILD = 2`, `DOM_LW = 4`, `ALL_DAYS_WILD = 3`.
  - `FLAG_ALL_WILD = 8` (every day/month/year matches).
  - `FLAG_DOW_ONLY = 16` (only simple weekday mask constrains dates).
  - `FLAG_DOM_SIMPLE = 32` (only simple `dom[0]` bitmask, no `L`/`LW`/`W`/DOW).
  - `FLAG_EVERY_SEC = 64` (`* * * * * *`).
  - `FLAG_SINGLE_TOD = 128` (exactly one `(hour, minute, second)` per day).
- Mask/year constants: `ALL_MONTHS_MASK = 0x1FFE` (bits 1..=12), `ALL_60_MASK`, `ALL_24_MASK`, `YEAR_MIN = 1970`, `YEAR_MAX = 2099`.
- Tables: `MAX_D: [u8; 12]` (max days per month, 29 for Feb), `CUM_DAYS: [[u16; 12]; 2]` (cumulative days before month `m` for non-leap and leap years).

### Shared Helpers (`lines 35-68, 243-264`)

- `de_bounded_string::<MAX, T, D>` / `de_bounded_vec::<T, MAX, D>`: serde deserializers enforcing byte/element caps before allocating full buffers (capped initial `Vec::with_capacity(hint.min(64))`). Shared across `cron`, `tz`, `calendar`, and `define_string_error!`.
- `check_utc_offset(off: i32) -> Result<i32, CronError>`: bounds check in `[-43_200, 50_400]`.
- `div_euclid_pos(v, d)` (`line 244`): avoids signed Euclidean division branch on non-negative timestamps (`v >= 0` uses unsigned division).
- `dow_from_days(days)` (`line 249`): `1970-01-01` was Thursday (4), so `(days + 4) mod 7` yields `0 = Sun .. 6 = Sat`.
- `is_leap_year(y)` (`line 253`), `valid_days(dim)` (`line 257`, bitmask with bits `1..=dim` set), `days_in_month_leap(leap, m)` (`line 261`).

### Core Types (`lines 70-241`)

- **`CronError`**: `define_string_error!(pub struct CronError;)`.
- **`ExprText` (`lines 75-97`)**: Small-string optimization storing cron expressions `<= 30` bytes inline (`Inline(u8, [u8; 30])`) without heap allocation, spilling to `Heap(Box<str>)` for longer strings. Covers almost all standard 5/6-field expressions in zero heap allocations.
- **`CronMasks` (`lines 103-111`)**:
  - `second: u64` (bits 0..59), `minute: u64` (bits 0..59), `hour: u32` (bits 0..23), `month: u16` (bits 1..12).
  - `dom: [u32; 3]`: `dom[0]` = normal days `1..=31`; `dom[1]` = `L-k` offsets from month end (bit `k` means `dim - k`, bit 0 = `L`); `dom[2]` = `nW` nearest-weekday targets.
  - `dow: [u8; 2]`: `dow[0]` = normal weekdays `0..=6`; `dow[1]` = `dL` last weekday `d` of month.
  - `dow_nth: u64`: 5 × 7 = 35 bits encoding `d#n` (`n in 1..=5`, bit `(n - 1) * 7 + d`).
- **`CronFastPath` (`lines 114-121`)**: Precomputed `uniform_period`, `uniform_recip` (Lemire fastmod reciprocal), `first_sod`, `first_ms`, `first_sec`, `flags`.
- **`CronSchedule` (`lines 124-241`)**:
  - Holds `m: CronMasks`, `year: [u64; 3]` (`[0; 3]` means wildcard; otherwise bit `y - 1970` in `1970..=2099`), `f: CronFastPath`, `timezone` + `dst_policy` (or `utc_offset_secs`), and `expression: ExprText`.
  - Public API: `parse`, `parse_with_offset`, `expression`, `utc_offset_secs`, plus under `cron-tz`: `parse_with_timezone`, `parse_in_timezone`, `with_timezone`, `with_dst_policy`, `timezone`, `dst_policy`.
  - `Serialize`/`Deserialize` via `Wire` (bounded `MAX_CRON_EXPR_BYTES`, re-parses on deserialize so internal bitmasks and fast-path fields are always consistent).

---

## 3. `crates/cordis-timer/src/cron/parse.rs`

### Functions & Line-by-Line Rationale

- **`compute_uniform_period(second, minute, hour) -> u32` (`lines 31-46`)**:
  - Detects schedules that fire at an exact constant period dividing 86,400s (e.g., `*/5 * * * * *`, `0 */15 * * * *`, `0 0 */6 * * *`, `0 0 9 * * *`).
  - Verifies `span % count == 0` and checks periodic shift invariance `(((mask << step) & full) | (1 << first)) == mask`. Returns `step * mul` (or `0` if non-uniform).
- **`uniform_recip(period: u32) -> u64` (`lines 49-60`)**:
  - Computes Lemire fastmod reciprocal `(u64::MAX / period).wrapping_add(1)` so `next_sod_delta` and `next_local_secs_at_or_after` avoid hardware `div` instructions.
- **`lookup_preset(p: &str)` (`lines 62-74`)**:
  - First-byte + length dispatch for `@yearly`, `@annually`, `@monthly`, `@weekly`, `@daily`, `@midnight`, `@hourly` (case-insensitive via `eq_ignore_ascii_case`).
- **`split_cron_fields` & `split_cron_fields_unicode` (`lines 77-114`)**:
  - Fast byte-loop splitter for ASCII whitespace (avoids UTF-8 char decoding on 99.9% of inputs); falls back to `#[cold] split_cron_fields_unicode` if any byte `>= 0x80` is encountered.
  - Accepts 5 fields (prepends `"0"` for seconds), 6 fields, or 7 fields (optional year).
- **`CronSchedule::parse` (`lines 117-164`)**:
  - Enforces `expr.len() <= MAX_CRON_EXPR_BYTES` and non-empty after trim.
  - Dispatches `@` presets or splits & parses all fields (`parse_mask`, `parse_dom`, `parse_dow`, `parse_year`).
  - **Impossible calendar check (`lines 130-134`)**: When DOM is constrained, DOW is wild, and no 31-day month (`0x15AA`) is enabled (e.g. `0 0 31 2,4,6,9,11 *`), verifies at least one enabled month has a valid matching day (`DOM_LW`, `dom[0]|dom[2]` intersecting `valid_days(md)`, or `dom[1]` intersecting `0..md`), rejecting impossible schedules like Feb 30 at parse time.
  - Computes `FLAG_ALL_WILD`, `FLAG_EVERY_SEC`, `FLAG_DOW_ONLY`, `FLAG_DOM_SIMPLE`, `FLAG_SINGLE_TOD`, `first_sec`/`first_min`/`first_hour`, `first_ms`, `first_sod`, and `uniform_recip`.
- **Token & Mask Parsers (`lines 167-358`)**:
  - `pack3` + `lookup_abbr`: packs 3 lowercased ASCII letters into a `u32` for fast `sun..sat` / `jan..dec` lookup.
  - `try_parse_small_uint` & `try_parse_simple_mask`: zero-allocation fast path for 1–2 digit literals, `*/step`, `a-b`, and `a,b`.
  - `for_each_item`: splits on `,`, enforcing `MAX_CRON_FIELD_SEGMENTS = 64` and rejecting empty segments.
  - `parse_dom`: handles `*`, `?`, `L`, `LW`, `L-n` (1..=30), `nW` (1..=31), and standard mask items.
  - `parse_dow`: handles `*`, `?`, `d#n` (`n in 1..=5`), `dL`, and standard mask items (`0` and `7` both map to Sunday via `% 7`).
  - `parse_item_range_step` & `parse_mask_item`: supports wrap-around ranges (e.g., `22-2`, `FRI-MON`) and stepped ranges (`a-b/s`, `a/s` meaning `a-cmax/s`).
  - `parse_year`: parses 7th field into `[u64; 3]` for `1970..=2099` (disallows wrap-around ranges).
  - `parse_u32`: explicitly rejects leading `'+'` signs (`!s.starts_with('+')`).

---

## 4. `crates/cordis-timer/src/cron/next.rs`

### Helper Functions (`lines 19-74`)

- `has_year` / `next_year`: bit-testing and `trailing_zeros` scan across `[u64; 3]` for `1970..=2099`.
- `rot7(dw, first)` & `dow_days(first, valid, dw)`: rotates the 7-bit weekday mask by the month's first weekday and tiles it across 5 weeks (`r | r<<7 | r<<14 | r<<21 | r<<28`), shifted by 1 for 1-indexed days and masked by `valid`. Computes all matching weekday dates in a month in ~6 CPU instructions.
- `next_bit(mask, from)`, `run_end_bit(mask, from, limit)` (uses `trailing_ones()` to jump over contiguous matching runs).
- `fastmod_u32(n, d, recip)`: Lemire 128-bit multiply-high remainder (`(((recip * n) as u128) * d) >> 64`).

### Core Methods & Line-by-Line Rationale

- **`match_end_utc_secs(&self, utc_secs: i64) -> Option<i64>` (`lines 78-116`) & `match_end_local_secs` (`lines 118-189`)**:
  - Used by `ExclusionCalendar` to determine if `utc_secs` matches a cron exclusion rule and, if so, the first second `> utc_secs` where the contiguous match run ends.
  - Escalates from seconds (`run_end_bit`) → minutes → hours → weekdays (`dow_only`) → days of month → months (up to 40 years or `YEAR_MAX`).
  - Under `cron-tz`, clamps `end_utc` at the current `OffsetSegment::end_utc` (and at `fold_start` when `DstFoldPolicy::Second` would skip the first occurrence of a fall-back fold).

- **`next_utc_secs_after` / `next_utc_secs_after_cached` / `next_utc_millis_after` / `next_utc_millis_after_cached` (`lines 192-270`)**:
  - Advances to `after_unix_secs + 1` (or `div_euclid_pos(after_unix_millis, 1_000)`).
  - For `Utc` and `FixedOffset`: shifts to local seconds, calls `next_local_secs_at_or_after`, and shifts back.
  - For `Dst` and `Iana`: runs `next_utc_secs_segmented` (`lines 229-265`), iterating up to 128 offset segments:
    - Reuses optional `seg_cache` when `cur_utc in [s.start_utc, s.end_utc)`.
    - **Spring-forward gap (`off > prev_off` or `next_off > off`)**: if a matching local time falls inside the skipped gap and `DstGapPolicy::ShiftForward` is set, returns the transition instant `seg.start_utc` / `seg.end_utc`; if `DstGapPolicy::Skip`, advances past the gap.
    - **Fall-back fold (`next_off < off` or `off < prev_off`)**: `DstFoldPolicy::First` fires during the pre-transition pass and skips the repeated local interval after transition; `DstFoldPolicy::Second` skips the pre-transition fold interval and fires during the post-transition pass.
    - **Fast multi-segment skip (`line 262`)**: when `cand_local` is far ahead of `seg.end_utc`, jumps `cur_utc` to `(cand_local - max_off).max(seg.end_utc)` so multi-year gaps don't iterate every 6-month DST transition.

- **`next_sod_delta` (`lines 273-294`) & `next_local_secs_at_or_after` (`lines 297-313`)**:
  - O(1) fast paths:
    1. `FLAG_ALL_WILD` + `FLAG_EVERY_SEC`: returns `Some(local_secs)` immediately.
    2. `FLAG_ALL_WILD` + `uniform_period == 86_400`: single subtraction against `first_sod`.
    3. `FLAG_ALL_WILD` + `uniform_period != 0`: single `fastmod_u32`.
    4. `FLAG_SINGLE_TOD` in `next_sod_delta`: compares `sod <= first_sod`.
    5. General time-of-day: `next_bit` on `second`, then `minute`, then `hour`.

- **`next_local_secs_calendar` (`lines 315-373`)**:
  - `FLAG_DOW_ONLY` fast path (`lines 318-327`): checks today's weekday + `next_sod_delta`; otherwise computes `delta_days` in O(1) via `trailing_zeros` on `(dow_mask | dow_mask << 7) >> (dow + 1)`.
  - General calendar path: checks current month (same-day `next_sod_delta`, then later day in current month via `next_bit`), then scans forward across months and years (up to 40 years if year-unconstrained, or via `next_year` if constrained).

- **`day_mask_with_start(leap, m, first_day) -> u32` (`lines 376-401`)**:
  - Synthesizes the 1-indexed 32-bit mask of valid days in month `m`:
    - `FLAG_DOM_SIMPLE`: returns `dom[0] & valid`.
    - `dom[1]` (`L-k`): reverses bits and shifts by `31 - dim` to map offset-from-end into 1-indexed day bits in 2 instructions!
    - `DOM_LW`: subtracts `[2, 0, 0, 0, 0, 0, 1][(first + dim - 1) % 7]` from `dim` (Sun→Fri, Sat→Fri).
    - `dom[2]` (`nW`): shifts Saturdays to Friday (except day 1 → Monday day 3: `(sats & 2) << 2`) and Sundays to Monday (except last day → Friday: `(suns & last) >> 2`), keeping weekdays in place.
    - `dow` + `dow[1]` (`dL`, masked to last 7 days `0x7F << (dim - 6)`) + `dow_nth` (`d#k`, folding `k in 0..5`).
    - Combines DOM and DOW with standard Vixie/Quartz OR semantics when both are restricted (`dom | dow`).

---

## 5. Exaggerated / Redundant Code Findings (`src/cron/`)

1. **Redundant constant match arms in `uniform_recip` (`src/cron/parse.rs:49-60`)**:
   - Arms for `60`, `300`, `600`, `900`, `1_800`, and `3_600` all compute the exact same formula `(u64::MAX / p as u64).wrapping_add(1)` as the fallback arm `p => ...`. Because `uniform_recip` is only called once during `CronSchedule::parse`, those 6 arms add zero runtime benefit.
   - **Recommendation**: Collapse to:
     ```rust
     const fn uniform_recip(period: u32) -> u64 {
       match period {
         0 | 1 | 86_400 => 0,
         p => (u64::MAX / p as u64).wrapping_add(1),
       }
     }
     ```
