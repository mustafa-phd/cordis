# `cordis-timer` — Exclusion Calendars (`src/calendar/`)

> Back to crate index: [`../cordis-timer.md`](../cordis-timer.md)

The `calendar` module implements immutable, WASM-compatible `ExclusionCalendar` specifications and O(log N) / O(1) evaluation helpers for skipping blocked weekdays, holidays, daily blackout windows, absolute maintenance ranges, and cron-defined exclusion rules.

---

## 1. File Map & Internal Communication

| File | Lines | Responsibility |
| --- | --- | --- |
| `src/calendar/mod.rs` | 294 | Constants (`MAX_CALENDAR_*`), `CalendarError`, `ExclusionCalendar` struct, builder methods, validation, range normalization, and bounded serde `WireCalendar`. |
| `src/calendar/eval.rs` | 349 | Wall-clock conversion (`local_to_utc_ms`), `is_excluded_ms`, `exclusion_end_ms`, `skip_excluded_loop`, `next_allowed_ms`, `next_allowed_every_ms`, `next_allowed_cron_ms`, and `next_exclusion_start_after`. |

**Communication flow**:
- Re-exported from `src/lib.rs:58` as `pub use calendar::{CalendarError, ExclusionCalendar, MAX_CALENDAR_CRON_RULES, MAX_CALENDAR_DAILY_WINDOWS, MAX_CALENDAR_HOLIDAYS, MAX_CALENDAR_RANGES}`.
- Used by `src/service/types.rs:90` (`JobOptions::exclusion_calendar: Option<Arc<ExclusionCalendar>>`), validated in `src/service/scheduler/task.rs:217-219`, and evaluated across `task.rs:99-156`, `exec/mod.rs:40-141, 427-433`, `exec/repeat.rs:104-118`, and `shard/ops.rs:548-560`.
- Depends on `crate::cron` (`CronSchedule`, `div_euclid_pos`, `dow_from_days`, `check_utc_offset`, `de_bounded_vec`, `SECS_PER_DAY`) and (when `feature = "cron-tz"`) `crate::tz::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, OffsetSegment}`.

---

## 2. `crates/cordis-timer/src/calendar/mod.rs`

### Constants (`lines 12-16`)
- `MAX_CALENDAR_HOLIDAYS: usize = 4096`
- `MAX_CALENDAR_DAILY_WINDOWS: usize = 64`
- `MAX_CALENDAR_RANGES: usize = 1024`
- `MAX_CALENDAR_CRON_RULES: usize = 16`
- `MAX_CALENDAR_SKIP_ITERATIONS: usize = 512` (crate-private safety cap against infinite skip loops on overlapping/all-blocking calendars)

### Types, Methods & Line-by-Line Rationale

- **`CalendarError` (`lines 18-20`)**: Defined via `define_string_error!`, providing `Display`, `Error`, `PartialEq`, `Eq`, `Clone`, and bounded 4096-byte deserialization.
- **`ExclusionCalendar` (`lines 22-37`)**:
  - `excluded_weekdays: u8` — 7-bit mask (bit 0 = Sunday .. bit 6 = Saturday, matching `dow_from_days`).
  - `holidays: Vec<i64>` — sorted, deduplicated epoch day indices (`days_from_civil(y, m, d)`).
  - `daily_windows: Vec<(u32, u32)>` — sorted, merged non-wrapping `[start_sec, end_sec)` intervals within `[0, 86_400]`.
  - `ranges_ms: Vec<(i64, i64)>` — sorted, merged half-open `[start_ms, end_ms)` UTC epoch millisecond intervals.
  - `cron_rules: Vec<CronSchedule>` — up to 16 cron schedules whose matched seconds are excluded.
  - Under `feature = "cron-tz"`: `timezone: CronTimeZone`, `dst_policy: DstPolicy`; otherwise `utc_offset_secs: i32`.

- **Builder API (`lines 39-227`)**:
  - `new()` / `Default`: empty UTC calendar.
  - `with_utc_offset(secs)` / `with_timezone(tz)` / `with_dst_policy(policy)`: validates offset or timezone.
  - `exclude_weekday(dow: u8)` (`0..=6`, also accepts `7` for Sunday via `% 7`), `exclude_weekends()` (sets bits 0 and 6).
  - `exclude_date(year, month, day)` (`lines 82-92`): validates month `1..=12`, day `1..=days_in_month`, computes `days_from_civil`, inserts sorted & deduplicated via `binary_search`, enforcing `MAX_CALENDAR_HOLIDAYS`.
  - `exclude_dates(iter)`: batch wrapper over `exclude_date`.
  - `exclude_daily_window(start_sec, end_sec)` (`lines 100-115`): rejects equal endpoints or `>= 86_400`; if `start < end`, pushes `(start, end)`; if `start > end` (midnight-wrapping, e.g. 22:00..06:00), splits into `(start, 86_400)` and `(0, end)` via `push_daily_window`, which merges overlapping/adjacent intervals and enforces `MAX_CALENDAR_DAILY_WINDOWS`.
  - `exclude_range_ms(start_ms, end_ms)` (`lines 116-127`): validates `start_ms < end_ms`, pushes and calls `normalize_ranges` (sort + coalesce adjacent/overlapping), enforcing `MAX_CALENDAR_RANGES`.
  - `exclude_cron(schedule)` (`lines 128-137`): enforces `MAX_CALENDAR_CRON_RULES`, validates schedule timezone under `cron-tz`.
  - `validate(&self)` (`lines 176-210`): re-checks all invariants (cardinality bounds, `excluded_weekdays & !0x7F == 0`, strict sorting of `holidays`, non-overlapping sorted `daily_windows` and `ranges_ms`, timezone validity). Called by `validate_options` before scheduling a job.
  - `is_empty(&self) -> bool` (`lines 150-152`): checks all 5 exclusion sets are empty.

- **Wire Serde (`WireCalendar`, `lines 235-294`)**:
  - Uses `de_bounded_vec` with `MAX_CALENDAR_HOLIDAYS`, `MAX_CALENDAR_DAILY_WINDOWS`, `MAX_CALENDAR_RANGES`, and `MAX_CALENDAR_CRON_RULES` so untrusted JSON/bincode cannot trigger unbounded allocations prior to validation, then runs `cal.validate()`.

---

## 3. `crates/cordis-timer/src/calendar/eval.rs`

### Imports & Helpers
- **Imports**: `super::{ExclusionCalendar, MAX_CALENDAR_SKIP_ITERATIONS}`, `crate::cron::{CronSchedule, SECS_PER_DAY, div_euclid_pos, dow_from_days}`, and under `cron-tz`: `crate::tz::{CronTimeZone, DstFoldPolicy, DstGapPolicy, OffsetSegment}`.

### Core Algorithms & Line-by-Line Rationale

1. **`local_to_utc_ms` (`lines 11-76`)**:
   - Converts a local wall-clock `(local_day, sod_sec)` back to a UTC epoch millisecond timestamp.
   - Without `cron-tz` (or for `Utc`/`FixedOffset`): simple `local_secs - offset_secs`, multiplied by `1000`.
   - With `cron-tz` (`Dst`/`Iana`): probes `segment_at_utc` around `local_secs - std_offset`, checks adjacent segments for spring-forward gaps (`Gap::ShiftForward` → `seg.end_utc`, `Gap::Skip` → `seg.end_utc` as exclusive boundary) and fall-back folds (`Fold::First` vs `Fold::Second`). Handles arbitrary DST shifts cleanly without iterating seconds.

2. **`is_excluded_ms` (`lines 78-112`)**:
   - O(log N) membership check:
     - Checks `ranges_ms` via `partition_point(|&(s, _)| s <= utc_ms)` — if `idx > 0 && utc_ms < ranges_ms[idx - 1].1`, excluded.
     - Computes local `(day, sod)` using `utc_offset_at_ms_cached` (or fixed offset).
     - Checks `excluded_weekdays & (1 << dow_from_days(day)) != 0`.
     - Checks `holidays.binary_search(&day).is_ok()`.
     - Checks `daily_windows` via `partition_point(|&(s, _)| s <= sod)` — if `idx > 0 && sod < daily_windows[idx - 1].1`, excluded.
     - Checks `cron_rules`: calls `cron.match_end_utc_secs(div_euclid_pos(utc_ms, 1000)).is_some()`.

3. **`exclusion_end_ms_cached` (`lines 114-205`)**:
   - Returns `Some(end_ms)` (the first UTC millisecond `> utc_ms` where the active exclusion ends) or `None` if `utc_ms` is not excluded.
   - **Range exclusion**: returns `ranges_ms[idx - 1].1`.
   - **Weekday exclusion**: O(1) bitmask jump — computes `not_mask = !self.excluded_weekdays & 0x7F`; if `not_mask == 0` (all 7 days excluded), returns `Some(i64::MAX)`; otherwise shifts `(not_mask | (not_mask << 7)) >> (dow + 1)` and takes `trailing_zeros() + 1` to jump directly over consecutive excluded weekdays (e.g., Sat+Sun in one step) to local midnight of the next allowed weekday.
   - **Holiday exclusion**: O(log N) contiguous run jump — finds index `i` via `binary_search(&day)`, then uses `partition_point` on `&holidays[i..]` with predicate `holidays[i + k] - k == day` to jump over an entire contiguous multi-day holiday block (e.g., Dec 24–Jan 2) in O(log H) instead of stepping day-by-day!
   - **Daily window exclusion**: returns `local_to_utc_ms(day, win_end)` (handling `win_end == 86_400` as `(day + 1, 0)`).
   - **Cron rule exclusion**: returns `cron.match_end_utc_secs(utc_sec) * 1000`.
   - **Safety monotonicity**: if DST fall-back ever makes `local_to_utc_ms` return `<= utc_ms`, clamps forward to at least `utc_ms + 1` (or segment boundary) so `skip_excluded_loop` always makes strict forward progress.

4. **`skip_excluded_loop` (`lines 207-235`)**:
   - Shared convergence loop bounded by `MAX_CALENDAR_SKIP_ITERATIONS = 512`.
   - Repeatedly checks `exclusion_end_ms_cached(cur)` and `end_at_ms` bound; when excluded, invokes `advance(cur, excl_end)` to compute the next candidate timestamp.
   - Powers three public/crate methods:
     - `next_allowed_ms(start_ms, end_at_ms)` (`lines 237-244`): `advance` jumps directly to `excl_end`.
     - `next_allowed_every_ms(start_ms, period_ms, end_at_ms)` (`lines 246-256`): `advance` snaps to the first multiple `start_ms + k * period_ms >= excl_end` using ceiling division `((excl_end - cur + period_ms - 1) / period_ms) * period_ms`, preserving interval phase alignment!
     - `next_allowed_cron_ms(cron, after_ms, end_at_ms)` (`lines 258-281`): `advance` calls `cron.next_utc_millis_after_cached(excl_end.saturating_sub(1), &mut seg_cache)` to jump directly to the next cron firing at or after `excl_end`.

5. **`next_exclusion_start_after` (`lines 283-349`)**:
   - Used by `compute_bounded_jitter` (`src/service/scheduler/exec/mod.rs:136`) to clamp random jitter so a jittered fire time never lands inside an exclusion window.
   - Scans up to `limit_ms` across:
     - `ranges_ms` (next range starting in `(utc_ms, limit_ms)`).
     - Next excluded weekday or holiday local midnight in `(utc_ms, limit_ms)`.
     - Next `daily_windows` start in `(utc_ms, limit_ms)` (including DST fall-back `s1_ms` re-evaluation so a repeated local window start isn't missed).
     - Next `cron_rules` firing after `utc_ms` within `limit_ms`.
   - Returns the minimum start timestamp across all active rules, or `None` if no exclusion begins before `limit_ms`.

---

## 4. Exaggerated / Redundant Code Findings (`src/calendar/`)

1. **Pervasive `#[cfg(feature = "cron-tz")]` call-site duplication (`src/calendar/eval.rs:80-86, 99-106, 151-156, 171-178, 211-221, 231-238, 261-268, 275-278, 289-292, 304-307`)**:
   - Almost every internal helper (`local_to_utc_ms`, `exclusion_end_ms_cached`, `next_daily_window_utc_ms`, `skip_excluded_loop`) has a `#[cfg(feature = "cron-tz")]` parameter `seg_cache: &mut Option<OffsetSegment>` that is omitted when `not(feature = "cron-tz")`, causing ~10 duplicated `#[cfg]` call-site blocks across the file.
   - **Recommendation**: Define a private type alias:
     ```rust
     #[cfg(feature = "cron-tz")]
     type SegCache = Option<OffsetSegment>;
     #[cfg(not(feature = "cron-tz"))]
     type SegCache = ();
     ```
     Passing `&mut SegCache` uniformly eliminates all ~45 lines of `#[cfg]` branching at call sites with zero runtime cost (ZST under `not(feature = "cron-tz")`).
