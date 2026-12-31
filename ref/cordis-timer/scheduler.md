# `cordis-timer` — Sharded Scheduler, Driver, Shards & Execution Engine (`src/service/scheduler/`)

> Back to crate index: [`../cordis-timer.md`](../cordis-timer.md)

This subtree implements the per-Tokio-runtime, 32-way sharded timer scheduler, its 4-ary priority-deadline min-heap, intrusive O(1) slot/fiber/group lists, inline-or-spawned task execution engine, overlap/misfire/failure-backoff policies, cooperative cancellation, wall-clock drift realignment, and deferred background memory reclamation.

---

## 1. File Map & Architecture

| File                       | Lines | Responsibility                                                                                                                                                                                                                                                                                                                                                            |
| -------------------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scheduler/mod.rs`         | 784   | Global `SCHEDULERS` registry (keyed by `RuntimeId`), thread-local `CACHED_SCHED` & `THREAD_SHARD_IDX`, `Reclaimer` background thread + `__reclaim_test`, `Scheduler` (lookup, group/fiber cancel, standby, `wait_idle`, `drain`, idle prune/detach), `DriverDropGuard`, `collect_active_list_into`, `apply_cron_options`.                                                 |
| `scheduler/task.rs`        | 225   | `AfterTask`, `RepeatTaskFn`, `RepeatTask` (`ZeroArgTask`, `CtxTask`), `IntoRunOutcome`, `RunOutcome`, `RepeatSpec` (`Every`, `FixedDelay`, `Cron`), `RepeatBody`, `JobBody`, `validate_options`.                                                                                                                                                                          |
| `scheduler/driver.rs`      | 453   | Per-shard `driver_loop`, `collect_dispatch_batch`, `prepare_clock_and_evictions`, `drain_manual_triggers`, `collect_due_heap_batch`, `execute_oneshot_inline`, `execute_repeat_inline`, `handle_pending_cancel_other`, `try_teardown_idle_driver`.                                                                                                                        |
| `scheduler/shard/mod.rs`   | 426   | `ListLink`, `FiberSlotList`, `GroupSlotList`, intrusive doubly-linked list helpers, `JobRecord`, `Slot`, `ShardInner`, `ShardSync`, cache-line-aligned `Shard` (`#[repr(align(64))]`) and job control (`pause_job`, `resume_job`, `reschedule_job`, `remove_job_fast`, `run_drained`, `trigger_job`).                                                                     |
| `scheduler/shard/ops.rs`   | 579   | `ShardInner` operations: O(1) slot lookup/insert/evict, 4-ary min-heap (`heap_sift_up`, `heap_sift_down`, `heap_upsert_at`, `heap_remove_at`, `heap_compact_marked`), `reclaim_empty_slots`, `realign_wall_clock_jobs` / `realign_window`, `evict_list_batch`, `schedule_after_or_evict`, `schedule_repeat_or_evict`.                                                     |
| `scheduler/exec/mod.rs`    | 602   | `register_job` (atomic fiber/name registration), `compute_delay_plan`, `compute_at_plan`, `compute_bounded_jitter` (`splitmix64`), `compute_next_repeat_schedule` (misfire + threshold + `BufferOne`), `prepare_after_dispatch_slot`, `run_guarded_poll_with_interrupt`, `finish_cooperative_cancel`, `record_run_outcome`, `CallbackExitGuard`, `spawn_pending_oneshot`. |
| `scheduler/exec/repeat.rs` | 520   | `eval_repeat_disposition`, `RepeatDispatchMode`, `prepare_repeat_dispatch_slot`, `finish_repeat_locked`, `RepeatRunGuard`, `spawn_pending_repeat`, `invoke_repeat_fn`, `spawn_cancel_other_task` (fresh + chained preemption), `post_allow_all_release_locked`, `apply_allow_all_disposition_locked`.                                                                     |

---

## 2. Key Design Invariants & Data Structures

### 64-bit Job ID Bit Layout (`scheduler/mod.rs:50-54`, `shard/ops.rs:276`)

```text
[ 35-bit sequence (bits 29..63) | 5-bit shard index (bits 24..28) | 24-bit slot index (bits 0..23) ]
```

- Encodes both `shard_idx` (`(id >> 24) & 31`) and `slot` (`id & 0xFF_FFFF`) directly inside the `u64` job ID.
- Enables **O(1) shard routing and O(1) slot lookup** without a hash map (`Scheduler::shard_for_id` + `ShardInner::get_by_id`), while the 35-bit monotonic sequence (allocated in 256-ID per-shard batches from cache-line-aligned `NEXT_JOB_SEQ`) prevents ABA reuse collisions.

### Lock Hierarchy (`scheduler/mod.rs:698, 714`)

To guarantee deadlock freedom across the entire scheduler:

1. `Scheduler::sync.by_name`
2. `Scheduler::sync.fiber_meta`
3. `Shard::inner[0..32]` (in ascending shard index order during prune)
4. `Shard::sync.pending_evictions` (leaf lock, never acquires another lock)

- Global `SCHEDULERS` is **never** held while acquiring any per-scheduler or per-shard lock.
- Callbacks, `JobRecord` drops, and `emit_removed` event emissions are **always** executed outside all mutexes (`drop_evicted`, `run_drained`).

### Intrusive 3-List Arena & 4-ary Min-Heap (`shard/mod.rs:44-75`, `shard/ops.rs:178-259`)

- `ShardInner::slots: Vec<Slot>` is a generational free-list slab (`Slot::Occupied(JobRecord)` / `Slot::Vacant(next_free)`).
- Each `JobRecord` embeds `list_links: [ListLink; 3]` for three intrusive doubly-linked lists:
  - `LIST_ACTIVE = 0`: all live jobs in the shard (`ShardInner::active_head`).
  - `LIST_FIBER = 1`: all live jobs owned by a `FiberKey` (`ShardInner::by_fiber`).
  - `LIST_GROUP = 2`: all live jobs in a group (`ShardInner::by_group`).
- Evicting a job or cancelling an entire fiber/group unlinks in O(1) per job with zero extra allocations.
- Deadlines are stored in a **4-ary min-heap** split into parallel `heap_keys: Vec<(Instant, i32)>` (deadline + priority tie-breaker) and `heap_slots: Vec<u32>` for cache locality, with back-pointer `JobRecord::heap_index` enabling O(log_4 N) arbitrary removal and in-place upsert. Batch evictions mark `heap_slots[i] = NONE_SLOT` and run a single bottom-up O(N) Floyd heapify (`heap_compact_marked`).

### Long-Duration Chunking (`scheduler/mod.rs:47, 273-279`)

- `MAX_SLEEP_CHUNK = 30 days`: Tokio's timer wheel rejects/overflows extremely distant `Instant`s, so delays `> 30 days` are split into a 30-day heap deadline plus `JobRecord::remaining_delay`. When the chunk fires, `pending_rearm_delay` silently re-arms the next chunk.

---

## 3. File-by-File Breakdown

### `scheduler/mod.rs`

- **Global & Thread-Local State (`lines 58-63, 246-249`)**:
  - `NEXT_SHARD_IDX` assigns each OS thread a deterministic shard (`0..31`) in `THREAD_SHARD_IDX` to eliminate cross-thread contention.
  - `CACHED_SCHED` caches `(RuntimeId, Weak<Scheduler>)` thread-locally so `current_scheduler()` and `register_job()` avoid locking `SCHEDULERS` on every call.
- **Deferred Memory Reclaimer (`lines 65-245`)**:
  - Single lazy OS thread `"cordis-timer-reclaim"` (`RECLAIMER`) with a `BinaryHeap<Reverse<ReclaimEntry>>` and `Condvar`.
  - When a `Scheduler` becomes completely idle (`live_count == 0`, `active_drivers == 0`, not in standby), `schedule_reclaim_if_idle` enqueues a `ReclaimEntry` with `RECLAIM_GRACE = 500ms` and `expected_gen = activity_gen`.
  - After 500ms of inactivity, `run_deferred_reclaim` calls non-blocking `try_prune_if_idle` (using `try_lock` so it never blocks active schedulers), marks `detached = true`, clears shard structures, and unlinks the `Scheduler` from `SCHEDULERS`.
  - If thread spawning fails (or is disabled via `__reclaim_test::set_spawn_disabled`), falls back to `reclaim_inline_fallback` and `ReclaimerExitGuard` drains pending entries inline on exit so memory is never leaked.
- **`Scheduler` Methods (`lines 425-728`)**:
  - `standby_current()` / `resume_all_inner()` / `is_standby()`: atomically pause/resume all shards on the current runtime (`standby` wakes active drivers so they park on `notified.await` without firing due timers).
  - `cancel_by_name`, `cancel_fiber`, `cancel_group`, `interrupt_group`, `mutate_group`: shard-masked bulk operations using `for_each_shard_in_mask` (`trailing_zeros` + `mask &= mask - 1`).
  - `wait_idle_inner(timeout)`: awaits `running_count == 0` via `wait_until(&idle_notify, ...)`.
  - `drain_inner(timeout)` (`lines 582-620`): sets `draining` on scheduler + all 32 shards, wakes `drain_notify` (triggering cooperative `JobContext::cancel()` on in-flight runs), evicts all non-running jobs with `TimerRemovalReason::Drained`, marks running jobs `FLAG_STOPPED` / removes from heap, awaits `wait_idle_inner(timeout)`, and calls `detach_drained()` if idle.
- **`DriverDropGuard` (`lines 730-754`)**: panic-safe RAII guard ensuring `driver_gen`, `driver_active`, and `active_drivers` are always released if a shard driver task is aborted or panics.

### `scheduler/task.rs`

- **`AfterTask` (`lines 13-17`)**: `Unit(BoxFuture<()>)`, `Outcome(BoxFuture<RunOutcome>)`, `WithContext(Box<dyn FnOnce(JobContext) -> BoxFuture<RunOutcome>>)`.
- **`RepeatTask` / `ZeroArgTask` / `CtxTask` (`lines 19-60`)**: erases repeating closures into `RepeatTaskFn = (bool /* needs_ctx */, Box<dyn FnMut(Option<JobContext>) -> BoxFuture<RunOutcome>>)`.
- **`IntoRunOutcome` / `RunOutcome` (`lines 62-83`)**: normalizes `()` and `Result<(), E: Into<CoreError>>` into `Completed | Failed(CoreError) | Cancelled | Interrupted | Panicked(Box<dyn Any + Send>) | TimedOut(Duration)`.
- **`RepeatSpec` (`lines 85-161`)**:
  - `next_fire_ms`: pure preview computation used by `TimerHandle::next_runs` and `JobContext::next_fire_time_ms` (respects `start_at_ms`, `end_at_ms`, and `exclusion_calendar`).
  - `is_wall_clock`: returns `true` for `Cron` or any job with `start_at_ms`, `end_at_ms`, or `exclusion_calendar` (registers the slot in `ShardInner::wall_clock_slots` for drift realignment).
  - `plan`: turns a `NextSchedule` into a `RepeatPlan` (`deadline`, `remaining`, `logical_deadline`, `target_ms`, `wc_anchored`), handling `Cron` calendar skipping, jitter bounding, and 30-day chunking.
- **`validate_options` (`lines 204-224`)**: validates `start_at_ms <= end_at_ms`, `run_timeout > 0`, `max_consecutive_failures != 0`, `max_concurrent_runs != 0 && max_pending_triggers != 0`, `FailurePolicy::Backoff` (`initial_delay > 0`, `max_delay >= initial_delay`, `multiplier > 0`), timezone, and exclusion calendar. Returns `Ok(None)` when `options == JobOptions::default()` to avoid boxing `JobExtra`.

### `scheduler/driver.rs`

- **`driver_loop` (`lines 418-452`)**:
  - One spawned Tokio task per active shard (created lazily on first job, torn down cleanly via `try_teardown_idle_driver` when empty).
  - Loop sequence:
    1. Pin & `.enable()` `driver_notify.notified()` before locking (prevents lost wakeups).
    2. `drain_pending_evictions_into(&mut pending_ids)`.
    3. `collect_dispatch_batch`: locks `shard.inner`, evicts `pending_ids`, updates wall-clock drift (`prepare_clock_and_evictions` → `realign_wall_clock_jobs` if drift changed), drains `manual_triggers`, pops all due heap items (`collect_due_heap_batch`), batches `running_count` increment, and clears `notify_pending`.
    4. Drops `evicted_batch` outside the lock (`drop_evicted`).
    5. **Inline-first execution (`lines 429-437`)**: polls each due one-shot or repeating future **once** inline inside the driver task (`execute_oneshot_inline` / `execute_repeat_inline`) wrapped in `poll_once_caught`. If it completes immediately (`Poll::Ready`), avoids `tokio::spawn` entirely! If `Poll::Pending`, spawns a tracked fiber task (`spawn_pending_oneshot`, `spawn_pending_repeat`, or `handle_pending_cancel_other`).
    6. Sleeps until `cap_wall_clock_deadline(sleep_anchor, deadline, has_wall_clock)` (caps sleep at 60s when wall-clock jobs exist so NTP/clock jumps are detected promptly), racing `sleep` against `notified`.
    7. In standby mode (`park_standby`), parks on `notified.await` without sleeping on deadlines.
    8. When empty and no pending evictions exist, `try_teardown_idle_driver` disarms `DriverDropGuard`, re-checks `has_pending_evictions` with `SeqCst`, and triggers `schedule_reclaim_if_idle`.

### `scheduler/shard/mod.rs` & `scheduler/shard/ops.rs`

- **`Shard` (`shard/mod.rs:161-425`)**:
  - `#[repr(align(64))]` prevents false sharing across the 32 shards in `Scheduler::shards`.
  - `pause_slot_locked` / `resume_slot_locked`: saves remaining delay in `remaining_delay` + `REC_FLAG_SAVED_REM` for relative timers (`After`, `Every`, `FixedDelay`, cron-backoff) and bumps `resched_gen` so in-flight runs detect pause/resume.
  - `reschedule_slot_locked`: supports cross-switching within one-shot kinds (`After` ↔ `At`, only when not yet running/triggered) and within repeating kinds (`Every` ↔ `FixedDelay` ↔ `Cron`), updating `wall_clock_slots` membership and deferring heap insertion if paused or serial-running.
  - `trigger_job`: enforces per-policy manual trigger admission (`Skip`, `BufferOne`, `CancelOther`, `AllowAll` bounded by `max_pending_triggers` and `max_runs`) and wakes the shard driver.
- **`ShardInner` (`shard/ops.rs`)**:
  - `insert_job` (`lines 260-348`): allocates slot from free-list, mints 64-bit ID from 256-ID batch, links into `by_fiber`, `by_group`, `active_head`, and `wall_clock_slots`.
  - `reclaim_empty_slots` (`lines 379-396`): shrinks `slots`, `heap_keys`, `heap_slots`, and `manual_triggers` when `live_count == 0` and capacity exceeds `SHARD_SLOTS_SHRINK_THRESHOLD = 64`.
  - `realign_wall_clock_jobs` / `realign_window` (`lines 411-481, 540-578`): recalculates monotonic heap deadlines for all wall-clock-anchored jobs whenever `VirtualClock::drift_ms` shifts, evicting jobs whose `end_at_ms` has passed.

### `scheduler/exec/mod.rs` & `scheduler/exec/repeat.rs`

- **`register_job` (`exec/mod.rs:230-326`)**:
  - Retry loop handling races with `detached` schedulers and lazy `FiberMeta` abort-subscription initialization (`get_or_init_fiber_meta`).
  - For named jobs, locks `by_name` before `shard.inner`, calls `check_and_evict_stale_name` to evict dead/aborted same-name entries before returning `ScheduleError::DuplicateName`.
  - Post-insert liveness re-check (`lines 286-295`): if the fiber aborted concurrently with insertion, suppresses `"timer/removed"` and evicts cleanly with `ScheduleError::InactiveContext`.
- **Plan & Jitter Calculation (`exec/mod.rs:36-149`)**:
  - `apply_start_and_calendar`: clamps candidate to `start_at_ms`, skips excluded calendar windows (`next_allowed_every_ms` vs `next_allowed_ms`), and checks `end_at_ms`.
  - `compute_bounded_jitter`: clamps jitter to both `end_at_ms` and `cal.next_exclusion_start_after(target, max_end_ms)` so jitter never violates window or calendar constraints, then samples uniformly using `splitmix64(state.id) ^ splitmix64(runs * golden_ratio ^ clock_ms)`.
- **Misfire & Overlap Engine (`exec/mod.rs:328-402`, `exec/repeat.rs:66-271`)**:
  - `compute_next_repeat_schedule`:
    - `FixedDelay`: always `now + delay`.
    - `Every`: supports `BufferOne` (coalesces overdue ticks into one immediate run), `misfire_threshold` grace window (snaps to missed slot if `elapsed % period <= threshold`), and `MisfirePolicy::{Delay, Skip, Burst, FireOnceNow}`.
    - `Cron`: supports `FireOnceNow`/`BufferOne` immediate catch-up (respecting calendar), `Burst` (advances from `cron_target_ms`), and `Skip`/`Delay` with `misfire_threshold` cutoff (`now_ms - threshold_ms - 1`).
  - `prepare_repeat_dispatch_slot`: handles all 4 `OverlapPolicy` modes:
    - `Skip` / `BufferOne`: serial (`FLAG_RUNNING`), defers next-run scheduling until completion.
    - `AllowAll`: acquires concurrency permit via `try_acquire_allow_all(counter, max_concurrent_runs)` and immediately re-plans the next tick onto the heap while the current run executes concurrently.
    - `CancelOther`: bumps `run_gen`, signals `prev.signal_preempt()` on any in-flight `ActiveCancelHandle`, and chains the new run (`CancelOtherChained`) to await `prev.finish_notify()` before taking `task_fn` (guaranteeing `&mut` closure soundness without a mutex around the user closure!).
- **Guarded Polling & Cooperative Cancellation (`exec/mod.rs:451-550`)**:
  - `poll_once_caught`: wraps every future poll in `std::panic::catch_unwind(AssertUnwindSafe(...))` so panicking user tasks become `RunOutcome::Panicked` instead of crashing the driver or worker.
  - `run_guarded_poll_with_interrupt`: single `poll_fn` multiplexing: (1) `st.signal.aborted()`, (2) `st.cancel_notify` (checking `is_cancelled`, `!is_context_live`, and `interrupt_gen != start_gen` with `SeqCst` fence), (3) `run_timeout` sleep, (4) `sched.sync.drain_notify` (triggers `jctx.cancel()` without immediately aborting the future so it can finish gracefully during drain), (5) `poll_interrupt` (used by `CancelOther` preemption), and (6) the user future.
  - `finish_cooperative_cancel`: calls `jctx.cancel()`, polls once immediately, and if `cancel_grace_period > 0` awaits completion up to the grace period before dropping the future.
- **Outcome Recording & Backoff (`exec/mod.rs:552-585`, `exec/repeat.rs:16-34`)**:
  - `record_run_outcome`: ignores `Cancelled`/`Interrupted`, stores `last_run_duration_ms`, resets `consecutive_failures` + emits `TimerCompletedEvent` on `Completed`, or reports `CoreError` to `ctx.report_error` + increments `error_count`/`consecutive_failures` + emits `TimerFailedEvent` on `Failed`/`Panicked`/`TimedOut`.
  - `eval_repeat_disposition`: enforces `FailurePolicy::StopOnError`, `max_consecutive_failures`, and exponential `FailurePolicy::Backoff` (saturating fold capped at `max_delay`).
- **`CallbackExitGuard` & `RepeatRunGuard` (`exec/mod.rs:160-188`, `exec/repeat.rs:286-340`)**:
  - Panic/abort-safe RAII guards for spawned tasks. `CallbackExitGuard` batches one-shot evictions into `pending_evictions` (avoiding shard lock contention on every completion) and wakes the driver when `PENDING_EVICT_WAKE_THRESHOLD = 256` or `active_count == 0`. `RepeatRunGuard` cleans up `Serial`, `CancelOther` (signalling `finish_notify` so chained runs unblock), and `AllowAll` (releasing concurrency permit and draining queued manual triggers).

---

## 4. Exaggerated / Redundant Code Findings (`src/service/scheduler/`)

1. **Triple-nested `Option` for `RepeatDisposition` (`src/service/scheduler/exec/mod.rs:453`, `exec/repeat.rs:16-34, 206, 376, 499-515`)**:
   - `type RepeatDisposition = Option<Option<(Duration, u64)>>;` is further wrapped in `Option<RepeatDisposition>` (`Option<Option<Option<(Duration, u64)>>>`) across 4 functions, producing opaque matches like `Some(Some(None))`, `Some(None)`, `None`, and `Some(Some(Some((delay, streak))))`.
   - **Recommendation**: Replace with an explicit 4-variant enum:
     ```rust
     pub(in crate::service::scheduler) enum RepeatDisposition {
       Cancelled,
       Stop,
       Continue,
       Backoff { delay: Duration, streak: u64 },
     }
     ```
