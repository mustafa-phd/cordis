#![forbid(unsafe_code)]

//! Fiber-scoped timer service for Cordis.
//!
//! Port of `@cordisjs/timer`:
//! - Direct `cordis-core` fiber scoping via [`TimerService::for_context`],
//!   [`TimerService::from_scoped`], and [`TimerExt`] on `Scoped<TimerService>`
//! - [`CronSchedule`] zero-dependency bitmask cron parser and O(1) UTC next-run calculator
//! - [`TimerService`] on native targets (`tokio::time`) providing:
//!   - `timeout` (future) and `timeout_cb` (callback + handle)
//!   - `interval` (concurrent async stream), `interval_cb` (callback + handle),
//!     and `interval_async` (async handler with [`OverlapPolicy`])
//!   - `cron_cb` (calendar UTC cron callback + handle) and `cron_async` (async handler)
//!   - O(1) named timer registry (`named_cron_cb`, `named_cron_expr_cb`, `named_cron_async`,
//!     `named_cron_expr_async`, `named_interval_cb`, `named_interval_async`, `named_timeout_cb`,
//!     `has_named_timer`, `get_named_timer`, `next_run_utc_ms`, `pause_named_timer`,
//!     `resume_named_timer`, `is_named_timer_paused`, `trigger_named_timer`,
//!     `cancel_named_timer`, `list_named_timers`, `named_timer_count`)
//!   - `throttle` (monotonic clock, optional `no_trailing`, re-entrant safe)
//!   - `debounce` (re-entrant safe)
//! - Core configuration, cron, error, and metadata types compile cleanly on `wasm32-unknown-unknown`.

pub mod cron;
pub use cron::{CronError, CronField, CronSchedule};

mod types;

#[cfg(not(target_arch = "wasm32"))]
mod ext;
#[cfg(not(target_arch = "wasm32"))]
mod interval;
#[cfg(not(target_arch = "wasm32"))]
mod registry;
#[cfg(not(target_arch = "wasm32"))]
mod scheduled;
#[cfg(not(target_arch = "wasm32"))]
mod scope;
#[cfg(not(target_arch = "wasm32"))]
mod service;

pub use types::{
    ConflictPolicy, NamedTimerError, NamedTimerInfo, NamedTimerKind, OverlapPolicy, TimerConfig,
    TimerError,
};

#[cfg(not(target_arch = "wasm32"))]
pub use ext::TimerExt;
#[cfg(not(target_arch = "wasm32"))]
pub use interval::IntervalStream;
#[cfg(not(target_arch = "wasm32"))]
pub use scheduled::Scheduled;
#[cfg(not(target_arch = "wasm32"))]
pub use service::{TimerHandle, TimerService};

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub mod __internal {
    pub use crate::interval::{
        IntervalProbe, IntervalState, StreamDone, TickerDropGuard, WaiterQueue, WaiterToken,
    };
    pub use crate::scheduled::ScheduledWorkerProbe;
    pub use crate::scope::TimerSubscription;
    pub use crate::service::{
        InFlightGuard, WALL_CLOCK_RESYNC_THRESHOLD_MS, normalize_interval_delay,
        resolve_cron_now_ms,
    };
}
