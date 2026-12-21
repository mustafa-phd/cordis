#![forbid(unsafe_code)]

//! Cancellation-scoped timer service for Cordis.
//!
//! Port of `@cordisjs/timer`:
//! - [`CancellationScope`] for automatic cleanup of all timers registered under a scope
//! - [`CronSchedule`] zero-dependency bitmask cron parser and O(1) UTC next-run calculator
//! - [`TimerService`] on native targets (`tokio::time`) providing:
//!   - `timeout` (future) and `timeout_cb` (callback + handle)
//!   - `interval` (concurrent async stream) and `interval_cb` (callback + handle)
//!   - `cron_cb` (calendar UTC cron callback + handle)
//!   - O(1) named timer registry (`named_cron_cb`, `named_cron_expr_cb`, `named_interval_cb`,
//!     `named_timeout_cb`, `has_named_timer`, `get_named_timer`, `next_run_utc_ms`,
//!     `cancel_named_timer`, `list_named_timers`, `named_timer_count`)
//!   - `throttle` (monotonic clock, optional `no_trailing`, re-entrant safe)
//!   - `debounce` (re-entrant safe)
//! - Core configuration, cron, error, metadata, and scope types compile cleanly on `wasm32-unknown-unknown`.

pub mod cron;
pub use cron::{CronError, CronField, CronSchedule};

mod lock {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    #[inline]
    pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

mod scope;
mod types;

#[cfg(not(target_arch = "wasm32"))]
mod interval;
#[cfg(not(target_arch = "wasm32"))]
mod registry;
#[cfg(not(target_arch = "wasm32"))]
mod scheduled;
#[cfg(not(target_arch = "wasm32"))]
mod service;

#[cfg(test)]
mod tests;

pub use scope::CancellationScope;
pub use types::{
    ConflictPolicy, NamedTimerError, NamedTimerInfo, NamedTimerKind, TimerConfig, TimerError,
};

#[cfg(not(target_arch = "wasm32"))]
pub use interval::IntervalStream;
#[cfg(not(target_arch = "wasm32"))]
pub use scheduled::Scheduled;
#[cfg(not(target_arch = "wasm32"))]
pub use service::{TimerHandle, TimerService};
