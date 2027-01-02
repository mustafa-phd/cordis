#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
#[path = "../../../../tests/common_async.rs"]
mod common_async;

#[cfg(all(feature = "cron-tz", not(target_arch = "wasm32")))]
#[path = "../../../../tests/common_temp_dir.rs"]
mod common_temp_dir;

mod common;
mod cron_oracle;

#[cfg(not(target_arch = "wasm32"))]
mod absolute_oneshot;
#[cfg(not(target_arch = "wasm32"))]
mod allow_all_caps;
#[cfg(not(target_arch = "wasm32"))]
mod async_sleep_interval;
#[cfg(not(target_arch = "wasm32"))]
mod backfill;
#[cfg(not(target_arch = "wasm32"))]
mod buffer_all;
#[cfg(not(target_arch = "wasm32"))]
mod cron_serial_overlap;
mod custom_trigger;
mod daily_interval_trigger;
mod exclusion_calendar;
#[cfg(not(target_arch = "wasm32"))]
mod fixed_delay;
#[cfg(not(target_arch = "wasm32"))]
mod interrupt;
#[cfg(not(target_arch = "wasm32"))]
mod lifecycle_events;
#[cfg(not(target_arch = "wasm32"))]
mod live_options;
#[cfg(not(target_arch = "wasm32"))]
mod memory_reclamation;
#[cfg(not(target_arch = "wasm32"))]
mod misfire_and_veto;
#[cfg(not(target_arch = "wasm32"))]
mod misfire_threshold_and_priority;
mod regressions_and_tzif;
#[cfg(not(target_arch = "wasm32"))]
mod retry_policy;
#[cfg(not(target_arch = "wasm32"))]
mod sharding;
#[cfg(not(target_arch = "wasm32"))]
mod standby;
mod timer;
#[cfg(not(target_arch = "wasm32"))]
mod unified_repeat_driver;
