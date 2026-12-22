mod debounce;
mod events;
mod fs_watch;
mod registry;
mod reload;
mod types;

#[cfg(feature = "ntex")]
#[doc(hidden)]
pub use events::SharedHmrEvent;
#[doc(hidden)]
pub use types::canonicalize_best_effort;
pub use types::{WasmHmr, WatchedPlugin};
