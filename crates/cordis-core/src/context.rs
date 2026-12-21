//! Immutable `Arc`-linked context scopes, isolation realms, deadlines, and graceful shutdown.

mod deadline;
mod facade;
mod scope;
mod shutdown;
mod state;

pub use deadline::{DEFAULT_APPLY_TIMEOUT, DEFAULT_DISPOSE_TIMEOUT};
pub use state::{Context, ContextFilter, RealmId};

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use deadline::DeadlineRegistration;
pub(crate) use shutdown::track_active_shutdown;
pub(crate) use state::{BaseContextScope, RootState};
