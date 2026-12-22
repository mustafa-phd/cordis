mod debounce;
mod error;
mod processor;
mod registry;
mod session;

use notify::EventKind;

use crate::WatchEventKind;

pub use error::{classify_notify_error, notify_error_to_fs_error};
pub use session::{WatchSession, start_watch, watch_path};

#[doc(hidden)]
pub mod __test_support {
    pub use super::debounce::{DebounceQueue, run_async_event_loop, run_event_loop};
    pub use super::error::{compile_filter, passes_filter, policy_permits_path};
    pub use super::processor::{EventProcessor, WatchMsg};
    pub use super::registry::{OsWatcher, WatchRegistry, register_dir_tree, unwatch_dir_tree};
    pub use super::{map_event_kind, merge_event_kind};
}

/// Map a [`notify::EventKind`] to a [`WatchEventKind`], returning `None` for ignored access/other events.
pub fn map_event_kind(kind: &EventKind) -> Option<WatchEventKind> {
    match kind {
        EventKind::Create(_) => Some(WatchEventKind::Create),
        EventKind::Modify(_) => Some(WatchEventKind::Modify),
        EventKind::Remove(_) => Some(WatchEventKind::Remove),
        EventKind::Any => Some(WatchEventKind::Any),
        EventKind::Access(_) | EventKind::Other => None,
    }
}

/// Coalesce two consecutive [`WatchEventKind`] values for the same path while preserving
/// the most significant lifecycle transition.
pub fn merge_event_kind(prev: WatchEventKind, next: WatchEventKind) -> WatchEventKind {
    match (prev, next) {
        (_, WatchEventKind::Remove) => WatchEventKind::Remove,
        (_, WatchEventKind::RemoveDir) => WatchEventKind::RemoveDir,
        (_, WatchEventKind::CreateDir) => WatchEventKind::CreateDir,
        (WatchEventKind::Remove | WatchEventKind::RemoveDir, WatchEventKind::Create) => {
            WatchEventKind::Create
        }
        (
            WatchEventKind::Remove | WatchEventKind::RemoveDir,
            WatchEventKind::Modify | WatchEventKind::Any,
        ) => WatchEventKind::Modify,
        (
            WatchEventKind::Create,
            WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any,
        ) => WatchEventKind::Create,
        (WatchEventKind::Modify, WatchEventKind::Modify | WatchEventKind::Any) => {
            WatchEventKind::Modify
        }
        (WatchEventKind::Modify, WatchEventKind::Create) => WatchEventKind::Create,
        (WatchEventKind::CreateDir, WatchEventKind::Create) => WatchEventKind::Create,
        (WatchEventKind::CreateDir, WatchEventKind::Modify | WatchEventKind::Any) => {
            WatchEventKind::Modify
        }
        (WatchEventKind::Any, other) => other,
    }
}
