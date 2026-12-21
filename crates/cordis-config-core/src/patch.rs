mod apply;
mod route;
mod state;
mod types;

pub use apply::apply_patches;
pub use route::route_journal;
pub use types::{
    EmbeddedKey, EntryOwner, OverrideIndex, PatchIndex, PatchOptions, PatchResult, RouteResult,
    embedded_list, embedded_list_mut,
};
