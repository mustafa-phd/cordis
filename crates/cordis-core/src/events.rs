//! Typed event emitter, dispatch modes, hook storage, and middleware pipelines.

mod bail;
mod cascade;
mod emit;
mod emitter;
mod mode;
mod options;
mod slots;
mod storage;
mod waterfall;

#[cfg(test)]
mod tests;

pub use emitter::EventEmitter;
pub use mode::{
    AsyncCascadeMode, AsyncMode, CascadeMode, EventKey, EventMode, SupportsSyncListener, SyncMode,
    WaterfallMode,
};
pub use options::{CascadeOptions, EventOptions};

pub(crate) use storage::EventEmitterInner;
