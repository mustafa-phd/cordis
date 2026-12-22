use cordis_core::{AsyncCascadeMode, AsyncMode, CascadeMode, EventKey, SleepFn, SyncMode};
use std::sync::Arc;

pub(crate) struct SyncPing;
impl EventKey for SyncPing {
    const NAME: &'static str = "test/sync-ping";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
}

pub(crate) struct AsyncPing;
impl EventKey for AsyncPing {
    const NAME: &'static str = "test/async-ping";
    type Mode = AsyncMode;
    type Payload = u32;
    type Output = ();
}

pub(crate) struct SyncBail;
impl EventKey for SyncBail {
    const NAME: &'static str = "test/sync-bail";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = Option<u32>;
}

pub(crate) struct SyncCascade;
impl EventKey for SyncCascade {
    const NAME: &'static str = "test/sync-cascade";
    type Mode = CascadeMode;
    type Payload = u32;
    type Output = u32;
}

pub(crate) struct AsyncCascade;
impl EventKey for AsyncCascade {
    const NAME: &'static str = "test/async-cascade";
    type Mode = AsyncCascadeMode;
    type Payload = u32;
    type Output = u32;
}

#[allow(dead_code)]
pub(crate) fn tokio_sleep() -> SleepFn {
    Arc::new(|d| Box::pin(tokio::time::sleep(d)))
}
