use cordis_core::{AsyncMode, CascadeMode, EventKey, SyncMode};

pub(crate) struct NumEvent;
impl EventKey for NumEvent {
    const NAME: &'static str = "test/num";
    type Mode = SyncMode;
    type Payload = i32;
    type Output = ();
}

pub(crate) struct AsyncNumEvent;
impl EventKey for AsyncNumEvent {
    const NAME: &'static str = "test/async_num";
    type Mode = AsyncMode;
    type Payload = i32;
    type Output = ();
}

#[allow(dead_code)]
pub(crate) struct BailEvent;
impl EventKey for BailEvent {
    const NAME: &'static str = "test/bail";
    type Mode = AsyncMode;
    type Payload = i32;
    type Output = Option<i32>;
}

pub(crate) struct CascadeEvent;
impl EventKey for CascadeEvent {
    const NAME: &'static str = "test/cascade";
    type Mode = CascadeMode;
    type Payload = i32;
    type Output = i32;
}
