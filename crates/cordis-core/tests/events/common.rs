use cordis_core::{CascadeMode, EventKey, SyncMode};

pub(crate) struct NumEvent;
impl EventKey for NumEvent {
    const NAME: &'static str = "test/num";
    type Mode = SyncMode;
    type Payload = i32;
    type Output = ();
}

pub(crate) struct CascadeEvent;
impl EventKey for CascadeEvent {
    const NAME: &'static str = "test/cascade";
    type Mode = CascadeMode;
    type Payload = i32;
    type Output = i32;
}
