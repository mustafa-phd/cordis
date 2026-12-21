#[path = "hmr_integration/common.rs"]
mod common;

#[path = "hmr_integration/batch.rs"]
mod batch;
#[cfg(feature = "ntex")]
#[path = "hmr_integration/client_overlay.rs"]
mod client_overlay;
#[cfg(feature = "ntex")]
#[path = "hmr_integration/http_control.rs"]
mod http_control;
#[path = "hmr_integration/lifecycle.rs"]
mod lifecycle;
#[path = "hmr_integration/security.rs"]
mod security;
#[path = "hmr_integration/watching.rs"]
mod watching;
