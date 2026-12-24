//! Escaped-by-default streaming server-side HTML renderer for Cordis.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "runtime")]
extern crate std;

#[cfg(feature = "runtime")]
mod error;
#[cfg(feature = "runtime")]
mod escape;
mod fragment;
#[cfg(feature = "runtime")]
mod head;
#[cfg(feature = "runtime")]
mod html;
mod http;
#[cfg(feature = "runtime")]
mod response;
#[cfg(feature = "runtime")]
mod sanitize;
#[cfg(feature = "runtime")]
mod scan;
#[cfg(feature = "runtime")]
mod stream;
#[cfg(feature = "runtime")]
mod template_scan;
mod value;

#[cfg(feature = "runtime")]
pub use error::*;
#[cfg(feature = "runtime")]
pub use escape::*;
pub use fragment::*;
#[cfg(feature = "runtime")]
pub use head::*;
#[cfg(feature = "runtime")]
pub use html::*;
pub use http::*;
#[cfg(feature = "runtime")]
pub use response::*;
#[cfg(feature = "runtime")]
pub use sanitize::*;
#[cfg(feature = "runtime")]
pub use scan::*;
#[cfg(feature = "runtime")]
pub use stream::*;
pub use value::*;
