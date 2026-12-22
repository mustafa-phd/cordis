//! RFC 6265 cookie storage (`CookieStore` trait), zero-regex `Set-Cookie` parsing,
//! domain-indexed [`MemoryCookieJar`], and `postcard` snapshot persistence.

mod jar;
mod parse;
mod types;

#[doc(hidden)]
pub use jar::CookieJarDebugStats;
pub use jar::MemoryCookieJar;
pub use parse::parse_set_cookie;
#[doc(hidden)]
pub use types::CookieJarSnapshot;
pub use types::{
    CookieStore, DEFAULT_MAX_COOKIES, DEFAULT_MAX_COOKIES_PER_DOMAIN, SameSite, StoredCookie,
};
