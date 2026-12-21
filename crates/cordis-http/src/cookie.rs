//! RFC 6265 cookie storage (`CookieStore` trait), zero-regex `Set-Cookie` parsing,
//! domain-indexed [`MemoryCookieJar`], and `postcard` snapshot persistence.

mod jar;
mod parse;
#[cfg(test)]
mod tests;
mod types;

pub use jar::MemoryCookieJar;
pub use parse::parse_set_cookie;
pub use types::{
    CookieStore, DEFAULT_MAX_COOKIES, DEFAULT_MAX_COOKIES_PER_DOMAIN, SameSite, StoredCookie,
};
