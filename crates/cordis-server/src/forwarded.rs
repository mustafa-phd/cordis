//! Shared Rust and WASM forwarded-header parser and CIDR trust-proxy evaluator for Cordis.
//!
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]`)
//! - Zero regular expressions (fast ASCII byte/slice parsers)
//! - Zero-overhead native Rust API for direct use with `ntex` HTTP middleware and `tokio` handlers
//! - Binary `serde` + `postcard` (`1.2.0`) wire types with compiled CIDR policy evaluation

pub mod ip;
pub mod parse;
pub mod policy;

pub use ip::{Cidr, IpParseError, expand_named_subnet, normalize_ip, parse_ip};
pub use parse::{
    ForwardedEvalResult, ForwardedInput, evaluate_raw, sanitize_host, sanitize_protocol,
};
pub use policy::{CidrTrie, CompiledTrustProxy, TrustProxyConfig};

/// Evaluate an arbitrary header iterator (such as `ntex::http::HeaderMap`) directly against a
/// compiled [`CompiledTrustProxy`] with zero WASM overhead.
pub fn evaluate<'a, I>(
    policy: &CompiledTrustProxy,
    remote_addr: Option<&str>,
    encrypted: bool,
    headers: I,
) -> ForwardedEvalResult
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut input = ForwardedInput {
        remote_addr,
        encrypted,
        ..ForwardedInput::default()
    };

    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            if input.host.is_none() {
                input.host = Some(value);
            }
        } else if name.eq_ignore_ascii_case("forwarded") {
            input.forwarded.push(value);
        } else if name.eq_ignore_ascii_case("x-forwarded-for") {
            input.x_forwarded_for.push(value);
        } else if name.eq_ignore_ascii_case("x-forwarded-host") {
            input.x_forwarded_host.push(value);
        } else if name.eq_ignore_ascii_case("x-forwarded-proto") {
            input.x_forwarded_proto.push(value);
        }
    }

    evaluate_raw(policy, &input)
}
