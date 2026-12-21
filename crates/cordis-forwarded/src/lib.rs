#![forbid(unsafe_code)]

//! Shared Rust and WASM forwarded-header parser and CIDR trust-proxy evaluator for Cordis.
//!
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]`)
//! - Zero regular expressions (fast ASCII byte/slice parsers)
//! - Zero-overhead native Rust API for direct use with `ntex` HTTP middleware and `tokio` handlers
//! - Binary `serde` + `postcard` (`1.2.0`) WASM entry points (`wasm32-unknown-unknown`) with
//!   handle-based compiled CIDR policy caching

pub mod ip;
pub mod parse;
pub mod policy;

pub use ip::{expand_named_subnet, normalize_ip, parse_ip, Cidr, IpParseError};
pub use parse::{
    evaluate_raw, sanitize_host, sanitize_protocol, ForwardedEvalRequest, ForwardedEvalResult,
    ForwardedInput,
};
pub use policy::{CidrTrie, CompiledTrustProxy, PolicyStore, TrustProxyConfig};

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

/// Evaluate a [`ForwardedEvalRequest`] against a [`PolicyStore`].
pub fn evaluate_with_store(
    store: &PolicyStore,
    req: &ForwardedEvalRequest,
) -> Result<ForwardedEvalResult, String> {
    let policy = store
        .get(req.policy_handle)
        .ok_or_else(|| format!("unknown trustProxy policy handle: {}", req.policy_handle))?;
    let input = ForwardedInput {
        remote_addr: req.remote_addr.as_deref(),
        encrypted: req.encrypted,
        host: req.host.as_deref(),
        forwarded: req.forwarded.iter().map(String::as_str).collect(),
        x_forwarded_for: req.x_forwarded_for.iter().map(String::as_str).collect(),
        x_forwarded_host: req.x_forwarded_host.iter().map(String::as_str).collect(),
        x_forwarded_proto: req.x_forwarded_proto.iter().map(String::as_str).collect(),
    };
    Ok(evaluate_raw(policy, &input))
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use std::cell::RefCell;

    use cordis_wasm_bridge::{js_type_error, postcard_error};
    use wasm_bindgen::prelude::*;

    use crate::{evaluate_with_store, ForwardedEvalRequest, PolicyStore, TrustProxyConfig};

    thread_local! {
        static POLICY_STORE: RefCell<PolicyStore> = RefCell::new(PolicyStore::new());
    }

    /// Return the crate version for WASM smoke verification.
    #[wasm_bindgen]
    pub fn forwarded_version() -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    /// Compile a binary `postcard`-encoded [`TrustProxyConfig`] and return its cached handle.
    ///
    /// Handle `0` represents `TrustProxyConfig::None`.
    #[wasm_bindgen]
    pub fn compile_trust_policy_bytes(bytes: &[u8]) -> Result<u32, JsValue> {
        let config: TrustProxyConfig = postcard::from_bytes(bytes)
            .map_err(|err| postcard_error("compile_trust_policy_bytes", err))?;
        POLICY_STORE.with(|store| {
            store
                .borrow_mut()
                .insert(&config)
                .map_err(|err| js_type_error("compile_trust_policy_bytes", err))
        })
    }

    /// Release a previously compiled trust-proxy policy handle.
    #[wasm_bindgen]
    pub fn drop_trust_policy(handle: u32) {
        POLICY_STORE.with(|store| {
            store.borrow_mut().remove(handle);
        });
    }

    /// Evaluate a binary `postcard`-encoded [`ForwardedEvalRequest`] and return a binary
    /// `postcard`-encoded [`ForwardedEvalResult`].
    #[wasm_bindgen]
    pub fn evaluate_forwarded_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
        let req: ForwardedEvalRequest = postcard::from_bytes(bytes)
            .map_err(|err| postcard_error("evaluate_forwarded_bytes", err))?;
        let result = POLICY_STORE.with(|store| {
            evaluate_with_store(&store.borrow(), &req)
                .map_err(|err| js_type_error("evaluate_forwarded_bytes", err))
        })?;
        postcard::to_allocvec(&result)
            .map_err(|err| postcard_error("evaluate_forwarded_bytes", err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn normalizes_ipv4_mapped_ipv6() {
        assert_eq!(
            parse_ip("::ffff:127.0.0.1"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            parse_ip("::ffff:7f00:1"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            parse_ip("[::ffff:192.0.2.10]:8443"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        );
        assert_eq!(
            parse_ip("203.0.113.5:12345"),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
        assert_eq!(
            parse_ip("[2001:db8::1]:4711"),
            Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()))
        );
        assert_eq!(parse_ip("unknown"), None);
        assert_eq!(parse_ip("_hidden"), None);
        assert_eq!(parse_ip(""), None);
    }

    #[test]
    fn matches_ipv4_ipv6_and_named_cidrs() {
        let policy = CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec![
            "loopback".to_string(),
            "linklocal, uniquelocal".to_string(),
            "2001:db8::/32".to_string(),
        ]))
        .unwrap();

        assert!(policy.is_trusted(parse_ip("127.0.0.1").unwrap(), 0));
        assert!(policy.is_trusted(parse_ip("::ffff:127.0.0.1").unwrap(), 0));
        assert!(policy.is_trusted(parse_ip("::1").unwrap(), 0));
        assert!(policy.is_trusted(parse_ip("169.254.1.2").unwrap(), 0));
        assert!(policy.is_trusted(parse_ip("fe80::1").unwrap(), 0));
        assert!(policy.is_trusted(parse_ip("10.1.2.3").unwrap(), 0));
        assert!(policy.is_trusted(parse_ip("172.16.5.1").unwrap(), 0));
        assert!(policy.is_trusted(parse_ip("192.168.1.1").unwrap(), 0));
        assert!(policy.is_trusted(parse_ip("fd12:3456::1").unwrap(), 0));
        assert!(policy.is_trusted(parse_ip("2001:db8:abcd::1").unwrap(), 0));
        assert!(!policy.is_trusted(parse_ip("203.0.113.5").unwrap(), 0));
        assert!(!policy.is_trusted(parse_ip("2001:db9::1").unwrap(), 0));
    }

    #[test]
    fn rejects_invalid_cidr_config() {
        assert!(
            CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec!["10.0.0.0/33".into()]))
                .is_err()
        );
        assert!(
            CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec!["not-an-ip".into()]))
                .is_err()
        );
        assert!(
            CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec!["::1/129".into()])).is_err()
        );
    }

    #[test]
    fn ignores_forwarded_headers_when_trust_proxy_none() {
        let policy = CompiledTrustProxy::None;
        let res = evaluate(
            &policy,
            Some("::ffff:198.51.100.7"),
            false,
            [
                ("host", "api.example.com:8080"),
                ("x-forwarded-for", "203.0.113.1"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "spoofed.example.com"),
            ],
        );

        assert_eq!(res.ip, "198.51.100.7");
        assert!(res.ips.is_empty());
        assert_eq!(res.protocol, "http");
        assert_eq!(res.hostname, "api.example.com");
        assert_eq!(
            res.outbound_x_forwarded_for.as_deref(),
            Some("198.51.100.7")
        );
        assert_eq!(
            res.outbound_x_forwarded_host.as_deref(),
            Some("api.example.com:8080")
        );
        assert_eq!(res.outbound_x_forwarded_proto, "http");
    }

    #[test]
    fn evaluates_hop_count_right_to_left_preventing_spoofing() {
        let policy = CompiledTrustProxy::compile(&TrustProxyConfig::Hops(1)).unwrap();
        let res = evaluate(
            &policy,
            Some("10.0.0.1"),
            false,
            [
                ("host", "internal.local:3000"),
                ("x-forwarded-for", "1.1.1.1, 203.0.113.9"),
                ("x-forwarded-proto", "https, http"),
                ("x-forwarded-host", "evil.example, public.example:8443"),
            ],
        );

        assert_eq!(res.ip, "203.0.113.9");
        assert_eq!(res.ips, vec!["10.0.0.1", "203.0.113.9"]);
        assert_eq!(res.protocol, "http");
        assert_eq!(res.hostname, "public.example");
        assert_eq!(
            res.outbound_x_forwarded_for.as_deref(),
            Some("203.0.113.9, 10.0.0.1")
        );
        assert_eq!(
            res.outbound_x_forwarded_host.as_deref(),
            Some("public.example:8443")
        );
        assert_eq!(res.outbound_x_forwarded_proto, "http");
    }

    #[test]
    fn evaluates_cidr_chain_and_stops_at_first_untrusted_hop() {
        let policy =
            CompiledTrustProxy::compile(&TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()]))
                .unwrap();
        let res = evaluate(
            &policy,
            Some("::ffff:10.0.0.1"),
            false,
            [
                ("host", "internal.local"),
                ("x-forwarded-for", "1.2.3.4, 203.0.113.42, 10.0.0.2"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-host", "app.example.com"),
            ],
        );

        assert_eq!(res.ip, "203.0.113.42");
        assert_eq!(res.ips, vec!["10.0.0.1", "10.0.0.2", "203.0.113.42"]);
        assert_eq!(res.protocol, "https");
        assert_eq!(res.hostname, "app.example.com");
        assert_eq!(
            res.outbound_x_forwarded_for.as_deref(),
            Some("203.0.113.42, 10.0.0.2, 10.0.0.1")
        );
    }

    #[test]
    fn parses_rfc7239_forwarded_with_quoted_ipv6_and_delimiters() {
        let policy = CompiledTrustProxy::compile(&TrustProxyConfig::All).unwrap();
        let res = evaluate(
            &policy,
            Some("127.0.0.1"),
            false,
            [
                ("host", "internal"),
                (
                    "forwarded",
                    r#"for="[2001:db8:cafe::17]:4711";proto=https;host="edge.example.com:8443", for=10.0.0.2;by=127.0.0.1"#,
                ),
            ],
        );

        assert_eq!(res.ip, "2001:db8:cafe::17");
        assert_eq!(res.ips, vec!["127.0.0.1", "10.0.0.2", "2001:db8:cafe::17"]);
        assert_eq!(res.protocol, "https");
        assert_eq!(res.hostname, "edge.example.com");
        assert_eq!(
            res.outbound_x_forwarded_host.as_deref(),
            Some("edge.example.com:8443")
        );
    }

    #[test]
    fn fails_closed_on_malformed_forwarded_headers() {
        let policy = CompiledTrustProxy::compile(&TrustProxyConfig::All).unwrap();
        let res = evaluate(
            &policy,
            Some("10.0.0.1"),
            true,
            [
                ("host", "safe.example.com"),
                ("x-forwarded-for", "203.0.113.1, not-an-ip, 10.0.0.2"),
                ("x-forwarded-proto", "javascript"),
                ("x-forwarded-host", "evil.com/path@good.com"),
            ],
        );

        assert_eq!(res.ip, "10.0.0.2");
        assert_eq!(res.ips, vec!["10.0.0.1", "10.0.0.2"]);
        assert_eq!(res.protocol, "https");
        assert_eq!(res.hostname, "safe.example.com");
    }

    #[test]
    fn postcard_roundtrip_and_policy_store_handles() {
        let mut store = PolicyStore::new();
        let none_handle = store.insert(&TrustProxyConfig::None).unwrap();
        assert_eq!(none_handle, 0);

        let cfg = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]);
        let cfg_bytes = postcard::to_allocvec(&cfg).unwrap();
        let decoded_cfg: TrustProxyConfig = postcard::from_bytes(&cfg_bytes).unwrap();
        assert_eq!(decoded_cfg, cfg);

        let handle = store.insert(&decoded_cfg).unwrap();
        assert!(handle > 0);

        let req = ForwardedEvalRequest {
            policy_handle: handle,
            remote_addr: Some("::ffff:127.0.0.1".into()),
            encrypted: false,
            host: Some("localhost:3000".into()),
            forwarded: Vec::new(),
            x_forwarded_for: vec!["198.51.100.25".into()],
            x_forwarded_host: vec!["example.org".into()],
            x_forwarded_proto: vec!["https".into()],
        };
        let req_bytes = postcard::to_allocvec(&req).unwrap();
        let decoded_req: ForwardedEvalRequest = postcard::from_bytes(&req_bytes).unwrap();
        let result = evaluate_with_store(&store, &decoded_req).unwrap();

        let res_bytes = postcard::to_allocvec(&result).unwrap();
        let decoded_res: ForwardedEvalResult = postcard::from_bytes(&res_bytes).unwrap();
        assert_eq!(decoded_res.ip, "198.51.100.25");
        assert_eq!(decoded_res.ips, vec!["127.0.0.1", "198.51.100.25"]);
        assert_eq!(decoded_res.protocol, "https");
        assert_eq!(decoded_res.hostname, "example.org");

        assert!(store.remove(handle));
        assert!(evaluate_with_store(&store, &decoded_req).is_err());
    }
}
