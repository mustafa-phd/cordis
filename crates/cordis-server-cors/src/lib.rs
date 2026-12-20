#![forbid(unsafe_code)]

//! CORS and preflight `OPTIONS` middleware (`server:cors`) for `cordis-server` and `ntex`.
//!
//! Features:
//! - Pure-Rust, zero-regex CORS configuration, validation, header evaluation, and `Vary` merging
//! - Binary `postcard` serialization for [`CorsConfig`], [`OriginPolicy`], and [`CorsRouteOverride`]
//! - Full `wasm32-unknown-unknown` compatibility for all config and policy evaluation logic
//! - Native `ntex` HTTP middleware ([`CorsMiddleware`]) and `cordis-server` integration ([`register`])
//!   gated behind `#[cfg(not(target_arch = "wasm32"))]`, preserving CORS headers on error responses

pub mod config;
pub mod core;

#[cfg(not(target_arch = "wasm32"))]
pub mod cordis_integration;
#[cfg(not(target_arch = "wasm32"))]
pub mod ntex_middleware;

pub use config::{
    is_valid_header_value, CorsConfig, CorsError, CorsRouteOverride, OriginPolicy,
    DEFAULT_CORS_METHODS, DEFAULT_OPTIONS_SUCCESS_STATUS, ROUTE_OPTION_CORS,
};
pub use core::{merge_vary, CompiledCorsPolicy, CorsDecision, CorsRequestInfo};

#[cfg(not(target_arch = "wasm32"))]
pub use cordis_integration::{register, CorsHandle};
#[cfg(not(target_arch = "wasm32"))]
pub use ntex_middleware::{CorsMiddleware, CorsMiddlewareService};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_wildcard_origin_with_credentials() {
        let default_creds = CorsConfig::new().with_credentials(true);
        assert!(matches!(
            default_creds.validate(),
            Err(CorsError::WildcardOriginWithCredentials)
        ));

        let explicit_star = CorsConfig::new()
            .with_origin(OriginPolicy::Exact("*".to_owned()))
            .with_credentials(true);
        assert!(matches!(
            explicit_star.validate(),
            Err(CorsError::WildcardOriginWithCredentials)
        ));

        let list_star = CorsConfig::new()
            .with_origin(OriginPolicy::list(["https://a.example.com", "*"]))
            .with_credentials(true);
        assert!(matches!(
            list_star.validate(),
            Err(CorsError::WildcardOriginWithCredentials)
        ));
    }

    #[test]
    fn rejects_invalid_header_bytes_in_config() {
        let bad_origin = CorsConfig::new().with_origin("https://a.com\r\nX-Injected: 1");
        assert!(matches!(
            bad_origin.validate(),
            Err(CorsError::InvalidHeaderValue)
        ));

        let bad_headers = CorsConfig::new().with_allowed_headers(["X-Ok", "X-Bad\nLine"]);
        assert!(matches!(
            bad_headers.validate(),
            Err(CorsError::InvalidHeaderValue)
        ));

        let bad_exposed = CorsConfig::new().with_exposed_headers(["X-Bad\0Null"]);
        assert!(matches!(
            bad_exposed.validate(),
            Err(CorsError::InvalidHeaderValue)
        ));
    }

    #[test]
    fn merges_vary_case_insensitively_without_duplicates() {
        assert_eq!(merge_vary(None, &["Origin"]), Some("Origin".to_owned()));
        assert_eq!(
            merge_vary(
                Some("Accept-Encoding"),
                &["Origin", "Access-Control-Request-Method"]
            ),
            Some("Accept-Encoding, Origin, Access-Control-Request-Method".to_owned())
        );
        assert_eq!(
            merge_vary(
                Some("accept-encoding, origin"),
                &["Origin", "Access-Control-Request-Headers"]
            ),
            Some("accept-encoding, origin, Access-Control-Request-Headers".to_owned())
        );
        assert_eq!(merge_vary(Some("*"), &["Origin"]), Some("*".to_owned()));
    }

    #[test]
    fn postcard_roundtrip_all_types() {
        let configs = [
            CorsConfig::new(),
            CorsConfig::new()
                .with_origin("https://app.example.com")
                .with_methods(["GET", "POST"])
                .with_allowed_headers(["Authorization", "Content-Type"])
                .with_exposed_headers(["X-Request-Id"])
                .with_credentials(true)
                .with_max_age(600)
                .with_options_success_status(200)
                .with_preflight_continue(true),
            CorsConfig::new()
                .with_origin(OriginPolicy::list([
                    "https://a.example.com",
                    "https://b.example.com",
                ]))
                .with_credentials(true),
            CorsConfig::new().with_origin(OriginPolicy::Reflect),
            CorsConfig::new().with_origin(OriginPolicy::Disabled),
        ];

        for cfg in configs {
            let bytes = cfg.to_postcard().unwrap();
            let decoded = CorsConfig::from_postcard(&bytes).unwrap();
            assert_eq!(decoded, cfg);
        }

        let overrides = [
            CorsRouteOverride::Disabled,
            CorsRouteOverride::Inherit,
            CorsRouteOverride::Custom(
                CorsConfig::new()
                    .with_origin("https://partner.example.com")
                    .with_credentials(true),
            ),
        ];
        for rule in overrides {
            let bytes = rule.to_postcard().unwrap();
            let decoded = CorsRouteOverride::from_postcard(&bytes).unwrap();
            assert_eq!(decoded, rule);
        }
    }

    #[test]
    fn evaluates_preflight_and_actual_decisions() {
        let cfg = CorsConfig::new()
            .with_origin(OriginPolicy::list(["https://allowed.example.com"]))
            .with_credentials(true)
            .with_exposed_headers(["X-Request-Id"])
            .with_max_age(300);
        let policy = CompiledCorsPolicy::compile(&cfg).unwrap();

        let allowed_preflight = policy.evaluate(&CorsRequestInfo {
            method: "OPTIONS",
            origin: Some("https://allowed.example.com"),
            request_method: Some("POST"),
            request_headers: Some("Content-Type, X-Custom"),
        });
        assert_eq!(
            allowed_preflight,
            CorsDecision::Preflight {
                status: 204,
                headers: vec![
                    (
                        "access-control-allow-origin",
                        "https://allowed.example.com".to_owned()
                    ),
                    ("access-control-allow-credentials", "true".to_owned()),
                    (
                        "access-control-allow-methods",
                        "GET, HEAD, PUT, PATCH, POST, DELETE".to_owned()
                    ),
                    (
                        "access-control-allow-headers",
                        "Content-Type, X-Custom".to_owned()
                    ),
                    ("access-control-max-age", "300".to_owned()),
                ],
                vary: vec![
                    "Origin",
                    "Access-Control-Request-Method",
                    "Access-Control-Request-Headers",
                ],
                pass_through: false,
            }
        );

        let disallowed_preflight = policy.evaluate(&CorsRequestInfo {
            method: "OPTIONS",
            origin: Some("https://evil.example.com"),
            request_method: Some("POST"),
            request_headers: None,
        });
        assert_eq!(
            disallowed_preflight,
            CorsDecision::Preflight {
                status: 204,
                headers: vec![],
                vary: vec![
                    "Origin",
                    "Access-Control-Request-Method",
                    "Access-Control-Request-Headers",
                ],
                pass_through: false,
            }
        );

        let actual_allowed = policy.evaluate(&CorsRequestInfo {
            method: "GET",
            origin: Some("https://allowed.example.com"),
            request_method: None,
            request_headers: None,
        });
        assert_eq!(
            actual_allowed,
            CorsDecision::Actual {
                headers: vec![
                    (
                        "access-control-allow-origin",
                        "https://allowed.example.com".to_owned()
                    ),
                    ("access-control-allow-credentials", "true".to_owned()),
                    ("access-control-expose-headers", "X-Request-Id".to_owned()),
                ],
                vary: vec!["Origin"],
            }
        );
    }
}
