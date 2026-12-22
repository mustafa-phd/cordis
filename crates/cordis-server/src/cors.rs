//! CORS and preflight `OPTIONS` middleware (`server:cors`) for `cordis-server` and `ntex`.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

pub use crate::http_util::is_valid_header_value;
use crate::{RouteOptionValue, RouteOptions};

pub const ROUTE_OPTION_CORS: &str = "cors";
pub const DEFAULT_OPTIONS_SUCCESS_STATUS: u16 = 204;
pub const DEFAULT_CORS_METHODS: &[&str] = &["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"];

#[derive(Debug)]
pub enum CorsError {
    WildcardOriginWithCredentials,
    InvalidHeaderValue,
    InvalidSuccessStatus(u16),
    Postcard(postcard::Error),
}

impl fmt::Display for CorsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WildcardOriginWithCredentials => write!(
                f,
                "invalid CORS configuration: wildcard origin \"*\" cannot be combined with credentials: true"
            ),
            Self::InvalidHeaderValue => write!(
                f,
                "invalid CORS configuration: header value contains forbidden CR, LF, or NUL bytes"
            ),
            Self::InvalidSuccessStatus(c) => write!(
                f,
                "invalid CORS configuration: options_success_status ({c}) must be in 200..=599"
            ),
            Self::Postcard(e) => write!(f, "postcard codec error: {e}"),
        }
    }
}

impl std::error::Error for CorsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Postcard(e) => Some(e),
            _ => None,
        }
    }
}

impl From<postcard::Error> for CorsError {
    fn from(e: postcard::Error) -> Self {
        Self::Postcard(e)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OriginPolicy {
    #[default]
    Any,
    Reflect,
    Disabled,
    Exact(String),
    List(Vec<String>),
}

impl OriginPolicy {
    pub fn list<I: IntoIterator<Item = S>, S: Into<String>>(origins: I) -> Self {
        Self::List(origins.into_iter().map(Into::into).collect())
    }

    pub fn has_wildcard(&self) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(s) => s == "*",
            Self::List(items) => items.iter().any(|s| s == "*"),
            Self::Reflect | Self::Disabled => false,
        }
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

impl From<bool> for OriginPolicy {
    fn from(reflect: bool) -> Self {
        if reflect {
            Self::Reflect
        } else {
            Self::Disabled
        }
    }
}
impl From<&str> for OriginPolicy {
    fn from(origin: &str) -> Self {
        if origin == "*" {
            Self::Any
        } else {
            Self::Exact(origin.to_owned())
        }
    }
}
impl From<String> for OriginPolicy {
    fn from(origin: String) -> Self {
        if origin == "*" {
            Self::Any
        } else {
            Self::Exact(origin)
        }
    }
}
impl From<Vec<String>> for OriginPolicy {
    fn from(origins: Vec<String>) -> Self {
        Self::List(origins)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorsConfig {
    pub origin: OriginPolicy,
    pub methods: Vec<String>,
    pub allowed_headers: Option<Vec<String>>,
    pub exposed_headers: Vec<String>,
    pub credentials: bool,
    pub max_age: Option<u32>,
    pub options_success_status: u16,
    pub preflight_continue: bool,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            origin: OriginPolicy::Any,
            methods: DEFAULT_CORS_METHODS.iter().map(|&m| m.to_owned()).collect(),
            allowed_headers: None,
            exposed_headers: Vec::new(),
            credentials: false,
            max_age: None,
            options_success_status: DEFAULT_OPTIONS_SUCCESS_STATUS,
            preflight_continue: false,
        }
    }
}

fn str_array(items: &[String]) -> RouteOptionValue {
    RouteOptionValue::Array(
        items
            .iter()
            .cloned()
            .map(RouteOptionValue::String)
            .collect(),
    )
}

fn extract_str_array(items: &[RouteOptionValue]) -> Vec<String> {
    items
        .iter()
        .filter_map(|v| match v {
            RouteOptionValue::String(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

impl CorsConfig {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_origin(mut self, origin: impl Into<OriginPolicy>) -> Self {
        self.origin = origin.into();
        self
    }
    pub fn with_methods<I: IntoIterator<Item = S>, S: Into<String>>(mut self, methods: I) -> Self {
        self.methods = methods.into_iter().map(Into::into).collect();
        self
    }
    pub fn with_allowed_headers<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        headers: I,
    ) -> Self {
        self.allowed_headers = Some(headers.into_iter().map(Into::into).collect());
        self
    }
    pub fn with_exposed_headers<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        headers: I,
    ) -> Self {
        self.exposed_headers = headers.into_iter().map(Into::into).collect();
        self
    }
    pub fn with_credentials(mut self, credentials: bool) -> Self {
        self.credentials = credentials;
        self
    }
    pub fn with_max_age(mut self, max_age: u32) -> Self {
        self.max_age = Some(max_age);
        self
    }
    pub fn with_options_success_status(mut self, status: u16) -> Self {
        self.options_success_status = status;
        self
    }
    pub fn with_preflight_continue(mut self, preflight_continue: bool) -> Self {
        self.preflight_continue = preflight_continue;
        self
    }

    pub fn validate(&self) -> Result<(), CorsError> {
        if self.credentials && self.origin.has_wildcard() {
            return Err(CorsError::WildcardOriginWithCredentials);
        }
        if !(200..=599).contains(&self.options_success_status) {
            return Err(CorsError::InvalidSuccessStatus(self.options_success_status));
        }
        let origin_bad = match &self.origin {
            OriginPolicy::Exact(s) => !is_valid_header_value(s),
            OriginPolicy::List(items) => items.iter().any(|s| !is_valid_header_value(s)),
            _ => false,
        };
        if origin_bad
            || self.methods.iter().any(|m| !is_valid_header_value(m))
            || self
                .allowed_headers
                .as_ref()
                .is_some_and(|h| h.iter().any(|v| !is_valid_header_value(v)))
            || self
                .exposed_headers
                .iter()
                .any(|h| !is_valid_header_value(h))
        {
            return Err(CorsError::InvalidHeaderValue);
        }
        Ok(())
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }

    fn to_route_option_value(&self) -> RouteOptionValue {
        let mut map = BTreeMap::new();
        let origin_val = match &self.origin {
            OriginPolicy::Any => RouteOptionValue::String("*".to_owned()),
            OriginPolicy::Reflect => RouteOptionValue::Bool(true),
            OriginPolicy::Disabled => RouteOptionValue::Bool(false),
            OriginPolicy::Exact(s) => RouteOptionValue::String(s.clone()),
            OriginPolicy::List(items) => str_array(items),
        };
        map.insert("origin".to_owned(), origin_val);
        map.insert("methods".to_owned(), str_array(&self.methods));
        if let Some(ref allowed) = self.allowed_headers {
            map.insert("allowedHeaders".to_owned(), str_array(allowed));
        }
        if !self.exposed_headers.is_empty() {
            map.insert(
                "exposedHeaders".to_owned(),
                str_array(&self.exposed_headers),
            );
        }
        map.insert(
            "credentials".to_owned(),
            RouteOptionValue::Bool(self.credentials),
        );
        if let Some(max_age) = self.max_age {
            map.insert("maxAge".to_owned(), RouteOptionValue::Int(max_age as i64));
        }
        map.insert(
            "optionsSuccessStatus".to_owned(),
            RouteOptionValue::Int(self.options_success_status as i64),
        );
        map.insert(
            "preflightContinue".to_owned(),
            RouteOptionValue::Bool(self.preflight_continue),
        );
        RouteOptionValue::Map(map)
    }

    fn from_route_option_map(map: &BTreeMap<String, RouteOptionValue>) -> Self {
        let mut cfg = Self::default();
        if let Some(origin) = map.get("origin") {
            match origin {
                RouteOptionValue::Bool(b) => cfg.origin = OriginPolicy::from(*b),
                RouteOptionValue::String(s) => cfg.origin = OriginPolicy::from(s.as_str()),
                RouteOptionValue::Array(items) => {
                    cfg.origin = OriginPolicy::List(extract_str_array(items))
                }
                _ => {}
            }
        }
        if let Some(RouteOptionValue::Array(items)) = map.get("methods") {
            cfg.methods = extract_str_array(items);
        }
        if let Some(RouteOptionValue::Array(items)) = map.get("allowedHeaders") {
            cfg.allowed_headers = Some(extract_str_array(items));
        }
        if let Some(RouteOptionValue::Array(items)) = map.get("exposedHeaders") {
            cfg.exposed_headers = extract_str_array(items);
        }
        if let Some(RouteOptionValue::Bool(b)) = map.get("credentials") {
            cfg.credentials = *b;
        }
        if let Some(RouteOptionValue::Int(n)) = map.get("maxAge")
            && (0..=u32::MAX as i64).contains(n)
        {
            cfg.max_age = Some(*n as u32);
        }
        if let Some(RouteOptionValue::Int(n)) = map.get("optionsSuccessStatus")
            && (200..=599).contains(n)
        {
            cfg.options_success_status = *n as u16;
        }
        if let Some(RouteOptionValue::Bool(b)) = map.get("preflightContinue") {
            cfg.preflight_continue = *b;
        }
        cfg
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CorsRouteOverride {
    Disabled,
    Inherit,
    Custom(CorsConfig),
}

impl CorsRouteOverride {
    pub fn apply_to(options: RouteOptions, override_rule: impl Into<Self>) -> RouteOptions {
        let value = match override_rule.into() {
            Self::Disabled => RouteOptionValue::Bool(false),
            Self::Inherit => RouteOptionValue::Bool(true),
            Self::Custom(cfg) => cfg.to_route_option_value(),
        };
        options.with_meta(ROUTE_OPTION_CORS, value)
    }

    pub fn extract(options: &RouteOptions) -> Option<Self> {
        match options.metadata.get(ROUTE_OPTION_CORS)? {
            RouteOptionValue::Bool(false) => Some(Self::Disabled),
            RouteOptionValue::Bool(true) => Some(Self::Inherit),
            RouteOptionValue::Map(map) => {
                Some(Self::Custom(CorsConfig::from_route_option_map(map)))
            }
            _ => None,
        }
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

impl From<bool> for CorsRouteOverride {
    fn from(enabled: bool) -> Self {
        if enabled {
            Self::Inherit
        } else {
            Self::Disabled
        }
    }
}
impl From<CorsConfig> for CorsRouteOverride {
    fn from(config: CorsConfig) -> Self {
        Self::Custom(config)
    }
}

#[inline]
fn trim_ascii_ws(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

pub fn merge_vary(existing: Option<&str>, additions: &[&str]) -> Option<String> {
    if additions.is_empty() {
        return existing.map(str::to_owned);
    }
    let mut tokens: Vec<&str> = Vec::with_capacity(additions.len() + 2);
    let mut seen: Vec<String> = Vec::with_capacity(additions.len() + 2);
    let existing_iter = existing.into_iter().flat_map(|r| r.split(','));
    for part in existing_iter.chain(additions.iter().copied()) {
        let token = trim_ascii_ws(part);
        if token.is_empty() {
            continue;
        }
        if token == "*" {
            return Some("*".to_owned());
        }
        let lower = token.to_ascii_lowercase();
        if !seen.contains(&lower) {
            seen.push(lower);
            tokens.push(token);
        }
    }
    (!tokens.is_empty()).then(|| tokens.join(", "))
}

#[derive(Debug, Clone, Copy)]
pub struct CorsRequestInfo<'a> {
    pub method: &'a str,
    pub origin: Option<&'a str>,
    pub request_method: Option<&'a str>,
    pub request_headers: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorsDecision {
    Preflight {
        status: u16,
        headers: Vec<(&'static str, String)>,
        vary: Vec<&'static str>,
        pass_through: bool,
    },
    Actual {
        headers: Vec<(&'static str, String)>,
        vary: Vec<&'static str>,
    },
}

#[derive(Debug, Clone)]
enum CompiledOrigin {
    Wildcard,
    Reflect,
    Disabled,
    Exact(String),
    Set(HashSet<String>),
}

#[derive(Debug, Clone)]
pub struct CompiledCorsPolicy {
    origin: CompiledOrigin,
    methods_header: String,
    allowed_headers_header: Option<String>,
    exposed_headers_header: Option<String>,
    credentials: bool,
    max_age_header: Option<String>,
    options_success_status: u16,
    preflight_continue: bool,
}

impl CompiledCorsPolicy {
    pub fn compile(config: &CorsConfig) -> Result<Self, CorsError> {
        config.validate()?;
        let origin = match &config.origin {
            OriginPolicy::Any => CompiledOrigin::Wildcard,
            OriginPolicy::Reflect => CompiledOrigin::Reflect,
            OriginPolicy::Disabled => CompiledOrigin::Disabled,
            OriginPolicy::Exact(s) if s == "*" => CompiledOrigin::Wildcard,
            OriginPolicy::Exact(s) => CompiledOrigin::Exact(s.clone()),
            OriginPolicy::List(items) if items.iter().any(|s| s == "*") => CompiledOrigin::Wildcard,
            OriginPolicy::List(items) => CompiledOrigin::Set(items.iter().cloned().collect()),
        };
        let join_trimmed = |items: &[String]| {
            items
                .iter()
                .map(|h| trim_ascii_ws(h))
                .filter(|h| !h.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let methods_header = config
            .methods
            .iter()
            .map(|m| trim_ascii_ws(m).to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        let exposed = join_trimmed(&config.exposed_headers);
        Ok(Self {
            origin,
            methods_header,
            allowed_headers_header: config.allowed_headers.as_deref().map(join_trimmed),
            exposed_headers_header: (!exposed.is_empty()).then_some(exposed),
            credentials: config.credentials,
            max_age_header: config.max_age.map(|n| n.to_string()),
            options_success_status: config.options_success_status,
            preflight_continue: config.preflight_continue,
        })
    }

    #[inline]
    pub fn is_wildcard(&self) -> bool {
        matches!(self.origin, CompiledOrigin::Wildcard)
    }

    pub fn resolve_allowed_origin(&self, request_origin: &str) -> Option<String> {
        if request_origin.is_empty() || !is_valid_header_value(request_origin) {
            return None;
        }
        match &self.origin {
            CompiledOrigin::Wildcard => Some("*".to_owned()),
            CompiledOrigin::Reflect => Some(request_origin.to_owned()),
            CompiledOrigin::Disabled => None,
            CompiledOrigin::Exact(e) => (e == request_origin).then(|| request_origin.to_owned()),
            CompiledOrigin::Set(s) => s
                .contains(request_origin)
                .then(|| request_origin.to_owned()),
        }
    }

    pub fn evaluate(&self, req: &CorsRequestInfo<'_>) -> CorsDecision {
        let allowed_origin = req.origin.and_then(|o| self.resolve_allowed_origin(o));
        if req.method.eq_ignore_ascii_case("OPTIONS")
            && req.origin.is_some()
            && req.request_method.is_some()
        {
            let mut vary = vec!["Origin", "Access-Control-Request-Method"];
            if self.allowed_headers_header.is_none() {
                vary.push("Access-Control-Request-Headers");
            }
            let mut headers = Vec::with_capacity(5);
            if let Some(allow_origin) = allowed_origin {
                headers.push(("access-control-allow-origin", allow_origin));
                if self.credentials {
                    headers.push(("access-control-allow-credentials", "true".to_owned()));
                }
                if !self.methods_header.is_empty() {
                    headers.push(("access-control-allow-methods", self.methods_header.clone()));
                }
                if let Some(ref allowed) = self.allowed_headers_header {
                    if !allowed.is_empty() {
                        headers.push(("access-control-allow-headers", allowed.clone()));
                    }
                } else if let Some(rh) = req.request_headers
                    && !rh.is_empty()
                    && is_valid_header_value(rh)
                {
                    headers.push(("access-control-allow-headers", rh.to_owned()));
                }
                if let Some(ref max_age) = self.max_age_header {
                    headers.push(("access-control-max-age", max_age.clone()));
                }
            }
            return CorsDecision::Preflight {
                status: self.options_success_status,
                headers,
                vary,
                pass_through: self.preflight_continue,
            };
        }
        let vary = if self.is_wildcard() {
            Vec::new()
        } else {
            vec!["Origin"]
        };
        let mut headers = Vec::with_capacity(3);
        if let Some(allow_origin) = allowed_origin {
            headers.push(("access-control-allow-origin", allow_origin));
            if self.credentials {
                headers.push(("access-control-allow-credentials", "true".to_owned()));
            }
            if let Some(ref exposed) = self.exposed_headers_header {
                headers.push(("access-control-expose-headers", exposed.clone()));
            }
        }
        CorsDecision::Actual { headers, vary }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::collections::HashMap;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex, RwLock};

    use cordis_core::lock::{lock, read, write};
    use cordis_core::{Context, Disposable};
    use ntex::http::StatusCode;
    use ntex::http::header::{HeaderName, HeaderValue, VARY};
    use ntex::service::{Ctx, Middleware, Service};
    use ntex::web::{HttpResponse, WebRequest, WebResponse};

    use crate::{Response, RouteDescriptor, RouteOptionValue, Server, ServerError};

    use super::{
        CompiledCorsPolicy, CorsConfig, CorsDecision, CorsError, CorsRequestInfo,
        CorsRouteOverride, ROUTE_OPTION_CORS, merge_vary,
    };

    const MAX_POLICY_CACHE_ENTRIES: usize = 4096;

    pub struct CorsHandle {
        request_disposable: Mutex<Option<Disposable>>,
    }

    impl CorsHandle {
        pub fn dispose(&self) {
            if let Some(d) = lock(&self.request_disposable).take() {
                let _ = d.dispose_sync();
            }
        }
    }

    fn apply_cordis_headers(
        res: &Response,
        headers: &[(&'static str, String)],
        vary: &[&'static str],
    ) {
        res.with_headers_mut(|hdrs| {
            for (name, value) in headers {
                hdrs.set(*name, value.clone());
            }
            if !vary.is_empty()
                && let Some(merged) = merge_vary(hdrs.get_cow("vary").as_deref(), vary)
            {
                hdrs.set("vary", merged);
            }
        });
    }

    struct CorsPolicyCache {
        base: Arc<CompiledCorsPolicy>,
        custom: RwLock<HashMap<u64, Arc<CompiledCorsPolicy>>>,
    }

    impl CorsPolicyCache {
        fn resolve(
            &self,
            desc: Option<&RouteDescriptor>,
        ) -> Result<Option<Arc<CompiledCorsPolicy>>, ServerError> {
            let Some(desc) = desc else {
                return Ok(Some(Arc::clone(&self.base)));
            };
            match desc.options.metadata.get(ROUTE_OPTION_CORS) {
                Some(RouteOptionValue::Bool(false)) => return Ok(None),
                Some(RouteOptionValue::Map(_)) => {}
                _ => return Ok(Some(Arc::clone(&self.base))),
            }
            if let Some(cached) = read(&self.custom).get(&desc.id) {
                return Ok(Some(Arc::clone(cached)));
            }
            let Some(CorsRouteOverride::Custom(cfg)) = CorsRouteOverride::extract(&desc.options)
            else {
                return Ok(Some(Arc::clone(&self.base)));
            };
            let compiled = Arc::new(
                CompiledCorsPolicy::compile(&cfg)
                    .map_err(|e| ServerError::internal(e.to_string()))?,
            );
            let mut guard = write(&self.custom);
            if guard.len() >= MAX_POLICY_CACHE_ENTRIES {
                guard.clear();
            }
            Ok(Some(Arc::clone(guard.entry(desc.id).or_insert(compiled))))
        }
    }

    pub fn register(ctx: &Context, config: CorsConfig) -> Result<CorsHandle, ServerError> {
        let base = Arc::new(
            CompiledCorsPolicy::compile(&config)
                .map_err(|e| ServerError::internal(e.to_string()))?,
        );
        let server = ctx
            .get_named::<Server>("std:server")
            .ok_or_else(|| ServerError::internal("std:server service is not registered"))?;
        let cache = Arc::new(CorsPolicyCache {
            base,
            custom: RwLock::new(HashMap::new()),
        });
        let server_mw = server.clone();
        let request_disposable = server.use_middleware(ctx, move |req, res, next| {
            let (server, cache) = (server_mw.clone(), Arc::clone(&cache));
            Box::pin(async move {
                let origin = req.header("origin");
                let req_method = req.header("access-control-request-method");
                let req_headers = req.header("access-control-request-headers");

                if req.method().eq_ignore_ascii_case("OPTIONS")
                    && origin.is_some()
                    && req_method.is_some()
                {
                    let target = req_method.as_deref().unwrap_or("").trim();
                    let matched = server
                        .match_http_route(&req, target)
                        .filter(|d| {
                            matches!(
                                d.options.metadata.get(ROUTE_OPTION_CORS),
                                Some(RouteOptionValue::Bool(_) | RouteOptionValue::Map(_))
                            )
                        })
                        .or_else(|| server.match_http_route(&req, "options"));
                    let Some(policy) = cache.resolve(matched.as_deref())? else {
                        return next().await.map_err(ServerError::from)?;
                    };
                    if let CorsDecision::Preflight {
                        status,
                        headers,
                        vary,
                        pass_through,
                    } = policy.evaluate(&CorsRequestInfo {
                        method: req.method(),
                        origin: origin.as_deref(),
                        request_method: req_method.as_deref(),
                        request_headers: req_headers.as_deref(),
                    }) {
                        apply_cordis_headers(&res, &headers, &vary);
                        if pass_through {
                            return next().await.map_err(ServerError::from)?;
                        }
                        res.set_status(status);
                        return Ok(());
                    }
                }

                let downstream = next().await;
                let errored = matches!(downstream, Err(_) | Ok(Err(_)));
                let matched = res.matched_route().or_else(|| {
                    errored
                        .then(|| server.match_http_route(&req, req.method()))
                        .flatten()
                });
                let policy = match cache.resolve(matched.as_deref()) {
                    Ok(p) => p,
                    Err(e) => {
                        res.reset();
                        return Err(e);
                    }
                };
                if let Some(policy) = policy
                    && let CorsDecision::Actual { headers, vary } =
                        policy.evaluate(&CorsRequestInfo {
                            method: req.method(),
                            origin: origin.as_deref(),
                            request_method: req_method.as_deref(),
                            request_headers: req_headers.as_deref(),
                        })
                {
                    apply_cordis_headers(&res, &headers, &vary);
                }
                match downstream {
                    Ok(inner) => inner,
                    Err(e) => Err(ServerError::from(e)),
                }
            })
        })?;
        Ok(CorsHandle {
            request_disposable: Mutex::new(Some(request_disposable)),
        })
    }

    #[derive(Debug, Clone)]
    pub struct CorsMiddleware {
        policy: Rc<CompiledCorsPolicy>,
    }

    impl CorsMiddleware {
        pub fn new(config: CorsConfig) -> Result<Self, CorsError> {
            Ok(Self {
                policy: Rc::new(CompiledCorsPolicy::compile(&config)?),
            })
        }
        pub fn from_postcard(bytes: &[u8]) -> Result<Self, CorsError> {
            Self::new(CorsConfig::from_postcard(bytes)?)
        }
        pub fn policy(&self) -> &CompiledCorsPolicy {
            &self.policy
        }
    }

    impl<S, St> Middleware<S, St> for CorsMiddleware {
        type Service = CorsMiddlewareService<S>;
        fn create(&self, _: &St, service: S) -> Self::Service {
            CorsMiddlewareService {
                service,
                policy: Rc::clone(&self.policy),
            }
        }
    }

    #[derive(Debug)]
    pub struct CorsMiddlewareService<S> {
        service: S,
        policy: Rc<CompiledCorsPolicy>,
    }

    fn apply_ntex_headers(
        res: &mut HttpResponse,
        headers: &[(&'static str, String)],
        vary: &[&'static str],
    ) {
        let map = res.headers_mut();
        for (name, value) in headers {
            if let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                map.insert(n, v);
            }
        }
        if !vary.is_empty() {
            let vals: Vec<&str> = map.get_all(&VARY).filter_map(|v| v.to_str().ok()).collect();
            let existing = (!vals.is_empty()).then(|| vals.join(", "));
            if let Some(merged) = merge_vary(existing.as_deref(), vary)
                && let Ok(v) = HeaderValue::from_str(&merged)
            {
                map.insert(VARY, v);
            }
        }
    }

    impl<S, St, In> Service<St, WebRequest<In>> for CorsMiddlewareService<S>
    where
        S: Service<St, WebRequest<In>, Res = WebResponse>,
    {
        type Res = WebResponse;
        type Error = S::Error;
        ntex::forward_ready!(St, service);
        ntex::forward_shutdown!(St, service);

        async fn call(
            &self,
            req: WebRequest<In>,
            ctx: Ctx<'_, Self, St>,
        ) -> Result<Self::Res, S::Error> {
            let hdr = |k: &str| {
                req.headers()
                    .get(k)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            let (origin, req_method, req_headers) = (
                hdr("origin"),
                hdr("access-control-request-method"),
                hdr("access-control-request-headers"),
            );
            let method = req.method().as_str().to_owned();
            match self.policy.evaluate(&CorsRequestInfo {
                method: &method,
                origin: origin.as_deref(),
                request_method: req_method.as_deref(),
                request_headers: req_headers.as_deref(),
            }) {
                CorsDecision::Preflight {
                    status,
                    headers,
                    vary,
                    pass_through,
                } if !pass_through => {
                    let mut http_res = HttpResponse::new(
                        StatusCode::from_u16(status).unwrap_or(StatusCode::NO_CONTENT),
                    );
                    apply_ntex_headers(&mut http_res, &headers, &vary);
                    Ok(req.into_response(http_res))
                }
                CorsDecision::Preflight { headers, vary, .. }
                | CorsDecision::Actual { headers, vary } => {
                    let mut res = ctx.call(&self.service, req).await?;
                    apply_ntex_headers(res.response_mut(), &headers, &vary);
                    Ok(res)
                }
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{CorsHandle, CorsMiddleware, CorsMiddlewareService, register};
