//! Native `ntex` HTTP middleware implementation for `cordis-server` GCRA rate limiting.

use std::sync::Arc;

use ntex::http::StatusCode;
use ntex::http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use ntex::service::{Ctx, Middleware, Service};
use ntex::web::{HttpResponse, WebRequest, WebResponse};

use crate::HttpError;

use super::config::{RateLimitConfig, RateLimitError};
use super::core::{RateLimitDecision, RateLimitStore};

/// Custom key extractor closure for [`RateLimitMiddleware`].
pub type NtexKeyExtractor = Arc<dyn Fn(&ntex::http::RequestHead) -> String + Send + Sync>;

/// Native `ntex` HTTP middleware enforcing O(1) GCRA rate limits.
///
/// Mount via `ntex::web::App::new().middleware(RateLimitMiddleware::new(config)?)`.
#[derive(Clone)]
pub struct RateLimitMiddleware {
    store: Arc<RateLimitStore>,
    key_extractor: Option<NtexKeyExtractor>,
}

impl RateLimitMiddleware {
    /// Validates `config` and constructs a [`RateLimitMiddleware`].
    pub fn new(config: RateLimitConfig) -> Result<Self, RateLimitError> {
        let store = RateLimitStore::new(config)?;
        Ok(Self {
            store: Arc::new(store),
            key_extractor: None,
        })
    }

    /// Decodes a binary `postcard`-encoded [`RateLimitConfig`] and constructs a [`RateLimitMiddleware`].
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, RateLimitError> {
        let config = RateLimitConfig::from_postcard(bytes)?;
        Self::new(config)
    }

    /// Attaches a custom key extractor closure overriding default client IP keying.
    pub fn with_key_extractor(mut self, extractor: NtexKeyExtractor) -> Self {
        self.key_extractor = Some(extractor);
        self
    }

    /// Returns a reference to the underlying [`RateLimitStore`].
    pub fn store(&self) -> &RateLimitStore {
        &self.store
    }
}

impl<S, St> Middleware<S, St> for RateLimitMiddleware {
    type Service = RateLimitMiddlewareService<S>;

    fn create(&self, _: &St, service: S) -> Self::Service {
        RateLimitMiddlewareService {
            service,
            store: Arc::clone(&self.store),
            key_extractor: self.key_extractor.clone(),
        }
    }
}

/// Service wrapper created by [`RateLimitMiddleware`].
pub struct RateLimitMiddlewareService<S> {
    service: S,
    store: Arc<RateLimitStore>,
    key_extractor: Option<NtexKeyExtractor>,
}

fn apply_headers_to_ntex_response(res: &mut HttpResponse, headers: &[(&'static str, String)]) {
    let header_map = res.headers_mut();
    for (name, value) in headers {
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            header_map.insert(hname, hval);
        }
    }
}

impl<S, St, In> Service<St, WebRequest<In>> for RateLimitMiddlewareService<S>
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
        let key = if let Some(ref extractor) = self.key_extractor {
            extractor(req.head())
        } else {
            let peer = req.peer_addr().map(|a| a.ip().to_string());
            let headers = req
                .headers()
                .iter()
                .filter_map(|(name, val)| val.to_str().ok().map(|v| (name.as_str(), v)));
            self.store
                .extract_client_ip(peer.as_deref(), false, headers)
        };

        let decision = self.store.check(&key);
        let add_headers = self.store.policy().add_headers;

        match decision {
            RateLimitDecision::Allowed { .. } => {
                let mut res = ctx.call(&self.service, req).await?;
                if add_headers {
                    let headers = decision.headers();
                    apply_headers_to_ntex_response(res.response_mut(), &headers);
                }
                Ok(res)
            }
            RateLimitDecision::Limited { .. } => {
                let msg = self
                    .store
                    .policy()
                    .error_message
                    .as_deref()
                    .unwrap_or("Too Many Requests");
                let err = HttpError::new(429, Some(msg)).with_code("TOO_MANY_REQUESTS");
                let body = err.to_json_bytes().unwrap_or_default();
                let mut http_res = HttpResponse::new(StatusCode::TOO_MANY_REQUESTS);
                http_res
                    .headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                let headers: Vec<(&'static str, String)> = decision
                    .headers()
                    .into_iter()
                    .filter(|(name, _)| add_headers || *name == "retry-after")
                    .collect();
                apply_headers_to_ntex_response(&mut http_res, &headers);
                let http_res = http_res.set_body(body.into());
                Ok(req.into_response(http_res))
            }
        }
    }
}
