//! Native `ntex` HTTP middleware implementation for `cordis-server-cors`.

use std::rc::Rc;

use ntex::http::header::{HeaderName, HeaderValue, VARY};
use ntex::http::StatusCode;
use ntex::service::{Ctx, Middleware, Service};
use ntex::web::{HttpResponse, WebRequest, WebResponse};

use super::config::{CorsConfig, CorsError};
use super::core::{merge_vary, CompiledCorsPolicy, CorsDecision, CorsRequestInfo};

/// Native `ntex` HTTP middleware enforcing CORS and preflight `OPTIONS` handling.
///
/// Mount via `ntex::web::App::new().middleware(CorsMiddleware::new(config)?)`.
#[derive(Debug, Clone)]
pub struct CorsMiddleware {
    policy: Rc<CompiledCorsPolicy>,
}

impl CorsMiddleware {
    /// Validates `config` and constructs a [`CorsMiddleware`].
    pub fn new(config: CorsConfig) -> Result<Self, CorsError> {
        let policy = CompiledCorsPolicy::compile(&config)?;
        Ok(Self {
            policy: Rc::new(policy),
        })
    }

    /// Decodes a binary `postcard`-encoded [`CorsConfig`] and constructs a [`CorsMiddleware`].
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, CorsError> {
        let config = CorsConfig::from_postcard(bytes)?;
        Self::new(config)
    }

    /// Returns a reference to the compiled policy.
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

/// Service wrapper created by [`CorsMiddleware`].
#[derive(Debug)]
pub struct CorsMiddlewareService<S> {
    service: S,
    policy: Rc<CompiledCorsPolicy>,
}

fn apply_headers_to_ntex_response(
    res: &mut HttpResponse,
    headers: &[(&'static str, String)],
    vary: &[&'static str],
) {
    let header_map = res.headers_mut();
    for (name, value) in headers {
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            header_map.insert(hname, hval);
        }
    }

    if !vary.is_empty() {
        let existing_values: Vec<&str> = header_map
            .get_all(&VARY)
            .filter_map(|v| v.to_str().ok())
            .collect();
        let existing_joined = if existing_values.is_empty() {
            None
        } else {
            Some(existing_values.join(", "))
        };
        if let Some(merged) = merge_vary(existing_joined.as_deref(), vary) {
            if let Ok(hval) = HeaderValue::from_str(&merged) {
                header_map.insert(VARY, hval);
            }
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
        let origin = req
            .headers()
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let request_method = req
            .headers()
            .get("access-control-request-method")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let request_headers = req
            .headers()
            .get("access-control-request-headers")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let method = req.method().as_str().to_owned();

        let decision = self.policy.evaluate(&CorsRequestInfo {
            method: &method,
            origin: origin.as_deref(),
            request_method: request_method.as_deref(),
            request_headers: request_headers.as_deref(),
        });

        match decision {
            CorsDecision::Preflight {
                status,
                headers,
                vary,
                pass_through,
            } if !pass_through => {
                let code = StatusCode::from_u16(status).unwrap_or(StatusCode::NO_CONTENT);
                let mut http_res = HttpResponse::new(code);
                apply_headers_to_ntex_response(&mut http_res, &headers, &vary);
                Ok(req.into_response(http_res))
            }
            CorsDecision::Preflight { headers, vary, .. }
            | CorsDecision::Actual { headers, vary } => {
                // In `ntex::web::App`, handler errors are converted into `WebResponse`
                // before returning to middleware, so mutating `res` preserves CORS headers
                // on both success and error responses.
                let mut res = ctx.call(&self.service, req).await?;
                apply_headers_to_ntex_response(res.response_mut(), &headers, &vary);
                Ok(res)
            }
        }
    }
}
