pub(crate) use std::collections::BTreeMap;
pub(crate) use std::sync::Arc;

pub(crate) use cordis_core::{Context, ValidationError, ValidationIssue};
pub(crate) use cordis_server::cors::{
    CorsConfig, CorsMiddleware, CorsRouteOverride, OriginPolicy, register,
};
pub(crate) use cordis_server::{
    HttpError, HttpMiddleware, HttpResponseData, RouteOptions, Server, ServerConfig, ServerError,
    ServerIntercept,
};
pub(crate) use ntex::http::Method;
pub(crate) use ntex::web::{self, App, HttpResponse, test as ntex_test};
pub(crate) use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub(crate) use tokio::net::TcpStream;

pub(crate) struct RawReply {
    pub(crate) status: u16,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) body: String,
}

pub(crate) async fn send_raw(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> RawReply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let mut header_map = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            header_map
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }
    RawReply {
        status,
        headers: header_map,
        body: body.to_owned(),
    }
}

pub(crate) fn text_handler(body: &'static str) -> HttpMiddleware {
    Arc::new(move |_req, _res, _next| {
        Box::pin(async move { Ok(Some(HttpResponseData::text(200, body))) })
    })
}

pub(crate) async fn setup(config: Option<CorsConfig>) -> (Context, Server) {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();
    if let Some(cfg) = config {
        register(&ctx, cfg).unwrap();
    }
    (ctx, server)
}
