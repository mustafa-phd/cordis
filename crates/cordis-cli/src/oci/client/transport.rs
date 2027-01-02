use super::{MAX_CA_CERT_BYTES, MAX_OCI_MANIFEST_BYTES, MAX_OCI_REDIRECT_HOPS};
use crate::MAX_WASM_FILE_BYTES;
use crate::oci::{AuthChallenge, OCI_MANIFEST_MEDIA_TYPE, RegistryCredentials, parse_www_authenticate, sha256_digest, validate_sha256_digest};
use crate::signing::write_file_atomic;
use base64::Engine as _;
use cordis_core::Context;
use cordis_fs::{create_dir_all_nofollow, non_empty_parent, read_bounded_bytes};
use cordis_http::{Bytes, Http, HttpConfig, HttpResponse, HttpTlsConfig, RedirectMode, RequestBody};
use serde::Deserialize;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex, RwLock};
use url::Url;

#[derive(Deserialize)]
struct BearerTokenResponse {
  token: Option<String>,
  access_token: Option<String>,
}

#[derive(Clone)]
struct CachedBearer {
  token: String,
  realm: String,
  service: Option<String>,
  scope: Option<String>,
}

impl CachedBearer {
  fn satisfies(&self, realm: &str, service: Option<&str>, required_scope: Option<&str>) -> bool {
    self.realm == realm && self.service.as_deref() == service && scope_satisfies(self.scope.as_deref(), required_scope)
  }
}

fn is_loopback_url(url: &Url) -> bool {
  match url.host() {
    Some(url::Host::Domain(h)) => cordis_integrity::is_loopback_domain(h),
    Some(url::Host::Ipv4(ip)) => cordis_integrity::is_loopback_ip(std::net::IpAddr::V4(ip)),
    Some(url::Host::Ipv6(ip)) => cordis_integrity::is_loopback_ip(std::net::IpAddr::V6(ip)),
    None => false,
  }
}

fn scope_satisfies(granted: Option<&str>, required: Option<&str>) -> bool {
  let Some(req) = required.map(str::trim).filter(|s| !s.is_empty()) else {
    return true;
  };
  let Some(grant) = granted.map(str::trim).filter(|s| !s.is_empty()) else {
    return false;
  };
  if grant == req {
    return true;
  }
  req.split_ascii_whitespace().all(|r| grant.split_ascii_whitespace().any(|g| scope_entry_satisfies(g, r)))
}

fn scope_entry_satisfies(granted: &str, required: &str) -> bool {
  if granted == required {
    return true;
  }
  let (Some((g_kind, g_name, g_actions)), Some((r_kind, r_name, r_actions))) = (parse_scope_entry(granted), parse_scope_entry(required)) else {
    return false;
  };
  if g_kind != r_kind || g_name != r_name {
    return false;
  }
  let mut req_actions = r_actions.split(',').map(str::trim).filter(|a| !a.is_empty()).peekable();
  req_actions.peek().is_some() && req_actions.all(|ra| g_actions.split(',').map(str::trim).any(|ga| ga == "*" || ga == ra))
}

fn parse_scope_entry(entry: &str) -> Option<(&str, &str, &str)> {
  let (kind, rest) = entry.split_once(':')?;
  let (name, actions) = rest.rsplit_once(':')?;
  if kind.is_empty() || name.is_empty() || actions.is_empty() {
    return None;
  }
  Some((kind, name, actions))
}

pub(super) struct OciClient {
  ctx: Context,
  http: Http,
  base_url: Url,
  host_is_loopback: bool,
  creds: Option<RegistryCredentials>,
  static_token: Option<String>,
  cached_bearer: RwLock<Option<CachedBearer>>,
  refresh_lock: Mutex<()>,
  basic_authorized: AtomicBool,
}

impl OciClient {
  pub(super) async fn new_async(registry: &str, insecure_http: bool, ca_cert: Option<std::path::PathBuf>, creds: Option<RegistryCredentials>, static_token: Option<String>) -> Result<Self, String> {
    let ca_pem = match ca_cert {
      Some(ca_path) => Some(
        crate::blocking(
          move || read_bounded_bytes(&ca_path, MAX_CA_CERT_BYTES).map_err(|e| format!("failed to read CA cert `{}`: {e}", ca_path.display())),
          |e| format!("CA cert read task failed: {e}"),
        )
        .await?,
      ),
      None => None,
    };
    Self::new_with_ca_pem(registry, insecure_http, ca_pem, creds, static_token)
  }

  fn new_with_ca_pem(registry: &str, insecure_http: bool, ca_pem: Option<Vec<u8>>, creds: Option<RegistryCredentials>, static_token: Option<String>) -> Result<Self, String> {
    let scheme = if insecure_http { "http" } else { "https" };
    let base_url = Url::parse(&format!("{scheme}://{registry}/")).map_err(|e| format!("invalid registry URL `{registry}`: {e}"))?;
    let host_is_loopback = is_loopback_url(&base_url);
    let mut cfg = HttpConfig::new().https_only(!insecure_http).block_private_ips(true).allow_loopback(false).redirect(RedirectMode::Manual).max_body_bytes(MAX_WASM_FILE_BYTES);
    if let Some(pem) = ca_pem {
      cfg = cfg.tls(HttpTlsConfig::new().with_custom_ca_pem(pem));
    }
    let ctx = Context::new();
    let http = Http::register(&ctx, cfg).map_err(|e| format!("failed to initialize HTTP client: {e}"))?;
    Ok(Self { ctx, http, base_url, host_is_loopback, creds, static_token, cached_bearer: RwLock::new(None), refresh_lock: Mutex::new(()), basic_authorized: AtomicBool::new(false) })
  }

  pub(super) async fn dispose(self) {
    let _ = self.ctx.fiber().dispose().await;
  }

  fn endpoint(&self, path: &str) -> Result<String, String> {
    self.base_url.join(path.trim_start_matches('/')).map(String::from).map_err(|e| format!("failed to build OCI URL `{path}`: {e}"))
  }

  fn is_same_origin(&self, target: &Url) -> bool {
    self.base_url.origin() == target.origin()
  }

  fn validate_remote_url(&self, url: &Url, kind: &str) -> Result<(), String> {
    if self.base_url.scheme() == "https" && url.scheme() != "https" {
      return Err(format!("refusing non-HTTPS {kind} `{url}` for HTTPS registry `{}`", self.base_url));
    }
    if !matches!(url.scheme(), "http" | "https") {
      return Err(format!("unsupported {kind} scheme `{}` in `{url}`", url.scheme()));
    }
    if is_loopback_url(url) && !self.is_same_origin(url) {
      return Err(format!("refusing non-same-origin loopback {kind} `{url}` for registry `{}`", self.base_url));
    }
    Ok(())
  }

  fn validate_realm_url(&self, token_url: &Url) -> Result<(), String> {
    if token_url.host_str().is_none() {
      return Err(format!("invalid Bearer realm `{token_url}`: missing host"));
    }
    self.validate_remote_url(token_url, "Bearer realm")
  }

  fn is_trusted_auth_realm(&self, token_url: &Url) -> bool {
    if self.is_same_origin(token_url) {
      return true;
    }
    token_url.scheme() == "https"
      && token_url.port().is_none()
      && self.base_url.host_str().is_some_and(|h| h.eq_ignore_ascii_case("registry-1.docker.io"))
      && token_url.host_str().is_some_and(|h| h.eq_ignore_ascii_case("auth.docker.io"))
  }

  fn validate_upload_url(&self, url: &Url) -> Result<(), String> {
    self.validate_remote_url(url, "OCI upload Location")
  }

  fn basic_auth_header(&self) -> Option<String> {
    self.creds.as_ref().map(|c| {
      let raw = format!("{}:{}", c.username, c.password);
      format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(raw))
    })
  }

  async fn current_auth_header(&self) -> (Option<String>, Option<String>) {
    if let Some(cached) = self.cached_bearer.read().await.as_ref() {
      return (Some(format!("Bearer {}", cached.token)), Some(cached.token.clone()));
    }
    if let Some(ref tok) = self.static_token {
      return (Some(format!("Bearer {tok}")), None);
    }
    if self.basic_authorized.load(Ordering::Acquire) {
      return (self.basic_auth_header(), None);
    }
    (None, None)
  }

  async fn send_once(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<RequestBody>, max_bytes: usize, auth: Option<&str>) -> Result<HttpResponse, String> {
    let mut hop_url = Url::parse(url).map_err(|e| format!("invalid OCI URL `{url}`: {e}"))?;
    let mut cur_method = method;
    let mut cur_body = body;
    let mut cur_auth = auth;
    for hop in 0..=MAX_OCI_REDIRECT_HOPS {
      let mut req = self.http.request_builder(cur_method, hop_url.as_str()).max_body_bytes(max_bytes);
      if self.host_is_loopback && self.is_same_origin(&hop_url) {
        req = req.allow_loopback(true);
      }
      for &(k, v) in headers {
        req = req.header(k, v);
      }
      if let Some(a) = cur_auth {
        req = req.header("authorization", a);
      }
      if let Some(ref b) = cur_body {
        req = req.body(b.clone());
      }
      let resp = req.send().await.map_err(|e| format!("OCI {cur_method} `{hop_url}` failed: {e}"))?;
      if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
        return Ok(resp);
      }
      if hop == MAX_OCI_REDIRECT_HOPS {
        return Err(format!("OCI {cur_method} `{url}` exceeded maximum redirect limit ({MAX_OCI_REDIRECT_HOPS})"));
      }
      let loc = resp.headers.get("location").ok_or_else(|| format!("OCI redirect (HTTP {}) from `{hop_url}` missing `Location` header", resp.status))?;
      let next_url = hop_url.join(loc).map_err(|e| format!("invalid OCI redirect Location `{loc}` from `{hop_url}`: {e}"))?;
      if !matches!(next_url.scheme(), "http" | "https") {
        return Err(format!("unsupported OCI redirect scheme `{}` in `{next_url}`", next_url.scheme()));
      }
      if (hop_url.scheme() == "https" || self.base_url.scheme() == "https") && next_url.scheme() != "https" {
        return Err(format!("refusing HTTPS to HTTP redirect downgrade from `{hop_url}` to `{next_url}`"));
      }
      if is_loopback_url(&next_url) && !self.is_same_origin(&next_url) {
        return Err(format!("refusing non-same-origin loopback redirect from `{hop_url}` to `{next_url}`"));
      }
      if next_url.origin() != hop_url.origin() {
        cur_auth = None;
      }
      if resp.status == 303 || (matches!(resp.status, 301 | 302) && !matches!(cur_method, "GET" | "HEAD")) {
        cur_method = "GET";
        cur_body = None;
      }
      hop_url = next_url;
    }
    Err(format!("OCI {method} `{url}` exceeded maximum redirect limit ({MAX_OCI_REDIRECT_HOPS})"))
  }

  async fn exchange_bearer_token(&self, realm: &str, service: Option<&str>, scope: Option<&str>, login_server: Option<&str>) -> Result<String, String> {
    let mut token_url = Url::parse(realm).map_err(|e| format!("invalid Bearer realm `{realm}`: {e}"))?;
    self.validate_realm_url(&token_url)?;
    {
      let mut qp = token_url.query_pairs_mut();
      if let Some(svc) = service {
        qp.append_pair("service", svc);
      }
      if let Some(sc) = scope {
        qp.append_pair("scope", sc);
      }
    }
    let trusted = self.is_trusted_auth_realm(&token_url);
    if !trusted && let Some(server) = login_server {
      return Err(format!("OCI login to `{server}` refused untrusted Bearer auth realm `{realm}`"));
    }
    let token_auth = if trusted { self.basic_auth_header().or_else(|| self.static_token.as_ref().map(|tok| format!("Bearer {tok}"))) } else { None };
    let tok_resp = self.send_once("GET", token_url.as_str(), &[("accept", "application/json")], None, MAX_OCI_MANIFEST_BYTES, token_auth.as_deref()).await?;
    if !tok_resp.is_success() {
      let label = if login_server.is_some() { "OCI login token exchange" } else { "OCI token exchange" };
      return Err(format!("{label} at `{realm}` failed with HTTP {}", tok_resp.status));
    }
    let tok_bytes = tok_resp.bytes().await.map_err(|e| format!("failed to read token response: {e}"))?;
    let tok_json: BearerTokenResponse = serde_json::from_slice(&tok_bytes).map_err(|e| format!("invalid token JSON: {e}"))?;
    tok_json
      .token
      .filter(|t| !t.trim().is_empty())
      .or_else(|| tok_json.access_token.filter(|t| !t.trim().is_empty()))
      .ok_or_else(|| "OCI token response missing non-empty `token` / `access_token`".to_owned())
  }

  async fn send_authed(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<RequestBody>, max_bytes: usize) -> Result<HttpResponse, String> {
    let (auth, used_bearer) = self.current_auth_header().await;
    let resp = self.send_once(method, url, headers, body.clone(), max_bytes, auth.as_deref()).await?;
    if resp.status != 401 {
      return Ok(resp);
    }
    let Some(www) = resp.headers.get("www-authenticate") else {
      return Ok(resp);
    };
    let Some(challenge) = parse_www_authenticate(www) else {
      return Ok(resp);
    };
    let retry_auth = match challenge {
      AuthChallenge::Bearer { realm, service, scope } => {
        let _guard = self.refresh_lock.lock().await;
        if let Some(current) = self.cached_bearer.read().await.as_ref()
          && used_bearer.as_deref() != Some(current.token.as_str())
          && current.satisfies(&realm, service.as_deref(), scope.as_deref())
        {
          Some(format!("Bearer {}", current.token))
        } else {
          let token = self.exchange_bearer_token(&realm, service.as_deref(), scope.as_deref(), None).await?;
          let new_cached = CachedBearer { token: token.clone(), realm, service, scope };
          let mut cache = self.cached_bearer.write().await;
          let keep_existing = cache.as_ref().is_some_and(|existing| {
            used_bearer.as_deref() != Some(existing.token.as_str())
              && existing.satisfies(&new_cached.realm, new_cached.service.as_deref(), new_cached.scope.as_deref())
              && !new_cached.satisfies(&existing.realm, existing.service.as_deref(), existing.scope.as_deref())
          });
          if !keep_existing {
            *cache = Some(new_cached);
          }
          Some(format!("Bearer {token}"))
        }
      }
      AuthChallenge::Basic { .. } => {
        self.basic_authorized.store(true, Ordering::Release);
        self.basic_auth_header()
      }
    };
    let Some(retry_auth) = retry_auth else {
      return Ok(resp);
    };
    if auth.as_deref() == Some(retry_auth.as_str()) {
      return Ok(resp);
    }
    self.send_once(method, url, headers, body, max_bytes, Some(&retry_auth)).await
  }

  pub(super) async fn verify_login(&self, server: &str) -> Result<(), String> {
    let url = self.endpoint("v2/")?;
    let initial_auth = if let Some(ref tok) = self.static_token { Some(format!("Bearer {tok}")) } else { self.basic_auth_header() };
    let resp = self.send_once("GET", &url, &[], None, 64 * 1024, initial_auth.as_deref()).await?;
    if resp.is_success() {
      return Ok(());
    }
    if resp.status != 401 {
      return Err(format!("OCI login to `{server}` failed with HTTP {}", resp.status));
    }
    let Some(www) = resp.headers.get("www-authenticate") else {
      return Err(format!("OCI login to `{server}` failed with HTTP 401"));
    };
    let Some(AuthChallenge::Bearer { realm, service, scope }) = parse_www_authenticate(www) else {
      return Err(format!("OCI login to `{server}` failed with HTTP 401"));
    };
    let token = self.exchange_bearer_token(&realm, service.as_deref(), scope.as_deref(), Some(server)).await?;
    let retry_auth = format!("Bearer {token}");
    let retry_resp = self.send_once("GET", &url, &[], None, 64 * 1024, Some(&retry_auth)).await?;
    if !retry_resp.is_success() {
      return Err(format!("OCI login to `{server}` failed with HTTP {}", retry_resp.status));
    }
    Ok(())
  }

  async fn send_upload(&self, method: &str, url: &Url, headers: &[(&str, &str)], body: Option<RequestBody>, max_bytes: usize) -> Result<HttpResponse, String> {
    if self.is_same_origin(url) { self.send_authed(method, url.as_str(), headers, body, max_bytes).await } else { self.send_once(method, url.as_str(), headers, body, max_bytes, None).await }
  }

  async fn blob_exists(&self, repo: &str, digest: &str) -> Result<bool, String> {
    let url = self.endpoint(&format!("v2/{repo}/blobs/{digest}"))?;
    let resp = self.send_authed("HEAD", &url, &[], None, 64 * 1024).await?;
    Ok(resp.status == 200)
  }

  pub(super) async fn upload_blob(&self, repo: &str, digest: &str, body: RequestBody, body_len: usize) -> Result<bool, String> {
    if self.blob_exists(repo, digest).await? {
      return Ok(false);
    }
    let start_url = self.endpoint(&format!("v2/{repo}/blobs/uploads/"))?;
    let start_resp = self.send_authed("POST", &start_url, &[("content-length", "0")], Some(RequestBody::Empty), 64 * 1024).await?;
    if !matches!(start_resp.status, 201 | 202) {
      return Err(format!("OCI upload initiation failed with HTTP {}", start_resp.status));
    }
    let loc = start_resp.headers.get("location").ok_or_else(|| "OCI upload response missing `Location` header".to_owned())?;
    let start_parsed = Url::parse(&start_url).map_err(|e| format!("invalid OCI upload start URL `{start_url}`: {e}"))?;
    let upload_url = start_parsed.join(loc).map_err(|e| format!("invalid OCI upload Location `{loc}`: {e}"))?;
    self.validate_upload_url(&upload_url)?;
    let mut put_url = upload_url.clone();
    put_url.query_pairs_mut().append_pair("digest", digest);
    let put_resp = self.send_upload("PUT", &put_url, &[("content-type", "application/octet-stream")], Some(body.clone()), 64 * 1024).await?;
    if matches!(put_resp.status, 200 | 201) {
      return Ok(true);
    }
    if !matches!(put_resp.status, 400 | 405 | 501) {
      return Err(format!("OCI blob upload PUT failed with HTTP {}", put_resp.status));
    }
    let patch_resp = if body_len == 0 {
      self.send_upload("PATCH", &upload_url, &[("content-type", "application/octet-stream"), ("content-length", "0")], Some(RequestBody::Empty), 64 * 1024).await?
    } else {
      let end = body_len - 1;
      let range = format!("0-{end}");
      self.send_upload("PATCH", &upload_url, &[("content-type", "application/octet-stream"), ("content-range", &range)], Some(body), 64 * 1024).await?
    };
    if !matches!(patch_resp.status, 200..=204) {
      return Err(format!("OCI chunked upload PATCH failed with HTTP {}", patch_resp.status));
    }
    let mut final_url = match patch_resp.headers.get("location") {
      Some(next_loc) => upload_url.join(next_loc).map_err(|e| format!("invalid OCI PATCH Location `{next_loc}`: {e}"))?,
      None => upload_url.clone(),
    };
    self.validate_upload_url(&final_url)?;
    final_url.query_pairs_mut().append_pair("digest", digest);
    let final_resp = self.send_upload("PUT", &final_url, &[("content-type", "application/octet-stream")], Some(RequestBody::Empty), 64 * 1024).await?;
    if !matches!(final_resp.status, 200 | 201) {
      return Err(format!("OCI chunked upload final PUT failed with HTTP {}", final_resp.status));
    }
    Ok(true)
  }

  pub(super) async fn put_manifest(&self, repo: &str, reference: &str, manifest_bytes: RequestBody) -> Result<Option<String>, String> {
    let url = self.endpoint(&format!("v2/{repo}/manifests/{reference}"))?;
    let resp = self.send_authed("PUT", &url, &[("content-type", OCI_MANIFEST_MEDIA_TYPE)], Some(manifest_bytes), 64 * 1024).await?;
    if !matches!(resp.status, 200 | 201) {
      return Err(format!("OCI manifest PUT failed with HTTP {}", resp.status));
    }
    Ok(resp.headers.get("docker-content-digest").map(str::to_owned))
  }

  pub(super) async fn get_manifest(&self, repo: &str, reference: &str) -> Result<(Bytes, Option<String>), String> {
    let url = self.endpoint(&format!("v2/{repo}/manifests/{reference}"))?;
    let accept = format!("{OCI_MANIFEST_MEDIA_TYPE}, application/vnd.docker.distribution.manifest.v2+json");
    let resp = self.send_authed("GET", &url, &[("accept", &accept)], None, MAX_OCI_MANIFEST_BYTES).await?;
    if !resp.is_success() {
      return Err(format!("OCI manifest GET `{repo}:{reference}` failed with HTTP {}", resp.status));
    }
    let hdr_digest = resp.headers.get("docker-content-digest").map(str::to_owned);
    let bytes = resp.bytes().await.map_err(|e| format!("failed to read OCI manifest body: {e}"))?;
    Ok((bytes, hdr_digest))
  }

  pub(super) async fn fetch_blob_cached(&self, repo: &str, digest: &str, expected_size: u64, max_bytes: usize, cache_root: Option<&Path>) -> Result<(Bytes, bool), String> {
    let hex = validate_sha256_digest(digest)?;
    if expected_size > max_bytes as u64 {
      return Err(format!("OCI blob `{digest}` descriptor size {expected_size} exceeds limit {max_bytes}"));
    }
    let cache_path = cache_root.map(|root| root.join("oci").join("blobs").join("sha256").join(hex));
    if let Some(cp) = cache_path.clone() {
      let expected = digest.to_owned();
      let cached = crate::blocking(
        move || -> Result<Option<Bytes>, String> {
          if let Ok(buf) = read_bounded_bytes(&cp, max_bytes)
            && buf.len() as u64 == expected_size
            && sha256_digest(&buf) == expected
          {
            return Ok(Some(Bytes::from(buf)));
          }
          Ok(None)
        },
        |e| format!("OCI cache read task failed: {e}"),
      )
      .await?;
      if let Some(buf) = cached {
        return Ok((buf, true));
      }
    }
    let url = self.endpoint(&format!("v2/{repo}/blobs/{digest}"))?;
    let resp = self.send_authed("GET", &url, &[], None, max_bytes).await?;
    if !resp.is_success() {
      return Err(format!("OCI blob GET `{digest}` failed with HTTP {}", resp.status));
    }
    if let Some(hd) = resp.headers.get("docker-content-digest")
      && hd.trim() != digest
    {
      return Err(format!("OCI blob `Docker-Content-Digest` header mismatch: header `{hd}`, expected `{digest}`"));
    }
    let bytes = resp.bytes().await.map_err(|e| format!("failed to read OCI blob `{digest}`: {e}"))?;
    if bytes.len() as u64 != expected_size {
      return Err(format!("OCI blob `{digest}` size mismatch: descriptor declared {expected_size} bytes, got {} bytes", bytes.len()));
    }
    let verify_bytes = bytes.clone();
    let expected = digest.to_owned();
    crate::blocking(
      move || -> Result<(), String> {
        let actual = sha256_digest(&verify_bytes);
        if actual != expected {
          return Err(format!("OCI blob digest mismatch: expected `{expected}`, got `{actual}`"));
        }
        if let Some(ref cp) = cache_path {
          if let Some(parent) = non_empty_parent(cp) {
            let _ = create_dir_all_nofollow(parent, None);
          }
          let _ = write_file_atomic(cp, &verify_bytes, "oci cache blob");
        }
        Ok(())
      },
      |e| format!("OCI blob verify/cache task failed: {e}"),
    )
    .await?;
    Ok((bytes, false))
  }
}
