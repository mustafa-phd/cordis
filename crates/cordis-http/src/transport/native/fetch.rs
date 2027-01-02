use super::LocalPermit;
#[cfg(feature = "tls")]
use super::connect::lookup_tls_info;
use super::connect::{HAPPY_EYEBALLS_DELAY, PreconnectGuard, connect_tcp_with_options, filter_addrs_for_local_address, happy_eyeballs_race, interleave_addrs};
use super::errors::{classify_client_error, classify_dns_error, classify_io_error, classify_payload_error, classify_ssrf_error, net_err};
use super::pool::{AuthorityKeyRef, ClientPoolKeyRef, H2TransportOptions, PoolKeyBase, PoolTarget, TcpSocketOptions, WorkerEnv, build_dedicated_client, get_or_build_client};
use crate::body::{HttpResponse, HttpTiming, HttpVersion, RequestBody, ResponseBody, StreamingTimingState, TrailersFuture, UpgradeWriteCmd, UpgradeWriteErr, Upgraded, native_to_bytes};
use crate::proxy::{ProxyScheme, ResolvedProxy, is_plain_http_proxy_header};
use crate::security::{SSRF_BLOCKED_PREFIX, is_blocked_ip};
use crate::settings::{HttpVersionPolicy, duration_to_ms, validate_tcp_keepalive};
use crate::transport::FetchInit;
use crate::transport::h1_wire::{parse_content_length, trim_ows};
use crate::transport::proxy_wire::TlsArg;
use crate::transport::trailer_wire::{
  ExpectContinueGate, ExpectGateOutcome, INTERNAL_CONNECT_ID_HEADER, INTERNAL_TRAILER_ID_HEADER, InfoHookDispatch, PendingReqTrailers, SlotState, TrailersRx, TrailersTx, UpgradeIoSlot,
  parse_trailer_id,
};
use crate::{AsciiStr, error::HttpError, error::HttpErrorCode, headers::HeaderReplay, headers::HeaderStripKind, headers::HttpHeaders, url::sanitize_parsed_url, url::sanitize_parsed_url_owned};
use cordis_core::AbortSignal;
use futures_util::{FutureExt, StreamExt, future, stream};
use ntex::client::{Client, error::ClientError};
use ntex::http::{Method, header::CONNECTION, header::CONTENT_LENGTH, header::EXPECT, header::HOST, header::HeaderName, header::HeaderValue, header::PROXY_AUTHORIZATION, header::TRANSFER_ENCODING};
use ntex::{time::timeout, util::Bytes as NtexBytes};
use std::{cell::RefCell, collections::VecDeque, future::Future, io, net::SocketAddr, pin::Pin, rc::Rc, sync::Arc, sync::Mutex, time::Duration, time::Instant};
use tokio::sync::{mpsc, oneshot};
use url::Url;

const INLINE_BODY_LIMIT: usize = 64 * 1024;

fn payload_err_to_io(err: ntex::http::error::PayloadError) -> io::Error {
  match err {
    ntex::http::error::PayloadError::Io(e) | ntex::http::error::PayloadError::Incomplete(Some(e)) => e,
    other => io::Error::other(other.to_string()),
  }
}

async fn race_body_cancel<T>(
  fut: impl Future<Output = T>, abort_fut: &mut Option<Pin<Box<dyn Future<Output = String> + Send>>>, body_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>, bt: Option<u64>,
  read_sleep: Option<(&mut Pin<Box<tokio::time::Sleep>>, u64)>, method: &str, url: &str,
) -> Result<T, HttpError> {
  futures_util::pin_mut!(fut);
  let mut read_sleep = read_sleep;
  future::poll_fn(|cx| {
    if let Some(std::task::Poll::Ready(r)) = abort_fut.as_mut().map(|ab| ab.as_mut().poll(cx)) {
      return std::task::Poll::Ready(Err(HttpError::aborted(r)));
    }
    if body_sleep.as_mut().is_some_and(|sl| sl.as_mut().poll(cx).is_ready()) {
      return std::task::Poll::Ready(Err(HttpError::timeout(method, url, bt.unwrap_or(0))));
    }
    if let Some((rsl, rms)) = read_sleep.as_mut()
      && rsl.as_mut().poll(cx).is_ready()
    {
      return std::task::Poll::Ready(Err(HttpError::timeout(method, url, *rms)));
    }
    fut.as_mut().poll(cx).map(Ok)
  })
  .await
}

async fn run_with_timeout_and_abort<F: Future<Output = T>, T>(fut: F, to_spec: Option<(Duration, u64)>, sig: Option<&AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> {
  super::race_timeout_and_abort(fut, to_spec, sig, m, u, timeout).await
}

async fn drive_upgraded_connection(
  mut payload: ntex::http::Payload, io_ref: ntex::io::IoRef, read_tx: mpsc::Sender<Result<bytes::Bytes, io::Error>>, mut write_rx: mpsc::Receiver<UpgradeWriteCmd>, write_err: UpgradeWriteErr,
  already_eof: bool,
) {
  let read_loop = async move {
    if already_eof {
      drop(read_tx);
      return;
    }
    while let Ok(permit) = read_tx.reserve().await {
      match crate::select_either(payload.next(), read_tx.closed()).await {
        Ok(Some(Ok(chunk))) => {
          if !chunk.is_empty() {
            permit.send(Ok(native_to_bytes(chunk)));
          }
        }
        Ok(Some(Err(err))) => {
          permit.send(Err(payload_err_to_io(err)));
          break;
        }
        Ok(None) | Err(()) => break,
      }
    }
    drop(payload);
  };
  let write_loop = async move {
    let record_err = |err: &io::Error| {
      if let Ok(mut g) = write_err.lock() {
        *g = Some((err.kind(), err.to_string()));
      }
    };
    while let Some(cmd) = write_rx.recv().await {
      match cmd {
        UpgradeWriteCmd::Data(data) => {
          if let Err(err) = io_ref.encode_slice(&data) {
            record_err(&err);
            break;
          }
          if io_ref.is_wr_backpressure()
            && let Err(err) = io_ref.write_ready().await
          {
            record_err(&err);
            break;
          }
        }
        UpgradeWriteCmd::Flush(ack) => {
          let res = io_ref.write_ready().await;
          let failed = res.is_err();
          if let Err(ref err) = res {
            record_err(err);
          }
          let _ = ack.send(res);
          if failed {
            break;
          }
        }
        UpgradeWriteCmd::Shutdown(ack) => {
          let res = if io_ref.is_closed() { Ok(()) } else { io_ref.write_ready().await.or_else(|e| if e.kind() == io::ErrorKind::NotConnected { Ok(()) } else { Err(e) }) };
          io_ref.close();
          let _ = ack.send(res);
          break;
        }
      }
    }
    io_ref.close();
  };
  future::join(read_loop, write_loop).await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_fetch(
  env: Rc<WorkerEnv>, url: Url, mut init: FetchInit, mut header_replay: Option<HeaderReplay>, tls: TlsArg, tls_digest: Option<[u8; 32]>, capture_tls_info: bool,
  mut reply: oneshot::Sender<Result<HttpResponse, HttpError>>, permit: LocalPermit,
) {
  let capture_timing = init.capture_timing.unwrap_or(false);
  let req_start = capture_timing.then(Instant::now);
  let head_fut = async {
    crate::client::check_abort(init.signal.as_ref())?;
    ensure!(
      matches!(url.scheme(), "http" | "https"),
      if init.block_private_ips {
        HttpError::policy_denied(format!("{SSRF_BLOCKED_PREFIX} disallowed target scheme"))
      } else {
        HttpError::config_error(format!("unsupported URL scheme '{}'", url.scheme()))
      }
    );
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    ensure!(!(init.http_version == HttpVersionPolicy::Http2Only && !is_https), HttpError::config_error("http2_only requires an https:// URL; use http2_prior_knowledge for cleartext h2c"));
    ensure!(
      !(init.http_version == HttpVersionPolicy::Http2PriorKnowledge && init.proxy.as_ref().is_some_and(|p| !p.is_socks()) && !is_https),
      HttpError::config_error("http2_prior_knowledge is not supported through non-CONNECT HTTP proxies")
    );
    let tcp_opts = TcpSocketOptions {
      local_address: init.local_address.or(env.tcp_opts.local_address),
      tcp_nodelay: init.tcp_nodelay.or(env.tcp_opts.tcp_nodelay),
      tcp_keepalive: init.tcp_keepalive.or(env.tcp_opts.tcp_keepalive),
    };
    if let Some(ka) = &tcp_opts.tcp_keepalive {
      validate_tcp_keepalive(ka).map_err(|(_, msg)| HttpError::config_error(msg))?;
    }
    crate::settings::validate_http2_options(init.http2_initial_stream_window_size, init.http2_initial_connection_window_size, init.http2_max_frame_size)
      .map_err(|(_, msg)| HttpError::config_error(msg))?;
    if let Some(uds) = &init.unix_socket {
      crate::settings::validate_unix_socket_path(uds, init.proxy.is_some(), tcp_opts.local_address.is_some()).map_err(HttpError::config_error)?;
      ensure!(
        !(init.block_private_ips && !init.allow_loopback),
        HttpError::policy_denied(format!("{SSRF_BLOCKED_PREFIX} unix_socket is blocked when block_private_ips is enabled without allow_loopback"))
      );
    }
    let ssrf_err = |m: &str| HttpError::policy_denied(format!("{SSRF_BLOCKED_PREFIX} {m}"));
    let (dns_resolver_id, active_dns) = env.active_dns(init.dns_resolver.as_ref());
    let needs_local_target_dns = init.block_private_ips || init.proxy.as_ref().is_none_or(|p| p.is_socks() && !p.scheme().is_remote_dns());
    let mut dns_lookup: Option<Duration> = None;
    let resolved_pinned = if init.unix_socket.is_some() {
      None
    } else if let Some(addrs) = init.pinned_addrs.take() {
      if init.block_private_ips {
        ensure!(!addrs.is_empty(), ssrf_err("empty pinned address list"));
        ensure!(!addrs.iter().any(|sa| is_blocked_ip(sa.ip(), init.allow_loopback)), ssrf_err("target resolves to a blocked IP address"));
      }
      Some(addrs)
    } else if !needs_local_target_dns {
      None
    } else if init.block_private_ips {
      let host = url.host_str().ok_or_else(|| ssrf_err("missing target host"))?;
      let dns_t0 = capture_timing.then(Instant::now);
      let res = active_dns
        .resolve_host_port_with_loopback(host, url.port_or_known_default().unwrap_or(80), init.allow_loopback)
        .await
        .map_err(|e| classify_ssrf_error(&e, &init.method, &sanitize_parsed_url(&url), false))?;
      if let Some(t0) = dns_t0 {
        dns_lookup = Some(t0.elapsed());
      }
      Some(res)
    } else {
      let host = url.host_str().ok_or_else(|| HttpError::with_code(HttpErrorCode::DnsError, init.method.as_ref(), &sanitize_parsed_url(&url), "missing target host", None))?;
      let dns_t0 = capture_timing.then(Instant::now);
      let res = active_dns
        .resolve_host_port(host, url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 }))
        .await
        .map_err(|e| classify_dns_error(e, &init.method, &sanitize_parsed_url(&url), false))?;
      if let Some(t0) = dns_t0 {
        dns_lookup = Some(t0.elapsed());
      }
      Some(res)
    };
    ensure!(!resolved_pinned.as_ref().is_some_and(Vec::is_empty), HttpError::with_code(HttpErrorCode::DnsError, init.method.as_ref(), &sanitize_parsed_url(&url), "no addresses", None));
    let resolved_proxy_addrs = match &init.proxy {
      Some(p) => {
        let dns_t0 = capture_timing.then(Instant::now);
        let mut addrs = if init.block_private_ips {
          active_dns.resolve_host_port_with_loopback(p.host(), p.port(), init.allow_loopback).await.map_err(|e| classify_ssrf_error(&e, &init.method, &sanitize_parsed_url(&url), true))?
        } else {
          active_dns.resolve_host_port(p.host(), p.port()).await.map_err(|e| classify_dns_error(e, &init.method, &sanitize_parsed_url(&url), true))?
        };
        if let Some(t0) = dns_t0 {
          let d = t0.elapsed();
          dns_lookup = Some(dns_lookup.map_or(d, |prev| prev.saturating_add(d)));
        }
        ensure!(!addrs.is_empty(), HttpError::with_code(HttpErrorCode::DnsError, init.method.as_ref(), &sanitize_parsed_url(&url), "proxy no addresses", None));
        filter_addrs_for_local_address(&mut addrs, tcp_opts.local_address).map_err(|msg| net_err(&init.method, &sanitize_parsed_url(&url), msg))?;
        Some(addrs)
      }
      None => None,
    };
    if !init.headers.is_empty() {
      let map = init.headers.as_ntex();
      cordis_integrity::validate_authority_and_host(None, map.get_all(&HOST).map(HeaderValue::as_bytes)).map_err(|msg| HttpError::config_error(format!("invalid HTTP header 'host': {msg}")))?;
      let te = map.get_all(&TRANSFER_ENCODING).try_fold(0usize, |n, v| {
        ensure!(v.as_bytes().is_ascii(), HttpError::config_error("invalid Transfer-Encoding request header"));
        (ensure!(n == 0 && trim_ows(v.as_bytes()).eq_ignore_ascii_case(b"chunked"), HttpError::config_error("unsupported Transfer-Encoding request header")), Ok(n + 1)).1
      })?;
      let cl = map.get_all(&CONTENT_LENGTH).try_fold(0usize, |n, v| {
        let ok = cordis_integrity::parse_ascii_u64(v.as_bytes()).is_some();
        (ensure!(n == 0 && ok, HttpError::config_error(if n > 0 { "duplicate Content-Length request header" } else { "invalid Content-Length request header" })), Ok(n + 1)).1
      })?;
      ensure!(!(te > 0 && cl > 0), HttpError::config_error("conflicting Transfer-Encoding and Content-Length request headers"));
    }
    let method = Method::from_bytes(init.method.as_bytes()).map_err(|_| HttpError::config_error(format!("invalid HTTP method: {}", init.method)))?;
    let has_req_trailers = init.body.has_trailers();
    if has_req_trailers {
      HeaderReplay::strip(header_replay.as_mut(), &mut init.headers, HeaderStripKind::ContentLength);
    }
    let pending_req_trailers: Option<PendingReqTrailers> = has_req_trailers.then(|| Rc::new(RefCell::new(None)));
    let wants_upgrade = super::request_wants_upgrade(&init.headers);
    let upgrade_io_slot: Option<UpgradeIoSlot> = wants_upgrade.then(|| Rc::new(RefCell::new(None)));
    let has_non_empty_body = match &init.body {
      RequestBody::Empty => false,
      RequestBody::Bytes { data, .. } => !data.is_empty(),
      RequestBody::Stream { .. } => true,
    };
    let req_has_expect_100 = init.headers.get_all_iter("expect").any(|v| v.trim().eq_ignore_ascii_case("100-continue"));
    let use_expect_continue = has_non_empty_body && (init.expect_continue.unwrap_or(false) || (init.expect_continue != Some(false) && req_has_expect_100));
    let expect_timeout_ms = init.expect_continue_timeout.unwrap_or(1000);
    let wants_close = init.keep_alive == Some(false) || init.headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
    let (eff_idle_ms, eff_max_idle) = (init.pool_idle_timeout.unwrap_or_else(|| duration_to_ms(env.pool_idle_timeout)), init.pool_max_idle_per_host.unwrap_or(env.pool_max_idle_per_host));
    let has_on_info = init.on_informational.is_some();
    let force_close = has_req_trailers || wants_upgrade || use_expect_continue || (init.block_private_ips && env.pin_ttl.is_zero()) || eff_idle_ms == 0 || eff_max_idle == 0;
    let no_ka = wants_close || force_close || (init.proxy.as_ref().is_some_and(|p| !p.is_socks()) && !is_https && !init.body.is_replayable());
    let (idle_secs, max_idle_per_host) = if no_ka { (0, 0) } else { (eff_idle_ms.div_ceil(1000).clamp(1, u16::MAX as u64) as u16, eff_max_idle) };
    let connect_timeout = init.connect_timeout.filter(|&ms| ms > 0).or_else(|| init.headers_timeout.filter(|&ms| ms > 0));
    let key_tls = if init.proxy.as_ref().is_some_and(|p| !is_https && !p.is_https()) { None } else { tls_digest };
    let capture_trailers = init.capture_trailers.unwrap_or(true);
    let h2_opts = H2TransportOptions {
      initial_stream_window_size: init.http2_initial_stream_window_size,
      initial_connection_window_size: init.http2_initial_connection_window_size,
      max_frame_size: init.http2_max_frame_size,
      keep_alive_interval_secs: init.http2_keep_alive_interval.map(|ms| if ms == 0 { 0 } else { ms.div_ceil(1000).clamp(1, u16::MAX as u64) as u16 }),
    };
    let base = PoolKeyBase {
      tls_digest: key_tls,
      capture_tls_info,
      http_version: init.http_version,
      h2_opts,
      no_keep_alive: no_ka,
      capture_trailers,
      capture_timing,
      has_on_informational: has_on_info,
      idle_secs,
      max_idle_per_host,
      block_private_ips: init.block_private_ips,
      allow_loopback: init.allow_loopback,
      connect_timeout,
      dns_generation: if init.block_private_ips { active_dns.generation() } else { 0 },
      dns_resolver_id,
      tcp_opts,
    };
    let key_target =
      init.proxy.as_ref().map(|p| PoolTarget { is_https, scheme: p.scheme(), host: AsciiStr(p.host()), port: p.port(), addrs: resolved_proxy_addrs.as_deref(), auth_digest: p.auth_digest() });
    let shared_pool_key = ClientPoolKeyRef::new(base, key_target, None, init.unix_socket.as_deref());
    let plain_http_proxy = init.proxy.as_ref().filter(|p| !is_https && !p.is_socks());
    let proxy_headers: &[(String, zeroize::Zeroizing<String>)] = plain_http_proxy.map_or(&[], ResolvedProxy::headers);
    let req_has_proxy_auth = init.headers.contains_ntex(&PROXY_AUTHORIZATION);
    let custom_has_proxy_auth = plain_http_proxy.is_some_and(ResolvedProxy::has_custom_proxy_auth);
    let proxy_auth = plain_http_proxy.filter(|_| !req_has_proxy_auth && !custom_has_proxy_auth).and_then(ResolvedProxy::authorization);
    let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
    let can_retry_stale = matches!(method, Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE)
      && init.body.is_replayable()
      && !no_ka
      && !is_https
      && !has_on_info
      && !use_expect_continue;
    let (target_host, target_port) = (url.host_str().unwrap_or(""), url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 }));
    let ka_lifetime =
      Duration::from_secs(if init.block_private_ips && !no_ka && !env.pin_ttl.is_zero() { env.pin_ttl.as_secs().clamp(1, u16::MAX as u64).min(u64::from(idle_secs)) } else { u64::from(idle_secs) });
    let send_once = |client: &Client, body: RequestBody, addr: Option<SocketAddr>, headers: Option<HttpHeaders>, fallback_headers: &HttpHeaders, expect_gate: Option<ExpectContinueGate>| {
      enum PreparedBody {
        Empty,
        Bytes(ntex::util::Bytes),
        Stream(crate::body::BoxNativeByteStream, Option<TrailersFuture>),
      }
      let consumed_err = || {
        ClientError::Error(Rc::new(HttpError::new(
          "request stream body already consumed",
          Some(HttpErrorCode::ConfigError),
          None,
          Some(method.as_str().to_owned()),
          Some(sanitize_parsed_url(&url)),
          None,
          None,
        )))
      };
      let prepared = match body {
        RequestBody::Empty => Ok(PreparedBody::Empty),
        RequestBody::Bytes { data, .. } => Ok(PreparedBody::Bytes(data)),
        RequestBody::Stream { .. } => {
          let tr = body.take_trailers();
          body.take_wire_stream().map(|s| PreparedBody::Stream(s, tr)).ok_or_else(consumed_err)
        }
      };
      let req_tr_slot = pending_req_trailers.clone();
      let req = client.request(method.clone(), url.as_str());
      let req = if force_close { req.force_close() } else { req };
      let mut req = if let Some(a) = addr { req.address(a) } else { req };
      if let Some(h) = headers {
        h.write_owned_to_ntex(req.headers_mut());
      } else {
        fallback_headers.write_to_ntex(req.headers_mut());
      }
      proxy_auth.and_then(|a| HeaderValue::from_bytes(a.as_bytes()).ok()).into_iter().for_each(|hv| req.headers_mut().append(PROXY_AUTHORIZATION, hv));
      for (k, v) in proxy_headers {
        if !is_plain_http_proxy_header(k) || (req_has_proxy_auth && k.eq_ignore_ascii_case("proxy-authorization")) {
          continue;
        }
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_bytes(v.as_bytes())) {
          req.headers_mut().append(hn, hv);
        }
      }
      (init.keep_alive == Some(false) && !req.headers().contains_key(&CONNECTION)).then(|| req.headers_mut().append(CONNECTION, HeaderValue::from_static("close")));
      if expect_gate.is_some() {
        if !req.headers().contains_key(&EXPECT) {
          req.headers_mut().append(EXPECT, HeaderValue::from_static("100-continue"));
        }
        if let Ok(PreparedBody::Bytes(ref data)) = prepared
          && !req.headers().contains_key(&CONTENT_LENGTH)
          && !req.headers().contains_key(&TRANSFER_ENCODING)
          && let Ok(hv) = HeaderValue::from_str(&data.len().to_string())
        {
          req.headers_mut().insert(CONTENT_LENGTH, hv);
        }
      }
      async move {
        let with_trailers = |st: Pin<Box<dyn futures_util::Stream<Item = Result<NtexBytes, io::Error>>>>, tr_fut: TrailersFuture, slot: Option<PendingReqTrailers>| {
          Box::pin(stream::unfold(Some((st, Some(tr_fut), slot)), |state| async move {
            let (mut s, tr_opt, slot) = state?;
            match s.next().await {
              Some(item) => Some((item, Some((s, tr_opt, slot)))),
              None => {
                if let Some(fut) = tr_opt {
                  match fut.await {
                    Ok(Some(hdrs)) if !hdrs.is_empty() => {
                      if let Some(slot) = slot {
                        *slot.borrow_mut() = Some(hdrs);
                      }
                      None
                    }
                    Ok(_) => None,
                    Err(e) => Some((Err(io::Error::other(e)), None)),
                  }
                } else {
                  None
                }
              }
            }
          }))
        };
        let gate_stream = |inner: Pin<Box<dyn futures_util::Stream<Item = Result<NtexBytes, io::Error>>>>, gate: ExpectContinueGate| {
          let mut state = Some((inner, gate, false, None::<Pin<Box<tokio::time::Sleep>>>));
          Box::pin(stream::poll_fn(move |cx| {
            let Some((inner, gate, released, sleep)) = state.as_mut() else {
              return std::task::Poll::Ready(None);
            };
            if !*released {
              match gate.poll_outcome(cx) {
                std::task::Poll::Ready(ExpectGateOutcome::Continue) => *released = true,
                std::task::Poll::Ready(ExpectGateOutcome::EarlyResponse) => {
                  state = None;
                  return std::task::Poll::Ready(Some(Err(io::Error::other("expect-100-continue-early-response"))));
                }
                std::task::Poll::Pending => {
                  if expect_timeout_ms == 0 {
                    *released = true;
                  } else {
                    let sl = sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(expect_timeout_ms))));
                    if sl.as_mut().poll(cx).is_ready() {
                      *released = true;
                    } else {
                      return std::task::Poll::Pending;
                    }
                  }
                }
              }
            }
            inner.as_mut().poll_next(cx)
          }))
        };
        match (prepared?, expect_gate) {
          (PreparedBody::Empty, _) => req.send().await,
          (PreparedBody::Bytes(data), None) => req.send_body(data).await,
          (PreparedBody::Bytes(data), Some(gate)) => req.send_stream(gate_stream(Box::pin(stream::once(async move { Ok(data) })), gate)).await,
          (PreparedBody::Stream(stream, None), None) => req.send_stream(stream.map(|r| r.map_err(io::Error::other))).await,
          (PreparedBody::Stream(stream, None), Some(gate)) => req.send_stream(gate_stream(Box::pin(stream.map(|r| r.map_err(io::Error::other))), gate)).await,
          (PreparedBody::Stream(stream, Some(tr)), None) => req.send_stream(with_trailers(Box::pin(stream.map(|r| r.map_err(io::Error::other))), tr, req_tr_slot)).await,
          (PreparedBody::Stream(stream, Some(tr)), Some(gate)) => req.send_stream(gate_stream(with_trailers(Box::pin(stream.map(|r| r.map_err(io::Error::other))), tr, req_tr_slot), gate)).await,
        }
      }
    };
    let mut resolved_pinned = resolved_pinned.map(interleave_addrs);
    if init.proxy.as_ref().is_some_and(|p| matches!(p.scheme(), ProxyScheme::Socks4 | ProxyScheme::Socks4a))
      && let Some(addrs) = resolved_pinned.as_mut()
    {
      addrs.retain(SocketAddr::is_ipv4);
      ensure!(!addrs.is_empty(), HttpError::config_error("SOCKS4 does not support IPv6 targets; use socks5"));
    }
    if init.proxy.is_none()
      && let Some(addrs) = resolved_pinned.as_mut()
    {
      filter_addrs_for_local_address(addrs, tcp_opts.local_address).map_err(|msg| net_err(&init.method, &sanitize_parsed_url(&url), msg))?;
    }
    let headers_dl = req_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    let remaining_to = || super::remaining_deadline_timeout(headers_dl, req_timeout, init.method.as_ref(), || std::borrow::Cow::Owned(sanitize_parsed_url(&url)));
    let mut _preconnect_guard = None;
    let mut preconnect_tcp: Option<Duration> = None;
    let auth_key = AuthorityKeyRef { pool: shared_pool_key, is_https, host: AsciiStr(target_host), port: target_port };
    if init.proxy.is_none()
      && let Some(addrs) = resolved_pinned.as_ref().filter(|v| v.len() > 1)
    {
      let warm = (!no_ka).then(|| env.authority_targets.borrow().warm_addr(&auth_key, addrs)).flatten();
      if let Some(warm_addr) = warm {
        let mut reordered = Vec::with_capacity(addrs.len());
        reordered.push(warm_addr);
        reordered.extend(addrs.iter().copied().filter(|&a| a != warm_addr));
        resolved_pinned = Some(reordered);
      } else {
        let race_to = match (connect_timeout, remaining_to()?) {
          (Some(cms), Some((rem, hms))) => {
            let cd = Duration::from_millis(cms);
            Some(if cd <= rem { (cd, cms) } else { (rem, hms) })
          }
          (Some(cms), None) => Some((Duration::from_millis(cms), cms)),
          (None, rem) => rem,
        };
        let io_cfg = env.race_io_cfg.clone();
        let race_t0 = capture_timing.then(Instant::now);
        let (win_addr, io) = run_with_timeout_and_abort(
          happy_eyeballs_race(addrs, HAPPY_EYEBALLS_DELAY, |a| connect_tcp_with_options(a, io_cfg.clone(), tcp_opts), || io::Error::other("no addresses")),
          race_to,
          init.signal.as_ref(),
          &init.method,
          &sanitize_parsed_url(&url),
        )
        .await?
        .map_err(|e| classify_io_error(&e, &init.method, &sanitize_parsed_url(&url), connect_timeout))?;
        preconnect_tcp = race_t0.map(|t0| t0.elapsed());
        let ticket = env.next_ticket.get().wrapping_add(1);
        env.next_ticket.set(ticket);
        let pre_key = (win_addr, tcp_opts);
        env.preconnected.borrow_mut().entry(pre_key).or_default().push((ticket, io));
        _preconnect_guard = Some(PreconnectGuard(Rc::clone(&env.preconnected), pre_key, ticket));
        resolved_pinned = Some(vec![win_addr]);
      }
    }
    let addr_count = resolved_pinned.as_ref().map_or(1, Vec::len);
    let (mut last_res, mut winning_addr, mut winning_tls_store, mut winning_timing_store) = (None, None, None, None);
    for idx in 0..addr_count {
      let (attempt_to, addr, is_last) = (remaining_to()?, resolved_pinned.as_ref().map(|v| v[idx]), idx + 1 == addr_count);
      winning_addr = addr;
      let isolation = if no_ka { None } else { env.authority_targets.borrow_mut().resolve(&auth_key, addr, ka_lifetime) };
      let pool_key = shared_pool_key.with_isolation(isolation);
      let expect_gate = use_expect_continue.then(ExpectContinueGate::new);
      let mut dedicated = pending_req_trailers.is_some() || upgrade_io_slot.is_some() || expect_gate.is_some();
      let (client, tls_store, timing_store, _info_guard) = if !dedicated {
        let super::pool::PooledClient { client: c, tls_store: ts, timing_store: tm, info_dispatch: dispatch } = get_or_build_client(&env, &init, &pool_key, &tls);
        match (&init.on_informational, &dispatch) {
          (Some(hook), Some(d)) => match d.try_acquire(hook) {
            Some(guard) => (c, ts, tm, Some(guard)),
            None => {
              dedicated = true;
              (c, ts, tm, None)
            }
          },
          _ => (c, ts, tm, None),
        }
      } else {
        let dedicated_dispatch = init.on_informational.as_ref().map(|_| InfoHookDispatch::default());
        let guard = dedicated_dispatch.as_ref().zip(init.on_informational.as_ref()).and_then(|(d, h)| d.try_acquire(h));
        let super::pool::PooledClient { client: c, tls_store: ts, timing_store: tm, .. } =
          build_dedicated_client(&env, &init, &pool_key, &tls, pending_req_trailers.clone(), dedicated_dispatch, expect_gate.clone(), upgrade_io_slot.clone());
        (c, ts, tm, guard)
      };
      let (client, tls_store, timing_store, _info_guard) = if dedicated && _info_guard.is_none() && init.on_informational.is_some() {
        let dedicated_dispatch = InfoHookDispatch::default();
        let guard = init.on_informational.as_ref().and_then(|h| dedicated_dispatch.try_acquire(h));
        let super::pool::PooledClient { client: c, tls_store: ts, timing_store: tm, .. } =
          build_dedicated_client(&env, &init, &pool_key, &tls, pending_req_trailers.clone(), Some(dedicated_dispatch), expect_gate.clone(), upgrade_io_slot.clone());
        (c, ts, tm, guard)
      } else {
        (client, tls_store, timing_store, _info_guard)
      };
      winning_tls_store = tls_store;
      winning_timing_store = timing_store.clone();
      let take_body = |b: &mut RequestBody, clone: bool| if clone { b.try_clone_replayable().unwrap_or_else(|| std::mem::take(b)) } else { std::mem::take(b) };
      let owned_hdrs = if let Some(replay) = &header_replay {
        Some(if idx == 0 { std::mem::take(&mut init.headers) } else { replay.rebuild() })
      } else {
        (is_last && !can_retry_stale).then(|| std::mem::take(&mut init.headers))
      };
      let send_fut = send_once(&client, take_body(&mut init.body, !is_last || can_retry_stale), addr, owned_hdrs, &init.headers, expect_gate);
      let is_stale_err = |e: &ClientError| {
        matches!(e, ClientError::Connect(ntex::client::error::ConnectError::Disconnected(None)))
          || matches!(
            e,
            ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e))) | ClientError::Send(io_e)
              if matches!(io_e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted)
          )
      };
      let res = match run_with_timeout_and_abort(send_fut, attempt_to, init.signal.as_ref(), &init.method, url.as_str()).await {
        Ok(Err(e)) if can_retry_stale && is_stale_err(&e) => {
          if let (Some(ts), Some(t0)) = (&timing_store, req_start) {
            let _ = ts.borrow_mut().take_h2(target_host, target_port, addr, t0);
          }
          let retry_hdrs = if let Some(replay) = &header_replay { Some(replay.rebuild()) } else { is_last.then(|| std::mem::take(&mut init.headers)) };
          let retry_fut = send_once(&client, take_body(&mut init.body, !is_last), addr, retry_hdrs, &init.headers, None);
          run_with_timeout_and_abort(retry_fut, remaining_to()?, init.signal.as_ref(), &init.method, url.as_str()).await
        }
        other => other,
      };
      let is_fallback_connect_err = |e: &ClientError| match e {
        ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e))) => {
          #[cfg(feature = "tls")]
          if io_e.get_ref().is_some_and(<dyn std::error::Error + Send + Sync + 'static>::is::<rustls::Error>) {
            return false;
          }
          !io_e.get_ref().is_some_and(|inner| inner.is::<crate::transport::proxy_wire::WireTypedError>() || inner.is::<HttpError>())
        }
        ClientError::Connect(ntex::client::error::ConnectError::SslIsNotSupported | ntex::client::error::ConnectError::InvalidInput) => false,
        ClientError::Connect(_) => true,
        _ => false,
      };
      let try_next = !is_last && init.body.is_replayable() && matches!(&res, Ok(Err(e)) if is_fallback_connect_err(e));
      last_res = Some(res);
      if !try_next {
        break;
      }
    }
    let mut resp = last_res
      .ok_or_else(|| net_err(&init.method, &sanitize_parsed_url(&url), "no target addresses attempted"))??
      .map_err(|e| classify_client_error(&e, &init.method, &sanitize_parsed_url(&url), req_timeout, connect_timeout))?;
    let ttfb = req_start.map(|t0| t0.elapsed());
    ensure!(
      !resp.headers().get_all(&TRANSFER_ENCODING).any(|v| !trim_ows(v.as_bytes()).eq_ignore_ascii_case(b"chunked")),
      HttpError::with_code(HttpErrorCode::ProtocolError, init.method.as_ref(), &sanitize_parsed_url(&url), "unsupported Transfer-Encoding header", None)
    );
    ensure!(
      !resp.headers().get_all(&CONTENT_LENGTH).any(|v| parse_content_length(v.as_bytes()).is_none()),
      HttpError::with_code(HttpErrorCode::ProtocolError, init.method.as_ref(), &sanitize_parsed_url(&url), "invalid Content-Length header", None)
    );
    use ntex::http::Version as V;
    let http_version = [(V::HTTP_09, HttpVersion::Http09), (V::HTTP_10, HttpVersion::Http10), (V::HTTP_11, HttpVersion::Http11), (V::HTTP_2, HttpVersion::Http2), (V::HTTP_3, HttpVersion::Http3)]
      .into_iter()
      .find_map(|(v, h)| (v == resp.version()).then_some(h));
    let remote_addr = if init.unix_socket.is_some() {
      None
    } else {
      winning_addr
        .or_else(|| resolved_proxy_addrs.as_deref().and_then(|a| a.first().copied()))
        .or_else(|| init.proxy.as_ref().and_then(|p| p.host().parse().ok().map(|ip| SocketAddr::new(ip, p.port()))))
        .or_else(|| match url.host() {
          Some(url::Host::Ipv4(ip)) => Some(SocketAddr::new(ip.into(), target_port)),
          Some(url::Host::Ipv6(ip)) => Some(SocketAddr::new(ip.into(), target_port)),
          _ => None,
        })
    };
    let (status, status_text) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or(""));
    ensure!(
      !(http_version == Some(HttpVersion::Http2) && status == 101),
      HttpError::with_code(HttpErrorCode::ProtocolError, init.method.as_ref(), &sanitize_parsed_url(&url), "HTTP/2 response with forbidden status 101 Switching Protocols", None)
    );
    let mut resp_headers = HttpHeaders::from_ntex_owned(std::mem::take(resp.headers_mut()));
    let is_upgrade = status == 101 || resp_headers.get_all_iter("connection").any(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")));
    let decl_len = resp_headers.get_ntex_first(&CONTENT_LENGTH).and_then(|v| parse_content_length(v.as_bytes()));
    let has_te = resp_headers.contains_ntex(&TRANSFER_ENCODING);
    let is_empty = status != 101 && (method == Method::HEAD || matches!(status, 204 | 304) || (decl_len == Some(0) && !has_te));
    let raw_trailer_id = resp_headers.remove(INTERNAL_TRAILER_ID_HEADER);
    let raw_connect_id = resp_headers.remove(INTERNAL_CONNECT_ID_HEADER);
    let h1_conn_timing = raw_connect_id.as_ref().and_then(|vals| vals.first().and_then(|s| parse_trailer_id(s))).and_then(|id| env.trailer_registry.take(id)).and_then(|slot| match slot {
      SlotState::ConnectTiming(ct) => Some(ct),
      _ => None,
    });
    let winning_conn_timing = if http_version == Some(HttpVersion::Http2) {
      winning_timing_store.as_ref().zip(req_start).and_then(|(ts, t0)| ts.borrow_mut().take_h2(target_host, target_port, winning_addr, t0))
    } else {
      h1_conn_timing
    };
    let upgrade_io = if status == 101 {
      upgrade_io_slot.as_ref().and_then(|s| s.borrow_mut().take()).or_else(|| {
        raw_trailer_id.as_ref().and_then(|vals| vals.first().and_then(|s| parse_trailer_id(s))).and_then(|id| env.trailer_registry.take(id)).and_then(|slot| match slot {
          SlotState::Upgrade(io) => Some(io),
          _ => None,
        })
      })
    } else {
      None
    };
    let is_h1_chunked = status != 101 && capture_trailers && http_version == Some(HttpVersion::Http11) && has_te && !is_empty;
    let h1_trailers: Option<SlotState> = is_h1_chunked.then(|| raw_trailer_id.and_then(|vals| vals.first().and_then(|s| parse_trailer_id(s))).and_then(|id| env.trailer_registry.take(id))).flatten();
    #[cfg(feature = "tls")]
    let tls_info = if is_https { winning_tls_store.as_ref().and_then(|s| lookup_tls_info(s, target_host, target_port, winning_addr)) } else { None };
    #[cfg(not(feature = "tls"))]
    let tls_info = {
      let _ = winning_tls_store;
      None
    };
    let sanitized_url = sanitize_parsed_url_owned(url);
    let payload = resp.take_payload();
    let tcp_connect = match (preconnect_tcp, winning_conn_timing) {
      (Some(pre), Some(ct)) => Some(pre.saturating_add(ct.tcp)),
      (Some(pre), None) => Some(pre),
      (None, Some(ct)) => Some(ct.tcp),
      (None, None) => None,
    };
    let tls_handshake = winning_conn_timing.and_then(|ct| ct.tls);
    Ok((
      payload, status, status_text, sanitized_url, resp_headers, http_version, remote_addr, tls_info, is_empty, is_upgrade, decl_len, is_h1_chunked, h1_trailers, upgrade_io, dns_lookup, tcp_connect,
      tls_handshake, ttfb,
    ))
  };
  let Ok(head_res) = crate::select_either(head_fut, reply.closed()).await else { return };
  let (
    mut payload,
    status,
    status_text,
    sanitized_url,
    resp_headers,
    http_version,
    remote_addr,
    tls_info,
    is_empty,
    is_upgrade,
    decl_len,
    is_h1_chunked,
    h1_trailers,
    upgrade_io,
    dns_lookup,
    tcp_connect,
    tls_handshake,
    ttfb,
  ) = match head_res {
    Ok(v) => v,
    Err(e) => return drop(reply.send(Err(e))),
  };
  let rx_to_trailers_fut =
    |rx: TrailersRx, method: std::borrow::Cow<'static, str>, url: String| -> TrailersFuture { Box::pin(async move { rx.await.unwrap_or_else(|_| Err(net_err(&method, &url, "transport closed"))) }) };
  let finish_resp = |mut body: ResponseBody, url: String, streaming_timing: Option<Arc<StreamingTimingState>>| {
    body.set_declared_content_length(decl_len);
    let timing = req_start.map(|t0| {
      let total = t0.elapsed();
      let ttfb = ttfb.unwrap_or(total).min(total);
      HttpTiming { dns_lookup, tcp_connect, tls_handshake, ttfb, total }
    });
    HttpResponse::from_parts(status, status_text, resp_headers, url, body, http_version, remote_addr, tls_info, timing, streaming_timing)
  };
  if let Some(io_ref) = upgrade_io {
    let (mut initial_chunks, mut buffered_len, mut eof, mut immediate_err) = (VecDeque::new(), 0usize, false, None::<io::Error>);
    loop {
      match payload.next().now_or_never() {
        None => break,
        Some(None) => break eof = true,
        Some(Some(Ok(c))) if !c.is_empty() => {
          buffered_len = buffered_len.saturating_add(c.len());
          initial_chunks.push_back(native_to_bytes(c));
          if buffered_len > INLINE_BODY_LIMIT {
            break;
          }
        }
        Some(Some(Ok(_))) => {}
        Some(Some(Err(e))) => break immediate_err = Some(payload_err_to_io(e)),
      }
    }
    let (read_tx, read_rx) = mpsc::channel::<Result<bytes::Bytes, io::Error>>(32);
    let (write_tx, write_rx) = mpsc::channel::<UpgradeWriteCmd>(32);
    let write_err: UpgradeWriteErr = Arc::new(Mutex::new(None));
    let has_immediate_err = immediate_err.is_some();
    if let Some(err) = immediate_err {
      let _ = read_tx.try_send(Err(err));
    }
    let read_eof_now = eof && !has_immediate_err;
    let body = ResponseBody::empty();
    body.set_upgrade(Upgraded::new(initial_chunks, read_rx, read_eof_now, write_tx, Arc::clone(&write_err)));
    let out = finish_resp(body, sanitized_url, None);
    if reply.send(Ok(out)).is_err() {
      io_ref.close();
      return;
    }
    drop(permit);
    drive_upgraded_connection(payload, io_ref, read_tx, write_rx, write_err, eof || has_immediate_err).await;
    return;
  }
  bail_if!(is_empty, drop(reply.send(Ok(finish_resp(ResponseBody::empty(), sanitized_url, None)))));
  let upgrade_done = |len: u64| is_upgrade && decl_len.is_some_and(|n| len >= n);
  let inline_cap = init.max_body_bytes.map_or(INLINE_BODY_LIMIT, |m| m.min(INLINE_BODY_LIMIT));
  let (mut chunks, mut buffered_len, mut eof, mut immediate_err) = (Vec::<NtexBytes>::new(), 0usize, false, None);
  loop {
    match payload.next().now_or_never() {
      None => break,
      Some(None) => break eof = true,
      Some(Some(Ok(c))) if !c.is_empty() => {
        buffered_len = buffered_len.saturating_add(c.len());
        chunks.push(c);
        let done = upgrade_done(buffered_len as u64);
        if done || buffered_len > inline_cap {
          break eof = done;
        }
      }
      Some(Some(Ok(_))) => {}
      Some(Some(Err(e))) => break immediate_err = Some(classify_payload_error(&e, &init.method, &sanitized_url, init.body_timeout)),
    }
  }
  let attach_h1_trailers = |body: &ResponseBody, h1_trailers: Option<SlotState>| -> bool {
    match h1_trailers {
      Some(SlotState::Ready(headers)) => body.set_ready_trailers(headers),
      Some(SlotState::Pending(rx)) => body.set_trailers(rx_to_trailers_fut(rx, init.method.clone(), sanitized_url.clone())),
      Some(SlotState::Upgrade(_) | SlotState::ConnectTiming(_)) => return false,
      None if is_h1_chunked => body.set_ready_trailers(None),
      None => return false,
    }
    true
  };
  if eof && immediate_err.is_none() {
    let body = match chunks.len() {
      0 => ResponseBody::empty(),
      1 => ResponseBody::from_bytes(native_to_bytes(chunks.pop().unwrap_or_default())),
      _ => ResponseBody::from_bytes(chunks.into_iter().fold(bytes::BytesMut::with_capacity(buffered_len), |mut f, c| (f.extend_from_slice(&c), f).1).freeze()),
    };
    if !attach_h1_trailers(&body, h1_trailers)
      && let Some(h2_tr) = payload.take_trailers().filter(|m| !m.is_empty())
    {
      body.set_ready_trailers(Some(HttpHeaders::from_ntex_owned(h2_tr)));
    }
    return drop(reply.send(Ok(finish_resp(body, sanitized_url, None))));
  }
  let buf_stream = |cs: Vec<NtexBytes>| stream::iter(cs.into_iter().map(|b| Ok(native_to_bytes(b))));
  if let Some(err) = immediate_err {
    let body = ResponseBody::from_stream(buf_stream(chunks).chain(stream::once(async move { Err(err) })));
    return drop(reply.send(Ok(finish_resp(body, sanitized_url, None))));
  }
  let (tx, rx) = mpsc::channel::<Result<NtexBytes, HttpError>>(16);
  let terminal_err: Arc<Mutex<Option<HttpError>>> = Arc::new(Mutex::new(None));
  let rx_stream = stream::unfold((rx, Some(Arc::clone(&terminal_err))), |(mut rx, err_slot)| async move {
    match rx.recv().await {
      Some(item) => Some((item.map(native_to_bytes), (rx, err_slot))),
      None => err_slot.and_then(|s| s.lock().ok().and_then(|mut g| g.take())).map(|e| (Err(e), (rx, None))),
    }
  });
  let body = if chunks.is_empty() { ResponseBody::from_stream(rx_stream) } else { ResponseBody::from_stream(buf_stream(chunks).chain(rx_stream)) };
  let h2_trailers_tx = if !attach_h1_trailers(&body, h1_trailers) && matches!(payload, ntex::http::Payload::H2(_)) {
    let (ttx, trx) = oneshot::channel();
    body.set_trailers(rx_to_trailers_fut(trx, init.method.clone(), sanitized_url.clone()));
    Some(ttx)
  } else {
    None
  };
  let url_str = sanitized_url.clone();
  let streaming_timing = req_start.map(StreamingTimingState::new);
  let out = finish_resp(body, sanitized_url, streaming_timing.clone());
  bail_if!(reply.send(Ok(out)).is_err());
  struct StreamFinishGuard {
    terminal_err: Arc<Mutex<Option<HttpError>>>,
    h2_trailers_tx: Option<TrailersTx>,
    streaming_timing: Option<Arc<StreamingTimingState>>,
    method: std::borrow::Cow<'static, str>,
    url: String,
    finished: bool,
  }
  impl StreamFinishGuard {
    fn fail_trailers(&mut self, err: &HttpError) {
      self.finished = true;
      if let Some(ttx) = self.h2_trailers_tx.take() {
        let _ = ttx.send(Err(err.clone()));
      }
    }
  }
  impl Drop for StreamFinishGuard {
    fn drop(&mut self) {
      if let Some(st) = &self.streaming_timing {
        st.mark_completed();
      }
      if !self.finished {
        let err = net_err(&self.method, &self.url, "transport closed");
        self.fail_trailers(&err);
        if let Ok(mut g) = self.terminal_err.lock()
          && g.is_none()
        {
          *g = Some(err);
        }
      }
    }
  }
  let mut finish_guard = StreamFinishGuard { terminal_err: Arc::clone(&terminal_err), h2_trailers_tx, streaming_timing, method: init.method, url: url_str, finished: false };
  let bt = init.body_timeout.filter(|&ms| ms > 0);
  let rt = init.read_timeout.filter(|&ms| ms > 0);
  let mut body_sleep = bt.map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
  let mut read_sleep = rt.map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
  let mut reset_read_timer = true;
  let mut abort_fut = init.signal.map(|s| Box::pin(async move { s.aborted_with_reason().await }) as Pin<Box<dyn Future<Output = String> + Send>>);
  let mut sent_len = buffered_len as u64;
  loop {
    let permit = match race_body_cancel(tx.reserve(), &mut abort_fut, &mut body_sleep, bt, None, &finish_guard.method, &finish_guard.url).await {
      Ok(Ok(p)) => p,
      Ok(Err(_)) => {
        finish_guard.finished = true;
        break;
      }
      Err(err) => {
        finish_guard.fail_trailers(&err);
        if let Err(mpsc::error::TrySendError::Full(Err(e))) = tx.try_send(Err(err)) {
          let _ = terminal_err.lock().map(|mut g| *g = Some(e));
        }
        return;
      }
    };
    if reset_read_timer && let (Some(sl), Some(ms)) = (read_sleep.as_mut(), rt) {
      sl.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(ms));
      reset_read_timer = false;
    }
    let read_spec = read_sleep.as_mut().zip(rt);
    match race_body_cancel(async { crate::select_either(payload.next(), tx.closed()).await.ok() }, &mut abort_fut, &mut body_sleep, bt, read_spec, &finish_guard.method, &finish_guard.url).await {
      Ok(Some(None)) => {
        finish_guard.finished = true;
        if let Some(ttx) = finish_guard.h2_trailers_tx.take() {
          let tr = payload.take_trailers().filter(|m| !m.is_empty()).map(HttpHeaders::from_ntex_owned);
          let _ = ttx.send(Ok(tr));
        }
        break;
      }
      Ok(None) => {
        finish_guard.finished = true;
        break;
      }
      Ok(Some(Some(Ok(b)))) if !b.is_empty() => {
        reset_read_timer = true;
        sent_len = sent_len.saturating_add(b.len() as u64);
        permit.send(Ok(b));
        if upgrade_done(sent_len) {
          finish_guard.finished = true;
          break;
        }
      }
      Ok(Some(Some(Ok(_)))) => {}
      Ok(Some(Some(Err(e)))) => {
        let http_err = classify_payload_error(&e, &finish_guard.method, &finish_guard.url, bt);
        finish_guard.fail_trailers(&http_err);
        return permit.send(Err(http_err));
      }
      Err(e) => {
        finish_guard.fail_trailers(&e);
        return permit.send(Err(e));
      }
    }
  }
}
