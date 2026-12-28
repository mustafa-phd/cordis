use super::{
  ErrorCode, Method, Scheme,
  fields::{is_valid_method_other, is_valid_scheme_str},
  wasi,
};
use crate::runtime::{handle::MAX_GUEST_ERROR_BYTES, http_policy::UrlPolicyError, store::WasmStoreState};
use cordis_http::HttpError;
use std::fmt::{self, Write as _};
use wasmtime::component::WasmStr;
use wasmtime_wasi::p2::StreamError;

#[derive(Debug)]
pub(super) struct WasiHttpStreamError(pub(super) ErrorCode);
impl std::fmt::Display for WasiHttpStreamError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match &self.0 {
      ErrorCode::HttpRequestBodySize(Some(limit)) => write!(f, "HTTP request body exceeds maximum allowed ({limit} bytes)"),
      ErrorCode::HttpResponseBodySize(Some(limit)) => write!(f, "HTTP response body exceeds maximum allowed ({limit} bytes)"),
      other => f.write_str(match other {
        ErrorCode::ConnectionReadTimeout => "HTTP request body stream timed out",
        ErrorCode::HttpResponseTimeout => "HTTP response body stream timed out",
        ErrorCode::HttpRequestBodySize(None) => "HTTP request body size limit exceeded",
        ErrorCode::HttpResponseBodySize(None) => "HTTP response body size limit exceeded",
        ErrorCode::HttpProtocolError => "HTTP stream protocol error",
        ErrorCode::HttpResponseIncomplete => "HTTP response body stream incomplete",
        ErrorCode::ConnectionTimeout => "HTTP connection timed out",
        ErrorCode::ConnectionRefused => "HTTP connection refused",
        ErrorCode::ConnectionTerminated => "HTTP connection terminated",
        ErrorCode::DnsError(_) => "HTTP DNS resolution failed",
        ErrorCode::TlsCertificateError => "HTTP TLS certificate error",
        ErrorCode::TlsProtocolError => "HTTP TLS protocol error",
        ErrorCode::HttpRequestDenied => "HTTP request denied",
        ErrorCode::LoopDetected => "HTTP redirect loop detected",
        _ => "HTTP body stream failed",
      }),
    }
  }
}
impl std::error::Error for WasiHttpStreamError {}
#[inline]
pub(super) fn stream_error_from_code(code: ErrorCode) -> StreamError {
  StreamError::LastOperationFailed(wasmtime::Error::new(WasiHttpStreamError(code)))
}
pub(super) fn map_policy_error(err: UrlPolicyError) -> ErrorCode {
  match err {
    UrlPolicyError::InvalidScheme { .. } | UrlPolicyError::UserinfoNotAllowed { .. } | UrlPolicyError::MissingHost { .. } => ErrorCode::HttpRequestUriInvalid,
    UrlPolicyError::HostDenied(_) | UrlPolicyError::BlockedAddress { .. } => ErrorCode::HttpRequestDenied,
  }
}
pub(super) fn map_http_error(err: &HttpError) -> ErrorCode {
  let l = err.to_string().to_ascii_lowercase();
  let any = |xs: &[&str]| xs.iter().any(|k| l.contains(k));
  if any(&["loopback", "private", "blocked", "denied", "not allowed"]) {
    ErrorCode::HttpRequestDenied
  } else if any(&["timed out", "timeout"]) {
    ErrorCode::ConnectionTimeout
  } else if any(&["dns", "failed to lookup", "resolve"]) {
    ErrorCode::DnsError(wasi::http::types::DnsErrorPayload { rcode: None, info_code: None })
  } else if l.contains("connection refused") {
    ErrorCode::ConnectionRefused
  } else if l.contains("certificate") {
    ErrorCode::TlsCertificateError
  } else if l.contains("tls") {
    ErrorCode::TlsProtocolError
  } else if l.contains("redirect") {
    ErrorCode::LoopDetected
  } else if l.contains("request body") && l.contains("exceed") {
    ErrorCode::HttpRequestBodySize(None)
  } else if l.contains("max_body_bytes") || (l.contains("body") && l.contains("exceed")) {
    ErrorCode::HttpResponseBodySize(None)
  } else if any(&["header", "head"]) && any(&["too large", "exceed", "limit", "max"]) {
    ErrorCode::HttpResponseHeaderSectionSize(None)
  } else if l.contains("dropped before finish") {
    ErrorCode::HttpProtocolError
  } else {
    ErrorCode::InternalError(None)
  }
}

#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(variant)]
pub(super) enum BorrowedMethod {
  #[component(name = "get")]
  Get,
  #[component(name = "head")]
  Head,
  #[component(name = "post")]
  Post,
  #[component(name = "put")]
  Put,
  #[component(name = "delete")]
  Delete,
  #[component(name = "connect")]
  Connect,
  #[component(name = "options")]
  Options,
  #[component(name = "trace")]
  Trace,
  #[component(name = "patch")]
  Patch,
  #[component(name = "other")]
  Other(WasmStr),
}

#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(variant)]
pub(super) enum BorrowedScheme {
  #[component(name = "HTTP")]
  Http,
  #[component(name = "HTTPS")]
  Https,
  #[component(name = "other")]
  Other(WasmStr),
}

#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(variant)]
pub(super) enum BorrowedErrorCode {
  #[component(name = "DNS-timeout")]
  DnsTimeout,
  #[component(name = "DNS-error")]
  DnsError(BorrowedDnsErrorPayload),
  #[component(name = "destination-not-found")]
  DestinationNotFound,
  #[component(name = "destination-unavailable")]
  DestinationUnavailable,
  #[component(name = "destination-IP-prohibited")]
  DestinationIpProhibited,
  #[component(name = "destination-IP-unroutable")]
  DestinationIpUnroutable,
  #[component(name = "connection-refused")]
  ConnectionRefused,
  #[component(name = "connection-terminated")]
  ConnectionTerminated,
  #[component(name = "connection-timeout")]
  ConnectionTimeout,
  #[component(name = "connection-read-timeout")]
  ConnectionReadTimeout,
  #[component(name = "connection-write-timeout")]
  ConnectionWriteTimeout,
  #[component(name = "connection-limit-reached")]
  ConnectionLimitReached,
  #[component(name = "TLS-protocol-error")]
  TlsProtocolError,
  #[component(name = "TLS-certificate-error")]
  TlsCertificateError,
  #[component(name = "TLS-alert-received")]
  TlsAlertReceived(BorrowedTlsAlertReceivedPayload),
  #[component(name = "HTTP-request-denied")]
  HttpRequestDenied,
  #[component(name = "HTTP-request-length-required")]
  HttpRequestLengthRequired,
  #[component(name = "HTTP-request-body-size")]
  HttpRequestBodySize(Option<u64>),
  #[component(name = "HTTP-request-method-invalid")]
  HttpRequestMethodInvalid,
  #[component(name = "HTTP-request-URI-invalid")]
  HttpRequestUriInvalid,
  #[component(name = "HTTP-request-URI-too-long")]
  HttpRequestUriTooLong,
  #[component(name = "HTTP-request-header-section-size")]
  HttpRequestHeaderSectionSize(Option<u32>),
  #[component(name = "HTTP-request-header-size")]
  HttpRequestHeaderSize(Option<BorrowedFieldSizePayload>),
  #[component(name = "HTTP-request-trailer-section-size")]
  HttpRequestTrailerSectionSize(Option<u32>),
  #[component(name = "HTTP-request-trailer-size")]
  HttpRequestTrailerSize(BorrowedFieldSizePayload),
  #[component(name = "HTTP-response-incomplete")]
  HttpResponseIncomplete,
  #[component(name = "HTTP-response-header-section-size")]
  HttpResponseHeaderSectionSize(Option<u32>),
  #[component(name = "HTTP-response-header-size")]
  HttpResponseHeaderSize(BorrowedFieldSizePayload),
  #[component(name = "HTTP-response-body-size")]
  HttpResponseBodySize(Option<u64>),
  #[component(name = "HTTP-response-trailer-section-size")]
  HttpResponseTrailerSectionSize(Option<u32>),
  #[component(name = "HTTP-response-trailer-size")]
  HttpResponseTrailerSize(BorrowedFieldSizePayload),
  #[component(name = "HTTP-response-transfer-coding")]
  HttpResponseTransferCoding(Option<WasmStr>),
  #[component(name = "HTTP-response-content-coding")]
  HttpResponseContentCoding(Option<WasmStr>),
  #[component(name = "HTTP-response-timeout")]
  HttpResponseTimeout,
  #[component(name = "HTTP-upgrade-failed")]
  HttpUpgradeFailed,
  #[component(name = "HTTP-protocol-error")]
  HttpProtocolError,
  #[component(name = "loop-detected")]
  LoopDetected,
  #[component(name = "configuration-error")]
  ConfigurationError,
  #[component(name = "internal-error")]
  InternalError(Option<WasmStr>),
}

#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(record)]
pub(super) struct BorrowedDnsErrorPayload {
  rcode: Option<WasmStr>,
  #[component(name = "info-code")]
  info_code: Option<u16>,
}

#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(record)]
pub(super) struct BorrowedTlsAlertReceivedPayload {
  #[component(name = "alert-id")]
  alert_id: Option<u8>,
  #[component(name = "alert-message")]
  alert_message: Option<WasmStr>,
}

#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(record)]
pub(super) struct BorrowedFieldSizePayload {
  #[component(name = "field-name")]
  field_name: Option<WasmStr>,
  #[component(name = "field-size")]
  field_size: Option<u32>,
}

struct BoundedErrorWriter {
  buf: String,
  limit: usize,
}

impl BorrowedMethod {
  pub(super) fn into_method(self, store: &wasmtime::StoreContextMut<'_, WasmStoreState>) -> wasmtime::Result<Result<Method, ()>> {
    Ok(Ok(match self {
      Self::Get => Method::Get,
      Self::Head => Method::Head,
      Self::Post => Method::Post,
      Self::Put => Method::Put,
      Self::Delete => Method::Delete,
      Self::Connect => Method::Connect,
      Self::Options => Method::Options,
      Self::Trace => Method::Trace,
      Self::Patch => Method::Patch,
      Self::Other(s) => {
        let s_str = s.to_str(store)?;
        if !is_valid_method_other(&s_str) {
          return Ok(Err(()));
        }
        Method::Other(s_str.into_owned())
      }
    }))
  }
}

impl BorrowedScheme {
  pub(super) fn into_scheme(self, store: &wasmtime::StoreContextMut<'_, WasmStoreState>) -> wasmtime::Result<Result<Scheme, ()>> {
    Ok(Ok(match self {
      Self::Http => Scheme::Http,
      Self::Https => Scheme::Https,
      Self::Other(s) => {
        let s_str = s.to_str(store)?;
        if !is_valid_scheme_str(&s_str) {
          return Ok(Err(()));
        }
        Scheme::Other(s_str.into_owned())
      }
    }))
  }
}

impl BoundedErrorWriter {
  fn new(limit: usize) -> Self {
    Self { buf: String::new(), limit }
  }
  #[inline]
  fn remaining(&self) -> usize {
    self.limit.saturating_sub(self.buf.len())
  }
  fn into_string(self) -> String {
    self.buf
  }
}

impl fmt::Write for BoundedErrorWriter {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    let avail = self.remaining();
    if avail == 0 {
      return Ok(());
    }
    self.buf.push_str(if s.len() <= avail { s } else { &s[..s.floor_char_boundary(avail)] });
    Ok(())
  }
}

fn write_bounded_opt_wasm_str(w: &mut BoundedErrorWriter, store: &wasmtime::StoreContextMut<'_, WasmStoreState>, val: Option<WasmStr>) -> wasmtime::Result<()> {
  match val {
    None => {
      let _ = w.write_str("None");
    }
    Some(s) => {
      let b = s.to_str(store)?;
      let _ = write!(w, "Some({:?})", &b[..b.floor_char_boundary(w.remaining())]);
    }
  }
  Ok(())
}

fn write_bounded_field_size(w: &mut BoundedErrorWriter, store: &wasmtime::StoreContextMut<'_, WasmStoreState>, p: BorrowedFieldSizePayload) -> wasmtime::Result<()> {
  let _ = w.write_str("FieldSizePayload { field_name: ");
  write_bounded_opt_wasm_str(w, store, p.field_name)?;
  let _ = write!(w, ", field_size: {:?} }}", p.field_size);
  Ok(())
}

pub(super) fn format_borrowed_error_code(store: &wasmtime::StoreContextMut<'_, WasmStoreState>, code: BorrowedErrorCode) -> wasmtime::Result<String> {
  use BorrowedErrorCode as E;
  let mut w = BoundedErrorWriter::new(MAX_GUEST_ERROR_BYTES);
  let _ = w.write_str("wasi:http response error: ");
  let wf = |w: &mut BoundedErrorWriter, l: &str, p| -> wasmtime::Result<()> {
    let _ = write!(w, "{l}(");
    write_bounded_field_size(w, store, p)?;
    let _ = w.write_str(")");
    Ok(())
  };
  let wo = |w: &mut BoundedErrorWriter, l: &str, s| -> wasmtime::Result<()> {
    let _ = write!(w, "{l}(");
    write_bounded_opt_wasm_str(w, store, s)?;
    let _ = w.write_str(")");
    Ok(())
  };
  match code {
    E::DnsTimeout => _ = w.write_str("DnsTimeout"),
    E::DestinationNotFound => _ = w.write_str("DestinationNotFound"),
    E::DestinationUnavailable => _ = w.write_str("DestinationUnavailable"),
    E::DestinationIpProhibited => _ = w.write_str("DestinationIpProhibited"),
    E::DestinationIpUnroutable => _ = w.write_str("DestinationIpUnroutable"),
    E::ConnectionRefused => _ = w.write_str("ConnectionRefused"),
    E::ConnectionTerminated => _ = w.write_str("ConnectionTerminated"),
    E::ConnectionTimeout => _ = w.write_str("ConnectionTimeout"),
    E::ConnectionReadTimeout => _ = w.write_str("ConnectionReadTimeout"),
    E::ConnectionWriteTimeout => _ = w.write_str("ConnectionWriteTimeout"),
    E::ConnectionLimitReached => _ = w.write_str("ConnectionLimitReached"),
    E::TlsProtocolError => _ = w.write_str("TlsProtocolError"),
    E::TlsCertificateError => _ = w.write_str("TlsCertificateError"),
    E::HttpRequestDenied => _ = w.write_str("HttpRequestDenied"),
    E::HttpRequestLengthRequired => _ = w.write_str("HttpRequestLengthRequired"),
    E::HttpRequestMethodInvalid => _ = w.write_str("HttpRequestMethodInvalid"),
    E::HttpRequestUriInvalid => _ = w.write_str("HttpRequestUriInvalid"),
    E::HttpRequestUriTooLong => _ = w.write_str("HttpRequestUriTooLong"),
    E::HttpResponseIncomplete => _ = w.write_str("HttpResponseIncomplete"),
    E::HttpResponseTimeout => _ = w.write_str("HttpResponseTimeout"),
    E::HttpUpgradeFailed => _ = w.write_str("HttpUpgradeFailed"),
    E::HttpProtocolError => _ = w.write_str("HttpProtocolError"),
    E::LoopDetected => _ = w.write_str("LoopDetected"),
    E::ConfigurationError => _ = w.write_str("ConfigurationError"),
    E::HttpRequestHeaderSize(None) => _ = w.write_str("HttpRequestHeaderSize(None)"),
    E::HttpRequestHeaderSize(Some(p)) => {
      let _ = w.write_str("HttpRequestHeaderSize(Some(");
      write_bounded_field_size(&mut w, store, p)?;
      let _ = w.write_str("))");
    }
    E::DnsError(p) => {
      let _ = w.write_str("DnsError(DnsErrorPayload { rcode: ");
      write_bounded_opt_wasm_str(&mut w, store, p.rcode)?;
      let _ = write!(w, ", info_code: {:?} }})", p.info_code);
    }
    E::TlsAlertReceived(p) => {
      let _ = write!(w, "TlsAlertReceived(TlsAlertReceivedPayload {{ alert_id: {:?}, alert_message: ", p.alert_id);
      write_bounded_opt_wasm_str(&mut w, store, p.alert_message)?;
      let _ = w.write_str(" })");
    }
    E::HttpRequestBodySize(v) => _ = write!(w, "HttpRequestBodySize({v:?})"),
    E::HttpRequestHeaderSectionSize(v) => _ = write!(w, "HttpRequestHeaderSectionSize({v:?})"),
    E::HttpRequestTrailerSectionSize(v) => _ = write!(w, "HttpRequestTrailerSectionSize({v:?})"),
    E::HttpResponseHeaderSectionSize(v) => _ = write!(w, "HttpResponseHeaderSectionSize({v:?})"),
    E::HttpResponseBodySize(v) => _ = write!(w, "HttpResponseBodySize({v:?})"),
    E::HttpResponseTrailerSectionSize(v) => _ = write!(w, "HttpResponseTrailerSectionSize({v:?})"),
    E::HttpRequestTrailerSize(p) => wf(&mut w, "HttpRequestTrailerSize", p)?,
    E::HttpResponseHeaderSize(p) => wf(&mut w, "HttpResponseHeaderSize", p)?,
    E::HttpResponseTrailerSize(p) => wf(&mut w, "HttpResponseTrailerSize", p)?,
    E::HttpResponseTransferCoding(s) => wo(&mut w, "HttpResponseTransferCoding", s)?,
    E::HttpResponseContentCoding(s) => wo(&mut w, "HttpResponseContentCoding", s)?,
    E::InternalError(s) => wo(&mut w, "InternalError", s)?,
  }
  Ok(w.into_string())
}
