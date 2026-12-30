use super::super::proxy_wire::WireTypedError;
use crate::error::{HttpError, HttpErrorCode};
use crate::security::{SSRF_BLOCKED_PREFIX, SsrfError};
use ntex::client::error::{ClientError, ConnectError as ClientConnectError};
use ntex::error::ErrorDiagnostic;
use ntex::http::error::{DecodeError, PayloadError};
use std::io;

pub(super) fn net_err(m: &str, u: &str, r: impl Into<String>) -> HttpError {
  HttpError::network(m, u, r, None)
}
fn coded_err(code: HttpErrorCode, m: &str, u: &str, r: impl Into<String>) -> HttpError {
  HttpError::with_code(code, m, u, r, None)
}
#[cfg(feature = "tls")]
fn classify_rustls_error(err: &rustls::Error) -> HttpErrorCode {
  use rustls::AlertDescription as A;
  match err {
    rustls::Error::InvalidCertificate(_)
    | rustls::Error::NoCertificatesPresented
    | rustls::Error::InvalidCertRevocationList(_)
    | rustls::Error::AlertReceived(
      A::BadCertificate
      | A::UnsupportedCertificate
      | A::CertificateRevoked
      | A::CertificateExpired
      | A::CertificateUnknown
      | A::UnknownCA
      | A::BadCertificateStatusResponse
      | A::BadCertificateHashValue
      | A::CertificateRequired,
    ) => HttpErrorCode::TlsCertificateError,
    _ => HttpErrorCode::TlsProtocolError,
  }
}
fn classify_decode_error(err: &DecodeError) -> HttpErrorCode {
  match err {
    DecodeError::MaxHeaders | DecodeError::TooLarge(_) | DecodeError::StartLineTooLong(_) => HttpErrorCode::HeaderSectionTooLarge,
    _ => HttpErrorCode::ProtocolError,
  }
}
pub(super) fn classify_io_error(io_e: &io::Error, method: &str, url: &str, timeout_ms: Option<u64>) -> HttpError {
  if io_e.kind() == io::ErrorKind::TimedOut {
    return HttpError::timeout(method, url, timeout_ms.unwrap_or(0));
  }
  if io_e.kind() == io::ErrorKind::ConnectionRefused {
    return coded_err(HttpErrorCode::ConnectionRefused, method, url, io_e.to_string());
  }
  if let Some(inner) = io_e.get_ref() {
    if let Some(http_err) = inner.downcast_ref::<HttpError>() {
      return http_err.clone();
    }
    if let Some(wire) = inner.downcast_ref::<WireTypedError>() {
      return match wire.code {
        HttpErrorCode::PolicyDenied => HttpError::policy_denied(wire.msg.as_ref()),
        code => coded_err(code, method, url, wire.msg.as_ref()),
      };
    }
    #[cfg(feature = "tls")]
    if let Some(tls_err) = inner.downcast_ref::<rustls::Error>() {
      return coded_err(classify_rustls_error(tls_err), method, url, io_e.to_string());
    }
  }
  net_err(method, url, io_e.to_string())
}
pub(super) fn classify_dns_error(err: HttpError, method: &str, url: &str, proxy: bool) -> HttpError {
  match err.code() {
    None | Some(HttpErrorCode::DnsError) => coded_err(HttpErrorCode::DnsError, method, url, if proxy { format!("proxy {}", err.message()) } else { err.message().to_owned() }),
    Some(_) => err,
  }
}
pub(super) fn classify_ssrf_error(err: &SsrfError, method: &str, url: &str, proxy: bool) -> HttpError {
  let reason = err.sanitized_reason();
  match err {
    SsrfError::DnsResolutionFailed { .. } => coded_err(HttpErrorCode::DnsError, method, url, if proxy { format!("proxy {reason}") } else { reason }),
    SsrfError::InvalidUrl | SsrfError::BlockedHostname { .. } | SsrfError::BlockedIp { .. } => {
      HttpError::policy_denied(if proxy { format!("{SSRF_BLOCKED_PREFIX} proxy {reason}") } else { format!("{SSRF_BLOCKED_PREFIX} {reason}") })
    }
  }
}
pub(super) fn classify_client_error(err: &ClientError, method: &str, url: &str, req_timeout: Option<u64>, connect_timeout: Option<u64>) -> HttpError {
  match err {
    ClientError::Timeout => HttpError::timeout(method, url, req_timeout.unwrap_or(0)),
    ClientError::Url(_) => HttpError::invalid_url(err.to_string()),
    ClientError::Connect(ClientConnectError::Resolver(io_e)) => match io_e.kind() {
      io::ErrorKind::TimedOut => HttpError::timeout(method, url, connect_timeout.unwrap_or(0)),
      _ => coded_err(HttpErrorCode::DnsError, method, url, io_e.to_string()),
    },
    ClientError::Connect(ClientConnectError::NoRecords | ClientConnectError::Unresolved) => coded_err(HttpErrorCode::DnsError, method, url, err.to_string()),
    ClientError::Connect(ClientConnectError::SslIsNotSupported | ClientConnectError::InvalidInput) => HttpError::config_error(err.to_string()),
    ClientError::Connect(ClientConnectError::Disconnected(Some(io_e))) => classify_io_error(io_e, method, url, connect_timeout),
    ClientError::Connect(ClientConnectError::Disconnected(None)) => net_err(method, url, err.to_string()),
    ClientError::Send(io_e) => classify_io_error(io_e, method, url, req_timeout),
    ClientError::Request(_) | ClientError::Http(_) => coded_err(HttpErrorCode::ProtocolError, method, url, err.to_string()),
    ClientError::Response(dec_e) => coded_err(classify_decode_error(dec_e), method, url, err.to_string()),
    ClientError::H2(h2_e) => {
      let code = if h2_e.signature() == "h2-oper-HeaderListTooLarge" { HttpErrorCode::HeaderSectionTooLarge } else { HttpErrorCode::ProtocolError };
      coded_err(code, method, url, err.to_string())
    }
    ClientError::Error(inner) => {
      if let Some(http_err) = inner.downcast_ref::<HttpError>() {
        http_err.clone()
      } else if let Some(io_e) = inner.downcast_ref::<io::Error>() {
        classify_io_error(io_e, method, url, req_timeout)
      } else {
        net_err(method, url, err.to_string())
      }
    }
  }
}
pub(super) fn classify_payload_error(err: &PayloadError, method: &str, url: &str, body_timeout: Option<u64>) -> HttpError {
  match err {
    PayloadError::Overflow => HttpError::response_body_too_large("response body exceeded max_body_bytes"),
    PayloadError::Decode(dec_e) => coded_err(classify_decode_error(dec_e), method, url, err.to_string()),
    PayloadError::Http2Payload(_) | PayloadError::EncodingCorrupted | PayloadError::UnknownLength => coded_err(HttpErrorCode::ProtocolError, method, url, err.to_string()),
    PayloadError::Io(io_e) | PayloadError::Incomplete(Some(io_e)) => classify_io_error(io_e, method, url, body_timeout),
    PayloadError::Incomplete(None) | PayloadError::AlreadyTaken => net_err(method, url, err.to_string()),
  }
}
