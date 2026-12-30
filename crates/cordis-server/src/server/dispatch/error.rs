use super::super::{DispatchSnapshot, ServerState};
use super::timeout::{deadline_expired, with_deadline};
use crate::request::Request;
use crate::response::{FinalizedBody, Response};
use crate::{Headers, NativeBytes, events::*, protocol::*};
use futures_util::FutureExt;
use ntex::http::header::{self, HeaderValue};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
#[cfg(not(feature = "json"))]
use std::sync::LazyLock;
use std::sync::atomic::Ordering;
use tokio::time::Instant;

pub(super) fn panic_message(p: &(dyn std::any::Any + Send)) -> &str {
  p.downcast_ref::<&str>().copied().or_else(|| p.downcast_ref::<String>().map(String::as_str)).unwrap_or("unknown panic")
}

pub(super) fn finish_error_response(res: &Response, format: ErrorFormat, status: u16, msg: &str, code: Option<&str>, set_extra: impl FnOnce(&mut Headers)) {
  let (body, ct) = write_error_body(format, status, msg, code);
  res.finish_with(
    |d| {
      d.set_status(status);
      set_extra(&mut d.headers);
      d.headers.set_ntex_header(header::CONTENT_TYPE, ct);
    },
    FinalizedBody::from_native_bytes(body),
  );
}

fn write_error_body(format: ErrorFormat, status: u16, message: &str, code: Option<&str>) -> (NativeBytes, HeaderValue) {
  #[derive(serde::Serialize)]
  struct LegacyError<'a> {
    status: u16,
    message: &'a str,
    #[cfg_attr(feature = "json", serde(skip_serializing_if = "Option::is_none"))]
    code: Option<&'a str>,
  }
  #[derive(serde::Serialize)]
  struct ProblemDetailsError<'a> {
    #[cfg_attr(feature = "json", serde(rename = "type"))]
    kind: &'static str,
    title: &'static str,
    status: u16,
    detail: &'a str,
    #[cfg_attr(feature = "json", serde(skip_serializing_if = "Option::is_none"))]
    code: Option<&'a str>,
  }
  fn encode<T: serde::Serialize>(body: &T, #[cfg_attr(not(feature = "json"), allow(unused_variables))] json_ct: &'static str) -> (NativeBytes, HeaderValue) {
    #[cfg(feature = "json")]
    return (NativeBytes::from(serde_json::to_vec(body).unwrap_or_default()), HeaderValue::from_static(json_ct));
    #[cfg(not(feature = "json"))]
    (NativeBytes::from(cordis_integrity::codec::encode_postcard(body).unwrap_or_default()), HeaderValue::from_static(POSTCARD_CONTENT_TYPE))
  }
  #[cfg(feature = "json")]
  if format == ErrorFormat::Legacy
    && code.is_none()
    && let Some(body) = match (status, message) {
      (404, "Not Found") => Some(&br#"{"status":404,"message":"Not Found"}"#[..]),
      (405, "Method Not Allowed") => Some(&br#"{"status":405,"message":"Method Not Allowed"}"#[..]),
      _ => None,
    }
  {
    return (NativeBytes::from_static(body), HeaderValue::from_static("application/json"));
  }
  #[cfg(not(feature = "json"))]
  if format == ErrorFormat::Legacy && code.is_none() {
    static PC_404: LazyLock<NativeBytes> =
      LazyLock::new(|| NativeBytes::from(cordis_integrity::codec::encode_postcard(&LegacyError { status: 404, message: "Not Found", code: None }).unwrap_or_default()));
    static PC_405: LazyLock<NativeBytes> =
      LazyLock::new(|| NativeBytes::from(cordis_integrity::codec::encode_postcard(&LegacyError { status: 405, message: "Method Not Allowed", code: None }).unwrap_or_default()));
    match (status, message) {
      (404, "Not Found") => return (PC_404.clone(), HeaderValue::from_static(POSTCARD_CONTENT_TYPE)),
      (405, "Method Not Allowed") => return (PC_405.clone(), HeaderValue::from_static(POSTCARD_CONTENT_TYPE)),
      _ => {}
    }
  }
  match format {
    ErrorFormat::Legacy => encode(&LegacyError { status, message, code }, "application/json"),
    ErrorFormat::ProblemDetails => encode(&ProblemDetailsError { kind: "about:blank", title: default_status_message(status), status, detail: message, code }, "application/problem+json"),
  }
}

pub(super) async fn handle_error(state: &Arc<ServerState>, snap: &DispatchSnapshot, req: &Request, res: &Response, mut err: ServerError, deadline: Option<Instant>) {
  res.reset_for_error();
  let mut timed_out = deadline_expired(deadline);
  if !timed_out && state.flags.has_error_hooks.load(Ordering::Acquire) {
    let scoped = if !snap.error_hooks.items.is_empty() { snap.error_hooks.index.match_longest_first(req.path()) } else { Vec::new() };
    for h in scoped.iter().filter_map(|id| snap.error_hooks.items.get(id)).chain(snap.global_hooks.on_error.iter()) {
      if deadline_expired(deadline) {
        timed_out = true;
        break;
      }
      match with_deadline(deadline, async { Ok(AssertUnwindSafe(h(err.clone(), req.clone(), res.clone())).catch_unwind().await) }).await {
        Ok(Ok(Ok(()))) if res.is_finalized() => return,
        Ok(Ok(Ok(()))) => res.reset_for_error(),
        Ok(Ok(Err(next_err))) => {
          res.reset_for_error();
          err = next_err;
        }
        Ok(Err(payload)) => {
          res.reset_for_error();
          err = ServerError::internal(format!("error hook panicked: {}", panic_message(&*payload)));
        }
        Err(_) => {
          res.reset_for_error();
          timed_out = true;
          break;
        }
      }
    }
  }
  if !timed_out && !deadline_expired(deadline) && state.ctx.has_hooks_of::<ServerErrorEvent>() {
    let p = Arc::new(ServerErrorPayload { error: err.clone(), req: req.clone(), res: res.clone() });
    let ev = with_deadline(deadline, async { Ok(AssertUnwindSafe(state.ctx.cascade_async::<ServerErrorEvent, _>(p, || Box::pin(async { Ok(Ok(())) }))).catch_unwind().await) }).await;
    match ev {
      Ok(Ok(Ok(_))) if res.is_finalized() => return,
      _ => res.reset_for_error(),
    }
  }
  let (status, msg, code, extra) = match err {
    ServerError::Http(e) => (e.status, e.message, e.code, e.headers),
    ServerError::Internal(_) | ServerError::Core(_) => {
      (500, if state.config.expose_internal_errors { err.to_string() } else { default_status_message(500).into() }, Some("INTERNAL_ERROR".into()), vec![])
    }
  };
  finish_error_response(res, state.config.error_format, status, &msg, code.as_deref(), |h| extra.iter().for_each(|(k, v)| h.append_sanitized(k, v)));
}
