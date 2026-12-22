use std::sync::Arc;

use cordis_core::{Context, CoreError};
use cordis_fs::Fs;

use crate::body::HttpResponse;
use crate::config::HttpConfig;
use crate::error::HttpError;
use crate::events::{AbortController, AbortSignal, AbortSubscription};
use crate::transport::HttpTransport;

pub(super) struct AttemptSignal {
    pub(super) signal: AbortSignal,
    pub(super) controller: Option<AbortController>,
    pub(super) subscription: Option<AbortSubscription>,
}

pub(super) fn make_attempt_signal(
    caller: Option<&AbortSignal>,
    timeout_ms: Option<u64>,
) -> Option<AttemptSignal> {
    match (caller, timeout_ms) {
        (None, None) => None,
        (Some(caller_sig), None) => Some(AttemptSignal {
            signal: caller_sig.clone(),
            controller: None,
            subscription: None,
        }),
        (None, Some(_)) => {
            let ctrl = AbortController::new();
            Some(AttemptSignal {
                signal: ctrl.signal(),
                controller: Some(ctrl),
                subscription: None,
            })
        }
        (Some(caller_sig), Some(_)) => {
            let ctrl = AbortController::new();
            let ctrl_clone = ctrl.clone();
            let subscription = caller_sig.on_abort_scoped(move |reason| {
                ctrl_clone.abort(reason.to_owned());
            });
            Some(AttemptSignal {
                signal: ctrl.signal(),
                controller: Some(ctrl),
                subscription: Some(subscription),
            })
        }
    }
}

pub(super) async fn run_with_timeout<F>(
    fut: F,
    timeout_ms: Option<u64>,
    method: &str,
    display_url: &str,
    caller_signal: Option<&AbortSignal>,
    attempt_ctrl: Option<&AbortController>,
) -> Result<HttpResponse, HttpError>
where
    F: std::future::Future<Output = Result<Result<HttpResponse, HttpError>, CoreError>>,
{
    #[cfg(not(target_arch = "wasm32"))]
    let raw = match (timeout_ms, caller_signal) {
        (Some(ms), Some(sig)) => {
            tokio::select! {
                timed = tokio::time::timeout(std::time::Duration::from_millis(ms), fut) => {
                    match timed {
                        Ok(res) => res,
                        Err(_) => {
                            if let Some(ctrl) = attempt_ctrl {
                                ctrl.abort(format!("{method} {display_url} timed out after {ms}ms"));
                            }
                            if sig.is_aborted() {
                                return Err(HttpError::aborted(
                                    sig.reason().unwrap_or_else(|| "aborted".to_owned()),
                                ));
                            }
                            return Err(HttpError::timeout(method, display_url, ms));
                        }
                    }
                }
                reason = sig.cancelled() => {
                    if let Some(ctrl) = attempt_ctrl {
                        ctrl.abort(reason.clone());
                    }
                    return Err(HttpError::aborted(reason));
                }
            }
        }
        (Some(ms), None) => {
            match tokio::time::timeout(std::time::Duration::from_millis(ms), fut).await {
                Ok(res) => res,
                Err(_) => {
                    if let Some(ctrl) = attempt_ctrl {
                        ctrl.abort(format!("{method} {display_url} timed out after {ms}ms"));
                    }
                    return Err(HttpError::timeout(method, display_url, ms));
                }
            }
        }
        (None, Some(sig)) => {
            tokio::select! {
                res = fut => res,
                reason = sig.cancelled() => {
                    if let Some(ctrl) = attempt_ctrl {
                        ctrl.abort(reason.clone());
                    }
                    return Err(HttpError::aborted(reason));
                }
            }
        }
        (None, None) => fut.await,
    };

    #[cfg(target_arch = "wasm32")]
    let raw = {
        let _ = timeout_ms;
        if let Some(sig) = caller_signal {
            let fut = std::pin::pin!(fut);
            let cancel = sig.cancelled();
            match futures_util::future::select(fut, cancel).await {
                futures_util::future::Either::Left((res, _)) => res,
                futures_util::future::Either::Right((reason, _)) => {
                    if let Some(ctrl) = attempt_ctrl {
                        ctrl.abort(reason.clone());
                    }
                    return Err(HttpError::aborted(reason));
                }
            }
        } else {
            fut.await
        }
    };

    match raw {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(err)) => {
            if let Some(sig) = caller_signal
                && sig.is_aborted()
            {
                return Err(HttpError::aborted(
                    sig.reason().unwrap_or_else(|| "aborted".to_owned()),
                ));
            }
            if err.code().is_some() {
                Err(err)
            } else {
                Err(HttpError::network(method, display_url, Some(Arc::new(err))))
            }
        }
        Err(core_err) => {
            if let Some(sig) = caller_signal
                && sig.is_aborted()
            {
                return Err(HttpError::aborted(
                    sig.reason().unwrap_or_else(|| "aborted".to_owned()),
                ));
            }
            Err(HttpError::network(
                method,
                display_url,
                Some(Arc::new(core_err)),
            ))
        }
    }
}

pub(super) async fn sleep_with_signal(
    ms: u64,
    signal: Option<&AbortSignal>,
) -> Result<(), HttpError> {
    if let Some(sig) = signal
        && sig.is_aborted()
    {
        return Err(HttpError::aborted(
            sig.reason().unwrap_or_else(|| "aborted".to_owned()),
        ));
    }
    if ms == 0 {
        return Ok(());
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let sleep = tokio::time::sleep(std::time::Duration::from_millis(ms));
        if let Some(sig) = signal {
            tokio::select! {
                _ = sleep => Ok(()),
                reason = sig.cancelled() => Err(HttpError::aborted(reason)),
            }
        } else {
            sleep.await;
            Ok(())
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        Ok(())
    }
}

pub(super) fn default_fs(ctx: &Context) -> Arc<Fs> {
    if let Some(existing) = ctx.get_named::<Fs>("std:fs") {
        return Arc::new((*existing).clone());
    }
    let fs = Fs::new();
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Ok(guard) = fs.mount("file:", Arc::new(cordis_fs::local::LocalFs::new())) {
            guard.detach();
        }
    }
    Arc::new(fs)
}

pub(super) fn transport_for_config(
    config: &HttpConfig,
) -> Result<Arc<dyn HttpTransport>, CoreError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Some(ref tls) = config.tls {
            let transport = crate::transport::NtexHttpTransport::with_tls_config(tls.clone())
                .map_err(|err| CoreError::custom(err.to_string()))?;
            return Ok(Arc::new(transport));
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = config;
    }
    Ok(default_transport())
}

#[doc(hidden)]
pub fn default_transport() -> Arc<dyn HttpTransport> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Arc::new(crate::transport::NtexHttpTransport::new())
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(crate::transport::WasmStubTransport)
    }
}
