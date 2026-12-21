use crate::host::{WasmRpcCallerContext, WasmRpcOutput, WasmRpcService};
use futures_util::future::BoxFuture;
use std::collections::HashMap;
use std::sync::Arc;

pub(super) type MethodFn =
    Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>;

pub(super) type SyncMethodFn =
    Arc<dyn Fn(Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>;

#[cfg(any(feature = "http-bridge", feature = "ssr-bridge"))]
pub(super) type ContextMethodFn = Arc<
    dyn Fn(Arc<WasmRpcCallerContext>, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
        + Send
        + Sync
        + 'static,
>;

pub(super) type SyncContextMethodFn =
    Arc<dyn Fn(&WasmRpcCallerContext, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>;

#[cfg(feature = "ssr-bridge")]
pub(super) enum MixedContextRoute {
    Sync(SyncContextMethodFn),
    Async(ContextMethodFn),
}

fn unknown_method_error(service_name: &'static str, method: &str) -> String {
    format!("unknown method \"{method}\" on service \"{service_name}\"")
}

pub(super) fn build_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, MethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_dispatch(service_name, move |_caller, method, payload| {
        match routes.get(method) {
            Some(func) => WasmRpcOutput::Future(func(payload)),
            None => WasmRpcOutput::Ready(Err(unknown_method_error(service_name, method))),
        }
    })
}

pub(super) fn build_sync_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, SyncMethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_sync(service_name, move |method, payload| {
        match routes.get(method) {
            Some(func) => func(payload),
            None => Err(unknown_method_error(service_name, method)),
        }
    })
}

#[cfg(feature = "http-bridge")]
pub(super) fn build_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, ContextMethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_dispatch(service_name, move |caller, method, payload| {
        match routes.get(method) {
            Some(func) => WasmRpcOutput::Future(func(caller.to_arc(), payload)),
            None => WasmRpcOutput::Ready(Err(unknown_method_error(service_name, method))),
        }
    })
}

pub(super) fn build_sync_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, SyncContextMethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_sync_with_context(service_name, move |caller, method, payload| match routes
        .get(method)
    {
        Some(func) => func(caller, payload),
        None => Err(unknown_method_error(service_name, method)),
    })
}

#[cfg(feature = "ssr-bridge")]
pub(super) fn build_mixed_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, MixedContextRoute>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_dispatch(service_name, move |caller, method, payload| {
        match routes.get(method) {
            Some(MixedContextRoute::Sync(func)) => {
                WasmRpcOutput::Ready(func(caller.as_ref(), payload))
            }
            Some(MixedContextRoute::Async(func)) => {
                WasmRpcOutput::Future(func(caller.to_arc(), payload))
            }
            None => WasmRpcOutput::Ready(Err(unknown_method_error(service_name, method))),
        }
    })
}
