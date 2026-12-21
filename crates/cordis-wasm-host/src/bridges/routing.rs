use crate::host::{WasmRpcCallerContext, WasmRpcService};
use futures_util::future::BoxFuture;
use std::collections::HashMap;
use std::sync::Arc;

pub(super) type MethodFn =
    Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>;

pub(super) type ContextMethodFn = Arc<
    dyn Fn(&WasmRpcCallerContext, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
        + Send
        + Sync
        + 'static,
>;

pub(super) fn build_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, MethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new(service_name, move |method, payload| {
        let handler = routes.get(method).cloned();
        let method_owned = method.to_owned();
        Box::pin(async move {
            match handler {
                Some(func) => func(payload).await,
                None => Err(format!(
                    "unknown method \"{method_owned}\" on service \"{service_name}\""
                )),
            }
        })
    })
}

pub(super) fn build_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, ContextMethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_with_context(service_name, move |caller, method, payload| {
        let handler = routes.get(method).cloned();
        let method_owned = method.to_owned();
        let caller = caller.clone();
        Box::pin(async move {
            match handler {
                Some(func) => func(&caller, payload).await,
                None => Err(format!(
                    "unknown method \"{method_owned}\" on service \"{service_name}\""
                )),
            }
        })
    })
}
