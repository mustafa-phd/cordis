use super::routing::{
    SyncContextMethodFn, SyncMethodFn, build_sync_context_routed_service, build_sync_routed_service,
};
use crate::abi::{LogRpcLevel, LogRpcRequest, SERVICE_LOGGER, decode_postcard, encode_postcard};
use crate::host::WasmRpcService;
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// Creates a pre-wired `logger` [`WasmRpcService`] bridge forwarding structured log entries
/// into [`cordis_logger::LoggerService`].
///
/// For sandboxed plugin callers, stamps the host-verified plugin name onto the `"plugin"`
/// binding and log target, and preserves any non-empty guest-supplied `target` under
/// `"guest_target"`. Direct host callers preserve `entry.target` and `entry.fields` unchanged.
///
/// Supported methods:
/// - `"log"`: [`LogRpcRequest`] -> `()`
pub fn logger_rpc_service(logger: Arc<LoggerService>) -> WasmRpcService {
    let mut routes: HashMap<&'static str, SyncContextMethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "log",
        Arc::new(move |caller, payload| {
            let entry: LogRpcRequest = decode_postcard(&payload).map_err(|err| err.to_string())?;
            let (kind, level) = match entry.level {
                LogRpcLevel::Error => (LoggerType::Error, LoggerLevel::Error.as_u8()),
                LogRpcLevel::Warn => (LoggerType::Warn, LoggerLevel::Warn.as_u8()),
                LogRpcLevel::Info => (LoggerType::Info, LoggerLevel::Info.as_u8()),
                LogRpcLevel::Debug => (LoggerType::Debug, LoggerLevel::Debug.as_u8()),
            };
            let mut bindings: BTreeMap<String, LogValue> = entry
                .fields
                .into_iter()
                .map(|(k, v)| (k, LogValue::String(v)))
                .collect();
            let target = if !caller.is_host()
                && let Some(plugin_name) = caller.plugin_name()
            {
                if !entry.target.is_empty() {
                    bindings.insert(
                        "guest_target".to_owned(),
                        LogValue::String(entry.target.clone()),
                    );
                }
                bindings.insert(
                    "plugin".to_owned(),
                    LogValue::String(plugin_name.to_owned()),
                );
                plugin_name
            } else {
                &entry.target
            };
            logger.log_with_bindings(
                kind,
                level,
                vec![LogValue::String(entry.message)],
                target,
                None,
                None,
                &bindings,
            );
            encode_postcard(&()).map_err(|err| err.to_string())
        }),
    );
    build_sync_context_routed_service(SERVICE_LOGGER, routes)
}

/// Creates a pre-wired `logger` [`WasmRpcService`] bridge backed by a custom sink callback.
///
/// Supported methods:
/// - `"log"`: [`LogRpcRequest`] -> `()`
pub fn logger_rpc_service_with_sink<F>(sink: F) -> WasmRpcService
where
    F: Fn(LogRpcRequest) + Send + Sync + 'static,
{
    let sink = Arc::new(sink);
    let mut routes: HashMap<&'static str, SyncMethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "log",
        Arc::new(move |payload| {
            let entry: LogRpcRequest = decode_postcard(&payload).map_err(|err| err.to_string())?;
            sink(entry);
            encode_postcard(&()).map_err(|err| err.to_string())
        }),
    );
    build_sync_routed_service(SERVICE_LOGGER, routes)
}
