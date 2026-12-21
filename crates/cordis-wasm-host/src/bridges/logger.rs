use super::routing::{MethodFn, build_routed_service};
use crate::abi::{LogRpcLevel, LogRpcRequest, SERVICE_LOGGER, decode_postcard, encode_postcard};
use crate::host::WasmRpcService;
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// Creates a pre-wired `logger` [`WasmRpcService`] bridge forwarding structured log entries
/// into [`cordis_logger::LoggerService`].
///
/// Supported methods:
/// - `"log"`: [`LogRpcRequest`] -> `()`
pub fn logger_rpc_service(logger: Arc<LoggerService>) -> WasmRpcService {
    logger_rpc_service_with_sink(move |entry| {
        let (kind, level) = match entry.level {
            LogRpcLevel::Error => (LoggerType::Error, LoggerLevel::Error.as_u8()),
            LogRpcLevel::Warn => (LoggerType::Warn, LoggerLevel::Warn.as_u8()),
            LogRpcLevel::Info => (LoggerType::Info, LoggerLevel::Info.as_u8()),
            LogRpcLevel::Debug => (LoggerType::Debug, LoggerLevel::Debug.as_u8()),
        };
        let bindings: BTreeMap<String, LogValue> = entry
            .fields
            .into_iter()
            .map(|(k, v)| (k, LogValue::String(v)))
            .collect();
        logger.log_with_bindings(
            kind,
            level,
            vec![LogValue::String(entry.message)],
            &entry.target,
            None,
            None,
            &bindings,
        );
    })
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
    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "log",
        Arc::new(move |payload| {
            let sink = Arc::clone(&sink);
            Box::pin(async move {
                let entry: LogRpcRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                sink(entry);
                encode_postcard(&()).map_err(|err| err.to_string())
            })
        }),
    );
    build_routed_service(SERVICE_LOGGER, routes)
}
