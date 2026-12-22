use super::routing::{SyncContextMethodFn, build_sync_context_routed_service};
use crate::abi::{LogRpcLevel, LogRpcRequest, SERVICE_LOGGER, decode_postcard, encode_postcard};
use crate::host::{WasmRpcCallerContext, WasmRpcService};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

fn attribute_log_entry(caller: &WasmRpcCallerContext, mut entry: LogRpcRequest) -> LogRpcRequest {
    if !caller.is_host()
        && let Some(plugin_name) = caller.plugin_name()
    {
        let guest_target = std::mem::replace(&mut entry.target, plugin_name.to_owned());
        entry
            .fields
            .retain(|(k, _)| k != "plugin" && k != "guest_target");
        if !guest_target.is_empty() {
            entry.fields.push(("guest_target".to_owned(), guest_target));
        }
        entry
            .fields
            .push(("plugin".to_owned(), plugin_name.to_owned()));
    }
    entry
}

fn build_logger_rpc_service<F>(handler: F) -> WasmRpcService
where
    F: Fn(LogRpcRequest) + Send + Sync + 'static,
{
    let log_entry = Arc::new(move |caller: &WasmRpcCallerContext, entry: LogRpcRequest| {
        handler(attribute_log_entry(caller, entry));
    });
    let mut routes: HashMap<&'static str, SyncContextMethodFn> = HashMap::with_capacity(1);
    {
        let log_entry = Arc::clone(&log_entry);
        routes.insert(
            "log",
            Arc::new(move |caller, payload| {
                let entry: LogRpcRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                log_entry(caller, entry);
                encode_postcard(&()).map_err(|err| err.to_string())
            }),
        );
    }
    build_sync_context_routed_service(SERVICE_LOGGER, routes)
        .with_typed_logger(move |caller, entry| log_entry(caller, entry))
}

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
    build_logger_rpc_service(move |entry| {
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
/// For sandboxed plugin callers, replaces `entry.target` with the host-verified plugin name,
/// records any non-empty guest-supplied target under `"guest_target"` in `entry.fields`, and
/// stamps `"plugin"` in `entry.fields`. Direct host callers preserve `entry.target` and
/// `entry.fields` unchanged.
///
/// Supported methods:
/// - `"log"`: [`LogRpcRequest`] -> `()`
pub fn logger_rpc_service_with_sink<F>(sink: F) -> WasmRpcService
where
    F: Fn(LogRpcRequest) + Send + Sync + 'static,
{
    build_logger_rpc_service(sink)
}
