pub mod abi {
    use crate::error::WasmHostError;
    use serde::{Deserialize, Serialize, de::DeserializeOwned};

    pub use cordis_package_sdk::fs::{
        WatchEvent as FsWatchEvent, WatchEventKind as FsWatchEventKind,
    };
    pub use cordis_package_sdk::services::env::{EnvGetRequest, EnvGetResponse, EnvListResponse};
    pub use cordis_package_sdk::services::http::{
        HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse,
    };
    pub use cordis_package_sdk::services::kv::{
        KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteRequest, KvDeleteResponse,
        KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvGetWithVersionRequest,
        KvGetWithVersionResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest,
        KvListKeysRequest, KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
    };
    pub use cordis_package_sdk::services::logger::{
        LogEntry as LogRpcRequest, LogLevel as LogRpcLevel,
    };
    pub use cordis_package_sdk::services::package_manager::{
        AgentInfoResponse, GetPackageRequest, GetPackageResponse, ListPackagesResponse,
        PackageInfo, ResolvePackageRequest, ResolvePackageResponse,
    };
    pub use cordis_package_sdk::services::server::{
        HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE, RegisterRouteRequest,
        RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse,
    };
    pub use cordis_package_sdk::services::ssr::{
        FragmentBody as SsrFragmentBody, FragmentRequest as SsrFragmentRequest,
        FragmentResponse as SsrFragmentResponse, HeadElement as SsrHeadElement,
        RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
        RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse,
        RenderTemplateRequest, RenderTemplateResponse, SlotProviderSource,
        UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterSlotProviderRequest,
        UnregisterSlotProviderResponse,
    };
    pub use cordis_package_sdk::services::timer::{
        CancelTimerRequest, CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse,
        ListNamedTimersResponse, NamedTimerInfo, NamedTimerKind, NamedTimerRequest,
        PauseNamedTimerResponse, ResumeNamedTimerResponse, ScheduleCronRequest,
        ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
    };
    pub use cordis_package_sdk::services::variables::{
        VariableGetRequest, VariableGetResponse, VariableListKeysResponse,
    };
    pub use cordis_package_sdk::services::{
        SERVICE_ENV, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_PACKAGE_MANAGER,
        SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES,
    };

    pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, WasmHostError> {
        cordis_core::encode_postcard(value).map_err(WasmHostError::from)
    }

    pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, WasmHostError> {
        cordis_core::decode_postcard(bytes).map_err(WasmHostError::from)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum WasmPluginAbiVersion {
        V0_1_0,
        V0_2_0,
    }

    impl std::fmt::Display for WasmPluginAbiVersion {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(match self {
                Self::V0_1_0 => "0.1.0",
                Self::V0_2_0 => "0.2.0",
            })
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WasmConfigField {
        pub key: String,
        pub node: u32,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub enum WasmConfigValue {
        Null,
        Bool(bool),
        Int(i64),
        Float(f64),
        String(String),
        Array(Vec<u32>),
        Object(Vec<WasmConfigField>),
    }

    impl PartialEq for WasmConfigValue {
        fn eq(&self, other: &Self) -> bool {
            match (self, other) {
                (Self::Null, Self::Null) => true,
                (Self::Bool(a), Self::Bool(b)) => a == b,
                (Self::Int(a), Self::Int(b)) => a == b,
                (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
                (Self::String(a), Self::String(b)) => a == b,
                (Self::Array(a), Self::Array(b)) => a == b,
                (Self::Object(a), Self::Object(b)) => a == b,
                _ => false,
            }
        }
    }

    impl Eq for WasmConfigValue {}

    impl WasmConfigValue {
        pub fn estimated_bytes(&self) -> usize {
            match self {
                Self::Null | Self::Bool(_) => 1,
                Self::Int(_) | Self::Float(_) => 8,
                Self::String(s) => s.len().saturating_add(4),
                Self::Array(ids) => ids.len().saturating_mul(4).saturating_add(4),
                Self::Object(fields) => fields.iter().fold(4usize, |acc, field| {
                    acc.saturating_add(field.key.len()).saturating_add(8)
                }),
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WasmConfigEntry {
        pub key: String,
        pub value: WasmConfigValue,
        pub nodes: Vec<WasmConfigValue>,
    }

    impl WasmConfigEntry {
        pub fn scalar(key: impl Into<String>, value: WasmConfigValue) -> Self {
            Self {
                key: key.into(),
                value,
                nodes: Vec::new(),
            }
        }

        pub fn estimated_bytes(&self) -> usize {
            self.nodes.iter().fold(
                self.key
                    .len()
                    .saturating_add(self.value.estimated_bytes())
                    .saturating_add(8),
                |acc, node| acc.saturating_add(node.estimated_bytes()),
            )
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WasmPluginConfig {
        bytes: Vec<u8>,
        #[serde(default)]
        entries: Option<Vec<WasmConfigEntry>>,
    }

    impl WasmPluginConfig {
        pub fn empty() -> Self {
            Self::default()
        }

        pub fn from_raw(bytes: Vec<u8>) -> Self {
            Self {
                bytes,
                entries: None,
            }
        }

        pub fn from_entries(entries: Vec<WasmConfigEntry>) -> Self {
            Self {
                bytes: Vec::new(),
                entries: Some(entries),
            }
        }

        pub fn from_value<T: Serialize + ?Sized>(value: &T) -> Result<Self, WasmHostError> {
            Ok(Self::from_raw(encode_postcard(value)?))
        }

        pub fn with_entries(mut self, entries: Vec<WasmConfigEntry>) -> Self {
            self.entries = Some(entries);
            self
        }

        pub fn as_bytes(&self) -> &[u8] {
            &self.bytes
        }

        pub fn entries(&self) -> Option<&[WasmConfigEntry]> {
            self.entries.as_deref()
        }

        pub fn into_bytes(self) -> Vec<u8> {
            self.bytes
        }

        pub fn decode<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
            decode_postcard(&self.bytes)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WasmEventEnvelope {
        pub event_name: String,
        pub payload: Vec<u8>,
        #[serde(default)]
        pub hops: u8,
    }
}

pub mod error {
    use cordis_core::CoreError;
    use cordis_core::integrity::Blake3Hash;
    use std::fmt;
    use std::path::PathBuf;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WasmLifecycleStage {
        Compile,
        Instantiate,
        Init,
        Event,
        Dispose,
        Decode,
    }

    impl fmt::Display for WasmLifecycleStage {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(match self {
                Self::Compile => "compile",
                Self::Instantiate => "instantiate",
                Self::Init => "init",
                Self::Event => "on-event",
                Self::Dispose => "dispose",
                Self::Decode => "decode",
            })
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum WasmTrapKind {
        OutOfFuel { budget: Option<u64> },
        EpochInterrupted { deadline_ticks: Option<u64> },
        MemoryLimitExceeded { max_memory_bytes: usize },
        Unreachable,
        Other { detail: String },
    }

    impl fmt::Display for WasmTrapKind {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::OutOfFuel { budget: Some(n) } => write!(f, "out of fuel (fuel budget: {n})"),
                Self::OutOfFuel { budget: None } => f.write_str("out of fuel"),
                Self::EpochInterrupted {
                    deadline_ticks: Some(t),
                } => write!(f, "epoch interrupted (epoch deadline: {t} ticks)"),
                Self::EpochInterrupted {
                    deadline_ticks: None,
                } => f.write_str("epoch interrupted"),
                Self::MemoryLimitExceeded { max_memory_bytes } => write!(
                    f,
                    "memory limit exceeded (max_memory_bytes: {max_memory_bytes} bytes)"
                ),
                Self::Unreachable => f.write_str("unreachable instruction executed"),
                Self::Other { detail } => f.write_str(detail),
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WasmErrorContext {
        pub plugin_name: String,
        pub stage: WasmLifecycleStage,
        pub event_name: Option<String>,
        pub trap: Option<WasmTrapKind>,
        pub stderr_excerpt: Option<String>,
    }

    impl WasmErrorContext {
        pub fn new(plugin_name: impl Into<String>, stage: WasmLifecycleStage) -> Self {
            Self {
                plugin_name: plugin_name.into(),
                stage,
                event_name: None,
                trap: None,
                stderr_excerpt: None,
            }
        }

        pub fn with_event(mut self, event_name: impl Into<String>) -> Self {
            self.event_name = Some(event_name.into());
            self
        }

        pub fn with_trap(mut self, trap: WasmTrapKind) -> Self {
            self.trap = Some(trap);
            self
        }

        pub fn with_stderr_excerpt(mut self, stderr_excerpt: impl Into<String>) -> Self {
            self.stderr_excerpt = Some(stderr_excerpt.into());
            self
        }
    }

    #[derive(Debug)]
    pub enum WasmHostError {
        NativeAddonForbidden {
            path: PathBuf,
        },
        InvalidArtifact {
            message: String,
        },
        UnsupportedCoreModule {
            path: Option<PathBuf>,
        },
        Io {
            path: PathBuf,
            source: std::io::Error,
        },
        FileTooLarge {
            path: PathBuf,
            actual_bytes: u64,
            max_bytes: usize,
        },
        PayloadTooLarge {
            actual_bytes: usize,
            max_bytes: usize,
        },
        Postcard(postcard::Error),
        #[cfg(not(target_arch = "wasm32"))]
        Wasmtime(wasmtime::Error),
        GuestError(String),
        CapabilityDenied(String),
        InvalidManifest(String),
        IntegrityMismatch {
            plugin_name: String,
            reason: String,
        },
        MissingSignature {
            path: PathBuf,
        },
        InvalidSignatureEnvelope {
            reason: String,
        },
        UntrustedKey {
            key_id: Blake3Hash,
        },
        DigestMismatch {
            expected: Blake3Hash,
            actual: Blake3Hash,
        },
        InvalidSignature {
            key_id: Blake3Hash,
        },
        PluginNameMismatch {
            expected: String,
            actual: Option<String>,
        },
        UnsignedPluginRejected {
            plugin_name: String,
        },
        TaskJoin(String),
        Core(CoreError),
        Plugin {
            context: WasmErrorContext,
            source: Box<WasmHostError>,
        },
    }

    impl WasmHostError {
        pub fn with_context(self, context: WasmErrorContext) -> Self {
            Self::Plugin {
                context,
                source: Box::new(self),
            }
        }

        pub fn context(&self) -> Option<&WasmErrorContext> {
            match self {
                Self::Plugin { context, .. } => Some(context),
                _ => None,
            }
        }

        pub fn plugin_name(&self) -> Option<&str> {
            self.context().map(|c| c.plugin_name.as_str())
        }

        pub fn stage(&self) -> Option<WasmLifecycleStage> {
            self.context().map(|c| c.stage)
        }

        pub fn trap_kind(&self) -> Option<&WasmTrapKind> {
            self.context().and_then(|c| c.trap.as_ref())
        }

        pub fn stderr_excerpt(&self) -> Option<&str> {
            self.context().and_then(|c| c.stderr_excerpt.as_deref())
        }

        pub fn is_wasmtime(&self) -> bool {
            match self {
                #[cfg(not(target_arch = "wasm32"))]
                Self::Wasmtime(_) => true,
                Self::Plugin { source, .. } => source.is_wasmtime(),
                _ => false,
            }
        }
    }

    impl fmt::Display for WasmHostError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            const CORE_HINT: &str = "Cordis requires a WebAssembly Component Model binary (wrap core WASI Preview 1 modules with `wasm-tools component new <module>.wasm --adapt wasi_snapshot_preview1.reactor.wasm -o <component>.wasm`)";
            match self {
                Self::NativeAddonForbidden { path } => write!(
                    f,
                    "native addon plugin loading is forbidden (use sandboxed .wasm components): {}",
                    path.display()
                ),
                Self::InvalidArtifact { message } => write!(f, "invalid wasm artifact: {message}"),
                Self::UnsupportedCoreModule { path: Some(path) } => write!(
                    f,
                    "unsupported core WebAssembly 1.0 module {}: {CORE_HINT}",
                    path.display()
                ),
                Self::UnsupportedCoreModule { path: None } => {
                    write!(f, "unsupported core WebAssembly 1.0 module: {CORE_HINT}")
                }
                Self::Io { path, source } => {
                    write!(
                        f,
                        "failed to read wasm artifact {}: {source}",
                        path.display()
                    )
                }
                Self::FileTooLarge {
                    path,
                    actual_bytes,
                    max_bytes,
                } => write!(
                    f,
                    "wasm artifact {} ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
                    path.display()
                ),
                Self::PayloadTooLarge {
                    actual_bytes,
                    max_bytes,
                } => write!(
                    f,
                    "wasm payload ({actual_bytes} bytes) exceeds maximum allowed size ({max_bytes} bytes)"
                ),
                Self::Postcard(err) => write!(f, "postcard codec error: {err}"),
                #[cfg(not(target_arch = "wasm32"))]
                Self::Wasmtime(err) => write!(f, "wasmtime runtime error: {err}"),
                Self::GuestError(msg) => write!(f, "wasm guest error: {msg}"),
                Self::CapabilityDenied(msg) => write!(f, "capability denied: {msg}"),
                Self::InvalidManifest(msg) => write!(f, "invalid wasm plugin manifest: {msg}"),
                Self::IntegrityMismatch {
                    plugin_name,
                    reason,
                } => write!(
                    f,
                    "integrity verification failed for plugin \"{plugin_name}\": {reason}"
                ),
                Self::MissingSignature { path } => write!(
                    f,
                    "missing detached ML-DSA-65 signature sidecar: {}",
                    path.display()
                ),
                Self::InvalidSignatureEnvelope { reason } => {
                    write!(f, "invalid ML-DSA-65 signature envelope: {reason}")
                }
                Self::UntrustedKey { key_id } => {
                    write!(f, "untrusted ML-DSA-65 signing key: {key_id}")
                }
                Self::DigestMismatch { expected, actual } => write!(
                    f,
                    "BLAKE3 artifact digest mismatch: expected {expected}, got {actual}"
                ),
                Self::InvalidSignature { key_id } => {
                    write!(f, "invalid ML-DSA-65 signature for key {key_id}")
                }
                Self::PluginNameMismatch {
                    expected,
                    actual: Some(actual),
                } => write!(
                    f,
                    "WASM signature plugin_name mismatch: expected \"{expected}\", got \"{actual}\" (re-sign with `cordis sign-wasm <plugin>.wasm --key <secret-key.sk> --plugin-name {expected}`)"
                ),
                Self::PluginNameMismatch {
                    expected,
                    actual: None,
                } => write!(
                    f,
                    "WASM signature is missing bound plugin_name (expected \"{expected}\"; re-sign with `cordis sign-wasm <plugin>.wasm --key <secret-key.sk> --plugin-name {expected}`)"
                ),
                Self::UnsignedPluginRejected { plugin_name } => write!(
                    f,
                    "unsigned WASM plugin \"{plugin_name}\" rejected under strict trust policy (sign with `cordis sign-wasm` or pass `--allow-unsigned-wasm` for development)"
                ),
                Self::TaskJoin(msg) => write!(f, "wasm host task join error: {msg}"),
                Self::Core(err) => write!(f, "cordis core error: {err}"),
                Self::Plugin { context, source } => {
                    write!(
                        f,
                        "plugin \"{}\" failed during {}",
                        context.plugin_name, context.stage
                    )?;
                    if let Some(ev) = &context.event_name {
                        write!(f, " (event \"{ev}\")")?;
                    }
                    match &context.trap {
                        Some(trap) => write!(f, ": {trap}")?,
                        None => write!(f, ": {source}")?,
                    }
                    if let Some(stderr) = &context.stderr_excerpt {
                        write!(f, " (stderr: {stderr})")?;
                    }
                    Ok(())
                }
            }
        }
    }

    impl std::error::Error for WasmHostError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::Io { source, .. } => Some(source),
                Self::Postcard(err) => Some(err),
                #[cfg(not(target_arch = "wasm32"))]
                Self::Wasmtime(err) => Some(err.as_ref()),
                Self::Core(err) => Some(err),
                Self::Plugin { source, .. } => Some(source.as_ref()),
                _ => None,
            }
        }
    }

    impl From<postcard::Error> for WasmHostError {
        fn from(err: postcard::Error) -> Self {
            Self::Postcard(err)
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    impl From<wasmtime::Error> for WasmHostError {
        fn from(err: wasmtime::Error) -> Self {
            Self::Wasmtime(err)
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    impl From<tokio::task::JoinError> for WasmHostError {
        fn from(err: tokio::task::JoinError) -> Self {
            Self::TaskJoin(err.to_string())
        }
    }
    impl From<CoreError> for WasmHostError {
        fn from(err: CoreError) -> Self {
            Self::Core(err)
        }
    }
    impl From<WasmHostError> for CoreError {
        fn from(err: WasmHostError) -> Self {
            match err {
                WasmHostError::Core(core_err) => core_err,
                other => CoreError::custom(other.to_string()),
            }
        }
    }
}

pub mod limits {
    use crate::error::WasmHostError;
    use serde::{Deserialize, Serialize};
    use std::fmt;
    use std::str::FromStr;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum WasmResourceProfile {
        #[default]
        Minimal,
        Standard,
        Polyglot,
    }

    impl WasmResourceProfile {
        pub fn parse(raw: &str) -> Option<Self> {
            match raw.trim().to_ascii_lowercase().as_str() {
                "minimal" => Some(Self::Minimal),
                "standard" => Some(Self::Standard),
                "polyglot" => Some(Self::Polyglot),
                _ => None,
            }
        }

        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Minimal => "minimal",
                Self::Standard => "standard",
                Self::Polyglot => "polyglot",
            }
        }
    }

    impl fmt::Display for WasmResourceProfile {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.as_str())
        }
    }

    impl FromStr for WasmResourceProfile {
        type Err = WasmHostError;

        fn from_str(s: &str) -> Result<Self, Self::Err> {
            Self::parse(s).ok_or_else(|| {
                WasmHostError::InvalidManifest(format!(
                    "unknown wasm resource profile {:?} (expected one of: minimal, standard, polyglot)",
                    s.trim()
                ))
            })
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod native {
        use super::WasmResourceProfile;
        use crate::error::WasmHostError;
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;
        use wasmtime::{StoreLimits, StoreLimitsBuilder};

        pub const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256;
        pub const DEFAULT_MAX_WASM_STACK_BYTES: usize = 512 * 1024;
        pub const DEFAULT_MAX_WASM_MODULE_BYTES: usize = 32 * 1024 * 1024;
        pub const POLYGLOT_MAX_WASM_MODULE_BYTES: usize = 64 * 1024 * 1024;
        pub const DEFAULT_MAX_SIGNATURE_BYTES: usize = 64 * 1024;
        pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
        pub const DEFAULT_MAX_STDIO_BYTES: usize = 16 * 1024;
        pub const DEFAULT_MAX_STDIO_LINE_BYTES: usize = 4 * 1024;
        pub const DEFAULT_MAX_STDIO_BUFFER_BYTES: usize = DEFAULT_MAX_STDIO_BYTES;
        pub const DEFAULT_MAX_WASI_ENV_ENTRIES: usize = 64;
        pub const DEFAULT_MAX_WASI_ARGS: usize = 64;
        pub const DEFAULT_MAX_SUBSCRIPTIONS: usize = 256;
        pub const DEFAULT_MAX_EVENT_HOPS: u8 = 8;
        pub const DEFAULT_MAX_ROUTES_PER_PLUGIN: usize = 64;
        pub const DEFAULT_MAX_GLOBAL_ROUTES: usize = 1024;
        pub const DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN: usize = 64;
        pub const DEFAULT_MAX_GLOBAL_HEAD_HOOKS: usize = 1024;
        pub const DEFAULT_MAX_ACTIVE_TIMERS: usize = 64;
        pub const DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS: usize = 1024;
        pub const DEFAULT_MIN_TIMER_INTERVAL_MS: u64 = 10;
        pub const DEFAULT_MAX_CACHED_COMPONENTS: usize = 64;
        pub const DEFAULT_MAX_CONCURRENT_INSTANCES: usize = 1;
        pub const DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES: u32 = 128;
        pub const DEFAULT_POOL_TOTAL_MEMORIES: u32 = 256;
        pub const DEFAULT_POOL_TOTAL_TABLES: u32 = 256;
        pub const DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(50);
        pub const DEFAULT_EPOCH_DEADLINE: u64 = 100;
        pub const DEFAULT_FUEL_ASYNC_YIELD_INTERVAL: u64 = 20_000;
        pub const DEFAULT_DISK_CACHE_CLEANUP_INTERVAL: Duration = Duration::from_secs(60 * 60);
        pub const DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT: u64 = 512 * 1024 * 1024;

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct WasmDiskCacheConfig {
            pub enabled: bool,
            pub directory: Option<PathBuf>,
            pub cleanup_interval: Option<Duration>,
            pub files_total_size_soft_limit: Option<u64>,
            pub fallback_to_memory: bool,
        }

        impl Default for WasmDiskCacheConfig {
            fn default() -> Self {
                Self {
                    enabled: true,
                    directory: None,
                    cleanup_interval: Some(DEFAULT_DISK_CACHE_CLEANUP_INTERVAL),
                    files_total_size_soft_limit: Some(
                        DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT,
                    ),
                    fallback_to_memory: true,
                }
            }
        }

        impl WasmDiskCacheConfig {
            pub fn new() -> Self {
                Self::default()
            }
            pub fn disabled() -> Self {
                Self {
                    enabled: false,
                    ..Self::default()
                }
            }
            pub fn with_directory(directory: impl Into<PathBuf>) -> Self {
                Self {
                    directory: Some(directory.into()),
                    ..Self::default()
                }
            }
            pub fn directory(mut self, directory: impl Into<PathBuf>) -> Self {
                self.directory = Some(directory.into());
                self
            }
            pub fn cleanup_interval(mut self, interval: Duration) -> Self {
                self.cleanup_interval = Some(interval);
                self
            }
            pub fn files_total_size_soft_limit(mut self, bytes: u64) -> Self {
                self.files_total_size_soft_limit = Some(bytes);
                self
            }
            pub fn fallback_to_memory(mut self, fallback: bool) -> Self {
                self.fallback_to_memory = fallback;
                self
            }
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct WasmResourceLimits {
            pub max_memory_bytes: usize,
            pub max_wasm_stack_bytes: usize,
            pub max_wasm_module_bytes: usize,
            pub max_signature_bytes: usize,
            pub max_payload_bytes: usize,
            pub max_stdio_bytes: usize,
            pub max_stdio_line_bytes: usize,
            pub max_stdio_buffer_bytes: usize,
            pub max_wasi_env_entries: usize,
            pub max_wasi_args: usize,
            pub wasi_allow_stdout: bool,
            pub wasi_allow_stderr: bool,
            pub wasi_allow_env: bool,
            pub wasi_allow_args: bool,
            pub wasi_allow_wall_clock: bool,
            pub wasi_allow_monotonic_clock: bool,
            pub max_subscriptions: usize,
            pub max_event_hops: u8,
            pub max_routes_per_plugin: usize,
            pub max_head_hooks_per_plugin: usize,
            pub max_active_timers: usize,
            pub min_timer_interval_ms: u64,
            pub event_queue_capacity: usize,
            pub max_cached_components: usize,
            pub max_concurrent_instances: usize,
            pub enable_pooling_allocator: bool,
            pub pool_total_component_instances: u32,
            pub pool_total_memories: u32,
            pub pool_total_tables: u32,
            pub max_table_elements: u32,
            pub max_instances: usize,
            pub max_tables: usize,
            pub max_memories: usize,
            pub init_fuel: Option<u64>,
            pub initial_fuel: Option<u64>,
            pub dispose_fuel: Option<u64>,
            pub epoch_deadline: Option<u64>,
            pub epoch_tick_interval: Option<Duration>,
            pub fuel_async_yield_interval: Option<u64>,
            pub disk_cache: Option<WasmDiskCacheConfig>,
        }

        impl Default for WasmResourceLimits {
            fn default() -> Self {
                Self::from_profile(WasmResourceProfile::Minimal)
            }
        }

        impl WasmResourceLimits {
            pub fn from_profile(profile: WasmResourceProfile) -> Self {
                let (mem, stack, module, elems, inst, tbls, mems, init_f, run_f) = match profile {
                    WasmResourceProfile::Minimal => (
                        16 << 20,
                        DEFAULT_MAX_WASM_STACK_BYTES,
                        DEFAULT_MAX_WASM_MODULE_BYTES,
                        10_000,
                        10,
                        10,
                        2,
                        Some(10_000_000),
                        Some(10_000_000),
                    ),
                    WasmResourceProfile::Standard => (
                        64 << 20,
                        1 << 20,
                        DEFAULT_MAX_WASM_MODULE_BYTES,
                        50_000,
                        32,
                        32,
                        4,
                        Some(100_000_000),
                        Some(10_000_000),
                    ),
                    WasmResourceProfile::Polyglot => (
                        256 << 20,
                        2 << 20,
                        POLYGLOT_MAX_WASM_MODULE_BYTES,
                        200_000,
                        64,
                        64,
                        8,
                        Some(500_000_000),
                        Some(25_000_000),
                    ),
                };
                Self {
                    max_memory_bytes: mem,
                    max_wasm_stack_bytes: stack,
                    max_wasm_module_bytes: module,
                    max_signature_bytes: DEFAULT_MAX_SIGNATURE_BYTES,
                    max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
                    max_stdio_bytes: DEFAULT_MAX_STDIO_BYTES,
                    max_stdio_line_bytes: DEFAULT_MAX_STDIO_LINE_BYTES,
                    max_stdio_buffer_bytes: DEFAULT_MAX_STDIO_BUFFER_BYTES,
                    max_wasi_env_entries: DEFAULT_MAX_WASI_ENV_ENTRIES,
                    max_wasi_args: DEFAULT_MAX_WASI_ARGS,
                    wasi_allow_stdout: true,
                    wasi_allow_stderr: true,
                    wasi_allow_env: true,
                    wasi_allow_args: true,
                    wasi_allow_wall_clock: true,
                    wasi_allow_monotonic_clock: true,
                    max_subscriptions: DEFAULT_MAX_SUBSCRIPTIONS,
                    max_event_hops: DEFAULT_MAX_EVENT_HOPS,
                    max_routes_per_plugin: DEFAULT_MAX_ROUTES_PER_PLUGIN,
                    max_head_hooks_per_plugin: DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN,
                    max_active_timers: DEFAULT_MAX_ACTIVE_TIMERS,
                    min_timer_interval_ms: DEFAULT_MIN_TIMER_INTERVAL_MS,
                    event_queue_capacity: DEFAULT_EVENT_QUEUE_CAPACITY,
                    max_cached_components: DEFAULT_MAX_CACHED_COMPONENTS,
                    max_concurrent_instances: DEFAULT_MAX_CONCURRENT_INSTANCES,
                    enable_pooling_allocator: true,
                    pool_total_component_instances: DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES,
                    pool_total_memories: DEFAULT_POOL_TOTAL_MEMORIES,
                    pool_total_tables: DEFAULT_POOL_TOTAL_TABLES,
                    max_table_elements: elems,
                    max_instances: inst,
                    max_tables: tbls,
                    max_memories: mems,
                    init_fuel: init_f,
                    initial_fuel: run_f,
                    dispose_fuel: Some(1_000_000),
                    epoch_deadline: Some(DEFAULT_EPOCH_DEADLINE),
                    epoch_tick_interval: Some(DEFAULT_EPOCH_TICK_INTERVAL),
                    fuel_async_yield_interval: None,
                    disk_cache: None,
                }
            }

            pub const fn effective_init_fuel(&self) -> Option<u64> {
                match self.init_fuel {
                    Some(fuel) => Some(fuel),
                    None => self.initial_fuel,
                }
            }

            pub fn build_store_limits(&self) -> StoreLimits {
                StoreLimitsBuilder::new()
                    .memory_size(self.max_memory_bytes)
                    .table_elements(self.max_table_elements as usize)
                    .instances(self.max_instances)
                    .tables(self.max_tables)
                    .memories(self.max_memories)
                    .trap_on_grow_failure(true)
                    .build()
            }

            pub fn effective_max_stdio_buffer_bytes(&self) -> usize {
                self.max_stdio_bytes.min(self.max_stdio_buffer_bytes)
            }

            pub fn effective_max_stdio_line_bytes(&self) -> usize {
                self.max_stdio_line_bytes
                    .min(self.effective_max_stdio_buffer_bytes())
            }

            pub fn clamp_to(&self, ceiling: &Self) -> Self {
                Self {
                    max_memory_bytes: self.max_memory_bytes.min(ceiling.max_memory_bytes),
                    max_wasm_stack_bytes: ceiling.max_wasm_stack_bytes,
                    max_wasm_module_bytes: ceiling.max_wasm_module_bytes,
                    max_signature_bytes: ceiling.max_signature_bytes,
                    max_payload_bytes: self.max_payload_bytes.min(ceiling.max_payload_bytes),
                    max_stdio_bytes: self.max_stdio_bytes.min(ceiling.max_stdio_bytes),
                    max_stdio_line_bytes: self
                        .max_stdio_line_bytes
                        .min(ceiling.max_stdio_line_bytes),
                    max_stdio_buffer_bytes: self
                        .max_stdio_buffer_bytes
                        .min(ceiling.max_stdio_buffer_bytes),
                    max_wasi_env_entries: self
                        .max_wasi_env_entries
                        .min(ceiling.max_wasi_env_entries),
                    max_wasi_args: self.max_wasi_args.min(ceiling.max_wasi_args),
                    wasi_allow_stdout: self.wasi_allow_stdout && ceiling.wasi_allow_stdout,
                    wasi_allow_stderr: self.wasi_allow_stderr && ceiling.wasi_allow_stderr,
                    wasi_allow_env: self.wasi_allow_env && ceiling.wasi_allow_env,
                    wasi_allow_args: self.wasi_allow_args && ceiling.wasi_allow_args,
                    wasi_allow_wall_clock: self.wasi_allow_wall_clock
                        && ceiling.wasi_allow_wall_clock,
                    wasi_allow_monotonic_clock: self.wasi_allow_monotonic_clock
                        && ceiling.wasi_allow_monotonic_clock,
                    max_subscriptions: self.max_subscriptions.min(ceiling.max_subscriptions),
                    max_event_hops: self.max_event_hops.min(ceiling.max_event_hops),
                    max_routes_per_plugin: self
                        .max_routes_per_plugin
                        .min(ceiling.max_routes_per_plugin),
                    max_head_hooks_per_plugin: self
                        .max_head_hooks_per_plugin
                        .min(ceiling.max_head_hooks_per_plugin),
                    max_active_timers: self.max_active_timers.min(ceiling.max_active_timers),
                    min_timer_interval_ms: self
                        .min_timer_interval_ms
                        .max(ceiling.min_timer_interval_ms),
                    event_queue_capacity: self
                        .event_queue_capacity
                        .min(ceiling.event_queue_capacity),
                    max_cached_components: ceiling.max_cached_components,
                    max_concurrent_instances: self
                        .max_concurrent_instances
                        .min(ceiling.max_concurrent_instances),
                    enable_pooling_allocator: ceiling.enable_pooling_allocator,
                    pool_total_component_instances: ceiling.pool_total_component_instances,
                    pool_total_memories: ceiling.pool_total_memories,
                    pool_total_tables: ceiling.pool_total_tables,
                    max_table_elements: self.max_table_elements.min(ceiling.max_table_elements),
                    max_instances: self.max_instances.min(ceiling.max_instances),
                    max_tables: self.max_tables.min(ceiling.max_tables),
                    max_memories: self.max_memories.min(ceiling.max_memories),
                    init_fuel: clamp_opt(self.effective_init_fuel(), ceiling.effective_init_fuel()),
                    initial_fuel: clamp_opt(self.initial_fuel, ceiling.initial_fuel),
                    dispose_fuel: clamp_opt(self.dispose_fuel, ceiling.dispose_fuel),
                    epoch_deadline: clamp_opt(self.epoch_deadline, ceiling.epoch_deadline),
                    epoch_tick_interval: ceiling.epoch_tick_interval,
                    fuel_async_yield_interval: clamp_opt(
                        self.fuel_async_yield_interval,
                        ceiling.fuel_async_yield_interval,
                    ),
                    disk_cache: ceiling.disk_cache.clone(),
                }
            }

            pub fn apply_manifest_limits(
                &self,
                overrides: &crate::manifest::WasmManifestLimits,
            ) -> Result<Self, WasmHostError> {
                self.apply_manifest_profile_and_limits(None, Some(overrides))
            }

            pub fn apply_manifest_profile_and_limits(
                &self,
                profile: Option<WasmResourceProfile>,
                overrides: Option<&crate::manifest::WasmManifestLimits>,
            ) -> Result<Self, WasmHostError> {
                let mut m = profile.map_or_else(|| self.clone(), Self::from_profile);
                if let Some(o) = overrides {
                    o.validate()?;
                    macro_rules! set {
                        ($f:ident) => {
                            if let Some(v) = o.$f {
                                m.$f = v;
                            }
                        };
                        (opt $f:ident) => {
                            if let Some(v) = o.$f {
                                m.$f = Some(v);
                            }
                        };
                    }
                    set!(max_memory_bytes);
                    set!(max_payload_bytes);
                    set!(max_stdio_line_bytes);
                    if let Some(v) = o.max_stdio_buffer_bytes {
                        m.max_stdio_buffer_bytes = v;
                        m.max_stdio_bytes = m.max_stdio_bytes.min(v);
                    }
                    set!(max_subscriptions);
                    set!(max_event_hops);
                    set!(max_routes_per_plugin);
                    set!(max_head_hooks_per_plugin);
                    set!(max_active_timers);
                    set!(min_timer_interval_ms);
                    set!(event_queue_capacity);
                    set!(max_concurrent_instances);
                    set!(max_table_elements);
                    set!(max_instances);
                    set!(max_tables);
                    set!(max_memories);
                    set!(opt init_fuel);
                    set!(opt initial_fuel);
                    set!(opt dispose_fuel);
                    set!(opt epoch_deadline);
                }
                Ok(m.clamp_to(self))
            }
        }

        fn clamp_opt(requested: Option<u64>, ceiling: Option<u64>) -> Option<u64> {
            match (requested, ceiling) {
                (Some(req), Some(max)) => Some(req.min(max)),
                (None, Some(max)) => Some(max),
                (Some(req), None) => Some(req),
                (None, None) => None,
            }
        }

        #[derive(Debug, Default)]
        pub struct StoreDropTracker {
            active: AtomicUsize,
            dropped: AtomicUsize,
            last_dropped: AtomicBool,
        }

        impl StoreDropTracker {
            pub fn new() -> Arc<Self> {
                Arc::new(Self::default())
            }
            pub fn active_count(&self) -> usize {
                self.active.load(Ordering::SeqCst)
            }
            pub fn dropped_count(&self) -> usize {
                self.dropped.load(Ordering::SeqCst)
            }
            pub fn all_dropped(&self) -> bool {
                self.dropped_count() > 0 && self.active_count() == 0
            }
            pub(crate) fn guard(self: &Arc<Self>) -> StoreDropGuard {
                self.active.fetch_add(1, Ordering::SeqCst);
                self.last_dropped.store(false, Ordering::SeqCst);
                StoreDropGuard {
                    tracker: Arc::clone(self),
                }
            }
        }

        pub(crate) struct StoreDropGuard {
            tracker: Arc<StoreDropTracker>,
        }

        impl Drop for StoreDropGuard {
            fn drop(&mut self) {
                self.tracker.active.fetch_sub(1, Ordering::SeqCst);
                self.tracker.dropped.fetch_add(1, Ordering::SeqCst);
                self.tracker.last_dropped.store(true, Ordering::SeqCst);
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub use native::*;
}
