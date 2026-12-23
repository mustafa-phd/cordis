#![recursion_limit = "256"]

//! Declarative command-line parser, help renderer, table-driven shell completions,
//! and native Cordis CLI / daemon supervisor.

#[cfg(all(any(feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
mod builder;
mod cli;
#[cfg(feature = "runtime")]
mod config;
#[cfg(feature = "runtime")]
mod diagnostics;
mod env;
#[cfg(feature = "runtime")]
mod include;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod wasm_bridges;
#[cfg(feature = "runtime")]
mod worker;

// ── CLI & Scaffolding ───────────────────────────────────────────────────────
#[cfg(feature = "runtime")]
pub use cli::scaffold::{
  BUILTIN_TEMPLATES, BuiltinTemplate, CANONICAL_CORDIS_PLUGIN_WIT, CreateArgs, SUPPORTED_TEMPLATE_NAMES, ScaffoldOptions, format_unknown_template_error, to_valid_cargo_name,
  validate_template_rel_path,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use cli::scaffold::{TargetState, ensure_safe_overwrite_target, prepare_dir, run_scaffold_with_args, run_scaffold_with_args_reader, write_template_files};
#[cfg(feature = "runtime")]
pub use cli::{
  BuildOptions, CliAction, ConfigFormat, ConfigOptions, DevOptions, GraphFormat, InfoOptions, KeygenOptions, ManifestAction, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions,
  VerifyWasmOptions, parse_args,
};
pub use cli::{CMD_SPECS, CORDIS_VERSION, CliError, Shell, extract_global_cwd, find_closest_match, find_command, format_error, generate_completions, show_command_help, show_command_list};

// ── Configuration ───────────────────────────────────────────────────────────
#[cfg(feature = "runtime")]
pub use config::{
  BUILTIN_SERVICE_FEATURES, BuildRunOptions, DEFAULT_ENV_PREFIX, DEFAULT_IGNORED_WATCH_DIRS, DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, EnvLoadOptions, PluginBuildConfig, PluginToolchain,
  SUPPORTED_WIT_WORLDS, SignalKind, WorkerConfig, builtin_service_feature, compiled_features, normalize_config_keys, parse_cli_config_value, validate_log_rotate_spec, validate_wit_world,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use config::{load_wasm_manifest_file, validate_secret_key_permissions};

// ── Environment & Bounded I/O ───────────────────────────────────────────────
#[cfg(not(target_arch = "wasm32"))]
pub use env::FsFileReader;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use env::io::read_bounded_string_async;
#[cfg(not(target_arch = "wasm32"))]
pub use env::io::{MAX_CONFIG_FILE_BYTES, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES};
#[cfg(feature = "runtime")]
pub use env::loader::{CliEnvResult, extra_env_pairs, is_dangerous_env_key, report_env_parse_warnings};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use env::loader::{load_cli_env_for_config, load_cli_env_for_config_with_process_env, resolve_cli_env_files};
pub use env::parser::{MAX_EXPANDED_VALUE_BYTES, MAX_EXPANSION_DEPTH, expand_env};
pub use env::{
  DEFAULT_MAX_ENV_FILE_BYTES, EnvConfig, EnvError, EnvMap, EnvParseDiagnostic, EnvParseDiagnosticKind, EnvValueSource, FileReader, LoadedEnv, ParsedEnvEntry, is_sensitive_key, load_env_from_files,
  load_env_with_config, parse_dotenv, parse_dotenv_with_diagnostics, try_resolve_env_files,
};

// ── Config Parsing, Overlays, Groups & Include ──────────────────────────────
#[cfg(feature = "runtime")]
pub use include::{
  ComponentMap, ConfigValue, DEFAULT_ENV_SEPARATOR, GROUP_NAME, Group, GroupAction, Include, IncludeConfig, IncludeError, MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_INTERPOLATION_DEPTH, PatchOptions,
  PathSegment, SpecSpawner, apply_patches, bind_cli_overrides, bind_prefixed_env, build_spec_spawner, coerce_env_scalar, decl_wasm_manifest_schema, dump_yaml, group_members, interpolate_env,
  interpolate_env_with, is_native_dynamic_library, lookup_config_key, lookup_config_key_with_paths, overlay_layers_to_patches, parse_fs_intercept, parse_overlay_yaml, parse_yaml, resolve_core_scalar,
  resolve_overlay_paths, validate_mode_name,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use include::{lower_config_value_to_entries, parse_decl_wasm_manifest, resolve_config_sync, validate_decl_wasm_config};

// ── Diagnostics & Integrity ─────────────────────────────────────────────────
#[cfg(feature = "integrity")]
pub use diagnostics::integrity::DEFAULT_WIT_VERSION;
#[cfg(all(feature = "integrity", not(target_arch = "wasm32")))]
pub use diagnostics::integrity::{
  load_secret_key, load_secret_key_async, run_keygen, run_manifest, run_schema, run_schema_file, run_schema_for_type, run_sign_ledger, run_sign_wasm, run_verify_ledger, run_verify_wasm, run_wit,
};
#[cfg(feature = "runtime")]
pub use diagnostics::{
  CheckStatus, ConfigOutput, DependencyGraphSnapshot, DoctorReport, REDACTED_VALUE, builtin_config_schema, check_yaml_content, dump_json, dump_json_array, export_config_json_schema,
  export_schema_type_json_schema, format_check_report, format_dependency_graph, format_doctor_report, format_info,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use diagnostics::{
  build_dependency_graph_for_config, build_dependency_graph_from_value, build_dependency_graph_with_env_and_overrides, collect_info, format_report_json, run_check, run_check_with_env,
  run_check_with_env_and_overrides, run_config, run_config_with_process_env, run_doctor, run_doctor_with_env, run_doctor_with_env_and_overrides, try_collect_info,
};

// ── WASM Host Bridges ───────────────────────────────────────────────────────
#[cfg(all(feature = "ssr", not(target_arch = "wasm32")))]
pub use wasm_bridges::ssr::{MAX_COLLECTED_HEAD_BYTES, MAX_COLLECTED_HEAD_ELEMENTS, MAX_GLOBAL_HEAD_HOOKS, MAX_GLOBAL_SLOT_PROVIDERS};
#[cfg(all(feature = "timer", not(target_arch = "wasm32")))]
pub use wasm_bridges::timer_rpc_service;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use wasm_bridges::{KvStore, ServerRouteRegistry, WasmFsScope, env_rpc_service_with_keys, fs_rpc_service, fs_rpc_service_with_max_dir_entries, kv_rpc_service};
#[cfg(all(feature = "ssr", not(target_arch = "wasm32")))]
pub use wasm_bridges::{SsrBridge, ssr_rpc_service};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use wasm_bridges::{WasmHttpBridge, server_rpc_service};
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
pub use wasm_bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy, http_client_rpc_service_with_upload_limit};

// ── Worker, Builtin Registry, Debouncer & Supervisor ────────────────────────
#[cfg(all(feature = "template", not(target_arch = "wasm32")))]
pub use worker::builtin_registry::parse_template_config_value;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use worker::supervisor::ipc::async_io::{read_frame, write_frame};
#[cfg(feature = "runtime")]
pub use worker::supervisor::ipc::{
  ConfigBootstrap, DEFAULT_MAX_FRAME_SIZE, ExitDecision, ExitPayload, FRAME_HEADER_LEN, HeartbeatPayload, IpcError, IpcMessage, SharedState, StartPayload, SupervisorPolicy, WorkerExitStatus,
  decode_frame, encode_frame,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use worker::supervisor::{Supervisor, WORKER_IPC_FLAG, WorkerLaunchSpec, bind_unix_listener, create_private_socket_dir};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use worker::{
  NativeRuntime, build_logger,
  builtin_registry::{parse_env_config_value, register_builtin_components, register_wasm_rpc_bridges, validate_builtin_service_config},
  debouncer::{WatchBatch, WatchDebouncer, run_debounced_channel_loop},
  format_startup_error, resolve_watched_env_paths, run_in_process_with_env, run_supervised_worker,
};

// ── Builder & HMR ───────────────────────────────────────────────────────────
#[cfg(all(feature = "builder", feature = "hmr", not(target_arch = "wasm32")))]
pub use builder::format_hmr_reload_event;
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
pub use builder::hmr::{
  HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrConfig, HmrError, HmrHttpControl, HmrReloadRequest, HmrReloadResponse, JS_CONTENT_TYPE, POSTCARD_CONTENT_TYPE,
  ReloadError, ReloadErrorPhase, ReloadEvent, SSE_CONTENT_TYPE, WasmHmr, decode_postcard, encode_postcard, is_css_path, is_forbidden_native_extension, is_wasm_path, loopback_bind_addr,
};
#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
pub use builder::{
  BuildError, BuildSummary, PluginBuildOutcome, ResolvedPluginBuild, atomic_write_wasm, build_all_plugins_with_signing_and_env, build_single_plugin_with_signing, detect_plugin_toolchain,
  is_allowed_preset_compiler, matches_source_watch_path_with_filters, preset_build_steps, resolve_plugin_builds, resolve_plugin_toolchain, run_build, run_build_with_cli_env, run_dev_with_cli_env,
  run_dev_with_shutdown, run_dev_with_shutdown_and_cli_env, validate_polyglot_plugin_source, validate_rust_plugin_source,
};
