use cordis_include::{IncludeError, LoadReconcileError};

use crate::config::DEFAULT_WASM_BUILD_TARGET;
use crate::ipc::IpcError;

/// Structured startup error classification attached to [`IpcError::Io`] so
/// [`format_startup_error`] emits accurate recovery hints without guessing from generic
/// `io::ErrorKind::NotFound`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupErrorKind {
    MissingConfig { path: String },
    MissingWasmPlugin { path: String },
    MissingManifest { path: String },
    WasmSignature { detail: String },
    EnvInterpolation { path: String, keys: Vec<String> },
    IpcSocket { detail: String },
    ConfigLoad { path: String },
}

/// Structured startup error payload wrapped inside `std::io::Error` (and thus `IpcError::Io`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupError {
    pub kind: StartupErrorKind,
    pub message: String,
}

impl StartupError {
    /// Creates a new [`StartupError`] and wraps it in an [`IpcError::Io`].
    pub fn into_ipc_error(self, io_kind: std::io::ErrorKind) -> IpcError {
        IpcError::Io(std::io::Error::new(io_kind, self))
    }
}

impl std::fmt::Display for StartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StartupError {}

pub(super) fn startup_io_err(
    io_kind: std::io::ErrorKind,
    kind: StartupErrorKind,
    message: impl Into<String>,
) -> IpcError {
    StartupError {
        kind,
        message: message.into(),
    }
    .into_ipc_error(io_kind)
}

pub(super) fn classify_include_startup_error(
    err: &IncludeError,
    io_kind: std::io::ErrorKind,
    config_path: &str,
    detail: &str,
    msg: String,
) -> IpcError {
    if let IncludeError::LoadReconcile(LoadReconcileError::EnvInterpolation(issues)) = err {
        let mut keys = Vec::new();
        for issue in issues {
            if !issue.key.is_empty() && !keys.contains(&issue.key) {
                keys.push(issue.key.clone());
            }
        }
        return startup_io_err(
            std::io::ErrorKind::InvalidInput,
            StartupErrorKind::EnvInterpolation {
                path: config_path.to_string(),
                keys,
            },
            msg,
        );
    }
    classify_config_startup_error(io_kind, config_path, detail, msg)
}

pub(super) fn classify_config_startup_error(
    io_kind: std::io::ErrorKind,
    config_path: &str,
    detail: &str,
    msg: String,
) -> IpcError {
    let lower = detail.to_ascii_lowercase();
    if is_env_interpolation_error(&lower) {
        return startup_io_err(
            std::io::ErrorKind::InvalidInput,
            StartupErrorKind::EnvInterpolation {
                path: config_path.to_string(),
                keys: Vec::new(),
            },
            msg,
        );
    }
    if is_wasm_signature_error(&lower) {
        return startup_io_err(
            std::io::ErrorKind::InvalidInput,
            StartupErrorKind::WasmSignature {
                detail: detail.to_string(),
            },
            msg,
        );
    }
    if io_kind == std::io::ErrorKind::NotFound || is_not_found_message(&lower) {
        if let Some(wasm_path) = extract_wasm_path_from_error(detail) {
            return startup_io_err(
                std::io::ErrorKind::NotFound,
                StartupErrorKind::MissingWasmPlugin { path: wasm_path },
                msg,
            );
        }
        if lower.contains("manifest") {
            return startup_io_err(
                std::io::ErrorKind::NotFound,
                StartupErrorKind::MissingManifest {
                    path: config_path.to_string(),
                },
                msg,
            );
        }
        return startup_io_err(
            std::io::ErrorKind::NotFound,
            StartupErrorKind::MissingConfig {
                path: config_path.to_string(),
            },
            msg,
        );
    }
    startup_io_err(
        io_kind,
        StartupErrorKind::ConfigLoad {
            path: config_path.to_string(),
        },
        msg,
    )
}

fn extract_wasm_path_from_error(detail: &str) -> Option<String> {
    for raw in detail.split_whitespace() {
        let cleaned = raw.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | ',' | ':' | ';' | '(' | ')' | '[' | ']'
            )
        });
        if cleaned.to_ascii_lowercase().ends_with(".wasm") {
            return Some(cleaned.to_string());
        }
    }
    None
}

pub(super) fn io_err(kind: std::io::ErrorKind, message: impl Into<String>) -> IpcError {
    IpcError::Io(std::io::Error::new(kind, message.into()))
}

pub(super) fn classify_io_error_kind(
    detail: &str,
    default_kind: std::io::ErrorKind,
) -> std::io::ErrorKind {
    let lower = detail.to_ascii_lowercase();
    if is_not_found_message(&lower) {
        std::io::ErrorKind::NotFound
    } else if is_addr_in_use_message(&lower) {
        std::io::ErrorKind::AddrInUse
    } else if is_permission_denied_message(&lower) {
        std::io::ErrorKind::PermissionDenied
    } else {
        default_kind
    }
}

pub(super) fn is_not_found_message(lower: &str) -> bool {
    lower.contains("not found")
        || lower.contains("no such file")
        || lower.contains("enoent")
        || lower.contains("does not exist")
        || lower.contains("cannot find the file")
}

fn is_addr_in_use_message(lower: &str) -> bool {
    lower.contains("address already in use")
        || lower.contains("eaddrinuse")
        || lower.contains("addrinuse")
        || lower.contains("port already in use")
        || lower.contains("failed to bind")
}

fn is_permission_denied_message(lower: &str) -> bool {
    lower.contains("permission denied") || lower.contains("eacces")
}

/// O(1) plain ASCII substring classifier for ML-DSA-65 WASM signature & trust failures (zero regex).
fn is_wasm_signature_error(lower: &str) -> bool {
    lower.contains("ml-dsa-65")
        || lower.contains("missing detached")
        || lower.contains("missing signature")
        || lower.contains("signature envelope")
        || lower.contains("untrusted")
        || lower.contains("digest mismatch")
        || lower.contains("invalid signature")
        || lower.contains("unsigned wasm plugin")
        || lower.contains(".wasm.sig")
}

/// O(1) plain ASCII substring classifier for environment variable interpolation failures (zero regex).
fn is_env_interpolation_error(lower: &str) -> bool {
    lower.contains("environment variable interpolation error")
        || lower.contains("missing environment variable")
        || lower.contains("missing required environment variable")
        || lower.contains("missing or empty required environment variable")
        || lower.contains("interpolation recursion depth limit exceeded")
}

fn push_env_interpolation_hint(out: &mut String, config_path: Option<&str>, keys: &[String]) {
    if !keys.is_empty() {
        out.push_str(&format!(
            "\nhint: missing or invalid environment variable(s) referenced in config: {}.",
            keys.join(", ")
        ));
    } else {
        out.push_str("\nhint: environment variable interpolation failed while loading config.");
    }
    let check_cmd = match config_path {
        Some(path) => format!("cordis check {path}"),
        None => "cordis check".to_string(),
    };
    out.push_str(&format!(
        "\n  - Export the missing variable(s) in your shell or define them in `.env` / `.env.local`\n  - Run `{check_cmd}` to inspect all unresolved `${{VAR}}` references and config paths"
    ));
}

fn push_wasm_signature_hint(out: &mut String) {
    out.push_str(
        "\nhint: WASM plugin signature or trust verification failed under strict ML-DSA-65 policy.\n  - Sign the artifact: `cordis sign-wasm <plugin.wasm> --key <secret.key>` (or `cordis build --sign-key <secret.key>`)\n  - Trust the signing public key: `cordis run --trust-key <public.pub>`\n  - For local development without signing, run `cordis dev` or pass `--allow-unsigned-wasm`",
    );
}

fn push_missing_config_hint(out: &mut String, target: Option<&str>) {
    match target {
        Some(path) => out.push_str(&format!(
            "\nhint: configuration file \"{path}\" was not found."
        )),
        None => out.push_str("\nhint: configuration file was not found."),
    }
    out.push_str(
        "\n  - Run `cordis init` or `cordis new <name>` (or `create-cordis`) to scaffold a new project\n  - Pass an explicit config path: `cordis run <path/to/cordis.yml>`\n  - Run `cordis doctor` to diagnose your workspace",
    );
}

fn push_missing_wasm_hint(out: &mut String, wasm_path: &str) {
    out.push_str(&format!(
        "\nhint: WebAssembly plugin \"{wasm_path}\" was not found.\n  - Verify the `.wasm` plugin path in your config or `--wasm` flag\n  - Build the plugin component for `{DEFAULT_WASM_BUILD_TARGET}` (`cargo build --target {DEFAULT_WASM_BUILD_TARGET}`)\n  - Run `cordis doctor` to diagnose plugin paths and artifacts"
    ));
}

fn push_missing_manifest_hint(out: &mut String, manifest_path: &str) {
    out.push_str(&format!(
        "\nhint: WASM plugin manifest \"{manifest_path}\" was not found.\n  - Verify the `--wasm-manifest` path or sidecar `.manifest.postcard` file\n  - Run `cordis doctor` to diagnose plugin manifests"
    ));
}

fn push_ipc_socket_hint(out: &mut String) {
    out.push_str(
        "\nhint: failed to communicate over the supervisor/worker IPC socket.\n  - Verify `TMPDIR` is writable and not cleared while Cordis is starting\n  - Run `cordis doctor` to verify IPC temp directory permissions",
    );
}

/// Formats a CLI startup or worker error with concise, actionable next-step recovery hints.
pub fn format_startup_error(prefix: &str, err: &IpcError, config_path: Option<&str>) -> String {
    let message = err.to_string();
    let lower = message.to_ascii_lowercase();
    let io_kind = match err {
        IpcError::Io(io) => Some(io.kind()),
        _ => None,
    };

    let mut out = format!("{prefix}: {message}");

    // Prefer structured StartupError context when attached to IpcError::Io.
    if let IpcError::Io(io) = err
        && let Some(startup) = io.get_ref().and_then(|e| e.downcast_ref::<StartupError>())
    {
        match &startup.kind {
            StartupErrorKind::MissingWasmPlugin { path } => {
                push_missing_wasm_hint(&mut out, path);
                return out;
            }
            StartupErrorKind::MissingManifest { path } => {
                push_missing_manifest_hint(&mut out, path);
                return out;
            }
            StartupErrorKind::MissingConfig { path } => {
                push_missing_config_hint(&mut out, Some(path.as_str()));
                return out;
            }
            StartupErrorKind::WasmSignature { .. } => {
                push_wasm_signature_hint(&mut out);
                return out;
            }
            StartupErrorKind::EnvInterpolation { path, keys } => {
                push_env_interpolation_hint(&mut out, Some(path.as_str()), keys);
                return out;
            }
            StartupErrorKind::IpcSocket { .. } => {
                push_ipc_socket_hint(&mut out);
                return out;
            }
            StartupErrorKind::ConfigLoad { path } => {
                if is_wasm_signature_error(&lower) {
                    push_wasm_signature_hint(&mut out);
                } else if io_kind == Some(std::io::ErrorKind::AddrInUse)
                    || is_addr_in_use_message(&lower)
                {
                    out.push_str(
                        "\nhint: the configured port is already in use.\n  - Stop the process using that port or choose a different port in your config\n  - Configure `max_port` to allow automatic port fallback\n  - Run `cordis doctor` to inspect your environment",
                    );
                } else {
                    out.push_str(&format!(
                        "\nhint: run `cordis check {path}` or `cordis doctor` to validate configuration syntax and plugin paths."
                    ));
                }
                return out;
            }
        }
    }

    if is_env_interpolation_error(&lower) {
        push_env_interpolation_hint(&mut out, config_path, &[]);
    } else if is_wasm_signature_error(&lower) {
        push_wasm_signature_hint(&mut out);
    } else if io_kind == Some(std::io::ErrorKind::AddrInUse) || is_addr_in_use_message(&lower) {
        out.push_str(
            "\nhint: the configured port is already in use.\n  - Stop the process using that port or choose a different port in your config\n  - Configure `max_port` to allow automatic port fallback\n  - Run `cordis doctor` to inspect your environment",
        );
    } else if io_kind == Some(std::io::ErrorKind::NotFound) || is_not_found_message(&lower) {
        if let Some(wasm_path) = extract_wasm_path_from_error(&message) {
            push_missing_wasm_hint(&mut out, &wasm_path);
        } else if lower.contains("manifest") {
            push_missing_manifest_hint(&mut out, config_path.unwrap_or("<manifest>"));
        } else if lower.contains("socket") {
            push_ipc_socket_hint(&mut out);
        } else {
            push_missing_config_hint(&mut out, config_path);
        }
    } else if io_kind == Some(std::io::ErrorKind::PermissionDenied)
        || is_permission_denied_message(&lower)
    {
        out.push_str(
            "\nhint: permission denied while accessing a required file or socket.\n  - Check file and directory permissions\n  - Run `cordis doctor` to verify workspace and IPC temp directory access",
        );
    } else if lower.contains("failed to load config")
        || lower.contains("failed to settle config")
        || lower.contains("yaml")
    {
        let check_cmd = match config_path {
            Some(path) => format!("cordis check {path}"),
            None => "cordis check".to_string(),
        };
        out.push_str(&format!(
            "\nhint: run `{check_cmd}` or `cordis doctor` to validate configuration syntax and plugin paths."
        ));
    }

    out
}
