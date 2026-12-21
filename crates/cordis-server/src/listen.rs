//! Sequential `port..=max_port` TCP bind retry on `EADDRINUSE` and `EACCES`,
//! matching `packages/server/core/src/listen.ts`.

use std::fmt;
use std::io;
use std::net::TcpListener;

/// Error returned when binding a TCP listener across a port or port range fails.
#[derive(Debug)]
pub struct BindError {
    pub host: String,
    pub range: String,
    pub code: String,
    pub message: String,
    pub cause: io::Error,
}

impl BindError {
    /// Returns the POSIX-style error code (`"EADDRINUSE"`, `"EACCES"`, etc.).
    pub fn code(&self) -> &str {
        &self.code
    }
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BindError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

fn errno_code(err: &io::Error) -> &'static str {
    match err.kind() {
        io::ErrorKind::AddrInUse => "EADDRINUSE",
        io::ErrorKind::PermissionDenied => "EACCES",
        io::ErrorKind::AddrNotAvailable => "EADDRNOTAVAIL",
        _ => "EIO",
    }
}

fn recovery_hint(err: &io::Error) -> Option<&'static str> {
    match err.kind() {
        io::ErrorKind::AddrInUse => Some(
            "Hint: choose another port, increase max_port, or stop the process using that port.",
        ),
        io::ErrorKind::PermissionDenied => {
            Some("Hint: bind an unprivileged port above 1024 or check host permissions.")
        }
        _ => None,
    }
}

/// Binds a [`TcpListener`] on `host` trying ports sequentially from `port` through `max_port`
/// (defaulting to `port`), retrying on `EADDRINUSE` and `EACCES`.
pub fn bind_port_range(
    host: &str,
    port: u16,
    max_port: Option<u16>,
) -> Result<(TcpListener, u16), BindError> {
    let listener = bind_port_range_with(host, port, max_port, |h, p| TcpListener::bind((h, p)))?;
    let bound_port = listener
        .local_addr()
        .map(|addr| addr.port())
        .unwrap_or(port);
    Ok((listener, bound_port))
}

/// Generic port-range binder accepting a custom bind closure (enabling deterministic
/// unit tests for `EADDRINUSE` and `EACCES` without requiring privileged ports).
pub fn bind_port_range_with<T, F>(
    host: &str,
    port: u16,
    max_port: Option<u16>,
    mut binder: F,
) -> Result<T, BindError>
where
    F: FnMut(&str, u16) -> io::Result<T>,
{
    let start_port = port;
    let end_port = max_port.unwrap_or(port);
    let mut current: u32 = port as u32;
    let max_u32: u32 = end_port as u32;

    loop {
        let try_port = current as u16;
        match binder(host, try_port) {
            Ok(bound) => return Ok(bound),
            Err(err) => {
                let retryable = matches!(
                    err.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                );
                let code = errno_code(&err);
                if !retryable {
                    return Err(BindError {
                        host: host.to_owned(),
                        range: try_port.to_string(),
                        code: code.to_owned(),
                        message: format!("Failed to bind {host}:{try_port} ({code}): {err}"),
                        cause: err,
                    });
                }
                current += 1;
                if current > max_u32 {
                    let range = if start_port == end_port {
                        start_port.to_string()
                    } else {
                        format!("{start_port}-{end_port}")
                    };
                    let message = match recovery_hint(&err) {
                        Some(hint) => format!("Failed to bind {host}:{range} ({code}). {hint}"),
                        None => format!("Failed to bind {host}:{range} ({code})"),
                    };
                    return Err(BindError {
                        host: host.to_owned(),
                        range,
                        code: code.to_owned(),
                        message,
                        cause: err,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_in_use_includes_actionable_recovery_hint() {
        let err = bind_port_range_with::<(), _>("127.0.0.1", 8080, Some(8082), |_, _| {
            Err(io::Error::new(io::ErrorKind::AddrInUse, "address in use"))
        })
        .expect_err("expected EADDRINUSE error");

        assert_eq!(err.code(), "EADDRINUSE");
        assert_eq!(err.host, "127.0.0.1");
        assert_eq!(err.range, "8080-8082");
        assert!(
            err.message
                .contains("Failed to bind 127.0.0.1:8080-8082 (EADDRINUSE)"),
            "message={}",
            err.message
        );
        assert!(
            err.message.contains("max_port") && err.message.contains("another port"),
            "missing AddrInUse recovery hint: {}",
            err.message
        );
    }

    #[test]
    fn permission_denied_includes_actionable_recovery_hint() {
        let err = bind_port_range_with::<(), _>("0.0.0.0", 80, None, |_, _| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "permission denied",
            ))
        })
        .expect_err("expected EACCES error");

        assert_eq!(err.code(), "EACCES");
        assert_eq!(err.host, "0.0.0.0");
        assert_eq!(err.range, "80");
        assert!(
            err.message.contains("Failed to bind 0.0.0.0:80 (EACCES)"),
            "message={}",
            err.message
        );
        assert!(
            err.message.contains("1024") && err.message.contains("permissions"),
            "missing PermissionDenied recovery hint: {}",
            err.message
        );
    }
}
