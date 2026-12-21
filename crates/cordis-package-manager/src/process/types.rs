use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

/// Environment variables passed to child processes.
pub type Env = BTreeMap<String, String>;

/// Default maximum bytes retained in `stdout` and combined `output` tails.
pub const DEFAULT_OUTPUT_LIMIT: usize = 65_536;

/// Cancellation token for aborting a running subprocess or install operation.
#[derive(Clone)]
pub struct CancellationToken {
    tx: Arc<watch::Sender<Option<String>>>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancellationToken {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(None);
        Self { tx: Arc::new(tx) }
    }

    pub fn cancel(&self, reason: impl Into<String>) {
        let reason = reason.into();
        self.tx.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some(reason);
                true
            } else {
                false
            }
        });
    }

    pub fn is_cancelled(&self) -> bool {
        self.tx.borrow().is_some()
    }

    pub fn reason(&self) -> Option<String> {
        self.tx.borrow().clone()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Option<String>> {
        self.tx.subscribe()
    }
}

/// Callback invoked with each UTF-8 chunk of stdout/stderr output.
pub type OutputCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Options for [`run`](super::run).
#[derive(Clone)]
pub struct RunOptions {
    pub cwd: PathBuf,
    pub env: Env,
    pub cancel: Option<CancellationToken>,
    /// Inactivity timeout before terminating the process tree.
    pub timeout: Option<Duration>,
    /// Maximum number of bytes retained in `stdout` and `output` tails.
    pub limit: usize,
    pub on_output: Option<OutputCallback>,
}

impl fmt::Debug for RunOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunOptions")
            .field("cwd", &self.cwd)
            .field("timeout", &self.timeout)
            .field("limit", &self.limit)
            .field("has_cancel", &self.cancel.is_some())
            .finish()
    }
}

impl RunOptions {
    pub fn new(cwd: impl Into<PathBuf>, env: Env) -> Self {
        Self {
            cwd: cwd.into(),
            env,
            cancel: None,
            timeout: None,
            limit: DEFAULT_OUTPUT_LIMIT,
            on_output: None,
        }
    }
}

/// Successful subprocess execution result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    pub stdout: String,
    /// Tail of stdout and stderr in arrival order.
    pub output: String,
}

/// Exit-code-aware subprocess execution result with separate bounded `stdout` and `stderr` tails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub stdout: String,
    pub stderr: String,
    /// Tail of stdout and stderr in arrival order.
    pub output: String,
    pub code: Option<i32>,
}

/// Error returned when a subprocess fails to spawn, exits non-zero, times out, or is cancelled.
#[derive(Debug, Clone)]
pub struct RunError {
    pub message: String,
    pub output: String,
    pub code: Option<i32>,
    pub cancelled: bool,
    pub timed_out: bool,
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RunError {}
