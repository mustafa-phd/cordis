use std::collections::VecDeque;

use crate::config::{DaemonConfig, SignalKind, EXIT_CODE_FATAL, EXIT_CODE_RELOAD};

/// Observed termination status of a supervised worker process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerExitStatus {
    pub code: Option<i32>,
    pub signal: Option<SignalKind>,
    /// True if the worker sent `IpcMessage::Start` before exiting.
    pub started: bool,
    /// Uptime in milliseconds between `Start` and process exit (if `started`).
    pub uptime_ms: Option<u64>,
    /// True if graceful shutdown was already initiated (via signal forwarding or worker `Exit`).
    pub exiting: bool,
    /// True if the supervisor killed the worker due to heartbeat timeout.
    pub heartbeat_timed_out: bool,
}

impl WorkerExitStatus {
    /// Resolves a numeric supervisor exit code from an optional exit code or terminating signal.
    pub fn resolved_exit_code(&self, ensure_non_zero: bool) -> i32 {
        let code = if let Some(c) = self.code {
            c
        } else if let Some(sig) = self.signal {
            sig.exit_code()
        } else {
            1
        };
        if ensure_non_zero && code == 0 {
            1
        } else {
            code
        }
    }
}

/// Action the supervisor should take after a worker exits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitDecision {
    /// Stop supervision and exit with the given code.
    Stop { exit_code: i32, reason: String },
    /// Immediately spawn a replacement worker without backoff (exit code 51 or zero delay).
    RestartImmediate,
    /// Wait `delay_ms` (cancellable on `SIGINT`/`SIGTERM`) before spawning a replacement worker.
    RestartAfter { delay_ms: u64 },
}

/// Pure, deterministic state machine implementing daemon supervision rules from
/// `packages/cli-cordis/src/index.ts:L149-L327`.
#[derive(Debug, Clone)]
pub struct SupervisorPolicy {
    config: DaemonConfig,
    crash_timestamps: VecDeque<u64>,
}

impl SupervisorPolicy {
    pub fn new(config: DaemonConfig) -> Self {
        Self {
            config,
            crash_timestamps: VecDeque::new(),
        }
    }

    pub fn config(&self) -> &DaemonConfig {
        &self.config
    }

    pub fn crash_count(&self) -> usize {
        self.crash_timestamps.len()
    }

    /// Evaluates whether the supervisor should stop, immediately reload, or back off and restart.
    pub fn evaluate_exit(&mut self, status: WorkerExitStatus, now_ms: u64) -> ExitDecision {
        if self.should_stop(&status) {
            return ExitDecision::Stop {
                exit_code: status.resolved_exit_code(false),
                reason: Self::stop_reason(&status),
            };
        }

        // Reset crash history if the worker stayed healthy past `stability_threshold_ms`.
        if let Some(uptime) = status.uptime_ms {
            if uptime >= self.config.stability_threshold_ms {
                self.crash_timestamps.clear();
            }
        }

        // Exit code 51 is an intentional reload and restarts immediately without backoff.
        if status.code == Some(EXIT_CODE_RELOAD) {
            return ExitDecision::RestartImmediate;
        }

        // Prune crash timestamps outside the sliding window.
        let window = self.config.crash_window_ms;
        while let Some(&oldest) = self.crash_timestamps.front() {
            if now_ms.saturating_sub(oldest) > window {
                self.crash_timestamps.pop_front();
            } else {
                break;
            }
        }
        self.crash_timestamps.push_back(now_ms);

        if self.crash_timestamps.len() > self.config.max_restarts {
            return ExitDecision::Stop {
                exit_code: status.resolved_exit_code(true),
                reason: format!(
                    "daemon: worker crashed {} times within {}ms (limit: {}), stopping supervisor",
                    self.crash_timestamps.len(),
                    self.config.crash_window_ms,
                    self.config.max_restarts,
                ),
            };
        }

        let delay_ms = self.compute_backoff_delay_ms(self.crash_timestamps.len());
        if delay_ms == 0 {
            ExitDecision::RestartImmediate
        } else {
            ExitDecision::RestartAfter { delay_ms }
        }
    }

    fn should_stop(&self, status: &WorkerExitStatus) -> bool {
        if !status.started {
            return true;
        }
        if status.exiting {
            return true;
        }
        if status.code == Some(0) {
            return true;
        }
        if status.heartbeat_timed_out && status.signal == Some(SignalKind::SigKill) {
            return !(self.config.enabled && self.config.auto_restart);
        }
        if status.signal.is_some() {
            return true;
        }
        if status.code == Some(EXIT_CODE_RELOAD) {
            return false;
        }
        if status.code == Some(EXIT_CODE_FATAL) {
            return true;
        }
        !(self.config.enabled && self.config.auto_restart)
    }

    fn stop_reason(status: &WorkerExitStatus) -> String {
        if !status.started {
            "worker exited before sending Start".to_string()
        } else if status.exiting {
            "worker exited during graceful shutdown".to_string()
        } else if status.code == Some(0) {
            "worker exited cleanly (0)".to_string()
        } else if status.code == Some(EXIT_CODE_FATAL) {
            "worker requested fatal stop (52)".to_string()
        } else if let Some(sig) = status.signal {
            format!("worker terminated by {sig}")
        } else {
            format!("worker exited with code {}", status.code.unwrap_or(1))
        }
    }

    fn compute_backoff_delay_ms(&self, crash_count: usize) -> u64 {
        let base = self.config.restart_delay_ms as f64;
        let max_delay = self
            .config
            .max_restart_delay_ms
            .max(self.config.restart_delay_ms) as f64;
        let mult = self.config.backoff_multiplier.max(1.0);
        let exponent = crash_count.saturating_sub(1) as i32;
        let raw = base * mult.powi(exponent);
        if !raw.is_finite() || raw >= max_delay {
            max_delay as u64
        } else {
            raw.max(0.0).round() as u64
        }
    }
}
