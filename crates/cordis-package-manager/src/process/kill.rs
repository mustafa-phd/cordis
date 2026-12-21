#[cfg(windows)]
use std::process::Stdio;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(windows)]
use tokio::process::Command;

/// Interval between `SIGTERM` and `SIGKILL` when terminating a process group.
#[cfg(unix)]
const KILL_DELAY: Duration = Duration::from_secs(5);

/// RAII guard that sends `SIGKILL` to the child's process group if `run()` is dropped
/// before the child is reaped and its process group exits.
pub(super) struct ProcessGroupGuard {
    #[cfg(unix)]
    pgid: Option<i32>,
}

impl ProcessGroupGuard {
    pub(super) fn new(pid: Option<u32>) -> Self {
        #[cfg(unix)]
        {
            let pgid = pid.and_then(|p| i32::try_from(p).ok()).filter(|&p| p > 0);
            Self { pgid }
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            Self {}
        }
    }

    pub(super) fn disarm(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            #[allow(unsafe_code)]
            {
                // SAFETY: `pgid` is a positive process group ID created via `setsid()`.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub(super) fn has_process_group(pid: i32) -> bool {
    // SAFETY: kill(-pid, 0) only probes whether any process exists in process group `pid`.
    unsafe {
        libc::kill(-pid, 0) == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

pub(super) async fn kill_tree(
    child: &mut tokio::process::Child,
    pid: Option<u32>,
    already_reaped: bool,
) {
    #[cfg(windows)]
    {
        if let Some(pid) = pid {
            let _ = Command::new("taskkill")
                .args(["/pid", &pid.to_string(), "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
        if !already_reaped {
            let _ = child.wait().await;
        }
    }

    #[cfg(unix)]
    {
        let Some(pgid) = pid.and_then(|p| i32::try_from(p).ok()).filter(|&p| p > 0) else {
            if !already_reaped {
                let _ = child.wait().await;
            }
            return;
        };

        let start = Instant::now();
        #[allow(unsafe_code)]
        let sigterm_rc = {
            // SAFETY: child called `setsid()` in `pre_exec`, so it leads process group `pgid`.
            unsafe { libc::kill(-pgid, libc::SIGTERM) }
        };
        if sigterm_rc != 0 {
            if !already_reaped {
                let _ = child.wait().await;
            }
            return;
        }

        let mut child_reaped = already_reaped;
        let mut killed = false;

        if !child_reaped {
            tokio::select! {
                _ = child.wait() => {
                    child_reaped = true;
                }
                _ = tokio::time::sleep(KILL_DELAY) => {}
            }
        }

        if child_reaped && !has_process_group(pgid) {
            return;
        }

        if !child_reaped {
            killed = true;
            #[allow(unsafe_code)]
            {
                // SAFETY: `pgid` is a positive process group ID created via `setsid()`.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
            let remaining = (KILL_DELAY * 2).saturating_sub(start.elapsed());
            tokio::select! {
                _ = child.wait() => {}
                _ = tokio::time::sleep(remaining) => {}
            }
            if !has_process_group(pgid) {
                return;
            }
        }

        while has_process_group(pgid) {
            let elapsed = start.elapsed();
            if elapsed >= KILL_DELAY * 2 {
                return;
            }
            if !killed && elapsed >= KILL_DELAY {
                killed = true;
                #[allow(unsafe_code)]
                {
                    // SAFETY: `pgid` is a positive process group ID created via `setsid()`.
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
            }
            let remaining = (KILL_DELAY * 2).saturating_sub(elapsed);
            tokio::time::sleep(Duration::from_millis(50).min(remaining)).await;
        }
    }
}
