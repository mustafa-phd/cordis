use std::ffi::OsStr;
use std::path::Path;
use std::process::Stdio;

use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::kill::{ProcessGroupGuard, kill_tree};
use super::stream::{Utf8StreamDecoder, push_tail};
use super::types::{CancellationToken, RunError, RunOptions, RunOutput, RunResult};

fn is_windows_batch(file: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    file.extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
}

/// Execute `file` with `args` under `options`, enforcing inactivity timeout,
/// cancellation, bounded output tail capture, and process-group tree termination.
pub async fn run<S: AsRef<str>>(
    file: &Path,
    args: &[S],
    options: &RunOptions,
) -> Result<RunResult, RunError> {
    let arg_list: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
    let (out, status) = run_inner(file, &arg_list, options).await?;

    if status.success() {
        return Ok(RunResult {
            stdout: out.stdout,
            output: out.output,
        });
    }

    let status_desc = match status.code() {
        Some(code) => format!("code {code}"),
        None => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                match status.signal() {
                    Some(sig) => format!("signal {sig}"),
                    None => "unknown status".to_string(),
                }
            }
            #[cfg(not(unix))]
            {
                "unknown status".to_string()
            }
        }
    };

    Err(RunError {
        message: format!(
            "{} {} exited with {status_desc}\n{}",
            file.display(),
            arg_list.join(" "),
            out.output
        ),
        output: out.output,
        code: out.code,
        cancelled: false,
        timed_out: false,
    })
}

/// Execute `file` with `args` under `options`, returning [`RunOutput`] regardless of exit code
/// while capturing `stdout` and `stderr` separately (each bounded by `options.limit`).
///
/// Spawn failures, wait failures, inactivity timeouts, and cancellation still return `Err(RunError)`.
pub async fn run_with_status<S: AsRef<str>>(
    file: &Path,
    args: &[S],
    options: &RunOptions,
) -> Result<RunOutput, RunError> {
    let arg_list: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
    let (out, _status) = run_inner(file, &arg_list, options).await?;
    Ok(out)
}

async fn run_inner(
    file: &Path,
    arg_list: &[&str],
    options: &RunOptions,
) -> Result<(RunOutput, std::process::ExitStatus), RunError> {
    if let Some(ref cancel) = options.cancel
        && let Some(reason) = cancel.reason()
    {
        return Err(RunError {
            message: reason,
            output: String::new(),
            code: None,
            cancelled: true,
            timed_out: false,
        });
    }

    let mut cmd = if is_windows_batch(file) {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(file);
        c.args(arg_list);
        c
    } else {
        let mut c = Command::new(file);
        c.args(arg_list);
        c
    };

    cmd.current_dir(&options.cwd)
        .env_clear()
        .envs(&options.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    #[allow(unsafe_code)]
    {
        // SAFETY: `setsid()` is async-signal-safe and puts the child in its own process group.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn().map_err(|err| RunError {
        message: format!("failed to spawn {}: {err}", file.display()),
        output: String::new(),
        code: None,
        cancelled: false,
        timed_out: false,
    })?;

    let child_pid = child.id();
    let mut pg_guard = ProcessGroupGuard::new(child_pid);
    let mut child_stdout = child.stdout.take();
    let mut child_stderr = child.stderr.take();

    let mut stdout_buf = String::new();
    let mut stderr_buf = String::new();
    let mut output_buf = String::new();
    let mut out_chunk = [0u8; 4096];
    let mut err_chunk = [0u8; 4096];
    let mut stdout_decoder = Utf8StreamDecoder::default();
    let mut stderr_decoder = Utf8StreamDecoder::default();
    let mut decoded = String::new();

    let mut cancel_rx = options.cancel.as_ref().map(CancellationToken::subscribe);
    let mut deadline = options.timeout.map(|d| tokio::time::Instant::now() + d);

    let mut exit_status: Option<std::process::ExitStatus> = None;
    let mut failure: Option<RunError> = None;

    while child_stdout.is_some() || child_stderr.is_some() || exit_status.is_none() {
        let sleep_fut = async {
            match deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        };

        let cancel_fut = async {
            match cancel_rx.as_mut() {
                Some(rx) => {
                    if let Some(reason) = rx.borrow().clone() {
                        return reason;
                    }
                    loop {
                        if rx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                        if let Some(reason) = rx.borrow().clone() {
                            return reason;
                        }
                    }
                }
                None => std::future::pending::<String>().await,
            }
        };

        tokio::select! {
            res = async {
                match child_stdout.as_mut() {
                    Some(s) => s.read(&mut out_chunk).await,
                    None => std::future::pending().await,
                }
            }, if child_stdout.is_some() => {
                match res {
                    Ok(0) | Err(_) => {
                        child_stdout = None;
                        decoded.clear();
                        stdout_decoder.finish(&mut decoded);
                        if !decoded.is_empty() {
                            push_tail(&mut stdout_buf, &decoded, options.limit);
                            push_tail(&mut output_buf, &decoded, options.limit);
                            if let Some(ref cb) = options.on_output {
                                cb(&decoded);
                            }
                        }
                    }
                    Ok(n) => {
                        decoded.clear();
                        stdout_decoder.decode(&out_chunk[..n], &mut decoded);
                        if !decoded.is_empty() {
                            push_tail(&mut stdout_buf, &decoded, options.limit);
                            push_tail(&mut output_buf, &decoded, options.limit);
                            if let Some(ref cb) = options.on_output {
                                cb(&decoded);
                            }
                        }
                        if let Some(d) = options.timeout {
                            deadline = Some(tokio::time::Instant::now() + d);
                        }
                    }
                }
            }
            res = async {
                match child_stderr.as_mut() {
                    Some(s) => s.read(&mut err_chunk).await,
                    None => std::future::pending().await,
                }
            }, if child_stderr.is_some() => {
                match res {
                    Ok(0) | Err(_) => {
                        child_stderr = None;
                        decoded.clear();
                        stderr_decoder.finish(&mut decoded);
                        if !decoded.is_empty() {
                            push_tail(&mut stderr_buf, &decoded, options.limit);
                            push_tail(&mut output_buf, &decoded, options.limit);
                            if let Some(ref cb) = options.on_output {
                                cb(&decoded);
                            }
                        }
                    }
                    Ok(n) => {
                        decoded.clear();
                        stderr_decoder.decode(&err_chunk[..n], &mut decoded);
                        if !decoded.is_empty() {
                            push_tail(&mut stderr_buf, &decoded, options.limit);
                            push_tail(&mut output_buf, &decoded, options.limit);
                            if let Some(ref cb) = options.on_output {
                                cb(&decoded);
                            }
                        }
                        if let Some(d) = options.timeout {
                            deadline = Some(tokio::time::Instant::now() + d);
                        }
                    }
                }
            }
            res = child.wait(), if exit_status.is_none() => {
                match res {
                    Ok(status) => {
                        exit_status = Some(status);
                    }
                    Err(err) => {
                        failure = Some(RunError {
                            message: format!("failed waiting for {}: {err}", file.display()),
                            output: output_buf.clone(),
                            code: None,
                            cancelled: false,
                            timed_out: false,
                        });
                        break;
                    }
                }
            }
            _ = sleep_fut => {
                let ms = options.timeout.map(|d| d.as_millis()).unwrap_or(0);
                let command = if arg_list.is_empty() {
                    file.display().to_string()
                } else {
                    format!("{} {}", file.display(), arg_list.join(" "))
                };
                failure = Some(RunError {
                    message: format!("{command} produced no output for {ms}ms"),
                    output: output_buf.clone(),
                    code: None,
                    cancelled: false,
                    timed_out: true,
                });
                break;
            }
            reason = cancel_fut => {
                failure = Some(RunError {
                    message: reason,
                    output: output_buf.clone(),
                    code: None,
                    cancelled: true,
                    timed_out: false,
                });
                break;
            }
        }
    }

    if let Some(err) = failure {
        drop(child_stdout);
        drop(child_stderr);
        kill_tree(&mut child, child_pid, exit_status.is_some()).await;
        pg_guard.disarm();
        return Err(err);
    }

    let status = exit_status.expect("select loop only exits once child status is collected");
    pg_guard.disarm();

    Ok((
        RunOutput {
            stdout: stdout_buf,
            stderr: stderr_buf,
            output: output_buf,
            code: status.code(),
        },
        status,
    ))
}
