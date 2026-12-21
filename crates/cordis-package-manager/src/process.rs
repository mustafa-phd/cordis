//! Subprocess execution with environment sanitization, cached `which` lookup,
//! inactivity timeouts, bounded output tail capture, and process-group tree termination.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::watch;

/// Environment variables passed to child processes.
pub type Env = BTreeMap<String, String>;

/// Default maximum bytes retained in `stdout` and combined `output` tails.
pub const DEFAULT_OUTPUT_LIMIT: usize = 65_536;

/// Interval between `SIGTERM` and `SIGKILL` when terminating a process group.
const KILL_DELAY: Duration = Duration::from_secs(5);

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

/// Options for [`run`].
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

fn get_path_key(env: &Env) -> String {
    if cfg!(windows) {
        env.keys()
            .find(|k| k.eq_ignore_ascii_case("PATH"))
            .cloned()
            .unwrap_or_else(|| "Path".to_string())
    } else {
        "PATH".to_string()
    }
}

/// Matches inherited `npm_*` lifecycle/package/exec metadata and any `npm_config_*`
/// (case-insensitive) in O(1) without regex.
fn is_sanitized_npm_env(key: &str) -> bool {
    const NPM_CONFIG_PREFIX: &[u8] = b"npm_config_";
    if key
        .as_bytes()
        .get(..NPM_CONFIG_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(NPM_CONFIG_PREFIX))
    {
        return true;
    }
    let Some(rest) = key.strip_prefix("npm_") else {
        return false;
    };
    rest.starts_with("package_")
        || rest.starts_with("lifecycle_")
        || matches!(rest, "execpath" | "node_execpath" | "command")
}

/// Matches Yarn Berry's temporary `xfs-<hex>` wrapper bin directory without regex.
fn is_berry_bin(dir: &Path) -> bool {
    let Some(base) = dir.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    let Some(hex) = base.strip_prefix("xfs-") else {
        return false;
    };
    if hex.is_empty()
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    ["yarn", "node"]
        .iter()
        .all(|name| dir.join(name).exists() || dir.join(format!("{name}.cmd")).exists())
}

/// Build a sanitized environment for invoking a package manager subprocess.
pub fn create_env(base: Option<&Env>) -> Env {
    let mut env: Env = match base {
        Some(map) => map.clone(),
        None => std::env::vars().collect(),
    };

    env.retain(|key, _| !is_sanitized_npm_env(key));

    let berry_bin = env.remove("BERRY_BIN_FOLDER");
    env.remove("PROJECT_CWD");
    env.remove("INIT_CWD");

    let path_key = get_path_key(&env);
    if let Some(path_val) = env.get(&path_key).cloned() {
        let filtered: Vec<PathBuf> = std::env::split_paths(&path_val)
            .filter(|dir| {
                if let Some(ref berry) = berry_bin
                    && dir.as_os_str() == OsStr::new(berry)
                {
                    return false;
                }
                !is_berry_bin(dir)
            })
            .collect();
        if let Ok(joined) = std::env::join_paths(filtered) {
            env.insert(path_key, joined.to_string_lossy().into_owned());
        }
    }

    // Corepack would otherwise wait for a confirmation to download the declared version.
    env.insert(
        "COREPACK_ENABLE_DOWNLOAD_PROMPT".to_string(),
        "0".to_string(),
    );
    env
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

type WhichCacheKey = (String, String, String);

fn which_cache() -> &'static Mutex<HashMap<WhichCacheKey, Option<PathBuf>>> {
    static CACHE: OnceLock<Mutex<HashMap<WhichCacheKey, Option<PathBuf>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Clear all cached `which` lookup results.
pub fn invalidate_which_cache() {
    if let Ok(mut guard) = which_cache().lock() {
        guard.clear();
    }
}

/// Locate an executable on `PATH` from `env`, caching results by `(command, PATH, PATHEXT)`.
pub fn which(command: &str, env: &Env) -> Option<PathBuf> {
    let path_key = get_path_key(env);
    let path_val = env.get(&path_key).cloned().unwrap_or_default();
    let pathext = if cfg!(windows) {
        env.get("PATHEXT")
            .cloned()
            .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_string())
    } else {
        String::new()
    };

    let cache_key = (command.to_string(), path_val.clone(), pathext.clone());
    if let Ok(guard) = which_cache().lock()
        && let Some(cached) = guard.get(&cache_key)
    {
        return cached.clone();
    }

    let exts: Vec<&str> = if cfg!(windows) {
        pathext.split(';').filter(|s| !s.is_empty()).collect()
    } else {
        vec![""]
    };

    let mut found = None;
    'outer: for dir in std::env::split_paths(&path_val) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for ext in &exts {
            let candidate = dir.join(format!("{command}{ext}"));
            if is_executable_file(&candidate) {
                found = Some(candidate);
                break 'outer;
            }
        }
    }

    if let Ok(mut guard) = which_cache().lock() {
        guard.insert(cache_key, found.clone());
    }
    found
}

/// Append `chunk` to `buf`, keeping at most the trailing `limit` bytes on a UTF-8 char boundary.
fn push_tail(buf: &mut String, chunk: &str, limit: usize) {
    if limit == 0 {
        buf.clear();
        return;
    }
    buf.push_str(chunk);
    if buf.len() > limit {
        let mut cut = buf.len() - limit;
        while cut < buf.len() && !buf.is_char_boundary(cut) {
            cut += 1;
        }
        buf.drain(..cut);
    }
}

/// Incremental UTF-8 decoder with a fixed 4-byte stack carry buffer.
///
/// Preserves multi-byte characters split across arbitrary read boundaries without
/// using `unsafe` or external dependencies.
#[derive(Default)]
struct Utf8StreamDecoder {
    carry: [u8; 4],
    len: usize,
}

impl Utf8StreamDecoder {
    fn decode(&mut self, mut input: &[u8], out: &mut String) {
        while self.len > 0 && !input.is_empty() {
            let take = input.len().min(self.carry.len() - self.len);
            self.carry[self.len..self.len + take].copy_from_slice(&input[..take]);
            let total = self.len + take;

            match std::str::from_utf8(&self.carry[..total]) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.len = 0;
                    input = &input[take..];
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid = std::str::from_utf8(&self.carry[..valid_up_to])
                            .expect("valid_up_to is guaranteed valid UTF-8");
                        out.push_str(valid);
                        let consumed_from_input = valid_up_to - self.len;
                        self.len = 0;
                        input = &input[consumed_from_input..];
                    } else if let Some(err_len) = err.error_len() {
                        out.push('\u{FFFD}');
                        if err_len < self.len {
                            self.carry.copy_within(err_len..self.len, 0);
                            self.len -= err_len;
                        } else {
                            let consumed_from_input = err_len - self.len;
                            self.len = 0;
                            input = &input[consumed_from_input..];
                        }
                    } else {
                        self.len = total;
                        input = &input[take..];
                    }
                }
            }
        }

        while !input.is_empty() {
            match std::str::from_utf8(input) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid = std::str::from_utf8(&input[..valid_up_to])
                            .expect("valid_up_to is guaranteed valid UTF-8");
                        out.push_str(valid);
                    }
                    match err.error_len() {
                        Some(err_len) => {
                            out.push('\u{FFFD}');
                            input = &input[valid_up_to + err_len..];
                        }
                        None => {
                            let rem = &input[valid_up_to..];
                            self.carry[..rem.len()].copy_from_slice(rem);
                            self.len = rem.len();
                            break;
                        }
                    }
                }
            }
        }
    }

    fn finish(&mut self, out: &mut String) {
        if self.len > 0 {
            out.push('\u{FFFD}');
            self.len = 0;
        }
    }
}

/// RAII guard that sends `SIGKILL` to the child's process group if `run()` is dropped
/// before the child is reaped and its process group exits.
struct ProcessGroupGuard {
    #[cfg(unix)]
    pgid: Option<i32>,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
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

    fn disarm(&mut self) {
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
fn has_process_group(pid: i32) -> bool {
    // SAFETY: kill(-pid, 0) only probes whether any process exists in process group `pid`.
    unsafe {
        libc::kill(-pid, 0) == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

async fn kill_tree(child: &mut tokio::process::Child, pid: Option<u32>, already_reaped: bool) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_npm_and_berry_environment_variables() {
        let mut base = Env::new();
        base.insert("npm_package_name".into(), "demo".into());
        base.insert("npm_lifecycle_event".into(), "test".into());
        base.insert("npm_config_user_agent".into(), "yarn/4".into());
        base.insert("npm_execpath".into(), "/usr/bin/yarn".into());
        base.insert("npm_node_execpath".into(), "/usr/bin/node".into());
        base.insert("npm_command".into(), "run".into());
        base.insert("npm_config_registry".into(), "https://example.com".into());
        base.insert("NPM_CONFIG_CACHE".into(), "/tmp/npm-cache".into());
        base.insert("CUSTOM_ENV".into(), "keep-me".into());
        base.insert("PROJECT_CWD".into(), "/proj".into());
        base.insert("INIT_CWD".into(), "/proj".into());
        base.insert("BERRY_BIN_FOLDER".into(), "/tmp/xfs-deadbeef".into());
        base.insert("PATH".into(), "/tmp/xfs-deadbeef:/usr/bin".into());

        let env = create_env(Some(&base));
        assert!(!env.contains_key("npm_package_name"));
        assert!(!env.contains_key("npm_lifecycle_event"));
        assert!(!env.contains_key("npm_config_user_agent"));
        assert!(!env.contains_key("npm_execpath"));
        assert!(!env.contains_key("npm_node_execpath"));
        assert!(!env.contains_key("npm_command"));
        assert!(!env.contains_key("npm_config_registry"));
        assert!(!env.contains_key("NPM_CONFIG_CACHE"));
        assert_eq!(env.get("CUSTOM_ENV").map(String::as_str), Some("keep-me"));
        assert!(!env.contains_key("PROJECT_CWD"));
        assert!(!env.contains_key("INIT_CWD"));
        assert!(!env.contains_key("BERRY_BIN_FOLDER"));
        assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_eq!(
            env.get("COREPACK_ENABLE_DOWNLOAD_PROMPT")
                .map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn push_tail_bounds_utf8_safely() {
        let mut buf = String::new();
        push_tail(&mut buf, "hello 🌍 world", 8);
        assert!(buf.len() <= 8);
        assert!(buf.ends_with("world"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn enforces_inactivity_timeout_and_kills_process_group() {
        let env = create_env(None);
        let mut opts = RunOptions::new(std::env::temp_dir(), env);
        opts.timeout = Some(Duration::from_millis(200));
        let err = run(Path::new("/bin/sh"), &["-c", "sleep 30"], &opts)
            .await
            .unwrap_err();
        assert!(err.timed_out);
        assert!(
            err.message
                .contains("/bin/sh -c sleep 30 produced no output for 200ms"),
            "unexpected timeout message: {}",
            err.message
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn formats_timeout_message_without_trailing_space_when_args_empty() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("cordis-pm-no-args-timeout-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("sleep-forever");
        std::fs::write(&script, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = create_env(None);
        let mut opts = RunOptions::new(&dir, env);
        opts.timeout = Some(Duration::from_millis(150));
        let err = run(&script, &[] as &[&str], &opts).await.unwrap_err();
        assert!(err.timed_out);
        assert_eq!(
            err.message,
            format!("{} produced no output for 150ms", script.display())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supports_cancellation_during_execution() {
        let env = create_env(None);
        let token = CancellationToken::new();
        let token_clone = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            token_clone.cancel("aborted by user");
        });

        let mut opts = RunOptions::new(std::env::temp_dir(), env);
        opts.cancel = Some(token);
        let err = run(Path::new("/bin/sh"), &["-c", "sleep 30"], &opts)
            .await
            .unwrap_err();
        assert!(err.cancelled);
        assert_eq!(err.message, "aborted by user");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bounds_captured_output_tail() {
        let env = create_env(None);
        let mut opts = RunOptions::new(std::env::temp_dir(), env);
        opts.limit = 16;
        let res = run(
            Path::new("/bin/sh"),
            &["-c", "printf '0123456789abcdefghijklmnopqrstuvwxyz'"],
            &opts,
        )
        .await
        .unwrap();
        assert_eq!(res.stdout, "klmnopqrstuvwxyz");
        assert_eq!(res.output, "klmnopqrstuvwxyz");
    }

    #[test]
    fn utf8_stream_decoder_handles_split_multibyte_invalid_bytes_and_eof_flush() {
        // Feed one byte at a time across 2-, 3-, and 4-byte UTF-8 sequences.
        let sample = "café € 🌍 日本語";
        let mut dec = Utf8StreamDecoder::default();
        let mut out = String::new();
        for b in sample.as_bytes() {
            dec.decode(&[*b], &mut out);
        }
        dec.finish(&mut out);
        assert_eq!(out, sample);

        // Invalid byte following an incomplete carried prefix, plus trailing incomplete bytes at EOF.
        let mut dec2 = Utf8StreamDecoder::default();
        let mut out2 = String::new();
        dec2.decode(&[0xE2, 0x82], &mut out2);
        assert!(out2.is_empty());
        dec2.decode(b"x", &mut out2);
        assert_eq!(out2, "\u{FFFD}x");
        dec2.decode(&[0xF0, 0x9F], &mut out2);
        assert_eq!(out2, "\u{FFFD}x");
        dec2.finish(&mut out2);
        assert_eq!(out2, "\u{FFFD}x\u{FFFD}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_fires_after_child_closes_stdout_and_stderr_early() {
        let env = create_env(None);
        let mut opts = RunOptions::new(std::env::temp_dir(), env);
        opts.timeout = Some(Duration::from_millis(200));

        let start = Instant::now();
        let err = run(
            Path::new("/bin/sh"),
            &["-c", "exec 1>&- 2>&-; sleep 30"],
            &opts,
        )
        .await
        .unwrap_err();
        let elapsed = start.elapsed();

        assert!(err.timed_out);
        assert!(
            elapsed < Duration::from_secs(2),
            "expected prompt timeout after pipe EOF, took {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancellation_returns_promptly_without_zombie_stall_and_clears_pgid() {
        let env = create_env(None);
        let token = CancellationToken::new();
        let (pid_tx, mut pid_rx) = tokio::sync::mpsc::unbounded_channel::<i32>();

        let mut opts = RunOptions::new(std::env::temp_dir(), env);
        opts.cancel = Some(token.clone());
        opts.on_output = Some(Arc::new(move |chunk: &str| {
            if let Ok(pid) = chunk.trim().parse::<i32>() {
                let _ = pid_tx.send(pid);
            }
        }));

        let cancel_handle = tokio::spawn(async move {
            let pid = pid_rx.recv().await.expect("child should report pid");
            tokio::time::sleep(Duration::from_millis(50)).await;
            token.cancel("cancelled promptly");
            pid
        });

        let start = Instant::now();
        let err = run(
            Path::new("/bin/sh"),
            &["-c", "echo $$; exec sleep 30"],
            &opts,
        )
        .await
        .unwrap_err();
        let elapsed = start.elapsed();
        let pgid = cancel_handle.await.unwrap();

        assert!(err.cancelled);
        assert_eq!(err.message, "cancelled promptly");
        assert!(
            elapsed < Duration::from_secs(2),
            "expected cancel to return in < 2s, took {elapsed:?}"
        );
        assert!(
            !has_process_group(pgid),
            "process group -{pgid} still alive after cancellation"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_run_future_terminates_child_and_descendants() {
        let env = create_env(None);
        let (pids_tx, mut pids_rx) = tokio::sync::mpsc::unbounded_channel::<(i32, i32)>();

        let collected = Arc::new(Mutex::new(String::new()));
        let collected_cb = Arc::clone(&collected);
        let mut opts = RunOptions::new(std::env::temp_dir(), env);
        opts.on_output = Some(Arc::new(move |chunk: &str| {
            let mut buf = collected_cb.lock().unwrap();
            buf.push_str(chunk);
            if let Some(line) = buf.lines().next() {
                let mut parts = line.split_whitespace();
                if let (Some(a), Some(b)) = (parts.next(), parts.next())
                    && let (Ok(pgid), Ok(desc)) = (a.parse::<i32>(), b.parse::<i32>())
                {
                    let _ = pids_tx.send((pgid, desc));
                }
            }
        }));

        let mut run_fut = Box::pin(run(
            Path::new("/bin/sh"),
            &["-c", "sleep 30 & echo $$ $!; wait"],
            &opts,
        ));

        let (pgid, descendant_pid) = tokio::select! {
            res = &mut run_fut => panic!("run unexpectedly completed before drop: {res:?}"),
            pids = pids_rx.recv() => pids.expect("should receive child and descendant pids"),
        };

        // Drop the in-flight future; ProcessGroupGuard should SIGKILL -pgid immediately.
        drop(run_fut);

        let deadline = Instant::now() + Duration::from_secs(2);
        while has_process_group(pgid) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !has_process_group(pgid),
            "process group -{pgid} (descendant {descendant_pid}) still alive after future drop"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn decodes_multibyte_utf8_split_across_4096_byte_boundary_on_stdout_and_stderr() {
        let env = create_env(None);
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_cb = Arc::clone(&captured);

        let mut opts = RunOptions::new(std::env::temp_dir(), env);
        opts.limit = 32_768;
        opts.on_output = Some(Arc::new(move |chunk: &str| {
            captured_cb.lock().unwrap().push_str(chunk);
        }));

        // 4095 ASCII bytes + 4-byte emoji 🌍 splits across the 4096-byte read buffer boundary
        // (1 byte at the end of chunk 1, 3 bytes at the start of chunk 2).
        // Repeat for stderr with a 3-byte € character split across byte 4096 (2 + 1 bytes).
        let stdout_expected = format!("{}🌍end-out", "a".repeat(4095));
        let stderr_expected = format!("{}€end-err", "b".repeat(4094));

        let dir = std::env::temp_dir().join(format!("cordis-pm-utf8-split-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out_file = dir.join("out.bin");
        let err_file = dir.join("err.bin");
        std::fs::write(&out_file, stdout_expected.as_bytes()).unwrap();
        std::fs::write(&err_file, stderr_expected.as_bytes()).unwrap();

        let script = format!(
            "cat '{}' && cat '{}' >&2",
            out_file.display(),
            err_file.display()
        );
        let res = run(Path::new("/bin/sh"), &["-c", &script], &opts)
            .await
            .unwrap();

        let _ = std::fs::remove_dir_all(&dir);

        assert!(!res.stdout.contains('\u{FFFD}'));
        assert!(!res.output.contains('\u{FFFD}'));
        assert_eq!(res.stdout, stdout_expected);
        assert!(res.output.contains(&stdout_expected));
        assert!(res.output.contains(&stderr_expected));

        let streamed = captured.lock().unwrap().clone();
        assert!(!streamed.contains('\u{FFFD}'));
        assert!(streamed.contains(&stdout_expected));
        assert!(streamed.contains(&stderr_expected));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_with_status_captures_stdout_stderr_separately_and_preserves_exit_code() {
        let env = create_env(None);
        let mut opts = RunOptions::new(std::env::temp_dir(), env);
        opts.limit = 64;

        let out = run_with_status(
            Path::new("/bin/sh"),
            &[
                "-c",
                "printf '{\"a\":1}' && printf 'warning on stderr' >&2 && exit 1",
            ],
            &opts,
        )
        .await
        .unwrap();

        assert_eq!(out.code, Some(1));
        assert_eq!(out.stdout, "{\"a\":1}");
        assert_eq!(out.stderr, "warning on stderr");
        assert!(out.output.contains("{\"a\":1}"));
        assert!(out.output.contains("warning on stderr"));
    }
}
