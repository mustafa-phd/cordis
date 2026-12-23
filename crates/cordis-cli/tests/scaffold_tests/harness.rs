use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_cordis")
}

pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-create-test-{prefix}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl std::ops::Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) struct CliRunResult {
    pub(crate) code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) output: String,
    pub(crate) cwd: PathBuf,
    _owned_dir: Option<TempDir>,
}

pub(crate) struct CliRunOptions<'a> {
    pub(crate) cwd: &'a Path,
    pub(crate) args: &'a [&'a str],
    pub(crate) stdin_data: Option<&'a str>,
    pub(crate) extra_env: &'a [(&'a str, &'a str)],
}

pub(crate) fn run_cli_with(opts: CliRunOptions<'_>) -> CliRunResult {
    let mut cmd = Command::new(bin_path());
    cmd.current_dir(opts.cwd)
        .arg("new")
        .args(opts.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (k, v) in opts.extra_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().unwrap();
    if let Some(mut stdin) = child.stdin.take()
        && let Some(data) = opts.stdin_data
    {
        let _ = stdin.write_all(data.as_bytes());
    }
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let output = format!("{stdout}{stderr}");
    CliRunResult {
        code,
        stdout,
        stderr,
        output,
        cwd: opts.cwd.to_path_buf(),
        _owned_dir: None,
    }
}

pub(crate) fn run_cli(args: &[&str], stdin_data: Option<&str>) -> CliRunResult {
    let dir = TempDir::new("run");
    let mut res = run_cli_with(CliRunOptions {
        cwd: &dir,
        args,
        stdin_data,
        extra_env: &[],
    });
    res._owned_dir = Some(dir);
    res
}
