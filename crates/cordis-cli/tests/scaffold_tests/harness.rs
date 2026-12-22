use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_cordis")
}

pub(crate) fn make_temp_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "cordis-create-test-{prefix}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(crate) struct CliRunResult {
    pub(crate) code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) output: String,
    pub(crate) cwd: PathBuf,
    cleanup: bool,
}

impl Drop for CliRunResult {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = std::fs::remove_dir_all(&self.cwd);
        }
    }
}

pub(crate) struct CliRunOptions<'a> {
    pub(crate) cwd: PathBuf,
    pub(crate) cleanup: bool,
    pub(crate) args: &'a [&'a str],
    pub(crate) stdin_data: Option<&'a str>,
    pub(crate) extra_env: &'a [(&'a str, &'a str)],
}

pub(crate) fn run_cli_with(opts: CliRunOptions<'_>) -> CliRunResult {
    let mut cmd = Command::new(bin_path());
    cmd.current_dir(&opts.cwd)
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
        cwd: opts.cwd,
        cleanup: opts.cleanup,
    }
}

pub(crate) fn run_cli(args: &[&str], stdin_data: Option<&str>) -> CliRunResult {
    let cwd = make_temp_dir("run");
    run_cli_with(CliRunOptions {
        cwd,
        cleanup: true,
        args,
        stdin_data,
        extra_env: &[],
    })
}
