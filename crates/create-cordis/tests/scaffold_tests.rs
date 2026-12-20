#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use create_cordis::{
    parse_args, parse_pinned_yarn_version, parse_user_agent, stage_yarn_bin,
    update_package_json_str, ScaffoldOptions, StageYarnAgent, StageYarnOptions,
};
use flate2::write::GzEncoder;
use flate2::Compression;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_create-cordis")
}

fn make_temp_dir(prefix: &str) -> PathBuf {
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

fn make_tgz(files: &[(&str, &str)]) -> Vec<u8> {
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar_builder = tar::Builder::new(encoder);
    for (name, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar_builder
            .append_data(&mut header, format!("package/{name}"), content.as_bytes())
            .unwrap();
    }
    let encoder = tar_builder.into_inner().unwrap();
    encoder.finish().unwrap()
}

#[derive(Clone)]
enum MockAction {
    Ok(Vec<u8>),
    Status(u16, &'static str, Vec<u8>),
    NoContent,
    HangHeaders,
    PartialBodyHang(Vec<u8>),
    PartialBodyDrop(Vec<u8>),
}

struct MockRegistry {
    url: String,
    _handle: std::thread::JoinHandle<()>,
}

impl MockRegistry {
    fn start(routes: BTreeMap<String, MockAction>) -> Self {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let url = format!("http://127.0.0.1:{}", addr.port());
        let url_for_thread = url.clone();
        std_listener.set_nonblocking(true).unwrap();

        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TcpListener::from_std(std_listener).unwrap();
                let routes = Arc::new(routes);
                while let Ok((mut stream, _)) = listener.accept().await {
                    let routes = Arc::clone(&routes);
                    let base_url = url_for_thread.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = match stream.read(&mut buf).await {
                            Ok(n) if n > 0 => n,
                            _ => return,
                        };
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/")
                            .to_string();

                        let action = routes.get(&path).cloned().unwrap_or_else(|| {
                            if path == "/@cordisjs/boilerplate" {
                                let body = serde_json::json!({
                                    "dist-tags": { "latest": "1.0.0" },
                                    "versions": {
                                        "1.0.0": {
                                            "dist": { "tarball": format!("{base_url}/pkg.tgz") }
                                        }
                                    }
                                })
                                .to_string()
                                .into_bytes();
                                MockAction::Ok(body)
                            } else if path == "/@yarnpkg/cli-dist" {
                                let body = serde_json::json!({
                                    "dist-tags": { "latest": "9.9.9" }
                                })
                                .to_string()
                                .into_bytes();
                                MockAction::Ok(body)
                            } else {
                                MockAction::Status(404, "Not Found", b"not found".to_vec())
                            }
                        });

                        match action {
                            MockAction::Ok(body) => {
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(&body).await;
                            }
                            MockAction::Status(code, reason, body) => {
                                let header = format!(
                                    "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(&body).await;
                            }
                            MockAction::NoContent => {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                                    .await;
                            }
                            MockAction::HangHeaders => {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                            }
                            MockAction::PartialBodyHang(partial) => {
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    partial.len() + 5000
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(&partial).await;
                                let _ = stream.flush().await;
                                tokio::time::sleep(Duration::from_secs(30)).await;
                            }
                            MockAction::PartialBodyDrop(partial) => {
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    partial.len() + 5000
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(&partial).await;
                                let _ = stream.flush().await;
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                drop(stream);
                            }
                        }
                    });
                }
            });
        });

        Self {
            url,
            _handle: handle,
        }
    }
}

struct CliRunResult {
    code: i32,
    stdout: String,
    stderr: String,
    output: String,
    cwd: PathBuf,
    cleanup: bool,
}

impl Drop for CliRunResult {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = std::fs::remove_dir_all(&self.cwd);
        }
    }
}

struct CliRunOptions<'a> {
    cwd: PathBuf,
    cleanup: bool,
    registry: Option<&'a str>,
    args: &'a [&'a str],
    timeout_ms: Option<u64>,
    user_agent: &'a str,
    stdin_data: Option<&'a str>,
    extra_env: &'a [(&'a str, &'a str)],
}

fn run_cli_with(opts: CliRunOptions<'_>) -> CliRunResult {
    let cache_dir = make_temp_dir("cache");

    let mut cmd = Command::new(bin_path());
    cmd.current_dir(&opts.cwd)
        .args(opts.args)
        .env("npm_config_user_agent", opts.user_agent)
        .env("XDG_CACHE_HOME", &cache_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(reg) = opts.registry {
        cmd.env("npm_config_registry", reg);
    } else {
        cmd.env_remove("npm_config_registry");
    }
    if let Some(ms) = opts.timeout_ms {
        cmd.env("CREATE_CORDIS_TIMEOUT_MS", ms.to_string());
    } else {
        cmd.env_remove("CREATE_CORDIS_TIMEOUT_MS");
    }
    for (k, v) in opts.extra_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        if let Some(data) = opts.stdin_data {
            let _ = stdin.write_all(data.as_bytes());
        }
    }
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_dir_all(&cache_dir);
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

fn run_cli(
    registry: Option<&str>,
    args: &[&str],
    timeout_ms: Option<u64>,
    user_agent: &str,
    stdin_data: Option<&str>,
) -> CliRunResult {
    let cwd = make_temp_dir("run");
    run_cli_with(CliRunOptions {
        cwd,
        cleanup: true,
        registry,
        args,
        timeout_ms,
        user_agent,
        stdin_data,
        extra_env: &[],
    })
}

#[test]
fn scaffolds_default_template_and_prod_flag() {
    let tgz = make_tgz(&[(
        "package.json",
        r#"{"name":"template","workspaces":["packages/*"],"devDependencies":{"vitest":"^4.0.0"}}"#,
    )]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tgz));
    let reg = MockRegistry::start(routes);

    let res = run_cli(
        Some(&reg.url),
        &[
            "myapp",
            "--template",
            "@cordisjs/boilerplate",
            "--yes",
            "--prod",
        ],
        None,
        "npm/10.0.0 node/v22.0.0",
        None,
    );
    assert_eq!(res.code, 0, "output: {}", res.output);
    assert!(res.output.contains("Done."));
    let pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(res.cwd.join("myapp/package.json")).unwrap())
            .unwrap();
    assert_eq!(pkg["name"], "myapp");
    assert!(pkg.get("workspaces").is_none());
    assert!(pkg.get("devDependencies").is_none());
}

#[test]
fn reports_registry_and_template_errors() {
    let reg = MockRegistry::start(BTreeMap::new());

    // Registry without scheme
    let r = run_cli(
        Some("localhost:4873"),
        &["myapp", "--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r
        .output
        .contains("error invalid npm registry localhost:4873"));

    // Unknown dist-tag
    let r = run_cli(
        Some(&reg.url),
        &["myapp", "--yes", "--ref", "nonexistent-tag-xyz"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r
        .output
        .contains("error no tarball for nonexistent-tag-xyz"));

    // Failed tarball 404
    let r = run_cli(
        Some(&reg.url),
        &["myapp", "--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r.output.contains(&format!(
        "error request failed with status code 404 Not Found from {}/pkg.tgz",
        reg.url
    )));

    // Empty --mirror
    let r = run_cli(
        Some(&reg.url),
        &["myapp", "--yes", "--mirror"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r.output.contains("error invalid npm registry"));
}

#[test]
fn reports_invalid_json_tarball_204_and_missing_package_json() {
    // Missing package.json
    let tgz_no_pkg = make_tgz(&[("README.md", "# template")]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tgz_no_pkg));
    let reg = MockRegistry::start(routes);
    let r = run_cli(
        Some(&reg.url),
        &["myapp", "--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r
        .output
        .contains("error invalid package.json from @cordisjs/boilerplate"));

    // Invalid registry JSON
    let mut routes2 = BTreeMap::new();
    routes2.insert(
        "/@cordisjs/boilerplate".to_string(),
        MockAction::Ok(b"not json".to_vec()),
    );
    let reg2 = MockRegistry::start(routes2);
    let r = run_cli(
        Some(&reg2.url),
        &["myapp", "--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r.output.contains(&format!(
        "error invalid registry response from {}/@cordisjs/boilerplate",
        reg2.url
    )));

    // Invalid tarball
    let mut routes3 = BTreeMap::new();
    routes3.insert(
        "/pkg.tgz".to_string(),
        MockAction::Ok(b"not a tarball".to_vec()),
    );
    let reg3 = MockRegistry::start(routes3);
    let r = run_cli(
        Some(&reg3.url),
        &["myapp", "--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r
        .output
        .contains(&format!("error invalid tarball from {}/pkg.tgz", reg3.url)));

    // 204 no body
    let mut routes4 = BTreeMap::new();
    routes4.insert("/pkg.tgz".to_string(), MockAction::NoContent);
    let reg4 = MockRegistry::start(routes4);
    let r = run_cli(
        Some(&reg4.url),
        &["myapp", "--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r
        .output
        .contains(&format!("error invalid tarball from {}/pkg.tgz", reg4.url)));
}

#[test]
fn reports_header_timeout_body_timeout_and_dropped_download() {
    // Header timeout
    let mut routes1 = BTreeMap::new();
    routes1.insert(
        "/@cordisjs/boilerplate".to_string(),
        MockAction::HangHeaders,
    );
    let reg1 = MockRegistry::start(routes1);
    let r = run_cli(
        Some(&reg1.url),
        &["myapp", "--template", "@cordisjs/boilerplate", "--yes"],
        Some(400),
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r.output.contains(&format!(
        "error timed out waiting for {}/@cordisjs/boilerplate",
        reg1.url
    )));

    // Body timeout on registry JSON
    let mut routes2 = BTreeMap::new();
    routes2.insert(
        "/@cordisjs/boilerplate".to_string(),
        MockAction::PartialBodyHang(b"{".to_vec()),
    );
    let reg2 = MockRegistry::start(routes2);
    let r = run_cli(
        Some(&reg2.url),
        &["myapp", "--template", "@cordisjs/boilerplate", "--yes"],
        Some(400),
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r.output.contains(&format!(
        "error timed out downloading {}/@cordisjs/boilerplate",
        reg2.url
    )));

    // Body drop on tarball
    let mut routes3 = BTreeMap::new();
    routes3.insert(
        "/pkg.tgz".to_string(),
        MockAction::PartialBodyDrop(vec![0u8; 2000]),
    );
    let reg3 = MockRegistry::start(routes3);
    let r = run_cli(
        Some(&reg3.url),
        &["myapp", "--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 1);
    assert!(r
        .output
        .contains(&format!("error unable to download {}/pkg.tgz", reg3.url)));
}

#[test]
fn help_version_flags_mirror_git_and_eof_prompt() {
    for flag in ["--help", "-h"] {
        let r = run_cli(None, &[flag], None, "npm/10.0.0", None);
        assert_eq!(r.code, 0);
        assert!(r
            .output
            .contains("Usage: create-cordis [options] [project-name]"));
        for opt in [
            "--forced",
            "--git",
            "--help",
            "--mirror",
            "--prod",
            "--ref",
            "--template",
            "--version",
            "--yes",
        ] {
            assert!(r.output.contains(opt));
        }
    }

    for flag in ["--version", "-v"] {
        let r = run_cli(None, &[flag], None, "npm/10.0.0", None);
        assert_eq!(r.code, 0);
        assert_eq!(r.output.trim(), env!("CARGO_PKG_VERSION"));
    }

    // EOF on project name prompt exits 0 without creating directories
    let r = run_cli(None, &[], None, "npm/10.0.0", Some(""));
    assert_eq!(r.code, 0);
    assert!(!r.cwd.join("cordis-app").exists());

    // Boolean flag -y does not consume positional project name, --mirror overrides registry, --git initializes .git
    let tgz = make_tgz(&[("package.json", r#"{"name":"template"}"#)]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tgz));
    let mirror = MockRegistry::start(routes);

    let r = run_cli(
        Some("http://127.0.0.1:1"),
        &["-y", "myapp", "-m", &mirror.url, "--git"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 0, "output: {}", r.output);
    assert!(r
        .output
        .contains(&format!("Registry server: {}", mirror.url)));
    assert!(r.output.contains("Initializing git repository ..."));
    assert!(r.cwd.join("myapp/.git").is_dir());
}

#[ntex::test]
async fn yarn_staging_all_five_rules_and_shared_cache() {
    let yarn_tgz = make_tgz(&[("bin/yarn.js", "console.log('yarn')")]);
    let mut routes = BTreeMap::new();
    routes.insert(
        "/@yarnpkg/cli-dist/-/cli-dist-9.9.9.tgz".to_string(),
        MockAction::Ok(yarn_tgz.clone()),
    );
    routes.insert(
        "/@yarnpkg/cli-dist/-/cli-dist-4.5.0.tgz".to_string(),
        MockAction::Ok(yarn_tgz),
    );
    let reg = MockRegistry::start(routes);

    let base = make_temp_dir("yarn-rules");
    let cache_dir = base.join("cache");
    let temp_dir = base.join("temp");

    // Rule 1: packageManager set -> no-op
    let dir1 = base.join("rule1");
    std::fs::create_dir_all(&dir1).unwrap();
    std::fs::write(
        dir1.join("package.json"),
        r#"{"name":"r1","packageManager":"yarn@4.0.0"}"#,
    )
    .unwrap();
    stage_yarn_bin(&StageYarnOptions {
        root_dir: dir1.clone(),
        registry: reg.url.clone(),
        agent: Some(StageYarnAgent {
            name: "yarn".into(),
            version: Some("1.22.19".into()),
        }),
        cache_dir: cache_dir.clone(),
        temp_dir: temp_dir.clone(),
        timeout: None,
    })
    .await
    .unwrap();
    assert!(!dir1.join(".yarn").exists());

    // Rule 2: non-yarn agent -> no-op
    let dir2 = base.join("rule2");
    std::fs::create_dir_all(&dir2).unwrap();
    std::fs::write(dir2.join("package.json"), r#"{"name":"r2"}"#).unwrap();
    stage_yarn_bin(&StageYarnOptions {
        root_dir: dir2.clone(),
        registry: reg.url.clone(),
        agent: Some(StageYarnAgent {
            name: "npm".into(),
            version: Some("10.0.0".into()),
        }),
        cache_dir: cache_dir.clone(),
        temp_dir: temp_dir.clone(),
        timeout: None,
    })
    .await
    .unwrap();
    assert!(!dir2.join(".yarn").exists());

    // Rule 3: pinned yarnPath missing -> fetches exact version 4.5.0
    let dir3 = base.join("rule3");
    std::fs::create_dir_all(&dir3).unwrap();
    std::fs::write(dir3.join("package.json"), r#"{"name":"r3"}"#).unwrap();
    std::fs::write(
        dir3.join(".yarnrc.yml"),
        "yarnPath: .yarn/releases/yarn-4.5.0.cjs\n",
    )
    .unwrap();
    stage_yarn_bin(&StageYarnOptions {
        root_dir: dir3.clone(),
        registry: reg.url.clone(),
        agent: Some(StageYarnAgent {
            name: "yarn".into(),
            version: Some("4.0.0".into()),
        }),
        cache_dir: cache_dir.clone(),
        temp_dir: temp_dir.clone(),
        timeout: None,
    })
    .await
    .unwrap();
    assert!(dir3.join(".yarn/releases/yarn-4.5.0.cjs").exists());
    assert!(cache_dir.join("yarn-4.5.0.cjs").exists());

    // Rule 4: yarn 1.x without yarnPath -> fetches latest (9.9.9) and writes .yarnrc.yml
    let dir4 = base.join("rule4");
    std::fs::create_dir_all(&dir4).unwrap();
    std::fs::write(dir4.join("package.json"), r#"{"name":"r4"}"#).unwrap();
    stage_yarn_bin(&StageYarnOptions {
        root_dir: dir4.clone(),
        registry: reg.url.clone(),
        agent: Some(StageYarnAgent {
            name: "yarn".into(),
            version: Some("1.22.19".into()),
        }),
        cache_dir: cache_dir.clone(),
        temp_dir: temp_dir.clone(),
        timeout: None,
    })
    .await
    .unwrap();
    assert!(dir4.join(".yarn/releases/yarn-9.9.9.cjs").exists());
    let rc4 = std::fs::read_to_string(dir4.join(".yarnrc.yml")).unwrap();
    assert!(rc4.contains(".yarn/releases/yarn-9.9.9.cjs"));

    // Rule 5: yarn 4.x without yarnPath -> no-op
    let dir5 = base.join("rule5");
    std::fs::create_dir_all(&dir5).unwrap();
    std::fs::write(dir5.join("package.json"), r#"{"name":"r5"}"#).unwrap();
    stage_yarn_bin(&StageYarnOptions {
        root_dir: dir5.clone(),
        registry: reg.url.clone(),
        agent: Some(StageYarnAgent {
            name: "yarn".into(),
            version: Some("4.14.1".into()),
        }),
        cache_dir: cache_dir.clone(),
        temp_dir: temp_dir.clone(),
        timeout: None,
    })
    .await
    .unwrap();
    assert!(!dir5.join(".yarn").exists());

    // Shared cache hit: even with an unreachable registry, Rule 3 succeeds from cache!
    let dir_cached = base.join("cached");
    std::fs::create_dir_all(&dir_cached).unwrap();
    std::fs::write(dir_cached.join("package.json"), r#"{"name":"rc"}"#).unwrap();
    std::fs::write(
        dir_cached.join(".yarnrc.yml"),
        "yarnPath: .yarn/releases/yarn-4.5.0.cjs\n",
    )
    .unwrap();
    stage_yarn_bin(&StageYarnOptions {
        root_dir: dir_cached.clone(),
        registry: "http://127.0.0.1:1".to_string(),
        agent: Some(StageYarnAgent {
            name: "yarn".into(),
            version: Some("4.0.0".into()),
        }),
        cache_dir: cache_dir.clone(),
        temp_dir: temp_dir.clone(),
        timeout: None,
    })
    .await
    .unwrap();
    assert!(dir_cached.join(".yarn/releases/yarn-4.5.0.cjs").exists());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn pure_helpers_and_postcard_round_trip() {
    let args = parse_args(["-y", "myapp", "--mirror", "http://a", "-m", "http://b"]);
    assert!(args.yes);
    assert_eq!(args.project.as_deref(), Some("myapp"));
    assert_eq!(args.mirror.as_deref(), Some("http://b"));

    assert_eq!(
        parse_user_agent("yarn/1.22.19 npm/? node/v22.0.0"),
        Some(StageYarnAgent {
            name: "yarn".into(),
            version: Some("1.22.19".into()),
        })
    );
    assert_eq!(
        parse_pinned_yarn_version(".yarn/releases/yarn-4.14.1.cjs"),
        Some("4.14.1")
    );
    assert_eq!(parse_pinned_yarn_version(".yarn/custom.cjs"), None);

    let updated = update_package_json_str(
        r#"{"name":"tpl","workspaces":["a"],"devDependencies":{"x":"1"}}"#,
        "demo",
        true,
    )
    .unwrap();
    assert!(updated.ends_with('\n'));
    let parsed: serde_json::Value = serde_json::from_str(&updated).unwrap();
    assert_eq!(parsed["name"], "demo");
    assert!(parsed.get("workspaces").is_none());
    assert!(parsed.get("devDependencies").is_none());

    let opts = ScaffoldOptions::default();
    let bytes = opts.to_postcard().unwrap();
    assert_eq!(ScaffoldOptions::from_postcard(&bytes).unwrap(), opts);
    let _ = Path::new(".");
}

#[test]
fn package_json_output_matches_shared_json_parity_fixture() {
    #[derive(serde::Deserialize)]
    struct FixtureCase {
        name: String,
        input: String,
        project: String,
        prod: bool,
        expected: serde_json::Value,
    }

    let raw = include_str!("fixtures/package_json_parity.json");
    let cases: Vec<FixtureCase> = serde_json::from_str(raw).unwrap();
    for case in cases {
        let updated = update_package_json_str(&case.input, &case.project, case.prod).unwrap();
        assert!(
            updated.ends_with('\n'),
            "missing trailing newline in case: {}",
            case.name
        );
        let parsed: serde_json::Value = serde_json::from_str(&updated).unwrap();
        assert_eq!(parsed, case.expected, "mismatch in case: {}", case.name);
    }
}

fn test_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

struct MockHttpsRegistry {
    url: String,
    cert_der: Vec<u8>,
    _handle: std::thread::JoinHandle<()>,
}

impl MockHttpsRegistry {
    fn start(routes: BTreeMap<String, MockAction>) -> Self {
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ])
        .unwrap();
        let cert_der = certified.cert.der().to_vec();
        let key_der = certified.signing_key.serialize_der();

        let server_config = rustls::ServerConfig::builder_with_provider(test_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
                ),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let url = format!("https://127.0.0.1:{}", addr.port());
        let url_for_thread = url.clone();
        std_listener.set_nonblocking(true).unwrap();

        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TcpListener::from_std(std_listener).unwrap();
                let routes = Arc::new(routes);
                while let Ok((tcp_stream, _)) = listener.accept().await {
                    let routes = Arc::clone(&routes);
                    let base_url = url_for_thread.clone();
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(mut stream) = acceptor.accept(tcp_stream).await else {
                            return;
                        };
                        let mut buf = [0u8; 4096];
                        let n = match stream.read(&mut buf).await {
                            Ok(n) if n > 0 => n,
                            _ => return,
                        };
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/")
                            .to_string();

                        let action = routes.get(&path).cloned().unwrap_or_else(|| {
                            if path == "/@cordisjs/boilerplate" {
                                let body = serde_json::json!({
                                    "dist-tags": { "latest": "1.0.0" },
                                    "versions": {
                                        "1.0.0": {
                                            "dist": { "tarball": format!("{base_url}/pkg.tgz") }
                                        }
                                    }
                                })
                                .to_string()
                                .into_bytes();
                                MockAction::Ok(body)
                            } else {
                                MockAction::Status(404, "Not Found", b"not found".to_vec())
                            }
                        });

                        match action {
                            MockAction::Ok(body) => {
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(&body).await;
                                let _ = stream.shutdown().await;
                            }
                            MockAction::Status(code, reason, body) => {
                                let header = format!(
                                    "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(&body).await;
                                let _ = stream.shutdown().await;
                            }
                            _ => {}
                        }
                    });
                }
            });
        });

        Self {
            url,
            cert_der,
            _handle: handle,
        }
    }

    fn trusted_client_config(&self) -> rustls::ClientConfig {
        let mut root_store = rustls::RootCertStore::empty();
        root_store
            .add(rustls::pki_types::CertificateDer::from(
                self.cert_der.clone(),
            ))
            .unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(test_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config
    }
}

#[ntex::test]
async fn https_registry_fetch_succeeds_with_trusted_cert_and_rejects_untrusted() {
    let tgz = make_tgz(&[("package.json", r#"{"name":"https-tpl"}"#)]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tgz.clone()));
    let reg = MockHttpsRegistry::start(routes);

    // Trusted self-signed certificate: metadata JSON and tarball fetches both succeed over HTTPS.
    let meta_url = format!("{}/@cordisjs/boilerplate", reg.url);
    let meta_bytes = create_cordis::http::get_bytes_with_tls(
        &meta_url,
        Some(Duration::from_secs(5)),
        reg.trusted_client_config(),
    )
    .await
    .expect("HTTPS metadata fetch should succeed with trusted cert");
    let meta: serde_json::Value = serde_json::from_slice(&meta_bytes).unwrap();
    let tarball_url = meta["versions"]["1.0.0"]["dist"]["tarball"]
        .as_str()
        .unwrap();
    assert!(tarball_url.starts_with("https://"));

    let fetched_tgz = create_cordis::http::get_bytes_with_tls(
        tarball_url,
        Some(Duration::from_secs(5)),
        reg.trusted_client_config(),
    )
    .await
    .expect("HTTPS tarball fetch should succeed with trusted cert");
    assert_eq!(fetched_tgz, tgz);

    // Production default root store: untrusted self-signed cert must fail cleanly as Unreachable.
    let err = create_cordis::http::get_bytes(&meta_url, Some(Duration::from_secs(5)))
        .await
        .expect_err("HTTPS fetch must reject untrusted self-signed certificate");
    assert!(
        matches!(err, create_cordis::http::HttpError::Unreachable(_)),
        "expected HttpError::Unreachable for untrusted cert, got: {err:?}"
    );
}

#[ntex::test]
async fn yarn_staging_preserves_existing_keys_and_handles_yaml_edge_cases() {
    let yarn_tgz = make_tgz(&[("bin/yarn.js", "console.log('yarn')")]);
    let mut routes = BTreeMap::new();
    routes.insert(
        "/@yarnpkg/cli-dist/-/cli-dist-9.9.9.tgz".to_string(),
        MockAction::Ok(yarn_tgz),
    );
    let reg = MockRegistry::start(routes);

    let base = make_temp_dir("yarn-yaml-edges");
    let cache_dir = base.join("cache");
    let temp_dir = base.join("temp");
    let yarn1_agent = Some(StageYarnAgent {
        name: "yarn".into(),
        version: Some("1.22.19".into()),
    });

    // 1. Existing sibling keys in .yarnrc.yml are preserved in order when Rule 4 inserts yarnPath.
    let dir_sibling = base.join("sibling");
    std::fs::create_dir_all(&dir_sibling).unwrap();
    std::fs::write(dir_sibling.join("package.json"), r#"{"name":"sibling"}"#).unwrap();
    std::fs::write(
        dir_sibling.join(".yarnrc.yml"),
        "nodeLinker: node-modules\nenableTelemetry: false\n",
    )
    .unwrap();
    stage_yarn_bin(&StageYarnOptions {
        root_dir: dir_sibling.clone(),
        registry: reg.url.clone(),
        agent: yarn1_agent.clone(),
        cache_dir: cache_dir.clone(),
        temp_dir: temp_dir.clone(),
        timeout: None,
    })
    .await
    .unwrap();
    assert!(dir_sibling.join(".yarn/releases/yarn-9.9.9.cjs").exists());
    let rc_sibling = std::fs::read_to_string(dir_sibling.join(".yarnrc.yml")).unwrap();
    let idx_linker = rc_sibling
        .find("nodeLinker: node-modules")
        .expect("nodeLinker key preserved");
    let idx_telemetry = rc_sibling
        .find("enableTelemetry: false")
        .expect("enableTelemetry key preserved");
    let idx_yarn_path = rc_sibling
        .find("yarnPath: .yarn/releases/yarn-9.9.9.cjs")
        .expect("yarnPath key inserted");
    assert!(idx_linker < idx_telemetry && idx_telemetry < idx_yarn_path);

    // 2. Empty and comment-only .yarnrc.yml files parse to Null and initialize an empty object.
    for (name, initial) in [("empty", ""), ("comment-only", "# yarn config\n")] {
        let dir = base.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("package.json"), r#"{"name":"empty"}"#).unwrap();
        std::fs::write(dir.join(".yarnrc.yml"), initial).unwrap();
        stage_yarn_bin(&StageYarnOptions {
            root_dir: dir.clone(),
            registry: reg.url.clone(),
            agent: yarn1_agent.clone(),
            cache_dir: cache_dir.clone(),
            temp_dir: temp_dir.clone(),
            timeout: None,
        })
        .await
        .unwrap();
        assert!(dir.join(".yarn/releases/yarn-9.9.9.cjs").exists());
        let rc = std::fs::read_to_string(dir.join(".yarnrc.yml")).unwrap();
        assert!(rc.contains(".yarn/releases/yarn-9.9.9.cjs"));
    }

    // 3. Malformed YAML, non-mapping roots, and non-string yarnPath are silent no-ops.
    for (name, content) in [
        ("malformed", "nodeLinker: [unclosed\n"),
        ("seq-root", "- item1\n- item2\n"),
        ("scalar-root", "just-a-scalar\n"),
        ("non-string-yarn-path", "yarnPath: 12345\n"),
    ] {
        let dir = base.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("package.json"), r#"{"name":"noop"}"#).unwrap();
        std::fs::write(dir.join(".yarnrc.yml"), content).unwrap();
        stage_yarn_bin(&StageYarnOptions {
            root_dir: dir.clone(),
            registry: reg.url.clone(),
            agent: yarn1_agent.clone(),
            cache_dir: cache_dir.clone(),
            temp_dir: temp_dir.clone(),
            timeout: None,
        })
        .await
        .unwrap();
        assert!(
            !dir.join(".yarn").exists(),
            "case {name} should be a silent no-op"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(".yarnrc.yml")).unwrap(),
            content,
            "case {name} should leave .yarnrc.yml untouched"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn help_lists_new_ci_flags_and_unknown_or_invalid_flags_fail_on_stderr() {
    for flag in ["--help", "-h"] {
        let r = run_cli(None, &[flag], None, "npm/10.0.0", None);
        assert_eq!(r.code, 0);
        assert!(r.stdout.contains("--dry-run"));
        assert!(r.stdout.contains("--force"));
        assert!(r.stdout.contains("--overwrite"));
        assert!(r.stdout.contains("rust-server"));
        assert!(r.stdout.contains("wasm-plugin"));
        assert!(r.stdout.contains("ts-app"));
        assert!(r.stdout.contains("--pm, --package-manager <pm>"));
        assert!(r.stdout.contains("--skip-install"));
    }

    // Unknown long flag
    let r = run_cli(None, &["--unknown-flag"], None, "npm/10.0.0", None);
    assert_eq!(r.code, 1);
    assert!(
        r.stderr.contains("error unknown option --unknown-flag"),
        "stderr: {}",
        r.stderr
    );

    // Unknown short flag
    let r = run_cli(None, &["-z"], None, "npm/10.0.0", None);
    assert_eq!(r.code, 1);
    assert!(
        r.stderr.contains("error unknown option -z"),
        "stderr: {}",
        r.stderr
    );

    // Unsupported package manager
    let r = run_cli(None, &["--pm", "invalid"], None, "npm/10.0.0", None);
    assert_eq!(r.code, 1);
    assert!(
        r.stderr
            .contains("error unsupported package manager invalid. Supported: npm, yarn, pnpm, bun"),
        "stderr: {}",
        r.stderr
    );

    // Missing value for --pm
    let r = run_cli(None, &["--pm"], None, "npm/10.0.0", None);
    assert_eq!(r.code, 1);
    assert!(
        r.stderr
            .contains("error unsupported package manager. Supported: npm, yarn, pnpm, bun"),
        "stderr: {}",
        r.stderr
    );
}

#[test]
fn yes_and_empty_enter_default_to_cordis_app_and_print_next_steps() {
    let tgz = make_tgz(&[("package.json", r#"{"name":"template"}"#)]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tgz));
    let reg = MockRegistry::start(routes);

    // --yes without positional name picks cordis-app without reading stdin and prints next steps
    let r = run_cli(
        Some(&reg.url),
        &["--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r.code, 0, "output: {}", r.output);
    let pkg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(r.cwd.join("cordis-app/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(pkg["name"], "cordis-app");
    assert!(r.stdout.contains("You can start it later by:"));
    assert!(r.stdout.contains("cd cordis-app"));
    assert!(r.stdout.contains("npm install"));
    assert!(r.stdout.contains("npm run start"));

    // Interactive empty Enter selects cordis-app
    let r2 = run_cli(
        Some(&reg.url),
        &["--template", "@cordisjs/boilerplate", "--skip-install"],
        None,
        "npm/10.0.0",
        Some("\n"),
    );
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    assert!(r2.stdout.contains("Project name (cordis-app): "));
    let pkg2: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(r2.cwd.join("cordis-app/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(pkg2["name"], "cordis-app");
    assert!(r2.stdout.contains("npm install"));
    assert!(r2.stdout.contains("npm run start"));
}

#[test]
fn prepare_dir_safety_guards_and_git_preservation() {
    let tgz = make_tgz(&[("package.json", r#"{"name":"template"}"#)]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tgz));
    let reg = MockRegistry::start(routes);

    // 1. Directory containing only .git is treated as empty without --forced
    let cwd1 = make_temp_dir("git-only");
    let git_dir = cwd1.join("my-app/.git");
    std::fs::create_dir_all(&git_dir).unwrap();
    std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let r1 = run_cli_with(CliRunOptions {
        cwd: cwd1,
        cleanup: true,
        registry: Some(&reg.url),
        args: &["my-app", "--template", "@cordisjs/boilerplate", "--yes"],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    assert_eq!(
        std::fs::read_to_string(r1.cwd.join("my-app/.git/HEAD")).unwrap(),
        "ref: refs/heads/main\n"
    );
    assert!(r1.cwd.join("my-app/package.json").exists());

    // 2. --yes without --forced refuses to overwrite a non-empty directory
    let cwd2 = make_temp_dir("non-empty-yes");
    std::fs::create_dir_all(cwd2.join("my-app/.git")).unwrap();
    std::fs::write(cwd2.join("my-app/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(cwd2.join("my-app/keep.txt"), "important").unwrap();
    let r2 = run_cli_with(CliRunOptions {
        cwd: cwd2,
        cleanup: true,
        registry: Some(&reg.url),
        args: &["my-app", "--yes"],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r2.code, 1);
    assert!(
        r2.stderr
            .contains("target directory \"my-app\" is not empty. Pass --forced to overwrite."),
        "stderr: {}",
        r2.stderr
    );
    assert_eq!(
        std::fs::read_to_string(r2.cwd.join("my-app/keep.txt")).unwrap(),
        "important"
    );
    assert!(r2.cwd.join("my-app/.git/HEAD").exists());

    // 3. --yes without --forced refuses to overwrite a regular file target
    let cwd3 = make_temp_dir("file-target-yes");
    std::fs::write(cwd3.join("my-file"), "keep-me").unwrap();
    let r3 = run_cli_with(CliRunOptions {
        cwd: cwd3,
        cleanup: true,
        registry: Some(&reg.url),
        args: &["my-file", "--yes"],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r3.code, 1);
    assert!(
        r3.stderr
            .contains("target \"my-file\" is not a directory. Pass --forced to overwrite."),
        "stderr: {}",
        r3.stderr
    );
    assert_eq!(
        std::fs::read_to_string(r3.cwd.join("my-file")).unwrap(),
        "keep-me"
    );

    // 4. --yes --forced clears non-git entries and preserves .git
    let cwd4 = make_temp_dir("forced-preserves-git");
    std::fs::create_dir_all(cwd4.join("my-app/.git")).unwrap();
    std::fs::create_dir_all(cwd4.join("my-app/old-subdir")).unwrap();
    std::fs::write(cwd4.join("my-app/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(cwd4.join("my-app/old.txt"), "stale").unwrap();
    std::fs::write(cwd4.join("my-app/old-subdir/nested.txt"), "stale").unwrap();
    let r4 = run_cli_with(CliRunOptions {
        cwd: cwd4,
        cleanup: true,
        registry: Some(&reg.url),
        args: &[
            "my-app",
            "--template",
            "@cordisjs/boilerplate",
            "--yes",
            "--forced",
        ],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r4.code, 0, "output: {}", r4.output);
    assert!(!r4.cwd.join("my-app/old.txt").exists());
    assert!(!r4.cwd.join("my-app/old-subdir").exists());
    assert_eq!(
        std::fs::read_to_string(r4.cwd.join("my-app/.git/HEAD")).unwrap(),
        "ref: refs/heads/main\n"
    );
    assert!(r4.cwd.join("my-app/package.json").exists());

    // 5. Interactive overwrite confirmation preserves .git; declining exits 0
    let cwd5 = make_temp_dir("interactive-overwrite");
    std::fs::create_dir_all(cwd5.join("my-app/.git")).unwrap();
    std::fs::write(cwd5.join("my-app/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(cwd5.join("my-app/old.txt"), "stale").unwrap();
    let r5_decline = run_cli_with(CliRunOptions {
        cwd: cwd5.clone(),
        cleanup: false,
        registry: Some(&reg.url),
        args: &[
            "my-app",
            "--template",
            "@cordisjs/boilerplate",
            "--skip-install",
        ],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: Some("n\n"),
        extra_env: &[],
    });
    assert_eq!(r5_decline.code, 0);
    assert!(cwd5.join("my-app/old.txt").exists());

    let r5_confirm = run_cli_with(CliRunOptions {
        cwd: cwd5,
        cleanup: true,
        registry: Some(&reg.url),
        args: &[
            "my-app",
            "--template",
            "@cordisjs/boilerplate",
            "--skip-install",
        ],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: Some("y\n"),
        extra_env: &[],
    });
    assert_eq!(r5_confirm.code, 0, "output: {}", r5_confirm.output);
    assert!(!r5_confirm.cwd.join("my-app/old.txt").exists());
    assert!(r5_confirm.cwd.join("my-app/.git/HEAD").exists());
    assert!(r5_confirm.cwd.join("my-app/package.json").exists());

    // 6. Scaffolding into "." does not print `cd .`
    let cwd6 = make_temp_dir("dot-target");
    let r6 = run_cli_with(CliRunOptions {
        cwd: cwd6,
        cleanup: true,
        registry: Some(&reg.url),
        args: &[".", "--template", "@cordisjs/boilerplate", "--yes"],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r6.code, 0, "output: {}", r6.output);
    assert!(r6.cwd.join("package.json").exists());
    assert!(!r6.stdout.contains("  cd "));
}

#[cfg(unix)]
#[test]
fn prepare_dir_surfaces_os_permission_errors_to_stderr() {
    use std::os::unix::fs::PermissionsExt;

    let cwd = make_temp_dir("perm-denied");
    std::fs::set_permissions(&cwd, std::fs::Permissions::from_mode(0o500)).unwrap();

    let r = run_cli_with(CliRunOptions {
        cwd: cwd.clone(),
        cleanup: false,
        registry: Some("http://127.0.0.1:1"),
        args: &["child-app", "--yes"],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[],
    });

    // Restore permissions before assertions so cleanup always succeeds
    std::fs::set_permissions(&cwd, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _ = std::fs::remove_dir_all(&cwd);

    assert_eq!(r.code, 1);
    assert!(
        r.stderr
            .contains("failed to create directory \"child-app\""),
        "stderr: {}",
        r.stderr
    );
    assert!(
        r.stderr.to_ascii_lowercase().contains("permission denied"),
        "expected OS permission error in stderr, got: {}",
        r.stderr
    );
}

#[test]
fn package_name_sanitization_under_yes_and_interactive_prompt() {
    let tgz = make_tgz(&[("package.json", r#"{"name":"template"}"#)]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tgz));
    let reg = MockRegistry::start(routes);

    // Auto-sanitize "My App" -> "my-app" under --yes
    let r1 = run_cli(
        Some(&reg.url),
        &["My App", "--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    let pkg1: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(r1.cwd.join("My App/package.json")).unwrap())
            .unwrap();
    assert_eq!(pkg1["name"], "my-app");

    // Fully invalid characters fall back to cordis-app under --yes
    let r2 = run_cli(
        Some(&reg.url),
        &["___", "--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    let pkg2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(r2.cwd.join("___/package.json")).unwrap())
            .unwrap();
    assert_eq!(pkg2["name"], "cordis-app");

    // Interactive mode rejects invalid entry and accepts sanitized fallback on empty Enter
    let r3 = run_cli(
        Some(&reg.url),
        &[
            "My App",
            "--template",
            "@cordisjs/boilerplate",
            "--skip-install",
        ],
        None,
        "npm/10.0.0",
        Some("Bad Name\n\n"),
    );
    assert_eq!(r3.code, 0, "output: {}", r3.output);
    assert!(
        r3.stderr.contains("Invalid package.json name"),
        "stderr: {}",
        r3.stderr
    );
    let pkg3: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(r3.cwd.join("My App/package.json")).unwrap())
            .unwrap();
    assert_eq!(pkg3["name"], "my-app");
}

#[test]
fn detects_registry_from_home_npmrc_fallback_and_respects_cwd_precedence() {
    let tgz = make_tgz(&[("package.json", r#"{"name":"template"}"#)]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tgz));
    let home_reg = MockRegistry::start(routes.clone());
    let cwd_reg = MockRegistry::start(routes);

    let fake_home = make_temp_dir("fake-home");
    std::fs::write(
        fake_home.join(".npmrc"),
        format!("# user config\nregistry = {}\n", home_reg.url),
    )
    .unwrap();

    // 1. Falls back to ~/.npmrc when npm_config_registry and ./.npmrc are absent
    let cwd1 = make_temp_dir("home-npmrc-cwd");
    let r1 = run_cli_with(CliRunOptions {
        cwd: cwd1,
        cleanup: true,
        registry: None,
        args: &["my-app", "--template", "@cordisjs/boilerplate", "--yes"],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[("HOME", fake_home.to_str().unwrap())],
    });
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    assert!(
        r1.stdout
            .contains(&format!("Registry server: {}", home_reg.url)),
        "stdout: {}",
        r1.stdout
    );

    // 2. ./.npmrc takes precedence over ~/.npmrc
    let cwd2 = make_temp_dir("cwd-npmrc-precedence");
    std::fs::write(cwd2.join(".npmrc"), format!("registry={}\n", cwd_reg.url)).unwrap();
    let r2 = run_cli_with(CliRunOptions {
        cwd: cwd2,
        cleanup: true,
        registry: None,
        args: &["my-app", "--template", "@cordisjs/boilerplate", "--yes"],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[("HOME", fake_home.to_str().unwrap())],
    });
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    assert!(
        r2.stdout
            .contains(&format!("Registry server: {}", cwd_reg.url)),
        "stdout: {}",
        r2.stdout
    );

    let _ = std::fs::remove_dir_all(&fake_home);
}

#[test]
fn pm_override_controls_yarn_staging_and_next_steps() {
    let tpl_with_yarnrc = make_tgz(&[
        ("package.json", r#"{"name":"template"}"#),
        (".yarnrc.yml", "yarnPath: .yarn/releases/yarn-4.5.0.cjs\n"),
    ]);
    let yarn_tgz = make_tgz(&[("bin/yarn.js", "console.log('yarn')")]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tpl_with_yarnrc));
    routes.insert(
        "/@yarnpkg/cli-dist/-/cli-dist-4.5.0.tgz".to_string(),
        MockAction::Ok(yarn_tgz),
    );
    let reg = MockRegistry::start(routes);

    // --pm pnpm overrides yarn user agent -> skips yarn staging and prints pnpm next steps
    let r1 = run_cli(
        Some(&reg.url),
        &[
            "my-app",
            "--template",
            "@cordisjs/boilerplate",
            "--yes",
            "--pm",
            "pnpm",
        ],
        None,
        "yarn/1.22.19 node/v22.0.0",
        None,
    );
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    assert!(!r1.cwd.join("my-app/.yarn").exists());
    assert!(r1.stdout.contains("  pnpm install"));
    assert!(r1.stdout.contains("  pnpm run start"));

    // --pm yarn overrides npm user agent -> stages pinned yarn binary and prints yarn next steps
    let r2 = run_cli(
        Some(&reg.url),
        &[
            "my-app",
            "--template",
            "@cordisjs/boilerplate",
            "--package-manager",
            "yarn",
            "--skip-install",
        ],
        None,
        "npm/10.0.0 node/v22.0.0",
        None,
    );
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    assert!(r2.cwd.join("my-app/.yarn/releases/yarn-4.5.0.cjs").exists());
    assert!(r2.stdout.contains("  yarn\n"));
    assert!(r2.stdout.contains("  yarn start\n"));
}

#[cfg(unix)]
#[test]
fn init_git_failure_reports_stderr_and_exits_nonzero() {
    use std::os::unix::fs::PermissionsExt;

    let tgz = make_tgz(&[("package.json", r#"{"name":"template"}"#)]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tgz));
    let reg = MockRegistry::start(routes);

    let bin_dir = make_temp_dir("fake-git-bin");
    let fake_git = bin_dir.join("git");
    std::fs::write(
        &fake_git,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'git version 2.0.0'; exit 0; fi\necho 'fatal: simulated git init failure' >&2\nexit 128\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_git, std::fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{orig_path}", bin_dir.display());
    let cwd = make_temp_dir("git-fail-cwd");
    let r = run_cli_with(CliRunOptions {
        cwd,
        cleanup: true,
        registry: Some(&reg.url),
        args: &["my-app", "--yes", "--git"],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[("PATH", &new_path)],
    });
    let _ = std::fs::remove_dir_all(&bin_dir);

    assert_eq!(r.code, 1);
    assert!(
        r.stderr.contains("simulated git init failure"),
        "stderr: {}",
        r.stderr
    );
    assert!(!r.stdout.contains("You can start it later by:"));
}

#[cfg(unix)]
#[test]
fn install_and_start_prompts_are_decoupled_and_check_exit_codes() {
    use std::os::unix::fs::PermissionsExt;

    let tgz = make_tgz(&[("package.json", r#"{"name":"template"}"#)]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tgz));
    let reg = MockRegistry::start(routes);

    let bin_dir = make_temp_dir("fake-pm-bin");
    let fake_pnpm = bin_dir.join("pnpm");
    std::fs::write(
        &fake_pnpm,
        "#!/bin/sh\necho \"$*\" >> \"$FAKE_PM_LOG\"\nif [ \"$1\" = \"install\" ] && [ \"$FAKE_PM_FAIL_INSTALL\" = \"1\" ]; then exit 42; fi\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{orig_path}", bin_dir.display());

    // 1. Confirm install, decline start -> runs install only and prints start-only next steps
    let cwd1 = make_temp_dir("install-yes-start-no");
    let log1 = cwd1.join("pm.log");
    let r1 = run_cli_with(CliRunOptions {
        cwd: cwd1,
        cleanup: true,
        registry: Some(&reg.url),
        args: &[
            "my-app",
            "--template",
            "@cordisjs/boilerplate",
            "--pm",
            "pnpm",
        ],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: Some("y\nn\n"),
        extra_env: &[("PATH", &new_path), ("FAKE_PM_LOG", log1.to_str().unwrap())],
    });
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    assert_eq!(std::fs::read_to_string(&log1).unwrap().trim(), "install");
    assert!(r1.stdout.contains("Install dependencies now?"));
    assert!(r1.stdout.contains("Start the application now?"));
    assert!(!r1.stdout.contains("  pnpm install"));
    assert!(r1.stdout.contains("  pnpm run start"));

    // 2. Confirm install and confirm start -> runs both install and run start
    let cwd2 = make_temp_dir("install-yes-start-yes");
    let log2 = cwd2.join("pm.log");
    let r2 = run_cli_with(CliRunOptions {
        cwd: cwd2,
        cleanup: true,
        registry: Some(&reg.url),
        args: &[
            "my-app",
            "--template",
            "@cordisjs/boilerplate",
            "--pm",
            "pnpm",
        ],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: Some("y\ny\n"),
        extra_env: &[("PATH", &new_path), ("FAKE_PM_LOG", log2.to_str().unwrap())],
    });
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    let logged2 = std::fs::read_to_string(&log2).unwrap();
    let lines2: Vec<&str> = logged2.lines().collect();
    assert_eq!(lines2, vec!["install", "run start"]);

    // 3. Failed install stops execution, reports error to stderr, exits 1, and does NOT run start
    let cwd3 = make_temp_dir("install-fails");
    let log3 = cwd3.join("pm.log");
    let r3 = run_cli_with(CliRunOptions {
        cwd: cwd3,
        cleanup: true,
        registry: Some(&reg.url),
        args: &[
            "my-app",
            "--template",
            "@cordisjs/boilerplate",
            "--pm",
            "pnpm",
        ],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: Some("y\ny\n"),
        extra_env: &[
            ("PATH", &new_path),
            ("FAKE_PM_LOG", log3.to_str().unwrap()),
            ("FAKE_PM_FAIL_INSTALL", "1"),
        ],
    });
    assert_eq!(r3.code, 1);
    assert!(
        r3.stderr.contains("`pnpm install` failed"),
        "stderr: {}",
        r3.stderr
    );
    assert_eq!(std::fs::read_to_string(&log3).unwrap().trim(), "install");

    let _ = std::fs::remove_dir_all(&bin_dir);
}

#[test]
fn rejects_yarn_version_traversal_from_registry_and_ignores_unsafe_yarn_path() {
    let tpl_tgz = make_tgz(&[("package.json", r#"{"name":"template"}"#)]);
    let yarn_tgz = make_tgz(&[("bin/yarn.js", "console.log('pwned')")]);

    for payload in [
        "/../../../../escaped-yarn-canary",
        "..\\escaped-yarn-canary",
    ] {
        let mut routes = BTreeMap::new();
        routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tpl_tgz.clone()));
        routes.insert(
            "/@yarnpkg/cli-dist".to_string(),
            MockAction::Ok(
                serde_json::json!({ "dist-tags": { "latest": payload } })
                    .to_string()
                    .into_bytes(),
            ),
        );
        routes.insert(
            format!("/@yarnpkg/cli-dist/-/cli-dist-{payload}.tgz"),
            MockAction::Ok(yarn_tgz.clone()),
        );
        let reg = MockRegistry::start(routes);

        let work_root = make_temp_dir("yarn-traversal");
        let work_cwd = work_root.join("nested/a/b/c/work");
        let cache_home = work_root.join("cache");
        std::fs::create_dir_all(&work_cwd).unwrap();
        std::fs::create_dir_all(&cache_home).unwrap();

        let res = run_cli_with(CliRunOptions {
            cwd: work_cwd.clone(),
            cleanup: false,
            registry: Some(&reg.url),
            args: &["my-app", "--yes", "--mirror", &reg.url],
            timeout_ms: None,
            user_agent: "yarn/1.22.19 npm/? node/v22.0.0",
            stdin_data: None,
            extra_env: &[("XDG_CACHE_HOME", cache_home.to_str().unwrap())],
        });

        assert_eq!(res.code, 1, "expected failure for payload {payload}");
        assert!(
            res.stderr.contains("invalid yarn version"),
            "stderr: {}",
            res.stderr
        );
        assert!(!work_root.join("escaped-yarn-canary.cjs").exists());
        assert!(!work_cwd.join("escaped-yarn-canary.cjs").exists());
        assert!(!cache_home.join("escaped-yarn-canary.cjs").exists());
        assert!(!work_cwd.join("my-app/.yarnrc.yml").exists());
        let _ = std::fs::remove_dir_all(&work_root);
    }

    // Backslash traversal in .yarnrc.yml yarnPath must be treated as non-standard (Rule 5 no-op).
    let tpl_backslash_rc = make_tgz(&[
        ("package.json", r#"{"name":"template"}"#),
        (
            ".yarnrc.yml",
            "yarnPath: .yarn/releases/yarn-..\\evil.cjs\n",
        ),
    ]);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(tpl_backslash_rc));
    let reg = MockRegistry::start(routes);
    let res = run_cli(
        Some(&reg.url),
        &["my-app", "--template", "@cordisjs/boilerplate", "--yes"],
        None,
        "yarn/1.22.19 npm/? node/v22.0.0",
        None,
    );
    assert_eq!(res.code, 0, "output: {}", res.output);
    assert!(!res.cwd.join("my-app/.yarn").exists());
}

#[test]
fn cli_rejects_oversized_template_and_yarn_gzip_bombs() {
    use std::io::Read;

    fn make_zero_bomb_tgz(entry_path: &str, size: u64) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(size);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, entry_path, std::io::repeat(0u8).take(size))
            .unwrap();
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap()
    }

    // 1. Oversized template tarball (140 MiB of zeros)
    let big_tpl = make_zero_bomb_tgz("package/big.bin", 140 * 1024 * 1024);
    let mut routes = BTreeMap::new();
    routes.insert("/pkg.tgz".to_string(), MockAction::Ok(big_tpl));
    let reg = MockRegistry::start(routes);
    let r1 = run_cli(
        Some(&reg.url),
        &["app1", "--yes", "--mirror", &reg.url],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r1.code, 1, "output: {}", r1.output);
    assert!(
        r1.stderr.contains("invalid tarball from") && r1.stderr.contains("exceeds"),
        "stderr: {}",
        r1.stderr
    );
    assert!(!r1.cwd.join("app1/big.bin").exists());

    // 2. Oversized @yarnpkg/cli-dist tarball (70 MiB yarn.js)
    let small_tpl = make_tgz(&[("package.json", r#"{"name":"template"}"#)]);
    let big_yarn = make_zero_bomb_tgz("package/bin/yarn.js", 70 * 1024 * 1024);
    let mut routes2 = BTreeMap::new();
    routes2.insert("/pkg.tgz".to_string(), MockAction::Ok(small_tpl));
    routes2.insert(
        "/@yarnpkg/cli-dist".to_string(),
        MockAction::Ok(
            serde_json::json!({ "dist-tags": { "latest": "4.9.9" } })
                .to_string()
                .into_bytes(),
        ),
    );
    routes2.insert(
        "/@yarnpkg/cli-dist/-/cli-dist-4.9.9.tgz".to_string(),
        MockAction::Ok(big_yarn),
    );
    let reg2 = MockRegistry::start(routes2);
    let r2 = run_cli(
        Some(&reg2.url),
        &["app2", "--yes", "--mirror", &reg2.url],
        None,
        "yarn/1.22.19",
        None,
    );
    assert_eq!(r2.code, 1, "output: {}", r2.output);
    assert!(
        r2.stderr.contains("unable to set up yarn") && r2.stderr.contains("exceeds"),
        "stderr: {}",
        r2.stderr
    );
    assert!(!r2.cwd.join("app2/.yarn/releases/yarn-4.9.9.cjs").exists());
}

#[test]
fn offline_builtin_templates_scaffold_without_network_and_print_template_next_steps() {
    // Unreachable registry ensures zero HTTP calls are made for built-in templates.
    let dead_registry = Some("http://127.0.0.1:1");

    // 1. rust-server explicit template
    let r1 = run_cli(
        dead_registry,
        &["demo", "--template", "rust-server", "--yes"],
        None,
        "yarn/1.22.19 node/v22.0.0",
        None,
    );
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    let cargo1 = std::fs::read_to_string(r1.cwd.join("demo/Cargo.toml")).unwrap();
    let main1 = std::fs::read_to_string(r1.cwd.join("demo/src/main.rs")).unwrap();
    let tc1 = std::fs::read_to_string(r1.cwd.join("demo/rust-toolchain.toml")).unwrap();
    assert!(cargo1.contains("name = \"demo\""));
    assert!(cargo1.contains("ntex"));
    assert!(cargo1.contains("tokio"));
    assert!(cargo1.contains("serde"));
    assert!(cargo1.contains("futures-util"));
    assert!(cargo1.contains("postcard"));
    assert!(cargo1.contains("wasmtime"));
    assert!(main1.contains("#![forbid(unsafe_code)]"));
    assert!(main1.contains("demo"));
    assert!(tc1.contains("1.99.1"));
    assert!(!r1.cwd.join("demo/package.json").exists());
    assert!(!r1.cwd.join("demo/.yarn").exists());
    assert!(r1.stdout.contains("  cd demo"));
    assert!(r1.stdout.contains("  cargo run"));
    assert!(!r1.stdout.contains("npm install"));

    // 2. --yes without --template defaults to rust-server offline
    let r_default = run_cli(
        dead_registry,
        &["default-srv", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r_default.code, 0, "output: {}", r_default.output);
    let cargo_def = std::fs::read_to_string(r_default.cwd.join("default-srv/Cargo.toml")).unwrap();
    assert!(cargo_def.contains("name = \"default-srv\""));
    assert!(r_default.cwd.join("default-srv/src/main.rs").exists());
    assert!(r_default.stdout.contains("  cargo run"));

    // 3. wasm-plugin template
    let r2 = run_cli(
        dead_registry,
        &["my-plugin", "--template", "wasm-plugin", "--yes"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    let cargo2 = std::fs::read_to_string(r2.cwd.join("my-plugin/Cargo.toml")).unwrap();
    let lib2 = std::fs::read_to_string(r2.cwd.join("my-plugin/src/lib.rs")).unwrap();
    let tc2 = std::fs::read_to_string(r2.cwd.join("my-plugin/rust-toolchain.toml")).unwrap();
    assert!(cargo2.contains("name = \"my-plugin\""));
    assert!(cargo2.contains("cdylib"));
    assert!(cargo2.contains("serde"));
    assert!(cargo2.contains("postcard"));
    assert!(lib2.contains("postcard::from_bytes"));
    assert!(lib2.contains("my-plugin"));
    assert!(tc2.contains("wasm32-unknown-unknown"));
    assert!(!r2.cwd.join("my-plugin/package.json").exists());
    assert!(r2.stdout.contains("  cd my-plugin"));
    assert!(r2
        .stdout
        .contains("  cargo build --target wasm32-unknown-unknown --release"));

    // 4. ts-app offline template (including --prod stripping devDependencies)
    let r3 = run_cli(
        dead_registry,
        &[
            "web",
            "--template",
            "ts-app",
            "--yes",
            "--prod",
            "--pm",
            "pnpm",
        ],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r3.code, 0, "output: {}", r3.output);
    let pkg3: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(r3.cwd.join("web/package.json")).unwrap())
            .unwrap();
    assert_eq!(pkg3["name"], "web");
    assert!(pkg3.get("devDependencies").is_none());
    assert!(r3.cwd.join("web/tsconfig.json").exists());
    let index3 = std::fs::read_to_string(r3.cwd.join("web/src/index.ts")).unwrap();
    assert!(index3.contains("'web'"));
    assert!(r3.stdout.contains("  cd web"));
    assert!(r3.stdout.contains("  pnpm install"));
    assert!(r3.stdout.contains("  pnpm run start"));
}

#[test]
fn interactive_template_picker_selects_templates_and_handles_eof_cleanly() {
    let dead_registry = Some("http://127.0.0.1:1");

    // 1. Numeric selection (2 -> wasm-plugin)
    let r1 = run_cli(dead_registry, &["demo"], None, "npm/10.0.0", Some("2\n"));
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    assert!(r1.stdout.contains("Select a template:"));
    assert!(r1.stdout.contains("rust-server"));
    assert!(r1.stdout.contains("wasm-plugin"));
    assert!(r1.stdout.contains("ts-app"));
    assert!(r1.cwd.join("demo/src/lib.rs").exists());
    assert!(r1
        .stdout
        .contains("  cargo build --target wasm32-unknown-unknown --release"));

    // 2. Invalid input followed by valid template name (ts-app) + skip-install
    let r2 = run_cli(
        dead_registry,
        &["web-app", "--skip-install"],
        None,
        "npm/10.0.0",
        Some("unknown\nts-app\n"),
    );
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    assert!(r2.stderr.contains("Invalid template selection"));
    assert!(r2.cwd.join("web-app/package.json").exists());
    assert!(r2.stdout.contains("  npm install"));

    // 3. Empty Enter defaults to rust-server
    let r3 = run_cli(dead_registry, &["srv"], None, "npm/10.0.0", Some("\n"));
    assert_eq!(r3.code, 0, "output: {}", r3.output);
    assert!(r3.cwd.join("srv/src/main.rs").exists());
    assert!(r3.stdout.contains("  cargo run"));

    // 4. EOF cancels cleanly without creating target directory
    let r4 = run_cli(dead_registry, &["cancelled"], None, "npm/10.0.0", Some(""));
    assert_eq!(r4.code, 0, "output: {}", r4.output);
    assert!(!r4.cwd.join("cancelled").exists());
}

#[test]
fn dry_run_prints_planned_actions_and_leaves_disk_untouched() {
    let dead_registry = Some("http://127.0.0.1:1");

    // 1. Built-in rust-server dry run with --dry-run (no --yes needed)
    let r1 = run_cli(
        dead_registry,
        &["demo", "--template", "rust-server", "--dry-run", "--git"],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r1.code, 0, "output: {}", r1.output);
    assert!(r1.stdout.contains("Dry run (no files will be modified)"));
    assert!(r1
        .stdout
        .contains("Template: rust-server (built-in offline)"));
    assert!(r1.stdout.contains("demo/Cargo.toml"));
    assert!(r1.stdout.contains("demo/src/main.rs"));
    assert!(r1.stdout.contains("Planned git: git init"));
    assert!(!r1.cwd.join("demo").exists());

    // 2. Short -d flag on existing non-empty directory with --overwrite leaves files untouched
    let cwd2 = make_temp_dir("dry-run-existing");
    std::fs::create_dir_all(cwd2.join("demo/.git")).unwrap();
    std::fs::write(cwd2.join("demo/keep.txt"), "do-not-delete").unwrap();
    let r2 = run_cli_with(CliRunOptions {
        cwd: cwd2,
        cleanup: true,
        registry: dead_registry,
        args: &["demo", "--template", "wasm-plugin", "-d", "--overwrite"],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r2.code, 0, "output: {}", r2.output);
    assert!(r2.stdout.contains("overwrite non-empty directory \"demo\""));
    assert!(r2.stdout.contains("demo/src/lib.rs"));
    assert_eq!(
        std::fs::read_to_string(r2.cwd.join("demo/keep.txt")).unwrap(),
        "do-not-delete"
    );
    assert!(!r2.cwd.join("demo/Cargo.toml").exists());

    // 3. Dry run with --yes on non-empty dir without --forced fails validation without modifying disk
    let cwd3 = make_temp_dir("dry-run-non-empty-fail");
    std::fs::create_dir_all(cwd3.join("demo")).unwrap();
    std::fs::write(cwd3.join("demo/keep.txt"), "safe").unwrap();
    let r3 = run_cli_with(CliRunOptions {
        cwd: cwd3,
        cleanup: true,
        registry: dead_registry,
        args: &["demo", "--template", "ts-app", "--yes", "--dry-run"],
        timeout_ms: None,
        user_agent: "npm/10.0.0",
        stdin_data: None,
        extra_env: &[],
    });
    assert_eq!(r3.code, 1);
    assert!(r3.stderr.contains("is not empty"));
    assert_eq!(
        std::fs::read_to_string(r3.cwd.join("demo/keep.txt")).unwrap(),
        "safe"
    );

    // 4. Dry run for remote npm template validates registry and does not download or create files
    let r4 = run_cli(
        Some("https://registry.example.test"),
        &[
            "remote-app",
            "--template",
            "@cordisjs/boilerplate",
            "--dry-run",
        ],
        None,
        "npm/10.0.0",
        None,
    );
    assert_eq!(r4.code, 0, "output: {}", r4.output);
    assert!(r4
        .stdout
        .contains("Template: @cordisjs/boilerplate (remote npm"));
    assert!(r4
        .stdout
        .contains("Registry server: https://registry.example.test"));
    assert!(!r4.cwd.join("remote-app").exists());
}

#[test]
fn force_and_overwrite_aliases_clear_non_git_entries_and_preserve_git() {
    let dead_registry = Some("http://127.0.0.1:1");

    for flag in ["--force", "--overwrite"] {
        let cwd = make_temp_dir("force-alias");
        std::fs::create_dir_all(cwd.join("demo/.git")).unwrap();
        std::fs::write(cwd.join("demo/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(cwd.join("demo/stale.txt"), "old").unwrap();

        let r = run_cli_with(CliRunOptions {
            cwd,
            cleanup: true,
            registry: dead_registry,
            args: &["demo", "--template", "rust-server", "--yes", flag],
            timeout_ms: None,
            user_agent: "npm/10.0.0",
            stdin_data: None,
            extra_env: &[],
        });
        assert_eq!(r.code, 0, "flag {flag} failed: {}", r.output);
        assert!(!r.cwd.join("demo/stale.txt").exists());
        assert_eq!(
            std::fs::read_to_string(r.cwd.join("demo/.git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
        assert!(r.cwd.join("demo/Cargo.toml").exists());
        assert!(r.cwd.join("demo/src/main.rs").exists());
    }
}
