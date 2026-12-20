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
    output: String,
    cwd: PathBuf,
}

impl Drop for CliRunResult {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.cwd);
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
    let cache_dir = cwd.join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    let mut cmd = Command::new(bin_path());
    cmd.current_dir(&cwd)
        .args(args)
        .env("npm_config_user_agent", user_agent)
        .env("XDG_CACHE_HOME", &cache_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(reg) = registry {
        cmd.env("npm_config_registry", reg);
    } else {
        cmd.env_remove("npm_config_registry");
    }
    if let Some(ms) = timeout_ms {
        cmd.env("CREATE_CORDIS_TIMEOUT_MS", ms.to_string());
    } else {
        cmd.env_remove("CREATE_CORDIS_TIMEOUT_MS");
    }

    let mut child = cmd.spawn().unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        if let Some(data) = stdin_data {
            let _ = stdin.write_all(data.as_bytes());
        }
    }
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(1);
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    CliRunResult { code, output, cwd }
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
        &["myapp", "--yes", "--prod"],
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
        &["myapp", "--yes"],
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
        &["myapp", "--yes"],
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
        &["myapp", "--yes"],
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
        &["myapp", "--yes"],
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
        &["myapp", "--yes"],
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
        &["myapp", "--yes"],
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
        &["myapp", "--yes"],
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
        &["myapp", "--yes"],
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
        &["myapp", "--yes"],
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

#[allow(deprecated)]
fn test_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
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
