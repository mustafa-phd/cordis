#![cfg(not(target_arch = "wasm32"))]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_package_manager::{read_yarn_classic_graph, read_yarn_classic_state};
use tokio::sync::Mutex;

static CWD_LOCK: Mutex<()> = Mutex::const_new(());
static SEQ: AtomicU64 = AtomicU64::new(0);

struct CurrentDirGuard {
    original: PathBuf,
}

impl CurrentDirGuard {
    fn enter(dir: &Path) -> Self {
        let original = std::env::current_dir().expect("failed to read current_dir");
        std::env::set_current_dir(dir).expect("failed to set_current_dir");
        Self { original }
    }
}

impl Drop for CurrentDirGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.original);
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn reads_yarn_classic_state_and_graph_from_dot_root_and_rejects_escapes() {
    let _cwd_mutex = CWD_LOCK.lock().await;

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-classic-dot-root-{}-{seq}",
        std::process::id()
    ));
    let _temp_guard = TempDirGuard(base.clone());

    let project_root = base.join("project");
    let outside_rel = base.join("outside-rel");

    std::fs::create_dir_all(project_root.join("node_modules/in-root-pkg")).unwrap();
    std::fs::create_dir_all(project_root.join("packages/a/node_modules/workspace-pkg")).unwrap();
    std::fs::create_dir_all(outside_rel.join("canary-rel-pkg")).unwrap();

    std::fs::write(
        project_root.join("package.json"),
        r#"{"name":"demo","dependencies":{"in-root-pkg":"^1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        project_root.join("yarn.lock"),
        "# yarn lockfile v1\n\nin-root-pkg@^1.0.0:\n  version \"1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        project_root.join("node_modules/in-root-pkg/package.json"),
        r#"{"name":"in-root-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        project_root.join("packages/a/node_modules/workspace-pkg/package.json"),
        r#"{"name":"workspace-pkg","version":"2.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        outside_rel.join("canary-rel-pkg/package.json"),
        r#"{"name":"canary-rel-pkg","version":"9.9.1"}"#,
    )
    .unwrap();
    std::fs::write(
        project_root.join("node_modules/.yarn-integrity"),
        r#"{
          "modulesFolders": [
            "node_modules",
            "packages/a/node_modules",
            "../outside-rel",
            "packages/a/../../../outside-rel"
          ],
          "lockfileEntries": {
            "in-root-pkg@^1.0.0": "https://registry.example/in-root-pkg-1.0.0.tgz#sha1-a"
          }
        }"#,
    )
    .unwrap();

    let _cwd_guard = CurrentDirGuard::enter(&project_root);

    for dot_root in [
        Path::new("."),
        Path::new("./"),
        Path::new(""),
        Path::new("packages/.."),
    ] {
        let state = read_yarn_classic_state(dot_root).await.unwrap();
        assert!(
            state.contains_key("node_modules/in-root-pkg"),
            "expected node_modules/in-root-pkg for root {:?}",
            dot_root
        );
        assert_eq!(state["node_modules/in-root-pkg"].name, "in-root-pkg");
        assert_eq!(
            state["node_modules/in-root-pkg"].resolution,
            "1.0.0 https://registry.example/in-root-pkg-1.0.0.tgz#sha1-a"
        );
        assert!(
            state.contains_key("packages/a/node_modules/workspace-pkg"),
            "expected packages/a/node_modules/workspace-pkg for root {:?}",
            dot_root
        );
        assert!(
            !state.values().any(|p| p.name == "canary-rel-pkg"),
            "expected ../outside-rel to be rejected for root {:?}",
            dot_root
        );

        let graph = read_yarn_classic_graph(dot_root).await.unwrap();
        assert_eq!(graph.state, state);
        assert_eq!(
            graph.root_dependencies,
            vec!["node_modules/in-root-pkg".to_string()]
        );
    }
}
