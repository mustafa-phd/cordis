use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::write::GzEncoder;

use cordis_package_manager::readers::yarn_berry::*;

static SEQ: AtomicU64 = AtomicU64::new(0);

#[tokio::test]
async fn reads_yarn_berry_hoisted_state() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-berry-hoisted-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join("node_modules")).unwrap();
    std::fs::write(
        dir.join("node_modules/.yarn-state.yml"),
        "__metadata:\n  version: 2\n'alpha@npm:1.2.3':\n  locations:\n    - 'node_modules/alpha'\n'root@workspace:.':\n  locations:\n    - ''\n",
    )
    .unwrap();

    let state = read_yarn_berry_hoisted_state(&dir).await.unwrap();
    assert_eq!(state.len(), 1);
    assert_eq!(state["node_modules/alpha"].name, "alpha");
    assert_eq!(
        state["node_modules/alpha"].version.as_deref(),
        Some("1.2.3")
    );
    assert!(!state["node_modules/alpha"].local);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rejects_unsupported_v8_version_in_install_state_gz() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-berry-v8err-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join(".yarn")).unwrap();
    let state_path = dir.join(".yarn/install-state.gz");
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&[0xFF, 99, b'0']).unwrap();
    std::fs::write(&state_path, gz.finish().unwrap()).unwrap();

    let err = read_yarn_berry_isolated_state(&dir, &state_path)
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("unsupported V8 serialization format version 99")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reads_yarn_berry_isolated_v4_install_state_gz() {
    fn push_str(buf: &mut Vec<u8>, s: &str) {
        buf.push(b'"');
        let mut n = s.len();
        loop {
            let mut byte = (n & 0x7F) as u8;
            n >>= 7;
            if n != 0 {
                byte |= 0x80;
            }
            buf.push(byte);
            if n == 0 {
                break;
            }
        }
        buf.extend_from_slice(s.as_bytes());
    }

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-berry-iso-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join(".yarn")).unwrap();
    let real_dir = std::fs::canonicalize(&dir).unwrap();
    let root_str = real_dir.to_string_lossy().replace('\\', "/");
    let root_deps = format!("{root_str}/node_modules");
    let store_pkg = format!("{root_str}/node_modules/.store/alpha-1.0.0/package");
    let store_deps = format!("{root_str}/node_modules/.store/alpha-1.0.0/node_modules");

    // Build minimal V8 v15 Yarn 4 install-state payload
    let mut buf = vec![0xFF, 15, b'o']; // root object

    // linkersCustomData: Map([[PNPM_LINKER_KEY, { pathsByLocator: Map([...]) }]])
    push_str(&mut buf, "linkersCustomData");
    buf.push(b';');
    push_str(&mut buf, PNPM_LINKER_KEY);
    buf.push(b'o');
    push_str(&mut buf, "pathsByLocator");
    buf.push(b';');
    // root locator
    push_str(&mut buf, "loc-root");
    buf.push(b'o');
    push_str(&mut buf, "packageLocation");
    push_str(&mut buf, &root_str);
    push_str(&mut buf, "dependenciesLocation");
    push_str(&mut buf, &root_deps);
    buf.extend_from_slice(&[b'{', 2]);
    // alpha locator
    push_str(&mut buf, "loc-alpha");
    buf.push(b'o');
    push_str(&mut buf, "packageLocation");
    push_str(&mut buf, &store_pkg);
    push_str(&mut buf, "dependenciesLocation");
    push_str(&mut buf, &store_deps);
    buf.extend_from_slice(&[b'{', 2]);
    buf.extend_from_slice(&[b':', 4]); // end pathsByLocator map
    buf.extend_from_slice(&[b'{', 1]); // end linker obj
    buf.extend_from_slice(&[b':', 2]); // end linkersCustomData map

    // accessibleLocators: Set(["loc-root", "loc-alpha"])
    push_str(&mut buf, "accessibleLocators");
    buf.push(b'\'');
    push_str(&mut buf, "loc-root");
    push_str(&mut buf, "loc-alpha");
    buf.extend_from_slice(&[b',', 2]);

    // storedResolutions: Map([["desc-alpha", "loc-alpha"]])
    push_str(&mut buf, "storedResolutions");
    buf.push(b';');
    push_str(&mut buf, "desc-alpha");
    push_str(&mut buf, "loc-alpha");
    buf.extend_from_slice(&[b':', 2]);

    // storedPackages: Map([["loc-root", ...], ["loc-alpha", ...]])
    push_str(&mut buf, "storedPackages");
    buf.push(b';');
    // loc-root
    push_str(&mut buf, "loc-root");
    buf.push(b'o');
    push_str(&mut buf, "identHash");
    push_str(&mut buf, "id-root");
    push_str(&mut buf, "scope");
    buf.push(b'0');
    push_str(&mut buf, "name");
    push_str(&mut buf, "root");
    push_str(&mut buf, "locatorHash");
    push_str(&mut buf, "loc-root");
    push_str(&mut buf, "reference");
    push_str(&mut buf, "workspace:.");
    push_str(&mut buf, "version");
    push_str(&mut buf, "0.0.0");
    push_str(&mut buf, "linkType");
    push_str(&mut buf, "SOFT");
    push_str(&mut buf, "dependencies");
    buf.push(b';');
    push_str(&mut buf, "id-alpha");
    buf.push(b'o');
    push_str(&mut buf, "identHash");
    push_str(&mut buf, "id-alpha");
    push_str(&mut buf, "scope");
    buf.push(b'0');
    push_str(&mut buf, "name");
    push_str(&mut buf, "alpha");
    push_str(&mut buf, "descriptorHash");
    push_str(&mut buf, "desc-alpha");
    buf.extend_from_slice(&[b'{', 4]);
    buf.extend_from_slice(&[b':', 2]);
    buf.extend_from_slice(&[b'{', 8]);

    // loc-alpha
    push_str(&mut buf, "loc-alpha");
    buf.push(b'o');
    push_str(&mut buf, "identHash");
    push_str(&mut buf, "id-alpha");
    push_str(&mut buf, "scope");
    buf.push(b'0');
    push_str(&mut buf, "name");
    push_str(&mut buf, "alpha");
    push_str(&mut buf, "locatorHash");
    push_str(&mut buf, "loc-alpha");
    push_str(&mut buf, "reference");
    push_str(&mut buf, "npm:1.0.0");
    push_str(&mut buf, "version");
    push_str(&mut buf, "1.0.0");
    push_str(&mut buf, "linkType");
    push_str(&mut buf, "HARD");
    push_str(&mut buf, "dependencies");
    buf.extend_from_slice(&[b';', b':', 0]);
    buf.extend_from_slice(&[b'{', 8]);

    buf.extend_from_slice(&[b':', 4]); // end storedPackages map
    buf.extend_from_slice(&[b'{', 4]); // end root obj

    let state_path = dir.join(".yarn/install-state.gz");
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&buf).unwrap();
    std::fs::write(&state_path, gz.finish().unwrap()).unwrap();

    let state = read_yarn_berry_isolated_state(&dir, &state_path)
        .await
        .unwrap();
    assert_eq!(state["node_modules/alpha"].name, "alpha");
    assert_eq!(
        state["node_modules/alpha"].version.as_deref(),
        Some("1.0.0")
    );
    assert!(!state["node_modules/alpha"].local);
    assert!(state.contains_key("node_modules/.store/alpha-1.0.0/node_modules/alpha"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reads_yarn_berry_hoisted_dependency_graph() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-berry-hoisted-graph-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join("node_modules")).unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"name":"root","dependencies":{"alpha":"^1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("yarn.lock"),
        "__metadata:\n  version: 8\n\"alpha@npm:^1.0.0\":\n  version: 1.2.3\n  resolution: \"alpha@npm:1.2.3\"\n  dependencies:\n    beta: \"npm:^2.0.0\"\n\"beta@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"beta@npm:2.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/.yarn-state.yml"),
        "__metadata:\n  version: 2\n'alpha@npm:1.2.3':\n  locations:\n    - 'node_modules/alpha'\n'beta@npm:2.0.0':\n  locations:\n    - 'node_modules/beta'\n'root@workspace:.':\n  locations:\n    - ''\n",
    )
    .unwrap();

    let state = read_yarn_berry_hoisted_state(&dir).await.unwrap();
    let graph = read_yarn_berry_hoisted_graph(&dir).await.unwrap();
    assert_eq!(state, graph.state);

    let index = cordis_package_manager::state::PackageIndex::from_graph(graph);
    let why = index.why("beta");
    assert_eq!(why.paths.len(), 1);
    assert!(why.paths[0].reaches_root);
    let names: Vec<&str> = why.paths[0].nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, vec!["beta", "alpha"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reads_yarn_berry_isolated_dependency_graph() {
    fn push_str(buf: &mut Vec<u8>, s: &str) {
        buf.push(b'"');
        let mut n = s.len();
        loop {
            let mut byte = (n & 0x7F) as u8;
            n >>= 7;
            if n != 0 {
                byte |= 0x80;
            }
            buf.push(byte);
            if n == 0 {
                break;
            }
        }
        buf.extend_from_slice(s.as_bytes());
    }

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-berry-iso-graph-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join(".yarn")).unwrap();
    let real_dir = std::fs::canonicalize(&dir).unwrap();
    let root_str = real_dir.to_string_lossy().replace('\\', "/");
    let root_deps = format!("{root_str}/node_modules");
    let alpha_pkg = format!("{root_str}/node_modules/.store/alpha-1.0.0/package");
    let alpha_deps = format!("{root_str}/node_modules/.store/alpha-1.0.0/node_modules");
    let beta_pkg = format!("{root_str}/node_modules/.store/beta-2.0.0/package");
    let beta_deps = format!("{root_str}/node_modules/.store/beta-2.0.0/node_modules");

    // Build V8 v15 Yarn 4 install-state payload: root -> alpha -> beta
    let mut buf = vec![0xFF, 15, b'o'];

    push_str(&mut buf, "linkersCustomData");
    buf.push(b';');
    push_str(&mut buf, PNPM_LINKER_KEY);
    buf.push(b'o');
    push_str(&mut buf, "pathsByLocator");
    buf.push(b';');
    for (loc, pkg_p, dep_p) in [
        ("loc-root", root_str.as_str(), root_deps.as_str()),
        ("loc-alpha", alpha_pkg.as_str(), alpha_deps.as_str()),
        ("loc-beta", beta_pkg.as_str(), beta_deps.as_str()),
    ] {
        push_str(&mut buf, loc);
        buf.push(b'o');
        push_str(&mut buf, "packageLocation");
        push_str(&mut buf, pkg_p);
        push_str(&mut buf, "dependenciesLocation");
        push_str(&mut buf, dep_p);
        buf.extend_from_slice(&[b'{', 2]);
    }
    buf.extend_from_slice(&[b':', 6]);
    buf.extend_from_slice(&[b'{', 1]);
    buf.extend_from_slice(&[b':', 2]);

    push_str(&mut buf, "accessibleLocators");
    buf.push(b'\'');
    push_str(&mut buf, "loc-root");
    push_str(&mut buf, "loc-alpha");
    push_str(&mut buf, "loc-beta");
    buf.extend_from_slice(&[b',', 3]);

    push_str(&mut buf, "storedResolutions");
    buf.push(b';');
    push_str(&mut buf, "desc-alpha");
    push_str(&mut buf, "loc-alpha");
    push_str(&mut buf, "desc-beta");
    push_str(&mut buf, "loc-beta");
    buf.extend_from_slice(&[b':', 4]);

    push_str(&mut buf, "storedPackages");
    buf.push(b';');
    // loc-root -> alpha
    push_str(&mut buf, "loc-root");
    buf.push(b'o');
    push_str(&mut buf, "identHash");
    push_str(&mut buf, "id-root");
    push_str(&mut buf, "scope");
    buf.push(b'0');
    push_str(&mut buf, "name");
    push_str(&mut buf, "root");
    push_str(&mut buf, "locatorHash");
    push_str(&mut buf, "loc-root");
    push_str(&mut buf, "reference");
    push_str(&mut buf, "workspace:.");
    push_str(&mut buf, "version");
    push_str(&mut buf, "0.0.0");
    push_str(&mut buf, "linkType");
    push_str(&mut buf, "SOFT");
    push_str(&mut buf, "dependencies");
    buf.push(b';');
    push_str(&mut buf, "id-alpha");
    buf.push(b'o');
    push_str(&mut buf, "identHash");
    push_str(&mut buf, "id-alpha");
    push_str(&mut buf, "scope");
    buf.push(b'0');
    push_str(&mut buf, "name");
    push_str(&mut buf, "alpha");
    push_str(&mut buf, "descriptorHash");
    push_str(&mut buf, "desc-alpha");
    buf.extend_from_slice(&[b'{', 4]);
    buf.extend_from_slice(&[b':', 2]);
    buf.extend_from_slice(&[b'{', 8]);

    // loc-alpha -> beta
    push_str(&mut buf, "loc-alpha");
    buf.push(b'o');
    push_str(&mut buf, "identHash");
    push_str(&mut buf, "id-alpha");
    push_str(&mut buf, "scope");
    buf.push(b'0');
    push_str(&mut buf, "name");
    push_str(&mut buf, "alpha");
    push_str(&mut buf, "locatorHash");
    push_str(&mut buf, "loc-alpha");
    push_str(&mut buf, "reference");
    push_str(&mut buf, "npm:1.0.0");
    push_str(&mut buf, "version");
    push_str(&mut buf, "1.0.0");
    push_str(&mut buf, "linkType");
    push_str(&mut buf, "HARD");
    push_str(&mut buf, "dependencies");
    buf.push(b';');
    push_str(&mut buf, "id-beta");
    buf.push(b'o');
    push_str(&mut buf, "identHash");
    push_str(&mut buf, "id-beta");
    push_str(&mut buf, "scope");
    buf.push(b'0');
    push_str(&mut buf, "name");
    push_str(&mut buf, "beta");
    push_str(&mut buf, "descriptorHash");
    push_str(&mut buf, "desc-beta");
    buf.extend_from_slice(&[b'{', 4]);
    buf.extend_from_slice(&[b':', 2]);
    buf.extend_from_slice(&[b'{', 8]);

    // loc-beta -> {}
    push_str(&mut buf, "loc-beta");
    buf.push(b'o');
    push_str(&mut buf, "identHash");
    push_str(&mut buf, "id-beta");
    push_str(&mut buf, "scope");
    buf.push(b'0');
    push_str(&mut buf, "name");
    push_str(&mut buf, "beta");
    push_str(&mut buf, "locatorHash");
    push_str(&mut buf, "loc-beta");
    push_str(&mut buf, "reference");
    push_str(&mut buf, "npm:2.0.0");
    push_str(&mut buf, "version");
    push_str(&mut buf, "2.0.0");
    push_str(&mut buf, "linkType");
    push_str(&mut buf, "HARD");
    push_str(&mut buf, "dependencies");
    buf.extend_from_slice(&[b';', b':', 0]);
    buf.extend_from_slice(&[b'{', 8]);

    buf.extend_from_slice(&[b':', 6]);
    buf.extend_from_slice(&[b'{', 4]);

    let state_path = dir.join(".yarn/install-state.gz");
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&buf).unwrap();
    std::fs::write(&state_path, gz.finish().unwrap()).unwrap();

    let state = read_yarn_berry_isolated_state(&dir, &state_path)
        .await
        .unwrap();
    let graph = read_yarn_berry_isolated_graph(&dir, &state_path)
        .await
        .unwrap();
    assert_eq!(state, graph.state);

    let index = cordis_package_manager::state::PackageIndex::from_graph(graph);
    let why = index.why("beta");
    assert_eq!(why.paths.len(), 1);
    assert!(why.paths[0].reaches_root);
    let names: Vec<&str> = why.paths[0].nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, vec!["beta", "alpha"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn yarn_berry_hoisted_state_skips_yarn_lock_and_root_package_json() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-berry-state-only-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join("node_modules")).unwrap();
    std::fs::write(
        dir.join("node_modules/.yarn-state.yml"),
        "__metadata:\n  version: 2\n'alpha@npm:1.2.3':\n  locations:\n    - 'node_modules/alpha'\n",
    )
    .unwrap();

    // Works with neither yarn.lock nor root package.json present.
    let state_missing = read_yarn_berry_hoisted_state(&dir).await.unwrap();
    assert_eq!(state_missing.len(), 1);
    assert_eq!(state_missing["node_modules/alpha"].name, "alpha");

    // Replacing yarn.lock with a directory (EISDIR) and writing invalid root package.json
    // must still succeed for state-only reads, while graph reading fails.
    std::fs::create_dir_all(dir.join("yarn.lock")).unwrap();
    std::fs::write(dir.join("package.json"), "{invalid json").unwrap();

    let state_unreadable_graph_files = read_yarn_berry_hoisted_state(&dir).await.unwrap();
    assert_eq!(state_unreadable_graph_files, state_missing);
    assert!(read_yarn_berry_hoisted_graph(&dir).await.is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn yarn_berry_hoisted_graph_concurrent_fallback_without_lockfile_is_deterministic() {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-yarn-berry-fallback-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(dir.join("node_modules")).unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"name":"root","dependencies":{"pkg-00":"^1.0.0"}}"#,
    )
    .unwrap();

    // Create 48 packages (> CONCURRENCY_LIMIT = 32) without yarn.lock so every
    // package falls back to concurrent package.json manifest reads.
    let count = 48usize;
    let mut yarn_state = String::from("__metadata:\n  version: 2\n");
    for i in 0..count {
        let name = format!("pkg-{i:02}");
        yarn_state.push_str(&format!(
            "'{name}@npm:1.0.0':\n  locations:\n    - 'node_modules/{name}'\n"
        ));
        let pkg_dir = dir.join("node_modules").join(&name);
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let manifest = if i + 1 < count {
            let next = format!("pkg-{:02}", i + 1);
            format!(r#"{{"name":"{name}","version":"1.0.0","dependencies":{{"{next}":"^1.0.0"}}}}"#)
        } else {
            format!(r#"{{"name":"{name}","version":"1.0.0"}}"#)
        };
        std::fs::write(pkg_dir.join("package.json"), manifest).unwrap();
    }
    std::fs::write(dir.join("node_modules/.yarn-state.yml"), yarn_state).unwrap();

    let state = read_yarn_berry_hoisted_state(&dir).await.unwrap();
    let graph1 = read_yarn_berry_hoisted_graph(&dir).await.unwrap();
    let graph2 = read_yarn_berry_hoisted_graph(&dir).await.unwrap();

    assert_eq!(state, graph1.state);
    assert_eq!(graph1.edges, graph2.edges);
    assert_eq!(graph1.root_dependencies, vec!["node_modules/pkg-00"]);
    assert_eq!(graph1.edges.len(), count - 1);

    let expected_edges: Vec<(String, String)> = (0..count - 1)
        .map(|i| {
            (
                format!("node_modules/pkg-{i:02}"),
                format!("node_modules/pkg-{:02}", i + 1),
            )
        })
        .collect();
    assert_eq!(graph1.edges, expected_edges);

    let index = cordis_package_manager::state::PackageIndex::from_graph(graph1);
    let why = index.why(&format!("pkg-{:02}", count - 1));
    assert_eq!(why.paths.len(), 1);
    assert!(why.paths[0].reaches_root);
    assert_eq!(why.paths[0].nodes.len(), count);

    let _ = std::fs::remove_dir_all(&dir);
}
