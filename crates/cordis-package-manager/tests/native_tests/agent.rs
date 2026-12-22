use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cordis_package_manager::wire::{AuditScope, LockfileMode, NetworkMode, UpdateMode};

use cordis_package_manager::agent::*;

static SEQ: AtomicU64 = AtomicU64::new(0);

#[test]
fn parses_package_manager_specs_without_regex() {
    assert_eq!(
        parse_package_manager_spec("npm@10.9.0"),
        Some((AgentName::Npm, 10))
    );
    assert_eq!(
        parse_package_manager_spec("pnpm@10.33.0+sha256.abc"),
        Some((AgentName::Pnpm, 10))
    );
    assert_eq!(
        parse_package_manager_spec("yarn@1.22.22"),
        Some((AgentName::Yarn, 1))
    );
    assert_eq!(
        parse_package_manager_spec("yarn@4.9.1-rc.0"),
        Some((AgentName::Yarn, 4))
    );
    assert_eq!(parse_package_manager_spec("bun@1.2.0"), None);
    assert_eq!(parse_package_manager_spec("npm@^10.0.0"), None);
    assert_eq!(parse_package_manager_spec("npm@10.0"), None);
    assert_eq!(parse_package_manager_spec("npm@10.0.0foo"), None);
}

#[test]
fn resolves_static_install_and_recover_args_for_all_adapters_and_modes() {
    // npm
    assert_eq!(
        NPM_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::Online),
        (&["install", "--no-audit", "--no-fund"][..], &[][..])
    );
    assert_eq!(
        NPM_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::PreferOffline),
        (
            &["install", "--no-audit", "--no-fund", "--prefer-offline"][..],
            &[][..]
        )
    );
    assert_eq!(
        NPM_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::Offline),
        (
            &["install", "--no-audit", "--no-fund", "--offline"][..],
            &[][..]
        )
    );
    assert_eq!(
        NPM_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::Online),
        (&["ci", "--no-audit", "--no-fund"][..], &[][..])
    );
    assert_eq!(
        NPM_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::PreferOffline),
        (
            &["ci", "--no-audit", "--no-fund", "--prefer-offline"][..],
            &[][..]
        )
    );
    assert_eq!(
        NPM_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::Offline),
        (&["ci", "--no-audit", "--no-fund", "--offline"][..], &[][..])
    );
    assert_eq!(
        NPM_ADAPTER.resolve_recover_args(NetworkMode::Online),
        (
            &["install", "--no-audit", "--no-fund", "--prefer-offline"][..],
            &[][..]
        )
    );
    assert_eq!(
        NPM_ADAPTER.resolve_recover_args(NetworkMode::PreferOffline),
        (
            &["install", "--no-audit", "--no-fund", "--prefer-offline"][..],
            &[][..]
        )
    );
    assert_eq!(
        NPM_ADAPTER.resolve_recover_args(NetworkMode::Offline),
        (
            &["install", "--no-audit", "--no-fund", "--offline"][..],
            &[][..]
        )
    );

    // pnpm
    assert_eq!(
        PNPM_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::Online),
        (
            &[
                "install",
                "--no-frozen-lockfile",
                "--config.confirmModulesPurge=false"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::PreferOffline),
        (
            &[
                "install",
                "--no-frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--prefer-offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::Offline),
        (
            &[
                "install",
                "--no-frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::Online),
        (
            &[
                "install",
                "--frozen-lockfile",
                "--config.confirmModulesPurge=false"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::PreferOffline),
        (
            &[
                "install",
                "--frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--prefer-offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::Offline),
        (
            &[
                "install",
                "--frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_recover_args(NetworkMode::Online),
        (
            &[
                "install",
                "--frozen-lockfile",
                "--prefer-offline",
                "--config.confirmModulesPurge=false",
                "--config.optimisticRepeatInstall=false"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_recover_args(NetworkMode::PreferOffline),
        (
            &[
                "install",
                "--frozen-lockfile",
                "--prefer-offline",
                "--config.confirmModulesPurge=false",
                "--config.optimisticRepeatInstall=false"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_recover_args(NetworkMode::Offline),
        (
            &[
                "install",
                "--frozen-lockfile",
                "--offline",
                "--config.confirmModulesPurge=false",
                "--config.optimisticRepeatInstall=false"
            ][..],
            &[][..]
        )
    );

    // yarn-classic
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::Online),
        (&["install", "--non-interactive"][..], &[][..])
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER
            .resolve_install_args(LockfileMode::Mutable, NetworkMode::PreferOffline),
        (
            &["install", "--non-interactive", "--prefer-offline"][..],
            &[][..]
        )
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::Offline),
        (&["install", "--non-interactive", "--offline"][..], &[][..])
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::Online),
        (
            &["install", "--non-interactive", "--frozen-lockfile"][..],
            &[][..]
        )
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::PreferOffline),
        (
            &[
                "install",
                "--non-interactive",
                "--frozen-lockfile",
                "--prefer-offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::Offline),
        (
            &[
                "install",
                "--non-interactive",
                "--frozen-lockfile",
                "--offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_recover_args(NetworkMode::Online),
        (
            &[
                "install",
                "--non-interactive",
                "--frozen-lockfile",
                "--prefer-offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_recover_args(NetworkMode::PreferOffline),
        (
            &[
                "install",
                "--non-interactive",
                "--frozen-lockfile",
                "--prefer-offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_recover_args(NetworkMode::Offline),
        (
            &[
                "install",
                "--non-interactive",
                "--frozen-lockfile",
                "--offline"
            ][..],
            &[][..]
        )
    );

    // yarn-berry
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::Online),
        (&["install", "--no-immutable"][..], &[][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::PreferOffline),
        (&["install", "--no-immutable"][..], &[][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_install_args(LockfileMode::Mutable, NetworkMode::Offline),
        (
            &["install", "--no-immutable"][..],
            &[("YARN_ENABLE_NETWORK", "false")][..]
        )
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::Online),
        (&["install", "--immutable"][..], &[][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::PreferOffline),
        (&["install", "--immutable"][..], &[][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_install_args(LockfileMode::Frozen, NetworkMode::Offline),
        (
            &["install", "--immutable"][..],
            &[("YARN_ENABLE_NETWORK", "false")][..]
        )
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_recover_args(NetworkMode::Online),
        (&["install", "--immutable"][..], &[][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_recover_args(NetworkMode::PreferOffline),
        (&["install", "--immutable"][..], &[][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_recover_args(NetworkMode::Offline),
        (
            &["install", "--immutable"][..],
            &[("YARN_ENABLE_NETWORK", "false")][..]
        )
    );
}

#[cfg(unix)]
#[tokio::test]
async fn detects_mock_pnpm_agent_with_concurrent_probes() {
    use std::os::unix::fs::PermissionsExt;

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("cordis-pm-agent-test-{}-{seq}", std::process::id()));
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"name":"demo","packageManager":"pnpm@10.33.0"}"#,
    )
    .unwrap();

    let mock_pnpm = bin_dir.join("pnpm");
    std::fs::write(
        &mock_pnpm,
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '10.33.0'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"node-linker\" ]; then echo 'undefined'; exit 0; fi\n\
         if [ \"$1\" = \"config\" ] && [ \"$2\" = \"get\" ] && [ \"$3\" = \"enable-global-virtual-store\" ]; then echo 'false'; exit 0; fi\n\
         exit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&mock_pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut env = cordis_package_manager::process::create_env(None);
    env.insert("PATH".into(), bin_dir.to_string_lossy().into_owned());
    cordis_package_manager::process::invalidate_which_cache();

    let agent = detect_agent(&dir, &env, Some(Duration::from_secs(60)))
        .await
        .unwrap();
    assert_eq!(agent.info.kind, AgentKind::Pnpm);
    assert_eq!(agent.info.version, "10.33.0");
    assert_eq!(agent.info.layout, AgentLayout::Isolated);

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn enforces_configured_probe_timeout() {
    use std::os::unix::fs::PermissionsExt;

    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cordis-pm-agent-timeout-test-{}-{seq}",
        std::process::id()
    ));
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"name":"demo","packageManager":"npm@10.9.0"}"#,
    )
    .unwrap();

    let mock_npm = bin_dir.join("npm");
    std::fs::write(
        &mock_npm,
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo '10.9.0'; exit 0; fi\n\
         exec sleep 30\n",
    )
    .unwrap();
    std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut env = cordis_package_manager::process::create_env(None);
    let old_path = env.get("PATH").cloned().unwrap_or_default();
    env.insert("PATH".into(), format!("{}:{old_path}", bin_dir.display()));
    cordis_package_manager::process::invalidate_which_cache();

    let err = detect_agent(&dir, &env, Some(Duration::from_millis(150)))
        .await
        .unwrap_err();
    match err {
        AgentError::Run(run_err) => {
            assert!(run_err.timed_out);
            assert!(run_err.message.contains("config get install-strategy"));
        }
        other => panic!("expected AgentError::Run timeout, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exposes_static_outdated_args_for_each_adapter() {
    assert_eq!(
        adapter_for(AgentKind::Npm).outdated_args,
        Some(&["outdated", "--json"][..])
    );
    assert_eq!(
        adapter_for(AgentKind::Pnpm).outdated_args,
        Some(&["outdated", "--format", "json"][..])
    );
    assert_eq!(
        adapter_for(AgentKind::YarnClassic).outdated_args,
        Some(&["outdated", "--json"][..])
    );
    assert_eq!(adapter_for(AgentKind::YarnBerry).outdated_args, None);
}

#[test]
fn resolves_static_audit_args_for_all_adapters_and_scopes() {
    assert_eq!(
        adapter_for(AgentKind::Npm).resolve_audit_args(AuditScope::All),
        Some(&["audit", "--json"][..])
    );
    assert_eq!(
        adapter_for(AgentKind::Npm).resolve_audit_args(AuditScope::Prod),
        Some(&["audit", "--json", "--omit=dev"][..])
    );
    assert_eq!(
        adapter_for(AgentKind::Pnpm).resolve_audit_args(AuditScope::All),
        Some(&["audit", "--json"][..])
    );
    assert_eq!(
        adapter_for(AgentKind::Pnpm).resolve_audit_args(AuditScope::Prod),
        Some(&["audit", "--json", "--prod"][..])
    );
    assert_eq!(
        adapter_for(AgentKind::YarnClassic).resolve_audit_args(AuditScope::All),
        Some(&["audit", "--json"][..])
    );
    assert_eq!(
        adapter_for(AgentKind::YarnClassic).resolve_audit_args(AuditScope::Prod),
        Some(&["audit", "--json", "--groups", "dependencies"][..])
    );
    assert_eq!(
        adapter_for(AgentKind::YarnBerry).resolve_audit_args(AuditScope::All),
        Some(&["npm", "audit", "--json"][..])
    );
    assert_eq!(
        adapter_for(AgentKind::YarnBerry).resolve_audit_args(AuditScope::Prod),
        Some(&["npm", "audit", "--json", "--environment", "production"][..])
    );
}

#[test]
fn resolves_static_update_args_for_all_adapters_and_modes() {
    // npm
    assert_eq!(
        NPM_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::Online),
        (&["update", "--no-audit", "--no-fund"][..], &[][..])
    );
    assert_eq!(
        NPM_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::PreferOffline),
        (
            &["update", "--no-audit", "--no-fund", "--prefer-offline"][..],
            &[][..]
        )
    );
    assert_eq!(
        NPM_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::Offline),
        (
            &["update", "--no-audit", "--no-fund", "--offline"][..],
            &[][..]
        )
    );
    assert_eq!(
        NPM_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::Online),
        (
            &["update", "--no-audit", "--no-fund", "--save"][..],
            &[][..]
        )
    );
    assert_eq!(
        NPM_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::PreferOffline),
        (
            &[
                "update",
                "--no-audit",
                "--no-fund",
                "--save",
                "--prefer-offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        NPM_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::Offline),
        (
            &["update", "--no-audit", "--no-fund", "--save", "--offline"][..],
            &[][..]
        )
    );

    // pnpm
    assert_eq!(
        PNPM_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::Online),
        (
            &["update", "--config.confirmModulesPurge=false"][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::PreferOffline),
        (
            &[
                "update",
                "--config.confirmModulesPurge=false",
                "--prefer-offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::Offline),
        (
            &["update", "--config.confirmModulesPurge=false", "--offline"][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::Online),
        (
            &["update", "--latest", "--config.confirmModulesPurge=false"][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::PreferOffline),
        (
            &[
                "update",
                "--latest",
                "--config.confirmModulesPurge=false",
                "--prefer-offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        PNPM_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::Offline),
        (
            &[
                "update",
                "--latest",
                "--config.confirmModulesPurge=false",
                "--offline"
            ][..],
            &[][..]
        )
    );

    // yarn-classic
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::Online),
        (&["upgrade", "--non-interactive"][..], &[][..])
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::PreferOffline),
        (
            &["upgrade", "--non-interactive", "--prefer-offline"][..],
            &[][..]
        )
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::Offline),
        (&["upgrade", "--non-interactive", "--offline"][..], &[][..])
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::Online),
        (&["upgrade", "--non-interactive", "--latest"][..], &[][..])
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::PreferOffline),
        (
            &[
                "upgrade",
                "--non-interactive",
                "--latest",
                "--prefer-offline"
            ][..],
            &[][..]
        )
    );
    assert_eq!(
        YARN_CLASSIC_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::Offline),
        (
            &["upgrade", "--non-interactive", "--latest", "--offline"][..],
            &[][..]
        )
    );

    // yarn-berry
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::Online),
        (&["up", "-R"][..], &[][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::PreferOffline),
        (&["up", "-R"][..], &[][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_update_args(UpdateMode::Range, NetworkMode::Offline),
        (&["up", "-R"][..], &[("YARN_ENABLE_NETWORK", "false")][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::Online),
        (&["up"][..], &[][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::PreferOffline),
        (&["up"][..], &[][..])
    );
    assert_eq!(
        YARN_BERRY_ADAPTER.resolve_update_args(UpdateMode::Latest, NetworkMode::Offline),
        (&["up"][..], &[("YARN_ENABLE_NETWORK", "false")][..])
    );
}
