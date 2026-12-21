//! Package manager adapters (`npm`, `pnpm`, `yarn-classic`, `yarn-berry`) and
//! concurrent `--version` + layout config probes.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::future::join;
use serde::{Deserialize, Serialize};

use crate::files::resolve_path;
use crate::manifest::ManifestValue;
use crate::process::{Env, RunError, RunOptions, run, which};
use crate::readers::{
    PNPM_ISOLATED_VERSIONS, ReaderError, YARN_PNPM_LINKER_VERSIONS, read_npm_graph, read_npm_state,
    read_pnpm_hoisted_graph, read_pnpm_hoisted_state, read_pnpm_isolated_graph,
    read_pnpm_isolated_state, read_yarn_berry_hoisted_graph, read_yarn_berry_hoisted_state,
    read_yarn_berry_isolated_graph, read_yarn_berry_isolated_state, read_yarn_classic_graph,
    read_yarn_classic_state,
};
use crate::state::{InstallGraph, InstallState};
use crate::version::is_in_range;
use crate::wire::{LockfileMode, NetworkMode};

/// Package manager CLI binary name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentName {
    Npm,
    Pnpm,
    Yarn,
}

impl AgentName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
        }
    }
}

/// Specific package manager adapter kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentKind {
    Npm,
    Pnpm,
    YarnClassic,
    YarnBerry,
}

impl AgentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::YarnClassic => "yarn-classic",
            Self::YarnBerry => "yarn-berry",
        }
    }
}

/// Layout of `node_modules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentLayout {
    Hoisted,
    Isolated,
}

/// Detected package manager metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub kind: AgentKind,
    pub name: AgentName,
    pub spec: String,
    pub version: String,
    pub executable: PathBuf,
    pub layout: AgentLayout,
}

const LOCKFILE_MODE_COUNT: usize = 2;
const NETWORK_MODE_COUNT: usize = 3;

const YARN_BERRY_OFFLINE_ENV: &[(&str, &str)] = &[("YARN_ENABLE_NETWORK", "false")];

/// Capabilities and CLI arguments for a package manager kind.
#[derive(Debug, Clone, Copy)]
pub struct Adapter {
    pub kind: AgentKind,
    pub install_args: &'static [&'static str],
    pub recover_args: &'static [&'static str],
    /// Static CLI arguments for JSON/NDJSON outdated inspection, or `None` when unsupported.
    pub outdated_args: Option<&'static [&'static str]>,
    pub lockfiles: &'static [&'static str],
    pub restored_files: &'static [&'static str],
    install_table: [[&'static [&'static str]; NETWORK_MODE_COUNT]; LOCKFILE_MODE_COUNT],
    recover_table: [&'static [&'static str]; NETWORK_MODE_COUNT],
    offline_env: &'static [(&'static str, &'static str)],
}

impl Adapter {
    /// Resolve static CLI arguments and environment overrides for an install invocation
    /// in O(1) time with zero heap allocation.
    pub const fn resolve_install_args(
        &self,
        lockfile_mode: LockfileMode,
        network_mode: NetworkMode,
    ) -> (
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
    ) {
        let args = self.install_table[lockfile_mode.index()][network_mode.index()];
        let env = match network_mode {
            NetworkMode::Offline => self.offline_env,
            NetworkMode::Online | NetworkMode::PreferOffline => &[],
        };
        (args, env)
    }

    /// Resolve static CLI arguments and environment overrides for rollback recovery
    /// in O(1) time with zero heap allocation.
    pub const fn resolve_recover_args(
        &self,
        network_mode: NetworkMode,
    ) -> (
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
    ) {
        let args = self.recover_table[network_mode.index()];
        let env = match network_mode {
            NetworkMode::Offline => self.offline_env,
            NetworkMode::Online | NetworkMode::PreferOffline => &[],
        };
        (args, env)
    }
}

pub const NPM_ADAPTER: Adapter = Adapter {
    kind: AgentKind::Npm,
    install_args: &["install", "--no-audit", "--no-fund"],
    recover_args: &["install", "--no-audit", "--no-fund", "--prefer-offline"],
    outdated_args: Some(&["outdated", "--json"]),
    lockfiles: &["package-lock.json", "npm-shrinkwrap.json"],
    restored_files: &[".npmrc"],
    install_table: [
        [
            &["install", "--no-audit", "--no-fund"],
            &["install", "--no-audit", "--no-fund", "--prefer-offline"],
            &["install", "--no-audit", "--no-fund", "--offline"],
        ],
        [
            &["ci", "--no-audit", "--no-fund"],
            &["ci", "--no-audit", "--no-fund", "--prefer-offline"],
            &["ci", "--no-audit", "--no-fund", "--offline"],
        ],
    ],
    recover_table: [
        &["install", "--no-audit", "--no-fund", "--prefer-offline"],
        &["install", "--no-audit", "--no-fund", "--prefer-offline"],
        &["install", "--no-audit", "--no-fund", "--offline"],
    ],
    offline_env: &[],
};

pub const PNPM_ADAPTER: Adapter = Adapter {
    kind: AgentKind::Pnpm,
    install_args: &[
        "install",
        "--no-frozen-lockfile",
        "--config.confirmModulesPurge=false",
    ],
    recover_args: &[
        "install",
        "--frozen-lockfile",
        "--prefer-offline",
        "--config.confirmModulesPurge=false",
        "--config.optimisticRepeatInstall=false",
    ],
    outdated_args: Some(&["outdated", "--format", "json"]),
    lockfiles: &["pnpm-lock.yaml"],
    restored_files: &["pnpm-workspace.yaml", ".npmrc"],
    install_table: [
        [
            &[
                "install",
                "--no-frozen-lockfile",
                "--config.confirmModulesPurge=false",
            ],
            &[
                "install",
                "--no-frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--prefer-offline",
            ],
            &[
                "install",
                "--no-frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--offline",
            ],
        ],
        [
            &[
                "install",
                "--frozen-lockfile",
                "--config.confirmModulesPurge=false",
            ],
            &[
                "install",
                "--frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--prefer-offline",
            ],
            &[
                "install",
                "--frozen-lockfile",
                "--config.confirmModulesPurge=false",
                "--offline",
            ],
        ],
    ],
    recover_table: [
        &[
            "install",
            "--frozen-lockfile",
            "--prefer-offline",
            "--config.confirmModulesPurge=false",
            "--config.optimisticRepeatInstall=false",
        ],
        &[
            "install",
            "--frozen-lockfile",
            "--prefer-offline",
            "--config.confirmModulesPurge=false",
            "--config.optimisticRepeatInstall=false",
        ],
        &[
            "install",
            "--frozen-lockfile",
            "--offline",
            "--config.confirmModulesPurge=false",
            "--config.optimisticRepeatInstall=false",
        ],
    ],
    offline_env: &[],
};

pub const YARN_CLASSIC_ADAPTER: Adapter = Adapter {
    kind: AgentKind::YarnClassic,
    install_args: &["install", "--non-interactive"],
    recover_args: &[
        "install",
        "--non-interactive",
        "--frozen-lockfile",
        "--prefer-offline",
    ],
    outdated_args: Some(&["outdated", "--json"]),
    lockfiles: &["yarn.lock"],
    restored_files: &[".yarnrc", ".npmrc"],
    install_table: [
        [
            &["install", "--non-interactive"],
            &["install", "--non-interactive", "--prefer-offline"],
            &["install", "--non-interactive", "--offline"],
        ],
        [
            &["install", "--non-interactive", "--frozen-lockfile"],
            &[
                "install",
                "--non-interactive",
                "--frozen-lockfile",
                "--prefer-offline",
            ],
            &[
                "install",
                "--non-interactive",
                "--frozen-lockfile",
                "--offline",
            ],
        ],
    ],
    recover_table: [
        &[
            "install",
            "--non-interactive",
            "--frozen-lockfile",
            "--prefer-offline",
        ],
        &[
            "install",
            "--non-interactive",
            "--frozen-lockfile",
            "--prefer-offline",
        ],
        &[
            "install",
            "--non-interactive",
            "--frozen-lockfile",
            "--offline",
        ],
    ],
    offline_env: &[],
};

pub const YARN_BERRY_ADAPTER: Adapter = Adapter {
    kind: AgentKind::YarnBerry,
    install_args: &["install", "--no-immutable"],
    recover_args: &["install", "--immutable"],
    outdated_args: None,
    lockfiles: &["yarn.lock"],
    restored_files: &[".yarnrc.yml", ".yarn/install-state.gz"],
    install_table: [
        [
            &["install", "--no-immutable"],
            &["install", "--no-immutable"],
            &["install", "--no-immutable"],
        ],
        [
            &["install", "--immutable"],
            &["install", "--immutable"],
            &["install", "--immutable"],
        ],
    ],
    recover_table: [
        &["install", "--immutable"],
        &["install", "--immutable"],
        &["install", "--immutable"],
    ],
    offline_env: YARN_BERRY_OFFLINE_ENV,
};

/// Return the static [`Adapter`] for a given [`AgentKind`].
pub fn adapter_for(kind: AgentKind) -> &'static Adapter {
    match kind {
        AgentKind::Npm => &NPM_ADAPTER,
        AgentKind::Pnpm => &PNPM_ADAPTER,
        AgentKind::YarnClassic => &YARN_CLASSIC_ADAPTER,
        AgentKind::YarnBerry => &YARN_BERRY_ADAPTER,
    }
}

/// Strategy used to read the install state for a detected agent and layout.
#[derive(Debug, Clone)]
pub enum StateReaderKind {
    Npm,
    PnpmHoisted,
    PnpmIsolated,
    YarnClassic,
    YarnBerryHoisted,
    YarnBerryIsolated { install_state_path: PathBuf },
}

/// Detected package manager for a project, together with its adapter and state reader.
#[derive(Debug, Clone)]
pub struct Agent {
    pub info: AgentInfo,
    pub adapter: &'static Adapter,
    pub root: PathBuf,
    pub reader: StateReaderKind,
}

impl Agent {
    /// Read the current install state of the project using the detected layout reader.
    pub async fn read_state(&self) -> Result<InstallState, ReaderError> {
        match &self.reader {
            StateReaderKind::Npm => read_npm_state(&self.root).await,
            StateReaderKind::PnpmHoisted => read_pnpm_hoisted_state(&self.root).await,
            StateReaderKind::PnpmIsolated => read_pnpm_isolated_state(&self.root).await,
            StateReaderKind::YarnClassic => read_yarn_classic_state(&self.root).await,
            StateReaderKind::YarnBerryHoisted => read_yarn_berry_hoisted_state(&self.root).await,
            StateReaderKind::YarnBerryIsolated { install_state_path } => {
                read_yarn_berry_isolated_state(&self.root, install_state_path).await
            }
        }
    }

    /// Read the current install state and parent-child dependency graph of the project
    /// using the detected layout reader.
    pub async fn read_graph(&self) -> Result<InstallGraph, ReaderError> {
        match &self.reader {
            StateReaderKind::Npm => read_npm_graph(&self.root).await,
            StateReaderKind::PnpmHoisted => read_pnpm_hoisted_graph(&self.root).await,
            StateReaderKind::PnpmIsolated => read_pnpm_isolated_graph(&self.root).await,
            StateReaderKind::YarnClassic => read_yarn_classic_graph(&self.root).await,
            StateReaderKind::YarnBerryHoisted => read_yarn_berry_hoisted_graph(&self.root).await,
            StateReaderKind::YarnBerryIsolated { install_state_path } => {
                read_yarn_berry_isolated_graph(&self.root, install_state_path).await
            }
        }
    }
}

/// Error returned when detecting the active package manager fails.
#[derive(Debug)]
pub enum AgentError {
    Io(std::io::Error),
    Manifest(crate::manifest::ManifestError),
    Run(RunError),
    InvalidSpec(String),
    NotFound(String),
    VersionMismatch(String),
    UnsupportedLayout(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
            Self::Manifest(err) => err.fmt(f),
            Self::Run(err) => err.fmt(f),
            Self::InvalidSpec(msg)
            | Self::NotFound(msg)
            | Self::VersionMismatch(msg)
            | Self::UnsupportedLayout(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for AgentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Manifest(err) => Some(err),
            Self::Run(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for AgentError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<crate::manifest::ManifestError> for AgentError {
    fn from(err: crate::manifest::ManifestError) -> Self {
        Self::Manifest(err)
    }
}

impl From<RunError> for AgentError {
    fn from(err: RunError) -> Self {
        Self::Run(err)
    }
}

/// Parse `packageManager` field matching `^(npm|pnpm|yarn)@(\d+)\.\d+\.\d+(?:[-+].*)?$`
/// in linear time without regex.
pub fn parse_package_manager_spec(spec: &str) -> Option<(AgentName, u64)> {
    let (name_str, rest) = spec.split_once('@')?;
    let name = match name_str {
        "npm" => AgentName::Npm,
        "pnpm" => AgentName::Pnpm,
        "yarn" => AgentName::Yarn,
        _ => return None,
    };

    let bytes = rest.as_bytes();
    let mut i = 0;

    // major
    let major_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == major_start || bytes.get(i) != Some(&b'.') {
        return None;
    }
    let major: u64 = rest[major_start..i].parse().ok()?;
    i += 1;

    // minor
    let minor_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == minor_start || bytes.get(i) != Some(&b'.') {
        return None;
    }
    i += 1;

    // patch
    let patch_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == patch_start {
        return None;
    }

    // optional prerelease/build suffix starting with '-' or '+'
    if i < bytes.len() && !matches!(bytes[i], b'-' | b'+') {
        return None;
    }

    Some((name, major))
}

fn last_line_trimmed(stdout: &str) -> String {
    stdout
        .trim()
        .lines()
        .last()
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

fn probe_options(root: &Path, env: &Env, timeout: Option<Duration>) -> RunOptions {
    let mut opts = RunOptions::new(root, env.clone());
    opts.timeout = timeout;
    opts
}

async fn get_config(
    executable: &Path,
    root: &Path,
    env: &Env,
    key: &str,
    timeout: Option<Duration>,
) -> Result<String, RunError> {
    let res = run(
        executable,
        &["config", "get", key],
        &probe_options(root, env, timeout),
    )
    .await?;
    Ok(last_line_trimmed(&res.stdout))
}

fn is_manifest_truthy(v: &ManifestValue) -> bool {
    match v {
        ManifestValue::Null => false,
        ManifestValue::Bool(b) => *b,
        ManifestValue::Int(i) => *i != 0,
        ManifestValue::Float(f) => *f != 0.0 && !f.is_nan(),
        ManifestValue::String(s) => !s.is_empty(),
        ManifestValue::Array(_) | ManifestValue::Object(_) => true,
    }
}

fn parse_yarn_classic_layout(
    stdout: &str,
    manifest: &ManifestValue,
) -> (bool, Option<String>, bool) {
    let mut inspect_objects = Vec::new();
    for line in stdout.lines() {
        let Ok(parsed) = ManifestValue::parse_json(line) else {
            continue;
        };
        if parsed.get("type").and_then(ManifestValue::as_str) == Some("inspect") {
            let data = match parsed.get("data") {
                None | Some(ManifestValue::Null) => ManifestValue::Object(Vec::new()),
                Some(obj @ ManifestValue::Object(_)) => obj.clone(),
                Some(_) => continue,
            };
            inspect_objects.push(data);
        }
    }
    let yarnrc = inspect_objects.first();
    let npmrc = inspect_objects.get(1);

    let option = |name: &str| -> Option<&ManifestValue> {
        yarnrc
            .and_then(|m| m.get(name))
            .filter(|v| !matches!(v, ManifestValue::Null))
            .or_else(|| {
                npmrc
                    .and_then(|m| m.get(name))
                    .filter(|v| !matches!(v, ManifestValue::Null))
            })
    };
    let flag = |name: &str| -> bool {
        let k1 = format!("--{name}");
        let k2 = format!("--install.{name}");
        matches!(
            yarnrc.and_then(|m| m.get(&k1)),
            Some(ManifestValue::Bool(true))
        ) || matches!(
            yarnrc.and_then(|m| m.get(&k2)),
            Some(ManifestValue::Bool(true))
        )
    };

    let pnp = if let Some(override_val) = option("plugnplay-override") {
        override_val.as_str() != Some("false") && override_val.as_str() != Some("0")
    } else if flag("pnp") || flag("enable-pnp") || flag("disable-pnp") {
        flag("pnp") || flag("enable-pnp")
    } else {
        manifest
            .get("installConfig")
            .and_then(|v| v.get("pnp"))
            .is_some_and(is_manifest_truthy)
    };

    let modules_folder = yarnrc
        .and_then(|m| {
            m.get("--install.modules-folder")
                .or_else(|| m.get("--modules-folder"))
        })
        .and_then(ManifestValue::as_str)
        .map(str::to_string);

    // Yarn converts `enable-meta-folder` with JS `Boolean()`, so any non-empty string (including `"false"`) is truthy.
    let meta_folder = option("enable-meta-folder").is_some_and(is_manifest_truthy);

    (pnp, modules_folder, meta_folder)
}

/// Detect the active package manager, verify its version, and probe its layout configuration
/// concurrently with `--version`.
pub async fn detect_agent(
    root: &Path,
    env: &Env,
    timeout: Option<Duration>,
) -> Result<Agent, AgentError> {
    let manifest_path = resolve_path(root, "package.json");
    let manifest_text = tokio::fs::read_to_string(&manifest_path).await?;
    let manifest = ManifestValue::parse_json(&manifest_text)?;

    let spec = manifest
        .get("packageManager")
        .and_then(ManifestValue::as_str)
        .ok_or_else(|| {
            AgentError::InvalidSpec(format!(
                "{} has no \"packageManager\" field",
                manifest_path.display()
            ))
        })?
        .to_string();

    let Some((name, major)) = parse_package_manager_spec(&spec) else {
        return Err(AgentError::InvalidSpec(format!(
            "unsupported \"packageManager\" field \"{spec}\", expected npm, pnpm or yarn with an exact version"
        )));
    };

    let Some(executable) = which(name.as_str(), env) else {
        return Err(AgentError::NotFound(format!(
            "{} is not found in PATH",
            name.as_str()
        )));
    };

    let kind = match name {
        AgentName::Npm => AgentKind::Npm,
        AgentName::Pnpm => AgentKind::Pnpm,
        AgentName::Yarn => {
            if major == 1 {
                AgentKind::YarnClassic
            } else {
                AgentKind::YarnBerry
            }
        }
    };

    let probe_opts = probe_options(root, env, timeout);
    let version_fut = run(&executable, &["--version"], &probe_opts);

    let (version_res, layout_res): (
        Result<crate::process::RunResult, RunError>,
        Result<(AgentLayout, StateReaderKind), AgentError>,
    ) = match kind {
        AgentKind::Npm => {
            let cfg_fut = get_config(&executable, root, env, "install-strategy", timeout);
            let (v, cfg) = join(version_fut, cfg_fut).await;
            let layout = cfg.map_err(AgentError::from).and_then(|val| {
                if val == "hoisted" {
                    Ok((AgentLayout::Hoisted, StateReaderKind::Npm))
                } else {
                    Err(AgentError::UnsupportedLayout(format!(
                        "{spec} is configured with install-strategy \"{val}\", only \"hoisted\" is supported"
                    )))
                }
            });
            (v, layout)
        }
        AgentKind::Pnpm => {
            let linker_fut = get_config(&executable, root, env, "node-linker", timeout);
            let gvs_fut = get_config(
                &executable,
                root,
                env,
                "enable-global-virtual-store",
                timeout,
            );
            let (v, (linker, gvs)) = join(version_fut, join(linker_fut, gvs_fut)).await;
            let layout = linker.map_err(AgentError::from).and_then(|raw_linker| {
                let effective = if raw_linker == "undefined" || raw_linker.is_empty() {
                    "isolated"
                } else {
                    raw_linker.as_str()
                };
                match effective {
                    "hoisted" => Ok((AgentLayout::Hoisted, StateReaderKind::PnpmHoisted)),
                    "isolated" => {
                        if let Ok(ref vres) = v {
                            let ver = last_line_trimmed(&vres.stdout);
                            if !is_in_range(&ver, PNPM_ISOLATED_VERSIONS.0, PNPM_ISOLATED_VERSIONS.1)
                            {
                                return Err(AgentError::UnsupportedLayout(format!(
                                    "{spec} is configured with node-linker \"isolated\", which is only supported for pnpm >={} <{}",
                                    PNPM_ISOLATED_VERSIONS.0, PNPM_ISOLATED_VERSIONS.1
                                )));
                            }
                        }
                        if gvs.as_deref().ok() == Some("true") {
                            return Err(AgentError::UnsupportedLayout(format!(
                                "{spec} is configured with enable-global-virtual-store, only a virtual store in the project is supported"
                            )));
                        }
                        Ok((AgentLayout::Isolated, StateReaderKind::PnpmIsolated))
                    }
                    other => Err(AgentError::UnsupportedLayout(format!(
                        "{spec} is configured with node-linker \"{other}\", only \"hoisted\" or \"isolated\" is supported"
                    ))),
                }
            });
            (v, layout)
        }
        AgentKind::YarnClassic => {
            let cfg_fut = run(&executable, &["config", "list", "--json"], &probe_opts);
            let (v, cfg) = join(version_fut, cfg_fut).await;
            let layout = cfg.map_err(AgentError::from).and_then(|res| {
                let (pnp, modules_folder, meta_folder) =
                    parse_yarn_classic_layout(&res.stdout, &manifest);
                if pnp {
                    return Err(AgentError::UnsupportedLayout(format!(
                        "{spec} is configured with Plug'n'Play, only node_modules is supported"
                    )));
                }
                if let Some(folder) = modules_folder {
                    return Err(AgentError::UnsupportedLayout(format!(
                        "{spec} is configured with modules-folder \"{folder}\", only node_modules is supported"
                    )));
                }
                if meta_folder {
                    return Err(AgentError::UnsupportedLayout(format!(
                        "{spec} is configured with enable-meta-folder, only the install state in node_modules is supported"
                    )));
                }
                Ok((AgentLayout::Hoisted, StateReaderKind::YarnClassic))
            });
            (v, layout)
        }
        AgentKind::YarnBerry => {
            let linker_fut = get_config(&executable, root, env, "nodeLinker", timeout);
            let state_fut = get_config(&executable, root, env, "installStatePath", timeout);
            let (v, (linker, state_path)) = join(version_fut, join(linker_fut, state_fut)).await;
            let layout = linker.map_err(AgentError::from).and_then(|val| match val.as_str() {
                "node-modules" => Ok((AgentLayout::Hoisted, StateReaderKind::YarnBerryHoisted)),
                "pnpm" => {
                    if let Ok(ref vres) = v {
                        let ver = last_line_trimmed(&vres.stdout);
                        if !is_in_range(
                            &ver,
                            YARN_PNPM_LINKER_VERSIONS.0,
                            YARN_PNPM_LINKER_VERSIONS.1,
                        ) {
                            return Err(AgentError::UnsupportedLayout(format!(
                                "{spec} is configured with nodeLinker \"pnpm\", which is only supported for yarn >={} <{}",
                                YARN_PNPM_LINKER_VERSIONS.0, YARN_PNPM_LINKER_VERSIONS.1
                            )));
                        }
                    }
                    let rel = match state_path {
                        Ok(s) if !s.is_empty() => s,
                        _ => ".yarn/install-state.gz".to_string(),
                    };
                    let install_state_path = resolve_path(root, &rel);
                    Ok((
                        AgentLayout::Isolated,
                        StateReaderKind::YarnBerryIsolated { install_state_path },
                    ))
                }
                other => Err(AgentError::UnsupportedLayout(format!(
                    "{spec} is configured with nodeLinker \"{other}\", only \"node-modules\" or \"pnpm\" is supported"
                ))),
            });
            (v, layout)
        }
    };

    // Always validate `--version` before surfacing layout errors.
    let version = last_line_trimmed(&version_res?.stdout);
    let reported_major = version
        .split('.')
        .next()
        .and_then(|s| s.parse::<u64>().ok());
    if reported_major != Some(major) {
        return Err(AgentError::VersionMismatch(format!(
            "{} reports version {version}, which does not match \"{spec}\"",
            executable.display()
        )));
    }

    let (layout, reader) = layout_res?;
    let info = AgentInfo {
        kind,
        name,
        spec,
        version,
        executable,
        layout,
    };

    Ok(Agent {
        info,
        adapter: adapter_for(kind),
        root: root.to_path_buf(),
        reader,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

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
            YARN_CLASSIC_ADAPTER
                .resolve_install_args(LockfileMode::Frozen, NetworkMode::PreferOffline),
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
            YARN_BERRY_ADAPTER
                .resolve_install_args(LockfileMode::Mutable, NetworkMode::PreferOffline),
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
            YARN_BERRY_ADAPTER
                .resolve_install_args(LockfileMode::Frozen, NetworkMode::PreferOffline),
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

        let mut env = crate::process::create_env(None);
        env.insert("PATH".into(), bin_dir.to_string_lossy().into_owned());
        crate::process::invalidate_which_cache();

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

        let mut env = crate::process::create_env(None);
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{}:{old_path}", bin_dir.display()));
        crate::process::invalidate_which_cache();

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
}
