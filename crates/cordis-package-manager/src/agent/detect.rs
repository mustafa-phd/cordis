use std::path::Path;
use std::time::Duration;

use futures_util::future::join;

use crate::files::resolve_path;
use crate::manifest::ManifestValue;
use crate::process::{Env, RunError, RunOptions, RunResult, run, which};
use crate::readers::{PNPM_ISOLATED_VERSIONS, YARN_PNPM_LINKER_VERSIONS};
use crate::version::is_in_range;

use super::adapter::adapter_for;
use super::error::AgentError;
use super::types::{Agent, AgentInfo, AgentKind, AgentLayout, AgentName, StateReaderKind};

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
        Result<RunResult, RunError>,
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
