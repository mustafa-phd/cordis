//! Deterministic, zero-regex polyglot toolchain auto-detection, preset command synthesis,
//! and per-toolchain watch extension/filename sets.

use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use sonic_rs::JsonValueTrait;

use super::types::{BuildError, ResolvedPluginBuild};
use crate::config::{DEFAULT_WIT_WORLD, PluginPolicyError, PluginToolchain};

pub(super) const LOCAL_JCO_BIN: &str = "node_modules/.bin/jco";

fn resolve_jco_bin(source_dir: &Path) -> String {
    if source_dir.join(LOCAL_JCO_BIN).is_file() {
        LOCAL_JCO_BIN.to_string()
    } else {
        "jco".to_string()
    }
}

/// Deterministically probes `source_dir` for project marker files in fixed priority order
/// without using regular expressions:
///
/// 1. `Cargo.toml` -> [`PluginToolchain::Rust`]
/// 2. `go.mod` -> [`PluginToolchain::Go`]
/// 3. `pyproject.toml` or `requirements.txt` -> [`PluginToolchain::Python`]
/// 4. `tsconfig.json` -> [`PluginToolchain::Ts`]; `package.json` -> [`PluginToolchain::Js`]
/// 5. `*.cpp`/`*.cc`/`*.cxx`/`*.c` -> [`PluginToolchain::Cpp`] or [`PluginToolchain::C`]
pub fn detect_plugin_toolchain(source_dir: &Path) -> Option<PluginToolchain> {
    if source_dir.join("Cargo.toml").is_file() {
        return Some(PluginToolchain::Rust);
    }
    if source_dir.join("go.mod").is_file() {
        return Some(PluginToolchain::Go);
    }
    if source_dir.join("pyproject.toml").is_file() || source_dir.join("requirements.txt").is_file()
    {
        return Some(PluginToolchain::Python);
    }
    if source_dir.join("tsconfig.json").is_file() {
        return Some(PluginToolchain::Ts);
    }
    if source_dir.join("package.json").is_file() {
        return Some(PluginToolchain::Js);
    }

    let (has_cpp, has_c) = probe_c_family_sources(source_dir);
    if has_cpp {
        return Some(PluginToolchain::Cpp);
    }
    if has_c {
        return Some(PluginToolchain::C);
    }

    None
}

/// Resolves the active [`PluginToolchain`] from an optional configured preset and `source_dir`.
///
/// When `configured` is `None` or `Some(PluginToolchain::Auto)`, probes marker files in
/// `source_dir` and falls back to [`PluginToolchain::Rust`] when no marker files exist.
pub fn resolve_plugin_toolchain(
    configured: Option<PluginToolchain>,
    source_dir: &Path,
) -> PluginToolchain {
    match configured {
        Some(PluginToolchain::Auto) | None => {
            detect_plugin_toolchain(source_dir).unwrap_or(PluginToolchain::Rust)
        }
        Some(explicit) => explicit,
    }
}

/// Synthesizes a direct `tokio::process::Command` argv vector (never a shell) and optional
/// preset intermediate artifact path for `toolchain` targeting the default `plugin` world.
pub fn preset_build_command(
    toolchain: PluginToolchain,
    source_dir: &Path,
    output_path: &Path,
    target: &str,
    release: bool,
) -> Result<(Vec<String>, Option<PathBuf>), BuildError> {
    let (mut steps, artifact) = preset_build_steps(
        toolchain,
        source_dir,
        output_path,
        target,
        release,
        DEFAULT_WIT_WORLD,
    )?;
    Ok((steps.pop().unwrap_or_default(), artifact))
}

/// Synthesizes an ordered sequence of direct `tokio::process::Command` argv vectors (never a
/// shell) and optional preset intermediate artifact path for `toolchain` targeting `world`.
pub fn preset_build_steps(
    toolchain: PluginToolchain,
    source_dir: &Path,
    output_path: &Path,
    target: &str,
    release: bool,
    world: &str,
) -> Result<(Vec<Vec<String>>, Option<PathBuf>), BuildError> {
    let output_str = output_path.to_string_lossy().into_owned();
    match toolchain {
        PluginToolchain::Auto | PluginToolchain::Rust => {
            let mut argv = vec![
                "cargo".to_string(),
                "build".to_string(),
                "--target".to_string(),
                target.to_string(),
            ];
            if release {
                argv.push("--release".to_string());
            }
            if source_dir.join("Cargo.lock").is_file() {
                argv.push("--locked".to_string());
            }
            Ok((vec![argv], None))
        }
        PluginToolchain::Go => {
            let wit_path = probe_wit_path(source_dir);
            let mut steps = Vec::with_capacity(2);
            if go_bindings_need_generation(source_dir, &wit_path) {
                steps.push(vec![
                    "wit-bindgen-go".to_string(),
                    "generate".to_string(),
                    "--world".to_string(),
                    world.to_string(),
                    "--out".to_string(),
                    "internal/gen".to_string(),
                    wit_path.clone(),
                ]);
            }
            let mut argv = vec![
                "tinygo".to_string(),
                "build".to_string(),
                format!("-target={}", map_tinygo_target(target)),
                "--wit-package".to_string(),
                wit_path,
                "--wit-world".to_string(),
                world.to_string(),
            ];
            if release {
                argv.push("-no-debug".to_string());
            }
            argv.push("-o".to_string());
            argv.push(output_str);
            argv.push(".".to_string());
            steps.push(argv);
            Ok((steps, None))
        }
        PluginToolchain::Python => {
            let wit_path = probe_wit_path(source_dir);
            let module = probe_python_module(source_dir);
            let argv = vec![
                "componentize-py".to_string(),
                "-d".to_string(),
                wit_path,
                "-w".to_string(),
                world.to_string(),
                "componentize".to_string(),
                module,
                "-o".to_string(),
                output_str,
            ];
            Ok((vec![argv], None))
        }
        PluginToolchain::Js => {
            let entry = validate_rel_path(&probe_js_entry(source_dir), "JavaScript entry file")?;
            let wit_path = probe_wit_path(source_dir);
            let argv = vec![
                resolve_jco_bin(source_dir),
                "componentize".to_string(),
                entry,
                "--wit".to_string(),
                wit_path,
                "--world-name".to_string(),
                world.to_string(),
                "-o".to_string(),
                output_str,
            ];
            Ok((vec![argv], None))
        }
        PluginToolchain::Ts => {
            let wit_path = probe_wit_path(source_dir);
            let js_entry = probe_ts_entry(source_dir)?;
            let transpile_step = synthesize_ts_transpile_step(source_dir)?;
            let componentize_step = vec![
                resolve_jco_bin(source_dir),
                "componentize".to_string(),
                js_entry,
                "--wit".to_string(),
                wit_path,
                "--world-name".to_string(),
                world.to_string(),
                "-o".to_string(),
                output_str,
            ];
            Ok((vec![transpile_step, componentize_step], None))
        }
        PluginToolchain::C => synthesize_c_family_steps(
            "clang",
            probe_c_entry(source_dir).unwrap_or_else(|| "plugin.c".to_string()),
            source_dir,
            &output_str,
            target,
            release,
            world,
        ),
        PluginToolchain::Cpp => synthesize_c_family_steps(
            "clang++",
            probe_cpp_entry(source_dir).unwrap_or_else(|| "plugin.cpp".to_string()),
            source_dir,
            &output_str,
            target,
            release,
            world,
        ),
    }
}

fn synthesize_c_family_steps(
    compiler: &str,
    entry: String,
    source_dir: &Path,
    output_str: &str,
    target: &str,
    release: bool,
    world: &str,
) -> Result<(Vec<Vec<String>>, Option<PathBuf>), BuildError> {
    let safe_entry = validate_rel_path(&entry, "C/C++ source entry")?;
    let wit_path = probe_wit_path(source_dir);
    let world_c_stem = world.replace('-', "_");
    let opt_flag = if release { "-O2" } else { "-O0" };
    let bindgen_step = vec![
        "wit-bindgen".to_string(),
        "c".to_string(),
        wit_path,
        "--world".to_string(),
        world.to_string(),
        "--out-dir".to_string(),
        "gen".to_string(),
    ];
    if compiler == "clang++" {
        let c_bindings_step = vec![
            "clang".to_string(),
            format!("--target={target}"),
            opt_flag.to_string(),
            "-c".to_string(),
            format!("gen/{world_c_stem}.c"),
            "-o".to_string(),
            format!("gen/{world_c_stem}.o"),
        ];
        let compile_step = vec![
            "clang++".to_string(),
            format!("--target={target}"),
            "-std=c++20".to_string(),
            opt_flag.to_string(),
            "-mexec-model=reactor".to_string(),
            "-Igen".to_string(),
            format!("./{safe_entry}"),
            format!("gen/{world_c_stem}.o"),
            format!("gen/{world_c_stem}_component_type.o"),
            "-o".to_string(),
            output_str.to_string(),
        ];
        return Ok((vec![bindgen_step, c_bindings_step, compile_step], None));
    }
    let compile_step = vec![
        compiler.to_string(),
        format!("--target={target}"),
        opt_flag.to_string(),
        "-mexec-model=reactor".to_string(),
        "-Igen".to_string(),
        format!("./{safe_entry}"),
        format!("gen/{world_c_stem}.c"),
        format!("gen/{world_c_stem}_component_type.o"),
        "-o".to_string(),
        output_str.to_string(),
    ];
    Ok((vec![bindgen_step, compile_step], None))
}

/// Returns an actionable installation/configuration hint when a preset compiler binary is missing.
pub fn missing_toolchain_hint(program: &str, toolchain: PluginToolchain) -> &'static str {
    match program {
        "cargo" => {
            "install Rust via https://rustup.rs and add the WASM target (`rustup target add wasm32-wasip2`)"
        }
        "tinygo" => {
            "install TinyGo (https://tinygo.org) for Go/TinyGo WASM builds or set an explicit `build: [...]` argv"
        }
        "wit-bindgen-go" => {
            "install `wit-bindgen-go` (`go install go.bytecodealliance.org/cmd/wit-bindgen-go@latest`) for Go WIT bindings or set an explicit `build: [...]` argv"
        }
        "wit-bindgen" => {
            "install `wit-bindgen-cli` (`cargo install wit-bindgen-cli`) for C/C++ WIT bindings or set an explicit `build: [...]` argv"
        }
        "componentize-py" => {
            "install `componentize-py` (`pip install componentize-py`) for Python WASM builds or set an explicit `build: [...]` argv"
        }
        "jco" | LOCAL_JCO_BIN => {
            "install `@bytecodealliance/jco` (`npm install -g @bytecodealliance/jco`) for JS/TS WASM builds or set an explicit `build: [...]` argv"
        }
        "tsc" => {
            "install TypeScript (`npm install -D typescript`) for TS WASM builds or set an explicit `build: [...]` argv"
        }
        "clang" | "clang++" => {
            "install WASI SDK / LLVM clang for C/C++ WASM builds or set an explicit `build: [...]` argv"
        }
        "cmake" => "install CMake and a WASI toolchain file or set an explicit `build: [...]` argv",
        "make" => "install GNU Make or set an explicit `build: [...]` argv",
        _ => match toolchain {
            PluginToolchain::Rust | PluginToolchain::Auto => {
                "ensure the configured Rust build binary is installed and on PATH"
            }
            PluginToolchain::Go => "ensure TinyGo or your configured Go build binary is on PATH",
            PluginToolchain::Python => {
                "ensure `componentize-py` or your configured Python build binary is on PATH"
            }
            PluginToolchain::Js | PluginToolchain::Ts => {
                "ensure `jco` or your configured JS/TS build binary is on PATH"
            }
            PluginToolchain::C | PluginToolchain::Cpp => {
                "ensure `clang`/`clang++` or your configured C/C++ build binary is on PATH"
            }
        },
    }
}

/// Returns the default lowercase source extensions watched for `toolchain` (always includes `"wit"`).
pub const fn preset_watch_extensions(toolchain: PluginToolchain) -> &'static [&'static str] {
    match toolchain {
        PluginToolchain::Auto | PluginToolchain::Rust => &["rs", "wit"],
        PluginToolchain::Go => &["go", "wit"],
        PluginToolchain::Python => &["py", "pyi", "wit"],
        PluginToolchain::Js => &["js", "mjs", "cjs", "wit"],
        PluginToolchain::Ts => &["ts", "mts", "cts", "js", "mjs", "cjs", "wit"],
        PluginToolchain::C => &["c", "h", "wit"],
        PluginToolchain::Cpp => &["cpp", "cc", "cxx", "c", "h", "hpp", "hh", "hxx", "wit"],
    }
}

/// Returns the exact manifest/project filenames watched for `toolchain`.
pub const fn preset_watch_filenames(toolchain: PluginToolchain) -> &'static [&'static str] {
    match toolchain {
        PluginToolchain::Auto | PluginToolchain::Rust => &["Cargo.toml", "Cargo.lock"],
        PluginToolchain::Go => &["go.mod", "go.sum"],
        PluginToolchain::Python => &["pyproject.toml", "requirements.txt"],
        PluginToolchain::Js => &["package.json"],
        PluginToolchain::Ts => &["package.json", "tsconfig.json"],
        PluginToolchain::C | PluginToolchain::Cpp => &["CMakeLists.txt", "Makefile"],
    }
}

fn map_tinygo_target(target: &str) -> &str {
    match target.trim() {
        "wasm32-wasip2" => "wasip2",
        "wasm32-wasip1" | "wasm32-wasi" => "wasi",
        other => other,
    }
}

pub(super) fn probe_wit_path(source_dir: &Path) -> String {
    for candidate in ["wit", "cordis-plugin.wit", "wit/cordis-plugin.wit"] {
        if source_dir.join(candidate).exists() {
            return candidate.to_string();
        }
    }
    "wit".to_string()
}

/// Returns `true` when generated Go WIT bindings under `internal/gen` are missing or older than
/// the WIT contract file(s) at `wit_path`.
pub(super) fn go_bindings_need_generation(source_dir: &Path, wit_path: &str) -> bool {
    let gen_dir = source_dir.join("internal").join("gen");
    let Some(bindings_mtime) = newest_file_mtime(&gen_dir, "go") else {
        return true;
    };
    let wit_full = source_dir.join(wit_path);
    let wit_mtime = if wit_full.is_file() {
        std::fs::metadata(&wit_full)
            .ok()
            .and_then(|m| m.modified().ok())
    } else if wit_full.is_dir() {
        newest_file_mtime(&wit_full, "wit")
    } else {
        None
    };
    wit_mtime.is_some_and(|wit_t| wit_t > bindings_mtime)
}

fn newest_file_mtime(root: &Path, ext: &str) -> Option<SystemTime> {
    if !root.is_dir() {
        return None;
    }
    let mut newest: Option<SystemTime> = None;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case(ext))
                && let Ok(meta) = entry.metadata()
                && let Ok(modified) = meta.modified()
            {
                newest = Some(match newest {
                    Some(prev) => prev.max(modified),
                    None => modified,
                });
            }
        }
    }
    newest
}

fn probe_python_module(source_dir: &Path) -> String {
    for (file, module) in [
        ("app.py", "app"),
        ("plugin.py", "plugin"),
        ("main.py", "main"),
    ] {
        if source_dir.join(file).is_file() {
            return module.to_string();
        }
    }
    "app".to_string()
}

fn probe_js_entry(source_dir: &Path) -> String {
    for candidate in ["src/index.js", "index.js", "src/plugin.js", "plugin.js"] {
        if source_dir.join(candidate).is_file() {
            return candidate.to_string();
        }
    }
    "index.js".to_string()
}

fn read_tsconfig_dirs(source_dir: &Path) -> Result<(String, Option<String>), BuildError> {
    let default_out = "dist".to_string();
    let tsconfig_path = source_dir.join("tsconfig.json");
    let Ok(raw) = std::fs::read_to_string(&tsconfig_path) else {
        return Ok((default_out, None));
    };
    let Ok(val) = sonic_rs::from_str::<sonic_rs::Value>(&raw) else {
        return Ok((default_out, None));
    };
    let Some(opts) = val.get("compilerOptions") else {
        return Ok((default_out, None));
    };
    let out_dir = match opts.get("outDir") {
        Some(v) if !v.is_null() => {
            let raw_dir = v.as_str().ok_or_else(|| {
                BuildError::Config(
                    "invalid tsconfig.json `compilerOptions.outDir`: expected a relative path string"
                        .to_string(),
                )
            })?;
            validate_rel_path(raw_dir, "tsconfig.json `compilerOptions.outDir`")?
        }
        _ => default_out,
    };
    let root_dir = match opts.get("rootDir") {
        Some(v) if !v.is_null() => {
            let raw_dir = v.as_str().ok_or_else(|| {
                BuildError::Config(
                    "invalid tsconfig.json `compilerOptions.rootDir`: expected a relative path string"
                        .to_string(),
                )
            })?;
            Some(validate_rel_path(
                raw_dir,
                "tsconfig.json `compilerOptions.rootDir`",
            )?)
        }
        _ => None,
    };
    Ok((out_dir, root_dir))
}

fn validate_rel_path(raw: &str, label: &str) -> Result<String, BuildError> {
    if raw.bytes().any(|b| b == 0) {
        return Err(BuildError::Config(format!(
            "invalid {label}: path must not contain NUL bytes"
        )));
    }

    let normalized = raw.trim().replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(BuildError::Config(format!(
            "invalid {label} {raw:?}: absolute paths are not allowed"
        )));
    }

    let mut s = normalized.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    while let Some(rest) = s.strip_suffix('/') {
        s = rest;
    }

    if s.is_empty() || s.split('/').any(str::is_empty) {
        return Err(BuildError::Config(format!(
            "invalid {label} {raw:?}: path must be a non-empty relative path without empty segments"
        )));
    }

    let mut saw_any = false;
    for (idx, comp) in Path::new(s).components().enumerate() {
        match comp {
            Component::Normal(seg) => {
                let Some(seg_str) = seg.to_str() else {
                    return Err(BuildError::Config(format!(
                        "invalid {label} {raw:?}: path contains non-UTF-8 segment"
                    )));
                };
                if idx == 0 {
                    if seg_str.starts_with('-') || seg_str.starts_with('@') {
                        return Err(BuildError::Config(format!(
                            "invalid {label} {raw:?}: path must not start with '-' or '@'"
                        )));
                    }
                    let bytes = seg_str.as_bytes();
                    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                        return Err(BuildError::Config(format!(
                            "invalid {label} {raw:?}: drive-prefixed paths are not allowed"
                        )));
                    }
                }
                saw_any = true;
            }
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(BuildError::Config(format!(
                    "invalid {label} {raw:?}: path must stay confined within the plugin source directory"
                )));
            }
        }
    }

    if !saw_any {
        return Err(BuildError::Config(format!(
            "invalid {label} {raw:?}: path must contain at least one path segment"
        )));
    }

    Ok(s.to_string())
}

fn is_safe_source_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.starts_with('-')
        && !name.starts_with('@')
        && !name.bytes().any(|b| b == 0 || b == b'/' || b == b'\\')
}

fn probe_ts_source_file(source_dir: &Path) -> Option<String> {
    for candidate in [
        "src/plugin.ts",
        "src/index.ts",
        "plugin.ts",
        "index.ts",
        "src/plugin.mts",
        "src/index.mts",
        "plugin.mts",
        "index.mts",
        "src/plugin.cts",
        "src/index.cts",
        "plugin.cts",
        "index.cts",
    ] {
        if source_dir.join(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    find_first_file_with_exts(source_dir, &["ts", "mts", "cts"])
}

fn probe_ts_entry(source_dir: &Path) -> Result<String, BuildError> {
    let (out_dir, root_dir) = read_tsconfig_dirs(source_dir)?;
    if let Some(ts_src) = probe_ts_source_file(source_dir) {
        let stripped = if let Some(ref root) = root_dir {
            let prefix = format!("{root}/");
            ts_src
                .strip_prefix(&prefix)
                .unwrap_or(ts_src.as_str())
                .to_string()
        } else {
            ts_src
                .strip_prefix("src/")
                .unwrap_or(ts_src.as_str())
                .to_string()
        };
        let compiled_rel = if let Some(stem) = stripped.strip_suffix(".mts") {
            format!("{stem}.mjs")
        } else if let Some(stem) = stripped.strip_suffix(".cts") {
            format!("{stem}.cjs")
        } else if let Some(stem) = stripped.strip_suffix(".ts") {
            format!("{stem}.js")
        } else {
            stripped
        };
        return validate_rel_path(
            &format!("{out_dir}/{compiled_rel}"),
            "TypeScript compiled output entry",
        );
    }

    for candidate in [
        format!("{out_dir}/plugin.js"),
        format!("{out_dir}/index.js"),
        "dist/plugin.js".to_string(),
        "dist/index.js".to_string(),
    ] {
        if source_dir.join(&candidate).is_file() {
            return validate_rel_path(&candidate, "TypeScript compiled output entry");
        }
    }
    validate_rel_path(
        &format!("{out_dir}/index.js"),
        "TypeScript compiled output entry",
    )
}

fn synthesize_ts_transpile_step(source_dir: &Path) -> Result<Vec<String>, BuildError> {
    let tsc_bin = "tsc".to_string();

    if source_dir.join("tsconfig.json").is_file() {
        return Ok(vec![tsc_bin, "-p".to_string(), "tsconfig.json".to_string()]);
    }

    let (out_dir, _) = read_tsconfig_dirs(source_dir)?;
    if let Some(ts_src) = probe_ts_source_file(source_dir) {
        let safe_ts_src = validate_rel_path(&ts_src, "TypeScript source entry")?;
        Ok(vec![
            tsc_bin,
            "--outDir".to_string(),
            out_dir,
            format!("./{safe_ts_src}"),
        ])
    } else {
        Ok(vec![tsc_bin])
    }
}

fn probe_c_entry(source_dir: &Path) -> Option<String> {
    for candidate in ["src/plugin.c", "src/main.c", "plugin.c", "main.c"] {
        if source_dir.join(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    find_first_file_with_exts(source_dir, &["c"])
}

fn probe_cpp_entry(source_dir: &Path) -> Option<String> {
    for candidate in [
        "src/plugin.cpp",
        "src/main.cpp",
        "plugin.cpp",
        "main.cpp",
        "src/plugin.cc",
        "plugin.cc",
    ] {
        if source_dir.join(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    find_first_file_with_exts(source_dir, &["cpp", "cc", "cxx"])
}

fn find_first_file_with_exts(source_dir: &Path, exts: &[&str]) -> Option<String> {
    for (sub_prefix, dir) in [
        ("", source_dir.to_path_buf()),
        ("src/", source_dir.join("src")),
    ] {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut names = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            if exts.iter().any(|wanted| ext.eq_ignore_ascii_case(wanted))
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && is_safe_source_filename(name)
            {
                names.push(format!("{sub_prefix}{name}"));
            }
        }
        names.sort();
        if let Some(first) = names.into_iter().next() {
            return Some(first);
        }
    }
    None
}

fn probe_c_family_sources(source_dir: &Path) -> (bool, bool) {
    let mut has_cpp = false;
    let mut has_c = false;

    for dir in [source_dir.to_path_buf(), source_dir.join("src")] {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_safe_source_filename(name) {
                continue;
            }
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            if ext.eq_ignore_ascii_case("cpp")
                || ext.eq_ignore_ascii_case("cc")
                || ext.eq_ignore_ascii_case("cxx")
            {
                has_cpp = true;
            } else if ext.eq_ignore_ascii_case("c") {
                has_c = true;
            }
        }
    }

    (has_cpp, has_c)
}

pub(super) fn validate_polyglot_toolchain_entries(
    spec: &ResolvedPluginBuild,
    check: &dyn Fn(&str, &str) -> Result<(), BuildError>,
) -> Result<(), BuildError> {
    let check_all = |rels: &[&str], label: &str| -> Result<(), BuildError> {
        for rel in rels {
            check(rel, label)?;
        }
        Ok(())
    };
    let recipe_err = |msg: &str| {
        BuildError::Policy(PluginPolicyError {
            path: format!("{} ({})", spec.id, spec.source_dir.display()),
            reason: msg.to_string(),
        })
    };
    let has_recipe = std::fs::symlink_metadata(spec.source_dir.join("Makefile")).is_ok()
        || std::fs::symlink_metadata(spec.source_dir.join("CMakeLists.txt")).is_ok();

    match spec.toolchain {
        PluginToolchain::Ts => {
            check("tsconfig.json", "TypeScript config")?;
            check("package.json", "package manifest")?;
            if let Some(ts_src) = probe_ts_source_file(&spec.source_dir) {
                check(&ts_src, "TypeScript entry file")?;
            }
            check_all(
                &[
                    "src/plugin.ts",
                    "src/index.ts",
                    "plugin.ts",
                    "index.ts",
                    "src/plugin.mts",
                    "src/index.mts",
                    "src/plugin.cts",
                    "src/index.cts",
                ],
                "TypeScript entry file",
            )?;
            let ts_out_entry = probe_ts_entry(&spec.source_dir)?;
            check(&ts_out_entry, "TypeScript compiled output entry")?;
        }
        PluginToolchain::Js => {
            check("package.json", "package manifest")?;
            let js_entry = probe_js_entry(&spec.source_dir);
            check(&js_entry, "JavaScript entry file")?;
            check_all(
                &["src/index.js", "index.js", "src/plugin.js", "plugin.js"],
                "JavaScript entry file",
            )?;
        }
        PluginToolchain::C => {
            let entry = probe_c_entry(&spec.source_dir);
            if entry.is_none() && has_recipe {
                return Err(recipe_err(
                    "Makefile/CMakeLists.txt recipe-based builds are disabled for C presets; \
                     provide a direct `.c` entry file or set an explicit `build: [...]` command in cordis.yml",
                ));
            }
            if let Some(c_entry) = entry {
                check(&c_entry, "C entry file")?;
            }
            check_all(
                &["src/plugin.c", "src/main.c", "plugin.c", "main.c"],
                "C entry file",
            )?;
        }
        PluginToolchain::Cpp => {
            let entry = probe_cpp_entry(&spec.source_dir);
            if entry.is_none() && has_recipe {
                return Err(recipe_err(
                    "Makefile/CMakeLists.txt recipe-based builds are disabled for C++ presets; \
                     provide a direct `.cpp`/`.cc`/`.cxx` entry file or set an explicit `build: [...]` command in cordis.yml",
                ));
            }
            if let Some(cpp_entry) = entry {
                check(&cpp_entry, "C++ entry file")?;
            }
            check_all(
                &[
                    "src/plugin.cpp",
                    "src/main.cpp",
                    "plugin.cpp",
                    "main.cpp",
                    "src/plugin.cc",
                    "plugin.cc",
                ],
                "C++ entry file",
            )?;
        }
        PluginToolchain::Python => check_all(
            &[
                "pyproject.toml",
                "requirements.txt",
                "app.py",
                "plugin.py",
                "main.py",
            ],
            "Python source/config file",
        )?,
        PluginToolchain::Go => check_all(
            &["go.mod", "go.sum", "internal/gen"],
            "Go source/config path",
        )?,
        PluginToolchain::Rust | PluginToolchain::Auto => {
            if !spec.source_dir.join("Cargo.toml").is_file() && has_recipe {
                return Err(recipe_err(
                    "Makefile/CMakeLists.txt recipe-based builds are not auto-executed by presets; \
                     set an explicit `build: [...]` command in cordis.yml",
                ));
            }
        }
    }

    Ok(())
}
