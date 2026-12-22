#![forbid(unsafe_code)]
//! Offline Rust and WASM CLI scaffolder for Cordis applications and plugins.

#[cfg(not(target_arch = "wasm32"))]
pub mod scaffold;
#[cfg(not(target_arch = "wasm32"))]
pub use scaffold::{run_scaffold, run_scaffold_with_args};

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateFile {
    pub path: &'static str,
    pub contents: &'static str,
}

const fn tf(path: &'static str, contents: &'static str) -> TemplateFile {
    TemplateFile { path, contents }
}

pub const CANONICAL_CORDIS_PLUGIN_WIT: &str =
    include_str!("../../cordis-package-wasm/wit/v0_2_0/cordis-plugin.wit");
pub const SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin, wasm-plugin-c, wasm-plugin-cpp, wasm-plugin-go, wasm-plugin-python, wasm-plugin-js, wasm-plugin-ts";

macro_rules! f {
    (wit) => {
        tf("wit/cordis-plugin.wit", CANONICAL_CORDIS_PLUGIN_WIT)
    };
    ($p:literal => $s:literal) => {
        tf($p, include_str!(concat!("../templates/", $s)))
    };
}
macro_rules! define_templates {
    ($( $v:ident, $n:literal, $d:expr, [ $($files:expr),+ ] );+ $(;)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub enum BuiltinTemplate { $($v),+ }
        pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] = &[$(BuiltinTemplate::$v),+];
        const META: &[(&str, &str, &[TemplateFile])] = &[$(($n, $d, &[$($files),+])),+];
        impl BuiltinTemplate {
            pub fn from_name(n: &str) -> Option<Self> { match n { $($n => Some(Self::$v),)+ _ => None } }
            pub const fn name(self) -> &'static str { META[self as usize].0 }
            pub const fn description(self) -> &'static str { META[self as usize].1 }
            pub const fn files(self) -> &'static [TemplateFile] { META[self as usize].2 }
        }
    };
}

define_templates! {
    RustApp, "rust-app", "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)", [f!("rust-toolchain.toml" => "rust-app/rust-toolchain.toml"), f!("Cargo.toml" => "rust-app/Cargo.toml.tmpl"), f!("src/main.rs" => "rust-app/src/main.rs"), f!("cordis.yml" => "rust-app/cordis.yml"), f!(".gitignore" => "rust-app/gitignore.tmpl"), f!("README.md" => "rust-app/README.md")];
    WasmPlugin, "wasm-plugin", "Cordis Rust WASM Component Model plugin (cordis:plugin@0.2.0, cordis-package-sdk, wasm32-wasip2, postcard)", [f!("rust-toolchain.toml" => "wasm-plugin/rust-toolchain.toml"), f!("Cargo.toml" => "wasm-plugin/Cargo.toml.tmpl"), f!("cordis.yml" => "wasm-plugin/cordis.yml"), f!("src/lib.rs" => "wasm-plugin/src/lib.rs"), f!("tests/plugin_tests.rs" => "wasm-plugin/tests/plugin_tests.rs"), f!(wit), f!(".gitignore" => "wasm-plugin/gitignore.tmpl"), f!("README.md" => "wasm-plugin/README.md")];
    WasmPluginC, "wasm-plugin-c", "Cordis C WASM Component Model plugin (cordis:plugin@0.2.0, wit-bindgen, wasi-sdk, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-c/cordis.yml"), f!("Makefile" => "wasm-plugin-c/Makefile"), f!("src/plugin.c" => "wasm-plugin-c/src/plugin.c"), f!(".gitignore" => "wasm-plugin-c/gitignore.tmpl"), f!("README.md" => "wasm-plugin-c/README.md")];
    WasmPluginCpp, "wasm-plugin-cpp", "Cordis C++ WASM Component Model plugin (cordis:plugin@0.2.0, wit-bindgen, wasi-sdk clang++, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-cpp/cordis.yml"), f!("Makefile" => "wasm-plugin-cpp/Makefile"), f!("src/plugin.cpp" => "wasm-plugin-cpp/src/plugin.cpp"), f!(".gitignore" => "wasm-plugin-cpp/gitignore.tmpl"), f!("README.md" => "wasm-plugin-cpp/README.md")];
    WasmPluginGo, "wasm-plugin-go", "Cordis Go WASM Component Model plugin (cordis:plugin@0.2.0, TinyGo wasip2, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-go/cordis.yml"), f!("go.mod" => "wasm-plugin-go/go.mod"), f!("main.go" => "wasm-plugin-go/main.go"), f!(".gitignore" => "wasm-plugin-go/gitignore.tmpl"), f!("README.md" => "wasm-plugin-go/README.md")];
    WasmPluginPython, "wasm-plugin-python", "Cordis Python WASM Component Model plugin (cordis:plugin@0.2.0, componentize-py, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-python/cordis.yml"), f!("pyproject.toml" => "wasm-plugin-python/pyproject.toml"), f!("app.py" => "wasm-plugin-python/app.py"), f!(".gitignore" => "wasm-plugin-python/gitignore.tmpl"), f!("README.md" => "wasm-plugin-python/README.md")];
    WasmPluginJs, "wasm-plugin-js", "Cordis JavaScript WASM Component Model plugin (cordis:plugin@0.2.0, jco componentize, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-js/cordis.yml"), f!("package.json" => "wasm-plugin-js/package.json"), f!("src/plugin.js" => "wasm-plugin-js/src/plugin.js"), f!(".gitignore" => "wasm-plugin-js/gitignore.tmpl"), f!("README.md" => "wasm-plugin-js/README.md")];
    WasmPluginTs, "wasm-plugin-ts", "Cordis TypeScript WASM Component Model plugin (cordis:plugin@0.2.0, tsc, jco componentize, postcard)", [f!(wit), f!("cordis.yml" => "wasm-plugin-ts/cordis.yml"), f!("package.json" => "wasm-plugin-ts/package.json"), f!("tsconfig.json" => "wasm-plugin-ts/tsconfig.json"), f!("src/plugin.ts" => "wasm-plugin-ts/src/plugin.ts"), f!(".gitignore" => "wasm-plugin-ts/gitignore.tmpl"), f!("README.md" => "wasm-plugin-ts/README.md")];
}

pub fn to_valid_cargo_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.trim().bytes().map(|b| b.to_ascii_lowercase()) {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' {
            out.push(b as char);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    match out.trim_matches(['-', '_']) {
        "" => "cordis-app".into(),
        t if t.as_bytes()[0].is_ascii_digit() => format!("cordis-{t}"),
        t => t.into(),
    }
}

pub fn validate_template_rel_path(p: &str) -> Result<PathBuf, String> {
    let err = || format!("unsafe template path \"{p}\"");
    if p.is_empty() || p.bytes().any(|b| matches!(b, 0 | b'\\')) {
        return Err(err());
    }
    let mut clean = PathBuf::new();
    for c in Path::new(p).components() {
        match c {
            Component::Normal(s) if !s.eq_ignore_ascii_case(".git") => clean.push(s),
            Component::CurDir => {}
            _ => return Err(err()),
        }
    }
    (!clean.as_os_str().is_empty())
        .then_some(clean)
        .ok_or_else(err)
}

pub fn format_unknown_template_error(tpl: &str) -> String {
    let q = tpl.to_ascii_lowercase();
    let (qb, mut best) = (q.as_bytes(), (usize::MAX, ""));
    for &t in BUILTIN_TEMPLATES {
        let nb = t.name().as_bytes();
        let mut v: Vec<usize> = (0..=nb.len()).collect();
        for (i, &x) in qb.iter().enumerate() {
            let (mut prev, _) = (i, v[0] = i + 1);
            for (j, &y) in nb.iter().enumerate() {
                let c = (v[j + 1] + 1).min(v[j] + 1).min(prev + usize::from(x != y));
                prev = std::mem::replace(&mut v[j + 1], c);
            }
        }
        let d = v[nb.len()];
        if qb.len() >= 2 && d <= ((qb.len().max(nb.len()) * 2) / 5).clamp(1, 3) && d < best.0 {
            best = (d, t.name());
        }
    }
    let h = (!best.1.is_empty()).then(|| format!(" Did you mean \"{}\"? ", best.1));
    let sep = h.as_deref().unwrap_or(" ");
    format!("unknown template \"{tpl}\".{sep}Supported templates: {SUPPORTED_TEMPLATE_NAMES}")
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateArgs {
    pub dry_run: bool,
    pub forced: bool,
    pub ignore_existing: bool,
    pub git: bool,
    pub help: bool,
    pub template: Option<String>,
    pub version: bool,
    pub yes: bool,
    pub project: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaffoldOptions {
    pub name: String,
    pub version: String,
    pub template: String,
}

impl Default for ScaffoldOptions {
    fn default() -> Self {
        Self {
            name: "cordis".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            template: "rust-app".into(),
        }
    }
}

pub fn try_parse_args<I: IntoIterator<Item = S>, S: AsRef<str>>(
    args: I,
) -> Result<CreateArgs, String> {
    let mut it = args.into_iter().map(|s| s.as_ref().to_string());
    let (mut p, mut pos) = (CreateArgs::default(), false);
    while let Some(a) = it.next() {
        if pos || a == "-" || !a.starts_with('-') {
            p.project.get_or_insert(a);
            continue;
        }
        if a == "--" {
            pos = true;
            continue;
        }
        let (long, r) = a.strip_prefix("--").map_or((false, &a[1..]), |s| (true, s));
        let (fl, inl) = r.split_once('=').map_or((r, None), |(k, v)| (k, Some(v)));
        if long && fl.len() == 1 {
            return Err(format!("unknown option --{fl}"));
        }
        let pfx = if long { "--" } else { "-" };
        let toks: Vec<_> = if long {
            vec![fl]
        } else {
            fl.split_inclusive(|_| true).collect()
        };
        for (idx, &tok) in toks.iter().enumerate() {
            match tok {
                "d" | "dry-run" => p.dry_run = true,
                "f" | "forced" | "force" | "overwrite" => p.forced = true,
                "ignore-existing" => p.ignore_existing = true,
                "g" | "git" => p.git = true,
                "h" | "help" => p.help = true,
                "v" | "version" => p.version = true,
                "y" | "yes" => p.yes = true,
                "t" | "template" if idx + 1 == toks.len() => {
                    let v = inl.map(str::to_string).or_else(|| it.next());
                    let v = v.as_deref().unwrap_or("").trim();
                    if v.is_empty() || v.starts_with('-') {
                        return Err(format!("missing value for {pfx}{tok}"));
                    }
                    p.template = Some(v.into());
                }
                "t" => return Err("missing value for -t".into()),
                _ => return Err(format!("unknown option {pfx}{tok}")),
            }
        }
    }
    if !p.help && !p.version {
        if p.forced && p.ignore_existing {
            return Err("cannot use --forced and --ignore-existing together".into());
        }
        if let Some(ref t) = p.template
            && BuiltinTemplate::from_name(t).is_none()
        {
            return Err(format_unknown_template_error(t));
        }
    }
    Ok(p)
}

pub fn format_help(name: Option<&str>) -> String {
    let n = name.filter(|s| !s.is_empty()).unwrap_or("cordis");
    format!(
        "Usage: create-{n} [options] [project-name]\n\nOffline Rust and WASM scaffolder for Cordis applications and plugins.\n\nOptions:\n  -d, --dry-run                     Preview planned actions and files without writing\n  -f, --forced, --force, --overwrite\n                                    Overwrite target directory if it exists\n      --ignore-existing             Keep existing files in a non-empty target directory\n  -g, --git                         Initialize a git repository\n  -h, --help                        Display this help message\n  -t, --template <name>             Built-in offline template ({SUPPORTED_TEMPLATE_NAMES}; default: rust-app)\n  -v, --version                     Display version number\n  -y, --yes                         Skip interactive prompts and use defaults\n\nNext steps after scaffolding:\n  rust-app:           cargo check && cargo test && cargo run && cordis check && cordis doctor && cordis run\n  wasm-plugin:        cargo test && cordis dev  (or: cordis keygen && cordis build --release --sign-key ./cordis.ml-dsa-65.sk && cordis run --trust-key ./cordis.ml-dsa-65.pk)\n  wasm-plugin-c/cpp/go/python/js/ts: cordis dev  (or: cordis keygen && cordis build --release --sign-key ./cordis.ml-dsa-65.sk && cordis run --trust-key ./cordis.ml-dsa-65.pk)"
    )
}
