use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use cordis_fs::{GlobMatcher, WatchFilter};

use super::types::{
    BuildError, ResolvedPluginBuild, preset_watch_extensions, preset_watch_filenames,
};
use crate::config::PluginToolchain;

/// Default language build cache and VCS directory names excluded in O(1) via `HashSet`.
pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] = &[
    "target",
    ".git",
    "node_modules",
    ".venv",
    "__pycache__",
    "zig-cache",
    "dist",
    "build",
];

static DEFAULT_IGNORED_DIR_SET: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| DEFAULT_IGNORED_WATCH_DIRS.iter().copied().collect());

static PRESET_WATCH_SETS: LazyLock<[(HashSet<String>, HashSet<String>); 7]> = LazyLock::new(|| {
    [
        PluginToolchain::Rust,
        PluginToolchain::C,
        PluginToolchain::Cpp,
        PluginToolchain::Go,
        PluginToolchain::Python,
        PluginToolchain::Js,
        PluginToolchain::Ts,
    ]
    .map(|tc| {
        (
            preset_watch_extensions(tc)
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            preset_watch_filenames(tc)
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        )
    })
});

fn preset_watch_sets(toolchain: PluginToolchain) -> &'static (HashSet<String>, HashSet<String>) {
    let idx = match toolchain {
        PluginToolchain::Auto | PluginToolchain::Rust => 0,
        PluginToolchain::C => 1,
        PluginToolchain::Cpp => 2,
        PluginToolchain::Go => 3,
        PluginToolchain::Python => 4,
        PluginToolchain::Js => 5,
        PluginToolchain::Ts => 6,
    };
    &PRESET_WATCH_SETS[idx]
}

/// Normalizes a configured watch extension by trimming whitespace, stripping leading `.`,
/// and lowercasing ASCII characters (e.g. `".WIT"` -> `Some("wit")`).
///
/// Returns `None` for empty entries.
pub fn normalize_watch_extension(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

fn expand_watch_ignore_patterns(raw_patterns: &[String]) -> Vec<String> {
    let mut expanded = Vec::with_capacity(raw_patterns.len());
    for raw in raw_patterns {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut normalized = if trimmed.contains('\\') {
            trimmed.replace('\\', "/")
        } else {
            trimmed.to_string()
        };
        let had_trailing_slash = normalized.ends_with('/');
        while let Some(rest) = normalized.strip_prefix("./") {
            normalized = rest.to_string();
        }
        while let Some(rest) = normalized.strip_prefix('/') {
            normalized = rest.to_string();
        }
        while let Some(rest) = normalized.strip_suffix('/') {
            normalized = rest.to_string();
        }
        if normalized.is_empty() {
            continue;
        }

        let has_glob_meta = normalized.contains(['*', '?', '[', '{']);
        if !has_glob_meta {
            if !normalized.contains('/') {
                expanded.push(normalized.clone());
                expanded.push(format!("{normalized}/**"));
                expanded.push(format!("**/{normalized}"));
                expanded.push(format!("**/{normalized}/**"));
            } else {
                expanded.push(normalized.clone());
                expanded.push(format!("{normalized}/**"));
            }
        } else {
            expanded.push(normalized.clone());
            if had_trailing_slash {
                expanded.push(format!("{normalized}/**"));
            } else if let Some(prefix) = normalized.strip_suffix("/**")
                && !prefix.is_empty()
            {
                expanded.push(prefix.to_string());
            }
        }
    }
    expanded
}

/// Compiles `watch_ignore` patterns once into a bounded zero-regex [`GlobMatcher`],
/// mapping [`cordis_fs::GlobError`] to [`BuildError::Config`].
pub fn compile_watch_ignore_matcher(
    watch_ignore: &[String],
) -> Result<Option<GlobMatcher>, BuildError> {
    let expanded = expand_watch_ignore_patterns(watch_ignore);
    if expanded.is_empty() {
        return Ok(None);
    }
    GlobMatcher::try_new(&expanded)
        .map(Some)
        .map_err(|err| BuildError::Config(format!("invalid watch_ignore glob pattern: {err}")))
}

/// Builds a zero-regex [`WatchFilter::Predicate`] for watching a Rust WASM plugin source tree.
///
/// - Always excludes `target/` and `.git/` directories and any descendants beneath them.
/// - Excludes `.wasm` files by default (preventing rebuild loops when outputs live inside `source`).
/// - Matches `.rs`, `Cargo.toml`, `Cargo.lock`, and any explicitly configured relative watch paths.
pub fn source_watch_filter(extra_watch_rel_paths: HashSet<String>) -> WatchFilter {
    let watch_extensions = HashSet::new();
    WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| {
        matches_source_watch_path_with_filters(
            rel,
            is_dir,
            &extra_watch_rel_paths,
            None,
            &watch_extensions,
        )
    }))
}

/// Builds a zero-regex [`WatchFilter::Predicate`] with compiled `watch_ignore` globs and
/// O(1) `watch_extensions` lookups, failing fast with [`BuildError::Config`] on invalid globs.
pub fn try_source_watch_filter(
    extra_watch_rel_paths: HashSet<String>,
    watch_ignore: &[String],
    watch_extensions: HashSet<String>,
) -> Result<WatchFilter, BuildError> {
    let ignore_matcher = compile_watch_ignore_matcher(watch_ignore)?;
    Ok(WatchFilter::Predicate(Arc::new(
        move |rel: &str, is_dir: bool| {
            matches_source_watch_path_with_filters(
                rel,
                is_dir,
                &extra_watch_rel_paths,
                ignore_matcher.as_ref(),
                &watch_extensions,
            )
        },
    )))
}

/// Builds a zero-regex [`WatchFilter::Predicate`] with compiled `watch_ignore` globs and
/// O(1) `HashSet` extension, filename, and ignored-directory lookups for a resolved preset.
pub fn try_source_watch_filter_for_preset(
    extra_watch_rel_paths: HashSet<String>,
    watch_ignore: &[String],
    ignore_dirs: HashSet<String>,
    preset_extensions: HashSet<String>,
    preset_filenames: HashSet<String>,
    watch_extensions: HashSet<String>,
) -> Result<WatchFilter, BuildError> {
    let ignore_matcher = compile_watch_ignore_matcher(watch_ignore)?;
    Ok(WatchFilter::Predicate(Arc::new(
        move |rel: &str, is_dir: bool| {
            matches_source_watch_path_inner(
                rel,
                is_dir,
                &extra_watch_rel_paths,
                ignore_matcher.as_ref(),
                &ignore_dirs,
                &preset_extensions,
                &preset_filenames,
                &watch_extensions,
            )
        },
    )))
}

/// Pure zero-regex predicate backing [`source_watch_filter`].
pub fn matches_source_watch_path(
    rel: &str,
    is_dir: bool,
    extra_watch_rel_paths: &HashSet<String>,
) -> bool {
    let empty_extensions = HashSet::new();
    matches_source_watch_path_with_filters(
        rel,
        is_dir,
        extra_watch_rel_paths,
        None,
        &empty_extensions,
    )
}

/// Pure zero-regex, zero-allocation predicate evaluating O(1) `HashSet` watch rules for a specific [`PluginToolchain`].
pub fn matches_source_watch_path_for_toolchain(
    rel: &str,
    is_dir: bool,
    toolchain: PluginToolchain,
    extra_watch_rel_paths: &HashSet<String>,
    ignore_matcher: Option<&GlobMatcher>,
    extra_ignore_dirs: &HashSet<String>,
    watch_extensions: &HashSet<String>,
) -> bool {
    let (preset_exts, preset_files) = preset_watch_sets(toolchain);
    matches_source_watch_path_inner(
        rel,
        is_dir,
        extra_watch_rel_paths,
        ignore_matcher,
        extra_ignore_dirs,
        preset_exts,
        preset_files,
        watch_extensions,
    )
}

/// Pure zero-regex predicate backing [`try_source_watch_filter`].
///
/// Rejects default build cache directories (`target`, `.git`, `node_modules`, `.venv`,
/// `__pycache__`, `zig-cache`, `dist`, `build`) via O(1) `HashSet` component checks and compiled
/// `GlobMatcher` ignore matches first, always excludes `.wasm` and `.wasm.sig` outputs to prevent
/// rebuild loops, always includes `.wit`, and matches `extra_watch_rel_paths`, Rust preset files,
/// or any normalized extension in `watch_extensions` in O(1).
pub fn matches_source_watch_path_with_filters(
    rel: &str,
    is_dir: bool,
    extra_watch_rel_paths: &HashSet<String>,
    ignore_matcher: Option<&GlobMatcher>,
    watch_extensions: &HashSet<String>,
) -> bool {
    let empty_ignore_dirs = HashSet::new();
    let (preset_exts, preset_files) = preset_watch_sets(PluginToolchain::Rust);
    matches_source_watch_path_inner(
        rel,
        is_dir,
        extra_watch_rel_paths,
        ignore_matcher,
        &empty_ignore_dirs,
        preset_exts,
        preset_files,
        watch_extensions,
    )
}

#[allow(clippy::too_many_arguments)]
fn matches_source_watch_path_inner(
    rel: &str,
    is_dir: bool,
    extra_watch_rel_paths: &HashSet<String>,
    ignore_matcher: Option<&GlobMatcher>,
    extra_ignore_dirs: &HashSet<String>,
    preset_extensions: &HashSet<String>,
    preset_filenames: &HashSet<String>,
    watch_extensions: &HashSet<String>,
) -> bool {
    let trimmed = rel.trim_matches(['/', '\\']);
    if trimmed.is_empty() {
        return is_dir;
    }

    for component in trimmed.split(['/', '\\']) {
        if DEFAULT_IGNORED_DIR_SET.contains(component)
            || (!extra_ignore_dirs.is_empty() && extra_ignore_dirs.contains(component))
        {
            return false;
        }
    }

    if let Some(matcher) = ignore_matcher {
        if trimmed.contains('\\') {
            let posix = trimmed.replace('\\', "/");
            if matcher.is_match(&posix) {
                return false;
            }
        } else if matcher.is_match(trimmed) {
            return false;
        }
    }

    if is_dir {
        return true;
    }

    let file_name = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    if is_excluded_wasm_output(file_name) {
        return false;
    }

    if !extra_watch_rel_paths.is_empty() && matches_extra_watch(trimmed, extra_watch_rel_paths) {
        return true;
    }

    if !preset_filenames.is_empty() && preset_filenames.contains(file_name) {
        return true;
    }

    if let Some((_, ext)) = file_name.rsplit_once('.') {
        if ext.eq_ignore_ascii_case("wit") {
            return true;
        }
        if matches_extension_set(ext, preset_extensions)
            || matches_extension_set(ext, watch_extensions)
        {
            return true;
        }
    }
    false
}

fn is_excluded_wasm_output(file_name: &str) -> bool {
    let bytes = file_name.as_bytes();
    if bytes.len() >= 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b".wasm") {
        return true;
    }
    if bytes.len() >= 9 && bytes[bytes.len() - 9..].eq_ignore_ascii_case(b".wasm.sig") {
        return true;
    }
    false
}

fn matches_extension_set(ext: &str, set: &HashSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.contains(ext) {
        return true;
    }
    ext.bytes().any(|b| b.is_ascii_uppercase()) && set.contains(&ext.to_ascii_lowercase())
}

fn matches_extra_watch(rel: &str, extra_watch_rel_paths: &HashSet<String>) -> bool {
    if extra_watch_rel_paths.contains(rel) {
        return true;
    }
    let mut end = rel.len();
    while let Some(pos) = rel[..end].rfind('/') {
        if extra_watch_rel_paths.contains(&rel[..pos]) {
            return true;
        }
        end = pos;
    }
    false
}

/// O(1) `HashMap`-backed index mapping watched source roots and exact watch files to plugin indices.
///
/// Resolving a changed filesystem path walks only `Path::ancestors()` (O(path depth) `HashMap`
/// probes), completely avoiding linear scans across plugins or directories.
#[derive(Debug, Default, Clone)]
pub struct SourceWatchIndex {
    root_to_plugins: HashMap<PathBuf, Vec<usize>>,
    exact_file_to_plugins: HashMap<PathBuf, Vec<usize>>,
    pub(super) root_extra_watch: HashMap<PathBuf, HashSet<String>>,
    root_watch_ignore: HashMap<PathBuf, Vec<String>>,
    root_ignore_dirs: HashMap<PathBuf, HashSet<String>>,
    root_preset_extensions: HashMap<PathBuf, HashSet<String>>,
    root_preset_filenames: HashMap<PathBuf, HashSet<String>>,
    root_watch_extensions: HashMap<PathBuf, HashSet<String>>,
}

impl SourceWatchIndex {
    /// Builds an O(1) watch index from resolved plugin build specs.
    pub fn from_specs(specs: &[ResolvedPluginBuild]) -> Self {
        let mut index = Self::default();
        for (idx, spec) in specs.iter().enumerate() {
            index.register_dir(
                spec.source_dir.clone(),
                idx,
                spec.toolchain,
                &spec.extra_watch_rel_paths,
                &spec.watch_ignore,
                &spec.ignore_dirs,
                &spec.watch_extensions,
            );
            for target in &spec.watch_targets {
                if target.is_file() {
                    index.register_exact_file(target.clone(), idx);
                } else {
                    index.register_dir(
                        target.clone(),
                        idx,
                        spec.toolchain,
                        &HashSet::new(),
                        &spec.watch_ignore,
                        &spec.ignore_dirs,
                        &spec.watch_extensions,
                    );
                }
            }
        }
        index
    }

    #[allow(clippy::too_many_arguments)]
    fn register_dir(
        &mut self,
        dir: PathBuf,
        plugin_idx: usize,
        toolchain: PluginToolchain,
        extra_rel: &HashSet<String>,
        watch_ignore: &[String],
        ignore_dirs: &HashSet<String>,
        watch_extensions: &HashSet<String>,
    ) {
        let entry = self.root_to_plugins.entry(dir.clone()).or_default();
        if !entry.contains(&plugin_idx) {
            entry.push(plugin_idx);
        }
        let extra = self.root_extra_watch.entry(dir.clone()).or_default();
        extra.extend(extra_rel.iter().cloned());

        let ignores = self.root_watch_ignore.entry(dir.clone()).or_default();
        for pattern in watch_ignore {
            if !ignores.iter().any(|existing| existing == pattern) {
                ignores.push(pattern.clone());
            }
        }

        let dir_ignores = self.root_ignore_dirs.entry(dir.clone()).or_default();
        dir_ignores.extend(ignore_dirs.iter().cloned());

        let preset_exts = self.root_preset_extensions.entry(dir.clone()).or_default();
        preset_exts.extend(
            preset_watch_extensions(toolchain)
                .iter()
                .map(|s| (*s).to_string()),
        );

        let preset_files = self.root_preset_filenames.entry(dir.clone()).or_default();
        preset_files.extend(
            preset_watch_filenames(toolchain)
                .iter()
                .map(|s| (*s).to_string()),
        );

        let exts = self.root_watch_extensions.entry(dir).or_default();
        exts.extend(watch_extensions.iter().cloned());
    }

    fn register_exact_file(&mut self, file: PathBuf, plugin_idx: usize) {
        let entry = self.exact_file_to_plugins.entry(file).or_default();
        if !entry.contains(&plugin_idx) {
            entry.push(plugin_idx);
        }
    }

    /// Returns all unique watched root directories paired with their merged extra relative watch paths.
    pub fn watched_dirs(&self) -> impl Iterator<Item = (&PathBuf, &HashSet<String>)> {
        self.root_extra_watch.iter()
    }

    /// Returns the merged `watch_ignore` patterns configured for `dir`.
    pub fn watch_ignore_for(&self, dir: &Path) -> &[String] {
        self.root_watch_ignore
            .get(dir)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Returns the merged extra `ignore_dirs` configured for `dir`.
    pub fn ignore_dirs_for(&self, dir: &Path) -> Option<&HashSet<String>> {
        self.root_ignore_dirs.get(dir)
    }

    /// Returns the merged preset watch extensions for `dir`.
    pub fn preset_extensions_for(&self, dir: &Path) -> Option<&HashSet<String>> {
        self.root_preset_extensions.get(dir)
    }

    /// Returns the merged preset watch filenames for `dir`.
    pub fn preset_filenames_for(&self, dir: &Path) -> Option<&HashSet<String>> {
        self.root_preset_filenames.get(dir)
    }

    /// Returns the merged normalized `watch_extensions` configured for `dir`.
    pub fn watch_extensions_for(&self, dir: &Path) -> Option<&HashSet<String>> {
        self.root_watch_extensions.get(dir)
    }

    /// Returns all unique exact watched file paths.
    pub fn watched_files(&self) -> impl Iterator<Item = &PathBuf> {
        self.exact_file_to_plugins.keys()
    }

    /// Resolves all plugin indices affected by `changed_path` in O(path depth) `HashMap` lookups.
    pub fn resolve_plugins(&self, changed_path: &Path) -> Vec<usize> {
        let mut matched = Vec::new();
        let mut seen = HashSet::new();

        if let Some(indices) = self.exact_file_to_plugins.get(changed_path) {
            for &idx in indices {
                if seen.insert(idx) {
                    matched.push(idx);
                }
            }
        }

        for ancestor in changed_path.ancestors() {
            if let Some(indices) = self.root_to_plugins.get(ancestor) {
                for &idx in indices {
                    if seen.insert(idx) {
                        matched.push(idx);
                    }
                }
            }
        }

        matched.sort_unstable();
        matched
    }
}
