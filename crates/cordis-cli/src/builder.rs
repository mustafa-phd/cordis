//! Async WASM plugin build runner and O(1) zero-regex source watch coordinator for
//! `cordis build` and `cordis dev`.
//!
//! Native-only (`#[cfg(not(target_arch = "wasm32"))]`) so `cordis-cli` continues to
//! compile cleanly for `wasm32-unknown-unknown`.

mod cargo_gate;
mod cargo_gate_paths;
mod compile;
mod dev;
#[cfg(feature = "hmr")]
mod hmr;
mod toolchain;
mod types;
mod watch;

pub use cargo_gate::validate_rust_plugin_source;
pub use compile::{
    atomic_write_wasm, atomic_write_wasm_signature, build_all_plugins,
    build_all_plugins_with_signing, build_single_plugin, build_single_plugin_with_signing,
    run_build,
};
pub use dev::{DevBuildEvent, DevWatchCoordinator, resolve_dev_signing_session, run_dev};
#[cfg(feature = "hmr")]
pub use hmr::{DevHmrServer, dev_build_event_to_reload_event};
pub use toolchain::{
    detect_plugin_toolchain, missing_toolchain_hint, preset_build_command, preset_build_steps,
    preset_watch_extensions, preset_watch_filenames, resolve_plugin_toolchain,
};
pub use types::{
    BuildError, BuildRunOptions, BuildSummary, PluginBuildOutcome, PluginBuildSuccess,
    ResolvedPluginBuild, load_plugin_builds_from_file, resolve_plugin_builds,
};
pub use watch::{
    DEFAULT_IGNORED_WATCH_DIRS, SourceWatchIndex, compile_watch_ignore_matcher,
    matches_source_watch_path, matches_source_watch_path_for_toolchain,
    matches_source_watch_path_with_filters, normalize_watch_extension, source_watch_filter,
    try_source_watch_filter, try_source_watch_filter_for_preset,
};
