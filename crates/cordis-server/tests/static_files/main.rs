#![cfg(all(not(target_arch = "wasm32"), feature = "static-files"))]
#![forbid(unsafe_code)]

mod caching_ranges_and_spa;
mod exclude_and_disposition;
mod harness;
mod precompressed_and_dotfiles;
mod probing_and_streaming;
mod root_cache_and_errors;
mod serving_and_symlinks;
