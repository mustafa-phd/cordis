mod diagnostics;
#[cfg(not(target_arch = "wasm32"))]
mod fs_reader;
mod loading;
mod validation;
mod wire;
