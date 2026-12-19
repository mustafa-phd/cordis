use wasm_bindgen::prelude::*;

/// Returns `"ok"` to verify that the Cordis WebAssembly pipeline is healthy.
#[wasm_bindgen]
pub fn health_check() -> String {
    "ok".to_string()
}

/// Returns the crate version string.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_check_returns_ok() {
        assert_eq!(health_check(), "ok");
    }

    #[test]
    fn version_is_non_empty() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
        assert!(!version().is_empty());
    }
}
