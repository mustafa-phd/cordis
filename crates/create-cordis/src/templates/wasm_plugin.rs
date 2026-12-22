use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "rust-toolchain.toml",
        contents: include_str!("../../templates/wasm-plugin/rust-toolchain.toml"),
    },
    TemplateFile {
        path: "Cargo.toml",
        contents: include_str!("../../templates/wasm-plugin/Cargo.toml.tmpl"),
    },
    TemplateFile {
        path: "cordis.yml",
        contents: include_str!("../../templates/wasm-plugin/cordis.yml"),
    },
    TemplateFile {
        path: "src/lib.rs",
        contents: include_str!("../../templates/wasm-plugin/src/lib.rs"),
    },
    TemplateFile {
        path: "tests/plugin_tests.rs",
        contents: include_str!("../../templates/wasm-plugin/tests/plugin_tests.rs"),
    },
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: ".gitignore",
        contents: include_str!("../../templates/wasm-plugin/gitignore.tmpl"),
    },
    TemplateFile {
        path: "README.md",
        contents: include_str!("../../templates/wasm-plugin/README.md"),
    },
];
