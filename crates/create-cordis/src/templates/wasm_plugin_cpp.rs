use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_CPP_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: include_str!("../../templates/wasm-plugin-cpp/cordis.yml"),
    },
    TemplateFile {
        path: "Makefile",
        contents: include_str!("../../templates/wasm-plugin-cpp/Makefile"),
    },
    TemplateFile {
        path: "src/plugin.cpp",
        contents: include_str!("../../templates/wasm-plugin-cpp/src/plugin.cpp"),
    },
    TemplateFile {
        path: ".gitignore",
        contents: include_str!("../../templates/wasm-plugin-cpp/gitignore.tmpl"),
    },
    TemplateFile {
        path: "README.md",
        contents: include_str!("../../templates/wasm-plugin-cpp/README.md"),
    },
];
