use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_C_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: include_str!("../../templates/wasm-plugin-c/cordis.yml"),
    },
    TemplateFile {
        path: "Makefile",
        contents: include_str!("../../templates/wasm-plugin-c/Makefile"),
    },
    TemplateFile {
        path: "src/plugin.c",
        contents: include_str!("../../templates/wasm-plugin-c/src/plugin.c"),
    },
    TemplateFile {
        path: ".gitignore",
        contents: include_str!("../../templates/wasm-plugin-c/gitignore.tmpl"),
    },
    TemplateFile {
        path: "README.md",
        contents: include_str!("../../templates/wasm-plugin-c/README.md"),
    },
];
