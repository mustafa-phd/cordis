use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_GO_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: include_str!("../../templates/wasm-plugin-go/cordis.yml"),
    },
    TemplateFile {
        path: "go.mod",
        contents: include_str!("../../templates/wasm-plugin-go/go.mod"),
    },
    TemplateFile {
        path: "main.go",
        contents: include_str!("../../templates/wasm-plugin-go/main.go"),
    },
    TemplateFile {
        path: ".gitignore",
        contents: include_str!("../../templates/wasm-plugin-go/gitignore.tmpl"),
    },
    TemplateFile {
        path: "README.md",
        contents: include_str!("../../templates/wasm-plugin-go/README.md"),
    },
];
