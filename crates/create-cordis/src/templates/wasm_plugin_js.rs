use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_JS_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: include_str!("../../templates/wasm-plugin-js/cordis.yml"),
    },
    TemplateFile {
        path: "package.json",
        contents: include_str!("../../templates/wasm-plugin-js/package.json"),
    },
    TemplateFile {
        path: "src/plugin.js",
        contents: include_str!("../../templates/wasm-plugin-js/src/plugin.js"),
    },
    TemplateFile {
        path: ".gitignore",
        contents: include_str!("../../templates/wasm-plugin-js/gitignore.tmpl"),
    },
    TemplateFile {
        path: "README.md",
        contents: include_str!("../../templates/wasm-plugin-js/README.md"),
    },
];
