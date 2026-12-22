use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_TS_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: include_str!("../../templates/wasm-plugin-ts/cordis.yml"),
    },
    TemplateFile {
        path: "package.json",
        contents: include_str!("../../templates/wasm-plugin-ts/package.json"),
    },
    TemplateFile {
        path: "tsconfig.json",
        contents: include_str!("../../templates/wasm-plugin-ts/tsconfig.json"),
    },
    TemplateFile {
        path: "src/plugin.ts",
        contents: include_str!("../../templates/wasm-plugin-ts/src/plugin.ts"),
    },
    TemplateFile {
        path: ".gitignore",
        contents: include_str!("../../templates/wasm-plugin-ts/gitignore.tmpl"),
    },
    TemplateFile {
        path: "README.md",
        contents: include_str!("../../templates/wasm-plugin-ts/README.md"),
    },
];
