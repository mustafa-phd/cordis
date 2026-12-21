use super::catalog::{CANONICAL_CORDIS_PLUGIN_WIT, TemplateFile};

pub(super) const WASM_PLUGIN_PYTHON_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "wit/cordis-plugin.wit",
        contents: CANONICAL_CORDIS_PLUGIN_WIT,
    },
    TemplateFile {
        path: "cordis.yml",
        contents: include_str!("../../templates/wasm-plugin-python/cordis.yml"),
    },
    TemplateFile {
        path: "pyproject.toml",
        contents: include_str!("../../templates/wasm-plugin-python/pyproject.toml"),
    },
    TemplateFile {
        path: "app.py",
        contents: include_str!("../../templates/wasm-plugin-python/app.py"),
    },
    TemplateFile {
        path: ".gitignore",
        contents: include_str!("../../templates/wasm-plugin-python/gitignore.tmpl"),
    },
    TemplateFile {
        path: "README.md",
        contents: include_str!("../../templates/wasm-plugin-python/README.md"),
    },
];
