use super::catalog::TemplateFile;

pub(super) const RUST_APP_FILES: &[TemplateFile] = &[
    TemplateFile {
        path: "rust-toolchain.toml",
        contents: include_str!("../../templates/rust-app/rust-toolchain.toml"),
    },
    TemplateFile {
        path: "Cargo.toml",
        contents: include_str!("../../templates/rust-app/Cargo.toml.tmpl"),
    },
    TemplateFile {
        path: "src/main.rs",
        contents: include_str!("../../templates/rust-app/src/main.rs"),
    },
    TemplateFile {
        path: "cordis.yml",
        contents: include_str!("../../templates/rust-app/cordis.yml"),
    },
    TemplateFile {
        path: ".gitignore",
        contents: include_str!("../../templates/rust-app/gitignore.tmpl"),
    },
    TemplateFile {
        path: "README.md",
        contents: include_str!("../../templates/rust-app/README.md"),
    },
];
