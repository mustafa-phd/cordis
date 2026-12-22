use std::path::Path;

use crate::templates::{BuiltinTemplate, to_valid_cargo_name};

fn print_cd_step(root_dir: &Path, cwd: &Path) {
    if root_dir != cwd {
        let related = root_dir.strip_prefix(cwd).unwrap_or(root_dir);
        if !related.as_os_str().is_empty() {
            println!("  cd {}", related.display());
        }
    }
}

fn plugin_name_flag(cargo_name: &str, crate_ident: &str) -> String {
    if cargo_name != crate_ident {
        format!(" --plugin-name {cargo_name}")
    } else {
        String::new()
    }
}

pub(super) fn print_next_steps(
    root_dir: &Path,
    cwd: &Path,
    project: &str,
    template: BuiltinTemplate,
) {
    match template {
        BuiltinTemplate::RustApp => {
            println!("  You can build and run it with:\n");
            print_cd_step(root_dir, cwd);
            println!("  cargo check");
            println!("  cargo test");
            println!("  cargo run");
            println!("  cordis check");
            println!("  cordis doctor");
            println!("  cordis run");
            println!();
        }
        BuiltinTemplate::WasmPlugin => {
            let crate_ident = to_valid_cargo_name(project).replace('-', "_");
            println!("  You can test, develop, and ship signed builds with:\n");
            print_cd_step(root_dir, cwd);
            println!("  cargo test");
            println!(
                "  cordis dev                       # auto-signs with an ephemeral ML-DSA-65 dev key"
            );
            println!("  cordis check");
            println!("  cordis doctor");
            println!("  # signed production build & strict run:");
            println!("  cordis keygen");
            println!("  cordis build --release --sign-key ./cordis.ml-dsa-65.sk");
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!("  # or preload the compiled component directly:");
            println!(
                "  cordis run --wasm ./target/wasm32-wasip2/release/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk"
            );
            println!();
        }
        BuiltinTemplate::WasmPluginC => {
            let cargo_name = to_valid_cargo_name(project);
            let crate_ident = cargo_name.replace('-', "_");
            let plugin_name_arg = plugin_name_flag(&cargo_name, &crate_ident);
            println!("  You can develop, build, sign, and run your C WASM plugin with:\n");
            print_cd_step(root_dir, cwd);
            println!(
                "  cordis dev                       # auto-rebuilds & signs with an ephemeral ML-DSA-65 dev key"
            );
            println!("  cordis keygen");
            println!("  cordis build --release --sign-key ./cordis.ml-dsa-65.sk");
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!("  # or build and sign manually with Make:");
            println!("  make");
            println!(
                "  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk{plugin_name_arg}"
            );
            println!(
                "  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk{plugin_name_arg}"
            );
            println!();
        }
        BuiltinTemplate::WasmPluginCpp => {
            let cargo_name = to_valid_cargo_name(project);
            let crate_ident = cargo_name.replace('-', "_");
            let plugin_name_arg = plugin_name_flag(&cargo_name, &crate_ident);
            println!("  You can develop, build, sign, and run your C++ WASM plugin with:\n");
            print_cd_step(root_dir, cwd);
            println!(
                "  cordis dev                       # auto-rebuilds & signs with an ephemeral ML-DSA-65 dev key"
            );
            println!("  cordis keygen");
            println!("  cordis build --release --sign-key ./cordis.ml-dsa-65.sk");
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!("  # or build and sign manually with Make:");
            println!("  make");
            println!(
                "  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk{plugin_name_arg}"
            );
            println!(
                "  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk{plugin_name_arg}"
            );
            println!();
        }
        BuiltinTemplate::WasmPluginGo => {
            let cargo_name = to_valid_cargo_name(project);
            let crate_ident = cargo_name.replace('-', "_");
            let plugin_name_arg = plugin_name_flag(&cargo_name, &crate_ident);
            println!("  You can develop, build, sign, and run your Go WASM plugin with:\n");
            print_cd_step(root_dir, cwd);
            println!("  wit-bindgen-go generate --world plugin --out internal/gen ./wit");
            println!(
                "  cordis dev                       # auto-rebuilds & signs with an ephemeral ML-DSA-65 dev key"
            );
            println!("  cordis keygen");
            println!("  cordis build --release --sign-key ./cordis.ml-dsa-65.sk");
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!("  # or build and sign manually with TinyGo:");
            println!("  mkdir -p build");
            println!(
                "  tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin -o ./build/{crate_ident}.wasm ."
            );
            println!(
                "  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk{plugin_name_arg}"
            );
            println!(
                "  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk{plugin_name_arg}"
            );
            println!();
        }
        BuiltinTemplate::WasmPluginPython => {
            let cargo_name = to_valid_cargo_name(project);
            let crate_ident = cargo_name.replace('-', "_");
            let plugin_name_arg = plugin_name_flag(&cargo_name, &crate_ident);
            println!("  You can develop, build, sign, and run your Python WASM plugin with:\n");
            print_cd_step(root_dir, cwd);
            println!(
                "  cordis dev                       # auto-rebuilds & signs with an ephemeral ML-DSA-65 dev key"
            );
            println!("  cordis keygen");
            println!("  cordis build --release --sign-key ./cordis.ml-dsa-65.sk");
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!("  # or build and sign manually with componentize-py:");
            println!("  mkdir -p build");
            println!(
                "  componentize-py -d wit -w plugin componentize app -o ./build/{crate_ident}.wasm"
            );
            println!(
                "  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk{plugin_name_arg}"
            );
            println!(
                "  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk{plugin_name_arg}"
            );
            println!();
        }
        BuiltinTemplate::WasmPluginJs => {
            let cargo_name = to_valid_cargo_name(project);
            let crate_ident = cargo_name.replace('-', "_");
            let plugin_name_arg = plugin_name_flag(&cargo_name, &crate_ident);
            println!("  You can develop, build, sign, and run your JavaScript WASM plugin with:\n");
            print_cd_step(root_dir, cwd);
            println!("  npm install");
            println!(
                "  cordis dev                       # auto-rebuilds & signs with an ephemeral ML-DSA-65 dev key"
            );
            println!("  cordis keygen");
            println!("  cordis build --release --sign-key ./cordis.ml-dsa-65.sk");
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!("  # or build and sign manually with jco:");
            println!("  npm run build");
            println!(
                "  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk{plugin_name_arg}"
            );
            println!(
                "  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk{plugin_name_arg}"
            );
            println!();
        }
        BuiltinTemplate::WasmPluginTs => {
            let cargo_name = to_valid_cargo_name(project);
            let crate_ident = cargo_name.replace('-', "_");
            let plugin_name_arg = plugin_name_flag(&cargo_name, &crate_ident);
            println!("  You can develop, build, sign, and run your TypeScript WASM plugin with:\n");
            print_cd_step(root_dir, cwd);
            println!("  npm install");
            println!(
                "  cordis dev                       # auto-rebuilds & signs with an ephemeral ML-DSA-65 dev key"
            );
            println!("  cordis keygen");
            println!("  cordis build --release --sign-key ./cordis.ml-dsa-65.sk");
            println!("  cordis run --trust-key ./cordis.ml-dsa-65.pk");
            println!("  # or build and sign manually with tsc + jco:");
            println!("  npm run build");
            println!(
                "  cordis sign-wasm ./build/{crate_ident}.wasm --key ./cordis.ml-dsa-65.sk{plugin_name_arg}"
            );
            println!(
                "  cordis verify-wasm ./build/{crate_ident}.wasm --trust-key ./cordis.ml-dsa-65.pk{plugin_name_arg}"
            );
            println!();
        }
    }
}
