#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let options = create_cordis::ScaffoldOptions::default();
    let code = create_cordis::run_scaffold(options, &args, &cwd);
    if code != 0 {
        std::process::exit(code);
    }
}

#[cfg(target_arch = "wasm32")]
fn main() {}
