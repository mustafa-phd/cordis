#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
#[ntex::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let mut options = create_cordis::ScaffoldOptions::default();
    if let Ok(ms) = std::env::var("CREATE_CORDIS_TIMEOUT_MS") {
        if let Ok(parsed) = ms.parse::<u64>() {
            options.timeout_ms = Some(parsed);
        }
    }
    let code = create_cordis::run_scaffold(options, &args, &cwd).await;
    if code != 0 {
        std::process::exit(code);
    }
}

#[cfg(target_arch = "wasm32")]
fn main() {}
