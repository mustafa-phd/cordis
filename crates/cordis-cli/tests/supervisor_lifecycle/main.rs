#![forbid(unsafe_code)]

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime should initialize");

    // Rogue client helper spawned with a distinct PID to verify peer_cred() rejection.
    if args.len() == 2 && args[0] == "--rogue-client" {
        let socket_path = std::path::PathBuf::from(&args[1]);
        let exit_code = rt.block_on(run_rogue_client(socket_path));
        std::process::exit(exit_code);
    }

    // When spawned by `Supervisor`, the first two arguments are `--worker-ipc <socket_path>`
    // followed by the test scenario name.
    if args.len() >= 3 && args[0] == cordis_cli::WORKER_IPC_FLAG {
        let socket_path = std::path::PathBuf::from(&args[1]);
        let scenario = args[2].clone();
        let exit_code = rt.block_on(run_scripted_worker(socket_path, scenario));
        std::process::exit(exit_code);
    }

    rt.block_on(run_all_integration_tests());
}

#[cfg(not(target_arch = "wasm32"))]
mod harness;
#[cfg(not(target_arch = "wasm32"))]
mod lifecycle_tests;
#[cfg(not(target_arch = "wasm32"))]
mod logging_and_stress;

#[cfg(not(target_arch = "wasm32"))]
use harness::{run_rogue_client, run_scripted_worker};
#[cfg(not(target_arch = "wasm32"))]
use lifecycle_tests::{
    test_cordis_binary_version_and_supervised_worker, test_dropping_supervisor_future_kills_worker,
    test_exit_51_immediate_reload_and_shared_state, test_exit_52_fatal_stop_no_restart,
    test_exponential_crash_backoff_up_to_max_restarts, test_heartbeat_timeout_sigkill,
    test_oversized_bootstrap_fails_fast_without_orphan,
    test_shutdown_timeout_force_kills_stalled_worker, test_signal_forwarding_sends_exit_ipc_frame,
    test_socket_isolation_and_rogue_peer_rejection, test_stability_threshold_resets_crash_window,
    test_worker_initiated_exit_timeout_force_kills_stalled_worker,
};
#[cfg(not(target_arch = "wasm32"))]
use logging_and_stress::{
    test_fast_reload_exit_51_preserves_started_and_shared_under_stress,
    test_in_process_log_format_json_and_postcard_file_and_env_fallback,
    test_supervised_worker_ipc_log_propagation_without_rotation_conflicts,
};

#[cfg(not(target_arch = "wasm32"))]
async fn run_all_integration_tests() {
    test_exit_51_immediate_reload_and_shared_state().await;
    test_exit_52_fatal_stop_no_restart().await;
    test_heartbeat_timeout_sigkill().await;
    test_exponential_crash_backoff_up_to_max_restarts().await;
    test_stability_threshold_resets_crash_window().await;
    test_signal_forwarding_sends_exit_ipc_frame().await;
    test_socket_isolation_and_rogue_peer_rejection().await;
    test_cordis_binary_version_and_supervised_worker().await;
    test_shutdown_timeout_force_kills_stalled_worker().await;
    test_worker_initiated_exit_timeout_force_kills_stalled_worker().await;
    test_oversized_bootstrap_fails_fast_without_orphan().await;
    test_dropping_supervisor_future_kills_worker().await;
    test_fast_reload_exit_51_preserves_started_and_shared_under_stress().await;
    test_in_process_log_format_json_and_postcard_file_and_env_fallback().await;
    test_supervised_worker_ipc_log_propagation_without_rotation_conflicts().await;
    println!("all 15 supervisor_lifecycle integration tests passed");
}
