use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::lock::lock;
use cordis_hmr::{
    HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HmrEventEnvelope, HmrHttpControl, ReloadError,
    ReloadErrorPhase, ReloadEvent, WasmHmr, loopback_bind_addr,
};
use tokio::sync::oneshot;

use super::dev::DevBuildEvent;
use super::types::{BuildError, canonicalize_best_effort};
use crate::worker::NativeRuntime;

/// Converts a [`DevBuildEvent`] emitted by `DevWatchCoordinator` into a [`ReloadEvent`]
/// suitable for publishing to [`WasmHmr::publish_event`].
///
/// - [`DevBuildEvent::Failed`] maps to [`ReloadEvent::Failed`] with structured [`ReloadError`]
///   fields (`phase: Compile`, `plugin_name`, `path`, `message`, `fiber_ids: []`).
/// - [`DevBuildEvent::Succeeded`] maps to [`ReloadEvent::Reloaded`] so connected browser tabs
///   automatically clear the Shadow DOM error overlay.
/// - [`DevBuildEvent::Started`] and [`DevBuildEvent::Cancelled`] return `None`.
pub fn dev_build_event_to_reload_event<'a>(
    event: &DevBuildEvent,
    plugin_output_path: impl FnOnce(&str) -> Option<&'a Path>,
) -> Option<ReloadEvent> {
    match event {
        DevBuildEvent::Failed { plugin_id, error } => {
            let resolved_path = match error {
                BuildError::InvalidArtifact { path, .. } => canonicalize_best_effort(path)
                    .to_string_lossy()
                    .into_owned(),
                _ => plugin_output_path(plugin_id)
                    .map(|p| canonicalize_best_effort(p).to_string_lossy().into_owned())
                    .unwrap_or_else(|| plugin_id.clone()),
            };
            Some(ReloadEvent::Failed {
                path: resolved_path.clone(),
                error: ReloadError {
                    phase: ReloadErrorPhase::Compile,
                    plugin_name: plugin_id.clone(),
                    path: resolved_path,
                    message: error.to_string(),
                    fiber_ids: Vec::new(),
                },
            })
        }
        DevBuildEvent::Succeeded(success) => {
            let resolved_path = canonicalize_best_effort(&success.output_path)
                .to_string_lossy()
                .into_owned();
            Some(ReloadEvent::Reloaded {
                path: resolved_path,
                plugin_name: success.plugin_id.clone(),
                replaced_fibers: 0,
            })
        }
        DevBuildEvent::Started { .. } | DevBuildEvent::Cancelled { .. } => None,
    }
}

/// Loopback-only (`127.0.0.1`) `ntex` HTTP HMR control server bound during `cordis dev`.
///
/// Mounts [`HmrHttpControl::configure_ntex`] on a dedicated `ntex::rt::System` thread so
/// `/hmr/client.js`, `/hmr/events`, `/hmr/status`, and `/hmr/reload` are served without
/// interfering with the Tokio runtime or process signal handling.
pub struct DevHmrServer {
    hmr: WasmHmr,
    owns_hmr: bool,
    runtime_hmr_slot: Option<Arc<Mutex<Option<WasmHmr>>>>,
    control: HmrHttpControl,
    local_addr: SocketAddr,
    server: ntex::server::Server,
    system: ntex::rt::System,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DevHmrServer {
    /// Starts a loopback-only HMR HTTP control server backed by the runtime's existing
    /// `"std:hmr"` service when present, or a dedicated [`WasmHmr`] instance otherwise,
    /// and bridges `runtime`'s watched `.wasm` plugins into that shared [`WasmHmr`] instance.
    ///
    /// Pass `port = 0` to bind an OS-assigned ephemeral loopback port.
    pub async fn start_for_runtime(runtime: &NativeRuntime, port: u16) -> Result<Self, BuildError> {
        let (hmr, owns_hmr) = match runtime.ctx().get_named::<WasmHmr>("std:hmr") {
            Some(existing) => ((*existing).clone(), false),
            None => (
                WasmHmr::with_defaults(runtime.ctx().clone(), runtime.wasm_loader().clone()),
                true,
            ),
        };
        let mut server = Self::start_inner(hmr.clone(), owns_hmr, port).await?;
        server.runtime_hmr_slot = Some(runtime.attach_hmr(hmr));
        Ok(server)
    }

    /// Starts a loopback-only HMR HTTP control server backed by `hmr` on `127.0.0.1:<port>`.
    ///
    /// Pass `port = 0` to bind an OS-assigned ephemeral loopback port.
    pub async fn start(hmr: WasmHmr, port: u16) -> Result<Self, BuildError> {
        Self::start_inner(hmr, false, port).await
    }

    async fn start_inner(hmr: WasmHmr, owns_hmr: bool, port: u16) -> Result<Self, BuildError> {
        let bind_addr = loopback_bind_addr(port);
        let listener = TcpListener::bind(bind_addr).map_err(|err| {
            if owns_hmr {
                hmr.dispose();
            }
            BuildError::Io(format!(
                "failed to bind dev HMR control server on {bind_addr}: {err}"
            ))
        })?;
        let local_addr = listener.local_addr().map_err(|err| {
            if owns_hmr {
                hmr.dispose();
            }
            BuildError::Io(format!(
                "failed to resolve local address for dev HMR control server: {err}"
            ))
        })?;

        let control = HmrHttpControl::new(hmr.clone());
        let control_for_thread = control.clone();
        let (ready_tx, ready_rx) =
            oneshot::channel::<Result<(ntex::server::Server, ntex::rt::System), String>>();

        let thread = std::thread::Builder::new()
            .name(format!("cordis-dev-hmr-{}", local_addr.port()))
            .spawn(move || {
                let runner = ntex::rt::System::new("cordis-dev-hmr", ntex::rt::DefaultRuntime);
                runner.block_on(async move {
                    let sys = ntex::rt::System::current();
                    let ctrl_factory = control_for_thread.clone();
                    let listen_result = ntex::web::HttpServer::new(async move |_| {
                        let ctrl = ctrl_factory.clone();
                        ntex::web::App::new().configure(move |cfg| ctrl.configure_ntex(cfg))
                    })
                    .workers(1)
                    .disable_signals()
                    .listen(listener, ntex::SharedCfg::new("cordis-hmr"));

                    let srv = match listen_result {
                        Ok(builder) => builder.run(),
                        Err(err) => {
                            let _ = ready_tx.send(Err(err.to_string()));
                            return;
                        }
                    };

                    let _ = ready_tx.send(Ok((srv.clone(), sys)));
                    let _ = srv.await;
                });
            })
            .map_err(|err| {
                if owns_hmr {
                    hmr.dispose();
                }
                BuildError::Io(format!("failed to spawn dev HMR control thread: {err}"))
            })?;

        let (server, system) = match ready_rx.await {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = thread.join();
                })
                .await;
                if owns_hmr {
                    hmr.dispose();
                }
                return Err(BuildError::Io(format!(
                    "failed to start dev HMR control server on {local_addr}: {err}"
                )));
            }
            Err(_) => {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = thread.join();
                })
                .await;
                if owns_hmr {
                    hmr.dispose();
                }
                return Err(BuildError::Io(
                    "dev HMR control server thread terminated during startup".to_string(),
                ));
            }
        };

        Ok(Self {
            hmr,
            owns_hmr,
            runtime_hmr_slot: None,
            control,
            local_addr,
            server,
            system,
            thread: Some(thread),
        })
    }

    /// Returns the bound loopback [`SocketAddr`] (with the resolved ephemeral port if `0` was requested).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the full loopback URL for the embedded browser HMR client (`/hmr/client.js`).
    pub fn client_script_url(&self) -> String {
        format!("http://{}{}", self.local_addr, HMR_CLIENT_ROUTE)
    }

    /// Returns the full loopback URL for the HMR event stream (`/hmr/events`).
    pub fn events_url(&self) -> String {
        format!("http://{}{}", self.local_addr, HMR_EVENTS_ROUTE)
    }

    /// Returns the ephemeral bearer token for native control requests.
    pub fn auth_token(&self) -> &str {
        self.control.auth_token()
    }

    /// Returns a reference to the backing [`WasmHmr`] manager.
    pub fn hmr(&self) -> &WasmHmr {
        &self.hmr
    }

    /// Forwards a [`DevBuildEvent`] into [`WasmHmr::publish_event`] when applicable.
    ///
    /// - [`DevBuildEvent::Failed`] always publishes [`ReloadEvent::Failed`] (`ReloadErrorPhase::Compile`).
    /// - [`DevBuildEvent::Succeeded`] is suppressed when the rebuilt `.wasm` plugin is managed by
    ///   [`NativeRuntime`] / registered in [`WasmHmr`], so SSE clients receive the real runtime
    ///   [`ReloadEvent::Reloaded`] (with actual `replaced_fibers`) or [`ReloadEvent::Failed`]
    ///   only after the rebuilt artifact is loaded and initialized.
    pub fn forward_build_event<'a>(
        &self,
        event: &DevBuildEvent,
        plugin_output_path: impl FnOnce(&str) -> Option<&'a Path>,
    ) -> Option<HmrEventEnvelope> {
        if let DevBuildEvent::Succeeded(success) = event
            && self.hmr.get_component(&success.output_path).is_some()
        {
            return None;
        }
        let reload_event = dev_build_event_to_reload_event(event, plugin_output_path)?;
        Some(self.hmr.publish_event(reload_event))
    }

    fn detach_runtime_hmr(&mut self) {
        if let Some(slot) = self.runtime_hmr_slot.take() {
            *lock(&slot) = None;
        }
    }

    /// Gracefully stops the loopback `ntex` HTTP server, terminates its `ntex` system thread,
    /// and disposes the backing [`WasmHmr`] instance if owned by this server.
    pub async fn shutdown(mut self) {
        self.detach_runtime_hmr();
        let _ = tokio::time::timeout(Duration::from_millis(250), self.server.stop(false)).await;
        self.system.stop();
        if let Some(handle) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
        if self.owns_hmr {
            self.hmr.dispose();
        }
    }
}

impl Drop for DevHmrServer {
    fn drop(&mut self) {
        self.detach_runtime_hmr();
        if let Some(handle) = self.thread.take() {
            self.system.stop();
            if handle.thread().id() != std::thread::current().id() {
                let _ = handle.join();
            }
            if self.owns_hmr {
                self.hmr.dispose();
            }
        }
    }
}
