use super::{
  capability::MAX_HOST_IDENT_BYTES,
  store::{STDIO_WRITE_BUDGET, WasmStoreState, reconcile_wasi_fuel},
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wasmtime::{
  StoreContextMut,
  component::{ComponentType, HasData, Lift, Linker, Resource, ResourceType, WasmList, WasmStr},
};
use wasmtime_wasi::{
  cli::WasiCliView,
  clocks::WasiClocksView,
  filesystem::WasiFilesystemView,
  p2::{
    FsResult, SocketError, SocketResult, StreamError, StreamResult,
    bindings::{cli, clocks, filesystem, io, random, sockets},
  },
  random::WasiRandomView,
  sockets::WasiSocketsView,
};

const MAX_FS_PATH_BYTES: usize = 4096;
const MAX_BLOCKING_WRITE_AND_FLUSH_BYTES: usize = 4096;
const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;
const MAX_UDP_SEND_DATAGRAMS: usize = 1024;

struct MeteredWasi<'a>(&'a mut WasmStoreState);
struct MeteredWasiData;
impl HasData for MeteredWasiData {
  type Data<'a> = MeteredWasi<'a>;
}

impl MeteredWasi<'_> {
  #[inline]
  fn charge(&self, import_name: &str) -> wasmtime::Result<()> {
    self.0.charge_wasi_host_call(import_name)
  }
  #[inline]
  fn charge_socket(&self, import_name: &str) -> SocketResult<()> {
    self.0.charge_wasi_host_call(import_name).map_err(SocketError::trap)
  }
  #[inline]
  fn check_random_len(&self, len: u64, import_name: &str) -> wasmtime::Result<()> {
    let max = self.0.max_payload_bytes as u64;
    bail_if!(len > max, Err(wasmtime::Error::msg(format!("{import_name} requested {len} bytes, exceeding max_payload_bytes ({max})"))));
    Ok(())
  }
}

#[inline]
fn charge_wasi(store: &mut StoreContextMut<'_, WasmStoreState>, import_name: &str) -> wasmtime::Result<()> {
  store.data().charge_wasi_host_call(import_name)?;
  reconcile_wasi_fuel(store)
}

#[inline]
fn map_stream_res<T>(state: &mut WasmStoreState, res: StreamResult<T>) -> wasmtime::Result<Result<T, io::streams::StreamError>> {
  match res {
    Ok(v) => Ok(Ok(v)),
    Err(StreamError::Closed) => Ok(Err(io::streams::StreamError::Closed)),
    Err(StreamError::LastOperationFailed(err)) => {
      let handle = state.wasi_table.push(err)?;
      state.wasi_resources.track_io_error(handle.rep());
      Ok(Err(io::streams::StreamError::LastOperationFailed(handle)))
    }
    Err(StreamError::Trap(err)) => Err(err),
  }
}

#[inline]
fn map_fs_res<T>(state: &mut WasmStoreState, res: FsResult<T>) -> wasmtime::Result<Result<T, filesystem::types::ErrorCode>> {
  match res {
    Ok(v) => Ok(Ok(v)),
    Err(err) => Ok(Err(filesystem::types::Host::convert_error_code(&mut state.filesystem(), err)?)),
  }
}

#[inline]
fn map_socket_res<T>(state: &mut WasmStoreState, res: SocketResult<T>) -> wasmtime::Result<Result<T, sockets::network::ErrorCode>> {
  match res {
    Ok(v) => Ok(Ok(v)),
    Err(err) => Ok(Err(sockets::network::Host::convert_error_code(&mut state.sockets(), err)?)),
  }
}

#[inline]
fn lift_fs_path(store: &StoreContextMut<'_, WasmStoreState>, path: WasmStr) -> wasmtime::Result<Result<String, filesystem::types::ErrorCode>> {
  let borrowed = path.to_str(store)?;
  let max = MAX_FS_PATH_BYTES.min(store.data().max_payload_bytes);
  bail_if!(borrowed.len() > max, Ok(Err(filesystem::types::ErrorCode::NameTooLong)));
  Ok(Ok(borrowed.into_owned()))
}

#[inline]
fn wasi_ip_to_std(ip: sockets::network::IpAddress) -> IpAddr {
  match ip {
    sockets::network::IpAddress::Ipv4((a, b, c, d)) => IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
    sockets::network::IpAddress::Ipv6((a, b, c, d, e, f, g, h)) => IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h)),
  }
}

#[inline]
fn is_implicit_ephemeral_bind(addr: sockets::network::IpSocketAddress) -> bool {
  match addr {
    sockets::network::IpSocketAddress::Ipv4(a) => a.port == 0 && a.address == (0, 0, 0, 0),
    sockets::network::IpSocketAddress::Ipv6(a) => a.port == 0 && a.address == (0, 0, 0, 0, 0, 0, 0, 0),
  }
}

macro_rules! meter_methods {
  ($($tr:ident)::+, $view:ident; $( $item:tt )*) => {
    impl $($tr)::+ for MeteredWasi<'_> {
      meter_methods!(@all [$($tr)::+] $view; $($item)*);
    }
  };
  (@all [$($tr:ident)::+] $view:ident;) => {};
  (@all [$($tr:ident)::+] $view:ident; $head:tt $($tail:tt)*) => {
    meter_methods!(@one $($tr)::+, $view, $head);
    meter_methods!(@all [$($tr)::+] $view; $($tail)*);
  };
  (@one $($tr:ident)::+, $view:ident, (sync $charge:ident $label:literal fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    fn $fn(&mut self, $($a: $t),*) -> $ret {
      self.$charge($label)?;
      $($tr)::+::$fn(meter_methods!(@view self, $view), $($a),*)
    }
  };
  (@one $($tr:ident)::+, $view:ident, (async $charge:ident $label:literal fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    async fn $fn(&mut self, $($a: $t),*) -> $ret {
      self.$charge($label)?;
      $($tr)::+::$fn(meter_methods!(@view self, $view), $($a),*).await
    }
  };
  (@one $($tr:ident)::+, $view:ident, (raw_sync fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    fn $fn(&mut self, $($a: $t),*) -> $ret {
      $($tr)::+::$fn(meter_methods!(@view self, $view), $($a),*)
    }
  };
  (@one $($tr:ident)::+, $view:ident, (sync_random $label:literal fn $fn:ident($a:ident : $t:ty) -> $ret:ty)) => {
    fn $fn(&mut self, $a: $t) -> $ret {
      self.charge($label)?;
      self.check_random_len($a, $label)?;
      $($tr)::+::$fn(meter_methods!(@view self, $view), $a)
    }
  };
  (@view $self:ident, table) => { &mut $self.0.wasi_table };
  (@view $self:ident, clocks) => { &mut $self.0.clocks() };
  (@view $self:ident, random) => { $self.0.random() };
  (@view $self:ident, cli) => { &mut $self.0.cli() };
  (@view $self:ident, fs) => { &mut $self.0.filesystem() };
  (@view $self:ident, sockets) => { &mut $self.0.sockets() };
}

impl io::error::Host for MeteredWasi<'_> {}
impl io::error::HostError for MeteredWasi<'_> {
  meter_methods!(@one io::error::HostError, table, (sync charge "wasi:io/error.error.to-debug-string" fn to_debug_string(err: Resource<io::error::Error>) -> wasmtime::Result<String>));
  fn drop(&mut self, err: Resource<io::error::Error>) -> wasmtime::Result<()> {
    self.0.wasi_resources.untrack_io_error(err.rep());
    io::error::HostError::drop(&mut self.0.wasi_table, err)
  }
}

meter_methods!(clocks::wall_clock::Host, clocks;
  (sync charge "wasi:clocks/wall-clock.now" fn now() -> wasmtime::Result<clocks::wall_clock::Datetime>)
  (sync charge "wasi:clocks/wall-clock.resolution" fn resolution() -> wasmtime::Result<clocks::wall_clock::Datetime>)
);
impl clocks::monotonic_clock::Host for MeteredWasi<'_> {
  meter_methods!(@all [clocks::monotonic_clock::Host] clocks;
    (sync charge "wasi:clocks/monotonic-clock.now" fn now() -> wasmtime::Result<clocks::monotonic_clock::Instant>)
    (sync charge "wasi:clocks/monotonic-clock.resolution" fn resolution() -> wasmtime::Result<clocks::monotonic_clock::Instant>)
  );
  fn subscribe_instant(&mut self, when: clocks::monotonic_clock::Instant) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:clocks/monotonic-clock.subscribe-instant")?;
    let res = clocks::monotonic_clock::Host::subscribe_instant(&mut self.0.clocks(), when)?;
    self.0.wasi_resources.track_retained(res.rep());
    Ok(res)
  }
  fn subscribe_duration(&mut self, when: clocks::monotonic_clock::Duration) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:clocks/monotonic-clock.subscribe-duration")?;
    let res = clocks::monotonic_clock::Host::subscribe_duration(&mut self.0.clocks(), when)?;
    self.0.wasi_resources.track_retained(res.rep());
    Ok(res)
  }
}

meter_methods!(random::random::Host, random;
  (sync_random "wasi:random/random.get-random-bytes" fn get_random_bytes(len: u64) -> wasmtime::Result<Vec<u8>>)
  (sync charge "wasi:random/random.get-random-u64" fn get_random_u64() -> wasmtime::Result<u64>)
);
meter_methods!(random::insecure::Host, random;
  (sync_random "wasi:random/insecure.get-insecure-random-bytes" fn get_insecure_random_bytes(len: u64) -> wasmtime::Result<Vec<u8>>)
  (sync charge "wasi:random/insecure.get-insecure-random-u64" fn get_insecure_random_u64() -> wasmtime::Result<u64>)
);
meter_methods!(random::insecure_seed::Host, random;
  (sync charge "wasi:random/insecure-seed.insecure-seed" fn insecure_seed() -> wasmtime::Result<(u64, u64)>)
);

impl cli::stdin::Host for MeteredWasi<'_> {
  fn get_stdin(&mut self) -> wasmtime::Result<Resource<io::streams::InputStream>> {
    self.charge("wasi:cli/stdin.get-stdin")?;
    let res = cli::stdin::Host::get_stdin(&mut self.0.cli())?;
    self.0.wasi_resources.track_retained(res.rep());
    Ok(res)
  }
}
impl cli::stdout::Host for MeteredWasi<'_> {
  fn get_stdout(&mut self) -> wasmtime::Result<Resource<io::streams::OutputStream>> {
    self.charge("wasi:cli/stdout.get-stdout")?;
    let res = cli::stdout::Host::get_stdout(&mut self.0.cli())?;
    self.0.wasi_resources.track_retained(res.rep());
    Ok(res)
  }
}
impl cli::stderr::Host for MeteredWasi<'_> {
  fn get_stderr(&mut self) -> wasmtime::Result<Resource<io::streams::OutputStream>> {
    self.charge("wasi:cli/stderr.get-stderr")?;
    let res = cli::stderr::Host::get_stderr(&mut self.0.cli())?;
    self.0.wasi_resources.track_retained(res.rep());
    Ok(res)
  }
}
meter_methods!(cli::environment::Host, cli;
  (sync charge "wasi:cli/environment.get-environment" fn get_environment() -> wasmtime::Result<Vec<(String, String)>>)
  (sync charge "wasi:cli/environment.get-arguments" fn get_arguments() -> wasmtime::Result<Vec<String>>)
  (sync charge "wasi:cli/environment.initial-cwd" fn initial_cwd() -> wasmtime::Result<Option<String>>)
);
meter_methods!(cli::exit::Host, cli;
  (sync charge "wasi:cli/exit.exit" fn exit(status: Result<(), ()>) -> wasmtime::Result<()>)
  (sync charge "wasi:cli/exit.exit-with-code" fn exit_with_code(status_code: u8) -> wasmtime::Result<()>)
);
impl cli::terminal_input::Host for MeteredWasi<'_> {}
impl cli::terminal_input::HostTerminalInput for MeteredWasi<'_> {
  fn drop(&mut self, r: Resource<cli::terminal_input::TerminalInput>) -> wasmtime::Result<()> {
    self.0.wasi_resources.untrack_retained(r.rep());
    cli::terminal_input::HostTerminalInput::drop(&mut self.0.cli(), r)
  }
}
impl cli::terminal_output::Host for MeteredWasi<'_> {}
impl cli::terminal_output::HostTerminalOutput for MeteredWasi<'_> {
  fn drop(&mut self, r: Resource<cli::terminal_output::TerminalOutput>) -> wasmtime::Result<()> {
    self.0.wasi_resources.untrack_retained(r.rep());
    cli::terminal_output::HostTerminalOutput::drop(&mut self.0.cli(), r)
  }
}
impl cli::terminal_stdin::Host for MeteredWasi<'_> {
  fn get_terminal_stdin(&mut self) -> wasmtime::Result<Option<Resource<cli::terminal_input::TerminalInput>>> {
    self.charge("wasi:cli/terminal-stdin.get-terminal-stdin")?;
    let res = cli::terminal_stdin::Host::get_terminal_stdin(&mut self.0.cli())?;
    when!(let Some(ref r) = res => self.0.wasi_resources.track_retained(r.rep()));
    Ok(res)
  }
}
impl cli::terminal_stdout::Host for MeteredWasi<'_> {
  fn get_terminal_stdout(&mut self) -> wasmtime::Result<Option<Resource<cli::terminal_output::TerminalOutput>>> {
    self.charge("wasi:cli/terminal-stdout.get-terminal-stdout")?;
    let res = cli::terminal_stdout::Host::get_terminal_stdout(&mut self.0.cli())?;
    when!(let Some(ref r) = res => self.0.wasi_resources.track_retained(r.rep()));
    Ok(res)
  }
}
impl cli::terminal_stderr::Host for MeteredWasi<'_> {
  fn get_terminal_stderr(&mut self) -> wasmtime::Result<Option<Resource<cli::terminal_output::TerminalOutput>>> {
    self.charge("wasi:cli/terminal-stderr.get-terminal-stderr")?;
    let res = cli::terminal_stderr::Host::get_terminal_stderr(&mut self.0.cli())?;
    when!(let Some(ref r) = res => self.0.wasi_resources.track_retained(r.rep()));
    Ok(res)
  }
}

impl filesystem::preopens::Host for MeteredWasi<'_> {
  fn get_directories(&mut self) -> wasmtime::Result<Vec<(Resource<filesystem::types::Descriptor>, String)>> {
    self.charge("wasi:filesystem/preopens.get-directories")?;
    let dirs = filesystem::preopens::Host::get_directories(&mut self.0.filesystem())?;
    for (desc, _) in &dirs {
      self.0.wasi_resources.track_retained(desc.rep());
    }
    Ok(dirs)
  }
}

meter_methods!(sockets::network::Host, sockets;
  (raw_sync fn convert_error_code(err: SocketError) -> wasmtime::Result<sockets::network::ErrorCode>)
  (sync charge "wasi:sockets/network.network-error-code" fn network_error_code(err: Resource<io::error::Error>) -> wasmtime::Result<Option<sockets::network::ErrorCode>>)
);
impl sockets::network::HostNetwork for MeteredWasi<'_> {
  fn drop(&mut self, this: Resource<sockets::network::Network>) -> wasmtime::Result<()> {
    self.0.wasi_resources.untrack_retained(this.rep());
    sockets::network::HostNetwork::drop(&mut self.0.sockets(), this)
  }
}
impl sockets::instance_network::Host for MeteredWasi<'_> {
  fn instance_network(&mut self) -> wasmtime::Result<Resource<sockets::network::Network>> {
    self.charge("wasi:sockets/instance-network.instance-network")?;
    let res = sockets::instance_network::Host::instance_network(&mut self.0.sockets())?;
    self.0.wasi_resources.track_retained(res.rep());
    Ok(res)
  }
}

impl sockets::tcp_create_socket::Host for MeteredWasi<'_> {
  fn create_tcp_socket(&mut self, address_family: sockets::network::IpAddressFamily) -> SocketResult<Resource<sockets::tcp::TcpSocket>> {
    self.charge_socket("wasi:sockets/tcp-create-socket.create-tcp-socket")?;
    let res = sockets::tcp_create_socket::Host::create_tcp_socket(&mut self.0.sockets(), address_family)?;
    self.0.wasi_resources.track_tcp(res.rep());
    Ok(res)
  }
}
impl sockets::tcp::Host for MeteredWasi<'_> {}
impl sockets::tcp::HostTcpSocket for MeteredWasi<'_> {
  async fn start_bind(&mut self, this: Resource<sockets::tcp::TcpSocket>, network: Resource<sockets::network::Network>, local_address: sockets::network::IpSocketAddress) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.start-bind")?;
    bail_if!(!self.0.has_bind_addrs, Err(sockets::network::ErrorCode::AccessDenied.into()));
    sockets::tcp::HostTcpSocket::start_bind(&mut self.0.sockets(), this, network, local_address).await
  }
  meter_methods!(@all [sockets::tcp::HostTcpSocket] sockets;
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.finish-bind" fn finish_bind(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.start-connect" fn start_connect(this: Resource<sockets::tcp::TcpSocket>, network: Resource<sockets::network::Network>, remote_address: sockets::network::IpSocketAddress) -> SocketResult<()>)
  );
  fn finish_connect(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<(Resource<io::streams::InputStream>, Resource<io::streams::OutputStream>)> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.finish-connect")?;
    let (rx, tx) = sockets::tcp::HostTcpSocket::finish_connect(&mut self.0.sockets(), this)?;
    self.0.wasi_resources.track_tcp_streams(rx.rep(), tx.rep());
    Ok((rx, tx))
  }
  meter_methods!(@all [sockets::tcp::HostTcpSocket] sockets;
    (async charge_socket "wasi:sockets/tcp.tcp-socket.start-listen" fn start_listen(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.finish-listen" fn finish_listen(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()>)
  );
  fn accept(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<(Resource<sockets::tcp::TcpSocket>, Resource<io::streams::InputStream>, Resource<io::streams::OutputStream>)> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.accept")?;
    let (sock, rx, tx) = sockets::tcp::HostTcpSocket::accept(&mut self.0.sockets(), this)?;
    self.0.wasi_resources.track_tcp(sock.rep());
    self.0.wasi_resources.track_tcp_streams(rx.rep(), tx.rep());
    Ok((sock, rx, tx))
  }
  meter_methods!(@all [sockets::tcp::HostTcpSocket] sockets;
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.local-address" fn local_address(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<sockets::network::IpSocketAddress>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.remote-address" fn remote_address(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<sockets::network::IpSocketAddress>)
    (sync charge "wasi:sockets/tcp.tcp-socket.is-listening" fn is_listening(this: Resource<sockets::tcp::TcpSocket>) -> wasmtime::Result<bool>)
    (sync charge "wasi:sockets/tcp.tcp-socket.address-family" fn address_family(this: Resource<sockets::tcp::TcpSocket>) -> wasmtime::Result<sockets::network::IpAddressFamily>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.set-listen-backlog-size" fn set_listen_backlog_size(this: Resource<sockets::tcp::TcpSocket>, value: u64) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.keep-alive-enabled" fn keep_alive_enabled(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<bool>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.set-keep-alive-enabled" fn set_keep_alive_enabled(this: Resource<sockets::tcp::TcpSocket>, value: bool) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.keep-alive-idle-time" fn keep_alive_idle_time(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u64>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.set-keep-alive-idle-time" fn set_keep_alive_idle_time(this: Resource<sockets::tcp::TcpSocket>, value: u64) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.keep-alive-interval" fn keep_alive_interval(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u64>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.set-keep-alive-interval" fn set_keep_alive_interval(this: Resource<sockets::tcp::TcpSocket>, value: u64) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.keep-alive-count" fn keep_alive_count(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u32>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.set-keep-alive-count" fn set_keep_alive_count(this: Resource<sockets::tcp::TcpSocket>, value: u32) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.hop-limit" fn hop_limit(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u8>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.set-hop-limit" fn set_hop_limit(this: Resource<sockets::tcp::TcpSocket>, value: u8) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.receive-buffer-size" fn receive_buffer_size(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u64>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.set-receive-buffer-size" fn set_receive_buffer_size(this: Resource<sockets::tcp::TcpSocket>, value: u64) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.send-buffer-size" fn send_buffer_size(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u64>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.set-send-buffer-size" fn set_send_buffer_size(this: Resource<sockets::tcp::TcpSocket>, value: u64) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.shutdown" fn shutdown(this: Resource<sockets::tcp::TcpSocket>, shutdown_type: sockets::tcp::ShutdownType) -> SocketResult<()>)
  );
  fn subscribe(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:sockets/tcp.tcp-socket.subscribe")?;
    let res = sockets::tcp::HostTcpSocket::subscribe(&mut self.0.sockets(), this)?;
    self.0.wasi_resources.track_pollable(res.rep());
    Ok(res)
  }
  fn drop(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> wasmtime::Result<()> {
    self.0.wasi_resources.untrack_tcp(this.rep());
    sockets::tcp::HostTcpSocket::drop(&mut self.0.sockets(), this)
  }
}

impl sockets::udp_create_socket::Host for MeteredWasi<'_> {
  async fn create_udp_socket(&mut self, address_family: sockets::network::IpAddressFamily) -> SocketResult<Resource<sockets::udp::UdpSocket>> {
    self.charge_socket("wasi:sockets/udp-create-socket.create-udp-socket")?;
    let res = sockets::udp_create_socket::Host::create_udp_socket(&mut self.0.sockets(), address_family).await?;
    self.0.wasi_resources.track_udp(res.rep());
    Ok(res)
  }
}

#[derive(ComponentType, Lift)]
#[component(record)]
struct BorrowedOutgoingDatagram {
  data: WasmList<u8>,
  #[component(name = "remote-address")]
  remote_address: Option<sockets::network::IpSocketAddress>,
}

fn add_io_poll_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("wasi:io/poll@0.2.12")?;
  inst.resource("pollable", ResourceType::host::<io::poll::Pollable>(), |mut store, rep| {
    store.data_mut().wasi_resources.untrack_pollable(rep);
    io::poll::HostPollable::drop(&mut store.data_mut().wasi_table, Resource::new_own(rep))
  })?;
  inst.func_wrap_async("poll", |mut store, (pollables,): (WasmList<Resource<io::poll::Pollable>>,)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:io/poll.poll") {
      return Box::new(std::future::ready(Err(err)));
    }
    let max = store.data().max_wasi_resources;
    let len = pollables.len();
    if len > max {
      return Box::new(std::future::ready(Err(wasmtime::Error::msg(format!("wasi:io/poll.poll received {len} pollables, exceeding max_wasi_resources ({max})")))));
    }
    let mut lifted = Vec::with_capacity(len);
    for i in 0..len {
      let Some(item) = pollables.get(&mut store, i) else { break };
      match item {
        Ok(res) => lifted.push(res),
        Err(err) => return Box::new(std::future::ready(Err(err))),
      }
    }
    Box::new(async move { Ok((io::poll::Host::poll(&mut store.data_mut().wasi_table, lifted).await?,)) })
  })?;
  inst.func_wrap_async("[method]pollable.ready", |mut store, (pollable,): (Resource<io::poll::Pollable>,)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:io/poll.pollable.ready") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move { Ok((io::poll::HostPollable::ready(&mut store.data_mut().wasi_table, pollable).await?,)) })
  })?;
  inst.func_wrap_async("[method]pollable.block", |mut store, (pollable,): (Resource<io::poll::Pollable>,)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:io/poll.pollable.block") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move { io::poll::HostPollable::block(&mut store.data_mut().wasi_table, pollable).await })
  })?;
  Ok(())
}

fn add_io_streams_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("wasi:io/streams@0.2.12")?;
  inst.resource_async("input-stream", ResourceType::host::<io::streams::InputStream>(), |mut store, rep| {
    Box::new(async move {
      store.data_mut().wasi_resources.untrack_input_stream(rep);
      io::streams::HostInputStream::drop(&mut store.data_mut().wasi_table, Resource::new_own(rep)).await
    })
  })?;
  inst.resource_async("output-stream", ResourceType::host::<io::streams::OutputStream>(), |mut store, rep| {
    Box::new(async move {
      store.data_mut().wasi_resources.untrack_output_stream(rep);
      io::streams::HostOutputStream::drop(&mut store.data_mut().wasi_table, Resource::new_own(rep)).await
    })
  })?;
  inst.func_wrap("[method]input-stream.read", |mut store, (stream, len): (Resource<io::streams::InputStream>, u64)| {
    charge_wasi(&mut store, "wasi:io/streams.input-stream.read")?;
    let res = io::streams::HostInputStream::read(&mut store.data_mut().wasi_table, stream, len);
    Ok((map_stream_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap_async("[method]input-stream.blocking-read", |mut store, (stream, len): (Resource<io::streams::InputStream>, u64)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:io/streams.input-stream.blocking-read") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move {
      let res = io::streams::HostInputStream::blocking_read(&mut store.data_mut().wasi_table, stream, len).await;
      Ok((map_stream_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap("[method]input-stream.skip", |mut store, (stream, len): (Resource<io::streams::InputStream>, u64)| {
    charge_wasi(&mut store, "wasi:io/streams.input-stream.skip")?;
    let res = io::streams::HostInputStream::skip(&mut store.data_mut().wasi_table, stream, len);
    Ok((map_stream_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap_async("[method]input-stream.blocking-skip", |mut store, (stream, len): (Resource<io::streams::InputStream>, u64)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:io/streams.input-stream.blocking-skip") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move {
      let res = io::streams::HostInputStream::blocking_skip(&mut store.data_mut().wasi_table, stream, len).await;
      Ok((map_stream_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap("[method]input-stream.subscribe", |mut store, (stream,): (Resource<io::streams::InputStream>,)| {
    charge_wasi(&mut store, "wasi:io/streams.input-stream.subscribe")?;
    let res = io::streams::HostInputStream::subscribe(&mut store.data_mut().wasi_table, stream)?;
    store.data_mut().wasi_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  inst.func_wrap("[method]output-stream.check-write", |mut store, (stream,): (Resource<io::streams::OutputStream>,)| {
    charge_wasi(&mut store, "wasi:io/streams.output-stream.check-write")?;
    let rep = stream.rep();
    let res = io::streams::HostOutputStream::check_write(&mut store.data_mut().wasi_table, stream);
    if let Ok(permitted) = &res {
      let cap = usize::try_from(*permitted).unwrap_or(usize::MAX);
      store.data_mut().wasi_resources.set_output_write_budget(rep, cap);
    }
    Ok((map_stream_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap("[method]output-stream.write", |mut store, (stream, bytes): (Resource<io::streams::OutputStream>, WasmList<u8>)| {
    charge_wasi(&mut store, "wasi:io/streams.output-stream.write")?;
    let rep = stream.rep();
    let owned = {
      let slice = bytes.as_le_slice(&store);
      let state = store.data();
      let max = state.max_payload_bytes.max(STDIO_WRITE_BUDGET);
      let budget = state.wasi_resources.output_write_budget(rep).unwrap_or(STDIO_WRITE_BUDGET).min(max);
      bail_if!(slice.len() > budget, Err(wasmtime::Error::msg(format!("wasi:io/streams.output-stream.write payload size {} exceeds per-chunk limit ({budget})", slice.len()))));
      slice.to_vec()
    };
    let written = owned.len();
    let res = io::streams::HostOutputStream::write(&mut store.data_mut().wasi_table, stream, owned);
    if res.is_ok() {
      store.data_mut().wasi_resources.consume_output_write_budget(rep, written);
    }
    Ok((map_stream_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap_async("[method]output-stream.blocking-write-and-flush", |mut store, (stream, bytes): (Resource<io::streams::OutputStream>, WasmList<u8>)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:io/streams.output-stream.blocking-write-and-flush") {
      return Box::new(std::future::ready(Err(err)));
    }
    let rep = stream.rep();
    let owned = {
      let slice = bytes.as_le_slice(&store);
      if slice.len() > MAX_BLOCKING_WRITE_AND_FLUSH_BYTES {
        return Box::new(std::future::ready(Err(wasmtime::Error::msg("Buffer too large for blocking-write-and-flush (expected at most 4096)"))));
      }
      slice.to_vec()
    };
    Box::new(async move {
      store.data_mut().wasi_resources.clear_output_write_budget(rep);
      let res = io::streams::HostOutputStream::blocking_write_and_flush(&mut store.data_mut().wasi_table, stream, owned).await;
      Ok((map_stream_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap("[method]output-stream.flush", |mut store, (stream,): (Resource<io::streams::OutputStream>,)| {
    charge_wasi(&mut store, "wasi:io/streams.output-stream.flush")?;
    store.data_mut().wasi_resources.clear_output_write_budget(stream.rep());
    let res = io::streams::HostOutputStream::flush(&mut store.data_mut().wasi_table, stream);
    Ok((map_stream_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap_async("[method]output-stream.blocking-flush", |mut store, (stream,): (Resource<io::streams::OutputStream>,)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:io/streams.output-stream.blocking-flush") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move {
      store.data_mut().wasi_resources.clear_output_write_budget(stream.rep());
      let res = io::streams::HostOutputStream::blocking_flush(&mut store.data_mut().wasi_table, stream).await;
      Ok((map_stream_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap("[method]output-stream.subscribe", |mut store, (stream,): (Resource<io::streams::OutputStream>,)| {
    charge_wasi(&mut store, "wasi:io/streams.output-stream.subscribe")?;
    let res = io::streams::HostOutputStream::subscribe(&mut store.data_mut().wasi_table, stream)?;
    store.data_mut().wasi_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  inst.func_wrap("[method]output-stream.write-zeroes", |mut store, (stream, len): (Resource<io::streams::OutputStream>, u64)| {
    charge_wasi(&mut store, "wasi:io/streams.output-stream.write-zeroes")?;
    let res = io::streams::HostOutputStream::write_zeroes(&mut store.data_mut().wasi_table, stream, len);
    Ok((map_stream_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap_async("[method]output-stream.blocking-write-zeroes-and-flush", |mut store, (stream, len): (Resource<io::streams::OutputStream>, u64)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:io/streams.output-stream.blocking-write-zeroes-and-flush") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move {
      let res = io::streams::HostOutputStream::blocking_write_zeroes_and_flush(&mut store.data_mut().wasi_table, stream, len).await;
      Ok((map_stream_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap("[method]output-stream.splice", |mut store, (dst, src, len): (Resource<io::streams::OutputStream>, Resource<io::streams::InputStream>, u64)| {
    charge_wasi(&mut store, "wasi:io/streams.output-stream.splice")?;
    let res = io::streams::HostOutputStream::splice(&mut store.data_mut().wasi_table, dst, src, len);
    Ok((map_stream_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap_async("[method]output-stream.blocking-splice", |mut store, (dst, src, len): (Resource<io::streams::OutputStream>, Resource<io::streams::InputStream>, u64)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:io/streams.output-stream.blocking-splice") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move {
      let res = io::streams::HostOutputStream::blocking_splice(&mut store.data_mut().wasi_table, dst, src, len).await;
      Ok((map_stream_res(store.data_mut(), res)?,))
    })
  })?;
  Ok(())
}

fn add_filesystem_types_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use filesystem::types::{Advice, Descriptor, DescriptorFlags, DirectoryEntryStream, Filesize, HostDescriptor, HostDirectoryEntryStream, NewTimestamp, OpenFlags, PathFlags};
  let mut inst = linker.instance("wasi:filesystem/types@0.2.12")?;
  inst.resource("descriptor", ResourceType::host::<Descriptor>(), |mut store, rep| {
    store.data_mut().wasi_resources.untrack_retained(rep);
    HostDescriptor::drop(&mut store.data_mut().filesystem(), Resource::new_own(rep))
  })?;
  inst.resource("directory-entry-stream", ResourceType::host::<DirectoryEntryStream>(), |mut store, rep| {
    store.data_mut().wasi_resources.untrack_dir_entry_stream(rep);
    HostDirectoryEntryStream::drop(&mut store.data_mut().filesystem(), Resource::new_own(rep))
  })?;
  inst.func_wrap("filesystem-error-code", |mut store, (err,): (Resource<io::error::Error>,)| {
    charge_wasi(&mut store, "wasi:filesystem/types.filesystem-error-code")?;
    Ok((filesystem::types::Host::filesystem_error_code(&mut store.data_mut().filesystem(), err)?,))
  })?;
  macro_rules! fs_async {
    ($wit:literal, $label:literal, ($($a:ident : $t:ty),*) => $meth:ident) => {
      inst.func_wrap_async($wit, |mut store, ($($a,)*): ($($t,)*)| {
        if let Err(err) = charge_wasi(&mut store, $label) {
          return Box::new(std::future::ready(Err(err)));
        }
        Box::new(async move {
          let res = HostDescriptor::$meth(&mut store.data_mut().filesystem(), $($a),*).await;
          Ok((map_fs_res(store.data_mut(), res)?,))
        })
      })?;
    };
  }
  fs_async!("[method]descriptor.advise", "wasi:filesystem/types.descriptor.advise", (fd: Resource<Descriptor>, offset: Filesize, len: Filesize, advice: Advice) => advise);
  fs_async!("[method]descriptor.sync-data", "wasi:filesystem/types.descriptor.sync-data", (fd: Resource<Descriptor>) => sync_data);
  fs_async!("[method]descriptor.get-flags", "wasi:filesystem/types.descriptor.get-flags", (fd: Resource<Descriptor>) => get_flags);
  fs_async!("[method]descriptor.get-type", "wasi:filesystem/types.descriptor.get-type", (fd: Resource<Descriptor>) => get_type);
  fs_async!("[method]descriptor.set-size", "wasi:filesystem/types.descriptor.set-size", (fd: Resource<Descriptor>, size: Filesize) => set_size);
  fs_async!("[method]descriptor.set-times", "wasi:filesystem/types.descriptor.set-times", (fd: Resource<Descriptor>, atim: NewTimestamp, mtim: NewTimestamp) => set_times);
  fs_async!("[method]descriptor.read", "wasi:filesystem/types.descriptor.read", (fd: Resource<Descriptor>, len: Filesize, offset: Filesize) => read);
  fs_async!("[method]descriptor.sync", "wasi:filesystem/types.descriptor.sync", (fd: Resource<Descriptor>) => sync);
  fs_async!("[method]descriptor.stat", "wasi:filesystem/types.descriptor.stat", (fd: Resource<Descriptor>) => stat);
  fs_async!("[method]descriptor.metadata-hash", "wasi:filesystem/types.descriptor.metadata-hash", (fd: Resource<Descriptor>) => metadata_hash);
  inst.func_wrap_async("[method]descriptor.write", |mut store, (fd, buf, offset): (Resource<Descriptor>, WasmList<u8>, Filesize)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.write") {
      return Box::new(std::future::ready(Err(err)));
    }
    let owned = {
      let slice = buf.as_le_slice(&store);
      let max = store.data().max_payload_bytes;
      if slice.len() > max {
        return Box::new(std::future::ready(Err(wasmtime::Error::msg(format!("wasi:filesystem/types.descriptor.write payload size {} exceeds max_payload_bytes ({max})", slice.len())))));
      }
      slice.to_vec()
    };
    Box::new(async move {
      let res = HostDescriptor::write(&mut store.data_mut().filesystem(), fd, owned, offset).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async("[method]descriptor.read-directory", |mut store, (fd,): (Resource<Descriptor>,)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.read-directory") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move {
      let res = HostDescriptor::read_directory(&mut store.data_mut().filesystem(), fd).await;
      if let Ok(ref stream) = res {
        store.data_mut().wasi_resources.track_dir_entry_stream(stream.rep());
      }
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async("[method]descriptor.create-directory-at", |mut store, (fd, path): (Resource<Descriptor>, WasmStr)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.create-directory-at") {
      return Box::new(std::future::ready(Err(err)));
    }
    let path = match lift_fs_path(&store, path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    Box::new(async move {
      let res = HostDescriptor::create_directory_at(&mut store.data_mut().filesystem(), fd, path).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async("[method]descriptor.stat-at", |mut store, (fd, path_flags, path): (Resource<Descriptor>, PathFlags, WasmStr)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.stat-at") {
      return Box::new(std::future::ready(Err(err)));
    }
    let path = match lift_fs_path(&store, path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    Box::new(async move {
      let res = HostDescriptor::stat_at(&mut store.data_mut().filesystem(), fd, path_flags, path).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async("[method]descriptor.set-times-at", |mut store, (fd, path_flags, path, atim, mtim): (Resource<Descriptor>, PathFlags, WasmStr, NewTimestamp, NewTimestamp)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.set-times-at") {
      return Box::new(std::future::ready(Err(err)));
    }
    let path = match lift_fs_path(&store, path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    Box::new(async move {
      let res = HostDescriptor::set_times_at(&mut store.data_mut().filesystem(), fd, path_flags, path, atim, mtim).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async(
    "[method]descriptor.link-at",
    |mut store, (fd, old_path_flags, old_path, new_descriptor, new_path): (Resource<Descriptor>, PathFlags, WasmStr, Resource<Descriptor>, WasmStr)| {
      if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.link-at") {
        return Box::new(std::future::ready(Err(err)));
      }
      let old_path = match lift_fs_path(&store, old_path) {
        Ok(Ok(p)) => p,
        Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
        Err(err) => return Box::new(std::future::ready(Err(err))),
      };
      let new_path = match lift_fs_path(&store, new_path) {
        Ok(Ok(p)) => p,
        Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
        Err(err) => return Box::new(std::future::ready(Err(err))),
      };
      Box::new(async move {
        let res = HostDescriptor::link_at(&mut store.data_mut().filesystem(), fd, old_path_flags, old_path, new_descriptor, new_path).await;
        Ok((map_fs_res(store.data_mut(), res)?,))
      })
    },
  )?;
  inst.func_wrap_async("[method]descriptor.open-at", |mut store, (fd, path_flags, path, oflags, flags): (Resource<Descriptor>, PathFlags, WasmStr, OpenFlags, DescriptorFlags)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.open-at") {
      return Box::new(std::future::ready(Err(err)));
    }
    let path = match lift_fs_path(&store, path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    Box::new(async move {
      let res = HostDescriptor::open_at(&mut store.data_mut().filesystem(), fd, path_flags, path, oflags, flags).await;
      if let Ok(ref opened) = res {
        store.data_mut().wasi_resources.track_retained(opened.rep());
      }
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async("[method]descriptor.readlink-at", |mut store, (fd, path): (Resource<Descriptor>, WasmStr)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.readlink-at") {
      return Box::new(std::future::ready(Err(err)));
    }
    let path = match lift_fs_path(&store, path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    Box::new(async move {
      let res = HostDescriptor::readlink_at(&mut store.data_mut().filesystem(), fd, path).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async("[method]descriptor.remove-directory-at", |mut store, (fd, path): (Resource<Descriptor>, WasmStr)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.remove-directory-at") {
      return Box::new(std::future::ready(Err(err)));
    }
    let path = match lift_fs_path(&store, path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    Box::new(async move {
      let res = HostDescriptor::remove_directory_at(&mut store.data_mut().filesystem(), fd, path).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async("[method]descriptor.rename-at", |mut store, (fd, old_path, new_fd, new_path): (Resource<Descriptor>, WasmStr, Resource<Descriptor>, WasmStr)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.rename-at") {
      return Box::new(std::future::ready(Err(err)));
    }
    let old_path = match lift_fs_path(&store, old_path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    let new_path = match lift_fs_path(&store, new_path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    Box::new(async move {
      let res = HostDescriptor::rename_at(&mut store.data_mut().filesystem(), fd, old_path, new_fd, new_path).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async("[method]descriptor.symlink-at", |mut store, (fd, src_path, dest_path): (Resource<Descriptor>, WasmStr, WasmStr)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.symlink-at") {
      return Box::new(std::future::ready(Err(err)));
    }
    let src_path = match lift_fs_path(&store, src_path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    let dest_path = match lift_fs_path(&store, dest_path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    Box::new(async move {
      let res = HostDescriptor::symlink_at(&mut store.data_mut().filesystem(), fd, src_path, dest_path).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async("[method]descriptor.unlink-file-at", |mut store, (fd, path): (Resource<Descriptor>, WasmStr)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.unlink-file-at") {
      return Box::new(std::future::ready(Err(err)));
    }
    let path = match lift_fs_path(&store, path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    Box::new(async move {
      let res = HostDescriptor::unlink_file_at(&mut store.data_mut().filesystem(), fd, path).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap("[method]descriptor.read-via-stream", |mut store, (fd, offset): (Resource<Descriptor>, Filesize)| {
    charge_wasi(&mut store, "wasi:filesystem/types.descriptor.read-via-stream")?;
    let res = HostDescriptor::read_via_stream(&mut store.data_mut().filesystem(), fd, offset);
    if let Ok(ref stream) = res {
      store.data_mut().wasi_resources.track_transient_in(stream.rep());
    }
    Ok((map_fs_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap("[method]descriptor.write-via-stream", |mut store, (fd, offset): (Resource<Descriptor>, Filesize)| {
    charge_wasi(&mut store, "wasi:filesystem/types.descriptor.write-via-stream")?;
    let res = HostDescriptor::write_via_stream(&mut store.data_mut().filesystem(), fd, offset);
    if let Ok(ref stream) = res {
      store.data_mut().wasi_resources.track_transient_out(stream.rep());
    }
    Ok((map_fs_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap("[method]descriptor.append-via-stream", |mut store, (fd,): (Resource<Descriptor>,)| {
    charge_wasi(&mut store, "wasi:filesystem/types.descriptor.append-via-stream")?;
    let res = HostDescriptor::append_via_stream(&mut store.data_mut().filesystem(), fd);
    if let Ok(ref stream) = res {
      store.data_mut().wasi_resources.track_transient_out(stream.rep());
    }
    Ok((map_fs_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap_async("[method]descriptor.is-same-object", |mut store, (fd, other): (Resource<Descriptor>, Resource<Descriptor>)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.is-same-object") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move { Ok((HostDescriptor::is_same_object(&mut store.data_mut().filesystem(), fd, other).await?,)) })
  })?;
  inst.func_wrap_async("[method]descriptor.metadata-hash-at", |mut store, (fd, path_flags, path): (Resource<Descriptor>, PathFlags, WasmStr)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.descriptor.metadata-hash-at") {
      return Box::new(std::future::ready(Err(err)));
    }
    let path = match lift_fs_path(&store, path) {
      Ok(Ok(p)) => p,
      Ok(Err(code)) => return Box::new(std::future::ready(Ok((Err(code),)))),
      Err(err) => return Box::new(std::future::ready(Err(err))),
    };
    Box::new(async move {
      let res = HostDescriptor::metadata_hash_at(&mut store.data_mut().filesystem(), fd, path_flags, path).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap_async("[method]directory-entry-stream.read-directory-entry", |mut store, (stream,): (Resource<DirectoryEntryStream>,)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:filesystem/types.directory-entry-stream.read-directory-entry") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move {
      let res = HostDirectoryEntryStream::read_directory_entry(&mut store.data_mut().filesystem(), stream).await;
      Ok((map_fs_res(store.data_mut(), res)?,))
    })
  })?;
  Ok(())
}

fn add_ip_name_lookup_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use sockets::{
    ip_name_lookup::{Host, HostResolveAddressStream, ResolveAddressStream},
    network::{ErrorCode, Network},
  };
  let mut inst = linker.instance("wasi:sockets/ip-name-lookup@0.2.12")?;
  inst.resource_async("resolve-address-stream", ResourceType::host::<ResolveAddressStream>(), |mut store, rep| {
    Box::new(async move {
      store.data_mut().wasi_resources.untrack_dns(rep);
      HostResolveAddressStream::drop(&mut store.data_mut().sockets(), Resource::new_own(rep)).await
    })
  })?;
  inst.func_wrap("resolve-addresses", |mut store, (network, name): (Resource<Network>, WasmStr)| {
    charge_wasi(&mut store, "wasi:sockets/ip-name-lookup.resolve-addresses")?;
    let owned = {
      let borrowed = name.to_str(&store)?;
      let state = store.data();
      let max = MAX_HOST_IDENT_BYTES.min(state.max_payload_bytes);
      bail_if!(borrowed.len() > max, Ok((Err(ErrorCode::InvalidArgument),)));
      bail_if!(!state.wasi_dns_policy.is_host_allowed(&borrowed), Ok((Err(ErrorCode::AccessDenied),)));
      borrowed.into_owned()
    };
    let res = Host::resolve_addresses(&mut store.data_mut().sockets(), network, owned);
    if let Ok(ref stream) = res {
      store.data_mut().wasi_resources.track_dns(stream.rep());
    }
    Ok((map_socket_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap("[method]resolve-address-stream.resolve-next-address", |mut store, (this,): (Resource<ResolveAddressStream>,)| {
    charge_wasi(&mut store, "wasi:sockets/ip-name-lookup.resolve-address-stream.resolve-next-address")?;
    let rep = this.rep();
    loop {
      let step = HostResolveAddressStream::resolve_next_address(&mut store.data_mut().sockets(), Resource::new_borrow(rep));
      match step {
        Ok(Some(ip)) if store.data().wasi_dns_policy.is_resolved_ip_allowed(wasi_ip_to_std(ip)) => return Ok((Ok(Some(ip)),)),
        Ok(Some(_)) => continue,
        Ok(None) => return Ok((Ok(None),)),
        Err(err) => return Ok((map_socket_res(store.data_mut(), Err(err))?,)),
      }
    }
  })?;
  inst.func_wrap("[method]resolve-address-stream.subscribe", |mut store, (this,): (Resource<ResolveAddressStream>,)| {
    charge_wasi(&mut store, "wasi:sockets/ip-name-lookup.resolve-address-stream.subscribe")?;
    let res = HostResolveAddressStream::subscribe(&mut store.data_mut().sockets(), this)?;
    store.data_mut().wasi_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  Ok(())
}

fn add_udp_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use sockets::{
    network::{ErrorCode, IpSocketAddress, Network},
    udp::{HostIncomingDatagramStream, HostOutgoingDatagramStream, HostUdpSocket, IncomingDatagramStream, OutgoingDatagram, OutgoingDatagramStream, UdpSocket},
  };
  let mut inst = linker.instance("wasi:sockets/udp@0.2.12")?;
  inst.resource("udp-socket", ResourceType::host::<UdpSocket>(), |mut store, rep| {
    store.data_mut().wasi_resources.untrack_udp(rep);
    HostUdpSocket::drop(&mut store.data_mut().sockets(), Resource::new_own(rep))
  })?;
  inst.resource_async("incoming-datagram-stream", ResourceType::host::<IncomingDatagramStream>(), |mut store, rep| {
    Box::new(async move {
      store.data_mut().wasi_resources.untrack_udp_in(rep);
      HostIncomingDatagramStream::drop(&mut store.data_mut().sockets(), Resource::new_own(rep)).await
    })
  })?;
  inst.resource_async("outgoing-datagram-stream", ResourceType::host::<OutgoingDatagramStream>(), |mut store, rep| {
    Box::new(async move {
      store.data_mut().wasi_resources.untrack_udp_out(rep);
      HostOutgoingDatagramStream::drop(&mut store.data_mut().sockets(), Resource::new_own(rep)).await
    })
  })?;
  inst.func_wrap_async("[method]udp-socket.start-bind", |mut store, (this, network, local_address): (Resource<UdpSocket>, Resource<Network>, IpSocketAddress)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:sockets/udp.udp-socket.start-bind") {
      return Box::new(std::future::ready(Err(err)));
    }
    let state = store.data();
    let implicit_outbound_bind = state.allow_outbound_udp && is_implicit_ephemeral_bind(local_address);
    if !state.has_bind_addrs && !implicit_outbound_bind {
      return Box::new(std::future::ready(Ok((Err(ErrorCode::AccessDenied),))));
    }
    Box::new(async move {
      let res = HostUdpSocket::start_bind(&mut store.data_mut().sockets(), this, network, local_address).await;
      Ok((map_socket_res(store.data_mut(), res)?,))
    })
  })?;
  inst.func_wrap("[method]udp-socket.finish-bind", |mut store, (this,): (Resource<UdpSocket>,)| {
    charge_wasi(&mut store, "wasi:sockets/udp.udp-socket.finish-bind")?;
    let res = HostUdpSocket::finish_bind(&mut store.data_mut().sockets(), this);
    Ok((map_socket_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap_async("[method]udp-socket.stream", |mut store, (this, remote_address): (Resource<UdpSocket>, Option<IpSocketAddress>)| {
    if let Err(err) = charge_wasi(&mut store, "wasi:sockets/udp.udp-socket.stream") {
      return Box::new(std::future::ready(Err(err)));
    }
    Box::new(async move {
      let res = HostUdpSocket::stream(&mut store.data_mut().sockets(), this, remote_address).await;
      if let Ok((ref rx, ref tx)) = res {
        store.data_mut().wasi_resources.track_udp_streams(rx.rep(), tx.rep());
      }
      Ok((map_socket_res(store.data_mut(), res)?,))
    })
  })?;
  macro_rules! udp_sync_res {
    ($wit:literal, $label:literal, ($($a:ident : $t:ty),*) => $meth:ident) => {
      inst.func_wrap($wit, |mut store, ($($a,)*): ($($t,)*)| {
        charge_wasi(&mut store, $label)?;
        let res = HostUdpSocket::$meth(&mut store.data_mut().sockets(), $($a),*);
        Ok((map_socket_res(store.data_mut(), res)?,))
      })?;
    };
  }
  udp_sync_res!("[method]udp-socket.local-address", "wasi:sockets/udp.udp-socket.local-address", (this: Resource<UdpSocket>) => local_address);
  udp_sync_res!("[method]udp-socket.remote-address", "wasi:sockets/udp.udp-socket.remote-address", (this: Resource<UdpSocket>) => remote_address);
  inst.func_wrap("[method]udp-socket.address-family", |mut store, (this,): (Resource<UdpSocket>,)| {
    charge_wasi(&mut store, "wasi:sockets/udp.udp-socket.address-family")?;
    Ok((HostUdpSocket::address_family(&mut store.data_mut().sockets(), this)?,))
  })?;
  udp_sync_res!("[method]udp-socket.unicast-hop-limit", "wasi:sockets/udp.udp-socket.unicast-hop-limit", (this: Resource<UdpSocket>) => unicast_hop_limit);
  udp_sync_res!("[method]udp-socket.set-unicast-hop-limit", "wasi:sockets/udp.udp-socket.set-unicast-hop-limit", (this: Resource<UdpSocket>, value: u8) => set_unicast_hop_limit);
  udp_sync_res!("[method]udp-socket.receive-buffer-size", "wasi:sockets/udp.udp-socket.receive-buffer-size", (this: Resource<UdpSocket>) => receive_buffer_size);
  udp_sync_res!("[method]udp-socket.set-receive-buffer-size", "wasi:sockets/udp.udp-socket.set-receive-buffer-size", (this: Resource<UdpSocket>, value: u64) => set_receive_buffer_size);
  udp_sync_res!("[method]udp-socket.send-buffer-size", "wasi:sockets/udp.udp-socket.send-buffer-size", (this: Resource<UdpSocket>) => send_buffer_size);
  udp_sync_res!("[method]udp-socket.set-send-buffer-size", "wasi:sockets/udp.udp-socket.set-send-buffer-size", (this: Resource<UdpSocket>, value: u64) => set_send_buffer_size);
  inst.func_wrap("[method]udp-socket.subscribe", |mut store, (this,): (Resource<UdpSocket>,)| {
    charge_wasi(&mut store, "wasi:sockets/udp.udp-socket.subscribe")?;
    let res = HostUdpSocket::subscribe(&mut store.data_mut().sockets(), this)?;
    store.data_mut().wasi_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  inst.func_wrap("[method]incoming-datagram-stream.receive", |mut store, (this, max_results): (Resource<IncomingDatagramStream>, u64)| {
    charge_wasi(&mut store, "wasi:sockets/udp.incoming-datagram-stream.receive")?;
    let res = HostIncomingDatagramStream::receive(&mut store.data_mut().sockets(), this, max_results);
    Ok((map_socket_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap("[method]incoming-datagram-stream.subscribe", |mut store, (this,): (Resource<IncomingDatagramStream>,)| {
    charge_wasi(&mut store, "wasi:sockets/udp.incoming-datagram-stream.subscribe")?;
    let res = HostIncomingDatagramStream::subscribe(&mut store.data_mut().sockets(), this)?;
    store.data_mut().wasi_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  inst.func_wrap("[method]outgoing-datagram-stream.check-send", |mut store, (this,): (Resource<OutgoingDatagramStream>,)| {
    charge_wasi(&mut store, "wasi:sockets/udp.outgoing-datagram-stream.check-send")?;
    let res = HostOutgoingDatagramStream::check_send(&mut store.data_mut().sockets(), this);
    Ok((map_socket_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap("[method]outgoing-datagram-stream.send", |mut store, (this, datagrams): (Resource<OutgoingDatagramStream>, WasmList<BorrowedOutgoingDatagram>)| {
    charge_wasi(&mut store, "wasi:sockets/udp.outgoing-datagram-stream.send")?;
    let count = datagrams.len();
    bail_if!(
      count > MAX_UDP_SEND_DATAGRAMS,
      Err(wasmtime::Error::msg(format!("wasi:sockets/udp.outgoing-datagram-stream.send received {count} datagrams, exceeding maximum ({MAX_UDP_SEND_DATAGRAMS})")))
    );
    let max_payload = store.data().max_payload_bytes;
    let mut owned = Vec::with_capacity(count);
    let mut cumulative_bytes = 0usize;
    for i in 0..count {
      let Some(item) = datagrams.get(&mut store, i) else { break };
      let dg = item?;
      let slice = dg.data.as_le_slice(&store);
      bail_if!(slice.len() > MAX_UDP_DATAGRAM_BYTES, Ok((Err(ErrorCode::DatagramTooLarge),)));
      let next_total = cumulative_bytes.checked_add(slice.len()).ok_or_else(|| wasmtime::Error::msg("UDP send cumulative payload overflow"))?;
      bail_if!(
        next_total > max_payload,
        Err(wasmtime::Error::msg(format!("wasi:sockets/udp.outgoing-datagram-stream.send cumulative payload ({next_total} bytes) exceeds max_payload_bytes ({max_payload})")))
      );
      cumulative_bytes = next_total;
      owned.push(OutgoingDatagram { data: slice.to_vec(), remote_address: dg.remote_address });
    }
    let res = HostOutgoingDatagramStream::send(&mut store.data_mut().sockets(), this, owned);
    Ok((map_socket_res(store.data_mut(), res)?,))
  })?;
  inst.func_wrap("[method]outgoing-datagram-stream.subscribe", |mut store, (this,): (Resource<OutgoingDatagramStream>,)| {
    charge_wasi(&mut store, "wasi:sockets/udp.outgoing-datagram-stream.subscribe")?;
    let res = HostOutgoingDatagramStream::subscribe(&mut store.data_mut().sockets(), this)?;
    store.data_mut().wasi_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  Ok(())
}

pub(super) fn add_metered_wasi_p2_to_linker_async(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  fn view(state: &mut WasmStoreState) -> MeteredWasi<'_> {
    MeteredWasi(state)
  }
  macro_rules! link_wasi {
    ($($($seg:ident)::+),+ $(,)?) => { $($($seg)::+::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;)+ };
  }
  link_wasi!(
    io::error,
    clocks::wall_clock,
    clocks::monotonic_clock,
    random::random,
    random::insecure,
    random::insecure_seed,
    cli::stdin,
    cli::stdout,
    cli::stderr,
    cli::environment,
    cli::exit,
    cli::terminal_input,
    cli::terminal_output,
    cli::terminal_stdin,
    cli::terminal_stdout,
    cli::terminal_stderr,
    filesystem::preopens,
    sockets::instance_network,
    sockets::tcp_create_socket,
    sockets::tcp,
    sockets::udp_create_socket,
  );
  sockets::network::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, &Default::default(), view)?;
  add_io_poll_to_linker(linker)?;
  add_io_streams_to_linker(linker)?;
  add_filesystem_types_to_linker(linker)?;
  add_ip_name_lookup_to_linker(linker)?;
  add_udp_to_linker(linker)?;
  Ok(())
}
