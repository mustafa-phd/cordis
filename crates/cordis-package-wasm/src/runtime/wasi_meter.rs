use super::capability::MAX_HOST_IDENT_BYTES;
use super::store::{WasmStoreState, reconcile_wasi_fuel};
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
    FsResult, SocketError, SocketResult, StreamResult,
    bindings::{cli, clocks, filesystem, io, random, sockets},
  },
  random::WasiRandomView,
  sockets::WasiSocketsView,
};

const MAX_WASI_BLOCKING_WRITE_BYTES: usize = 4096;
const MAX_WASI_FS_PATH_BYTES: usize = 4096;
const MAX_UDP_DATAGRAMS: usize = 16;
const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;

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
fn charge_wasi_store(store: &mut StoreContextMut<'_, WasmStoreState>, import_name: &str) -> wasmtime::Result<()> {
  store.data().charge_wasi_host_call(import_name)?;
  reconcile_wasi_fuel(store)
}

#[inline]
fn map_stream_result<T>(state: &mut WasmStoreState, res: StreamResult<T>) -> wasmtime::Result<(Result<T, io::streams::StreamError>,)> {
  match res {
    Ok(v) => Ok((Ok(v),)),
    Err(err) => {
      let se = io::streams::Host::convert_stream_error(&mut state.wasi_table, err)?;
      if let io::streams::StreamError::LastOperationFailed(ref err_res) = se {
        state.wasi_transient_resources.track_io_error(err_res.rep());
      }
      Ok((Err(se),))
    }
  }
}

#[inline]
fn map_fs_result<T>(state: &mut WasmStoreState, res: FsResult<T>) -> wasmtime::Result<(Result<T, filesystem::types::ErrorCode>,)> {
  match res {
    Ok(v) => Ok((Ok(v),)),
    Err(err) => Ok((Err(filesystem::types::Host::convert_error_code(&mut state.filesystem(), err)?),)),
  }
}

#[inline]
fn map_socket_result<T>(state: &mut WasmStoreState, res: SocketResult<T>) -> wasmtime::Result<(Result<T, sockets::network::ErrorCode>,)> {
  match res {
    Ok(v) => Ok((Ok(v),)),
    Err(err) => Ok((Err(sockets::network::Host::convert_error_code(&mut state.sockets(), err)?),)),
  }
}

#[inline]
fn lift_fs_path(store: &StoreContextMut<'_, WasmStoreState>, path: WasmStr) -> wasmtime::Result<Result<String, filesystem::types::ErrorCode>> {
  let s = path.to_str(store)?;
  let max = MAX_WASI_FS_PATH_BYTES.min(store.data().max_payload_bytes);
  bail_if!(s.len() > max, Ok(Err(filesystem::types::ErrorCode::NameTooLong)));
  Ok(Ok(s.into_owned()))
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

#[derive(ComponentType, Lift)]
#[component(record)]
struct BorrowedOutgoingDatagram {
  data: WasmList<u8>,
  #[component(name = "remote-address")]
  remote_address: Option<sockets::network::IpSocketAddress>,
}

macro_rules! ready_ret {
  ($val:expr) => {
    return Box::new(std::future::ready($val))
  };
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
    self.0.wasi_transient_resources.untrack_io_error(err.rep());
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
    self.0.wasi_transient_resources.track_pollable(res.rep());
    Ok(res)
  }
  fn subscribe_duration(&mut self, when: clocks::monotonic_clock::Duration) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:clocks/monotonic-clock.subscribe-duration")?;
    let res = clocks::monotonic_clock::Host::subscribe_duration(&mut self.0.clocks(), when)?;
    self.0.wasi_transient_resources.track_pollable(res.rep());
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

meter_methods!(cli::stdin::Host, cli; (sync charge "wasi:cli/stdin.get-stdin" fn get_stdin() -> wasmtime::Result<Resource<io::streams::InputStream>>));
meter_methods!(cli::stdout::Host, cli; (sync charge "wasi:cli/stdout.get-stdout" fn get_stdout() -> wasmtime::Result<Resource<io::streams::OutputStream>>));
meter_methods!(cli::stderr::Host, cli; (sync charge "wasi:cli/stderr.get-stderr" fn get_stderr() -> wasmtime::Result<Resource<io::streams::OutputStream>>));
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
meter_methods!(cli::terminal_input::HostTerminalInput, cli; (raw_sync fn drop(r: Resource<cli::terminal_input::TerminalInput>) -> wasmtime::Result<()>));
impl cli::terminal_output::Host for MeteredWasi<'_> {}
meter_methods!(cli::terminal_output::HostTerminalOutput, cli; (raw_sync fn drop(r: Resource<cli::terminal_output::TerminalOutput>) -> wasmtime::Result<()>));
meter_methods!(cli::terminal_stdin::Host, cli; (sync charge "wasi:cli/terminal-stdin.get-terminal-stdin" fn get_terminal_stdin() -> wasmtime::Result<Option<Resource<cli::terminal_input::TerminalInput>>>));
meter_methods!(cli::terminal_stdout::Host, cli; (sync charge "wasi:cli/terminal-stdout.get-terminal-stdout" fn get_terminal_stdout() -> wasmtime::Result<Option<Resource<cli::terminal_output::TerminalOutput>>>));
meter_methods!(cli::terminal_stderr::Host, cli; (sync charge "wasi:cli/terminal-stderr.get-terminal-stderr" fn get_terminal_stderr() -> wasmtime::Result<Option<Resource<cli::terminal_output::TerminalOutput>>>));

meter_methods!(filesystem::preopens::Host, fs;
  (sync charge "wasi:filesystem/preopens.get-directories" fn get_directories() -> wasmtime::Result<Vec<(Resource<filesystem::types::Descriptor>, String)>>)
);

meter_methods!(sockets::network::Host, sockets;
  (raw_sync fn convert_error_code(err: SocketError) -> wasmtime::Result<sockets::network::ErrorCode>)
  (sync charge "wasi:sockets/network.network-error-code" fn network_error_code(err: Resource<io::error::Error>) -> wasmtime::Result<Option<sockets::network::ErrorCode>>)
);
meter_methods!(sockets::network::HostNetwork, sockets; (raw_sync fn drop(this: Resource<sockets::network::Network>) -> wasmtime::Result<()>));
meter_methods!(sockets::instance_network::Host, sockets;
  (sync charge "wasi:sockets/instance-network.instance-network" fn instance_network() -> wasmtime::Result<Resource<sockets::network::Network>>)
);

impl sockets::tcp_create_socket::Host for MeteredWasi<'_> {
  fn create_tcp_socket(&mut self, address_family: sockets::network::IpAddressFamily) -> SocketResult<Resource<sockets::tcp::TcpSocket>> {
    self.charge_socket("wasi:sockets/tcp-create-socket.create-tcp-socket")?;
    let res = sockets::tcp_create_socket::Host::create_tcp_socket(&mut self.0.sockets(), address_family)?;
    self.0.wasi_transient_resources.track_tcp(res.rep());
    Ok(res)
  }
}
impl sockets::tcp::Host for MeteredWasi<'_> {}
impl sockets::tcp::HostTcpSocket for MeteredWasi<'_> {
  async fn start_bind(&mut self, this: Resource<sockets::tcp::TcpSocket>, network: Resource<sockets::network::Network>, local_address: sockets::network::IpSocketAddress) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.start-bind")?;
    let implicit_outbound_bind = self.0.allow_outbound_tcp && is_implicit_ephemeral_bind(local_address);
    bail_if!(!self.0.has_bind_addrs && !implicit_outbound_bind, Err(sockets::network::ErrorCode::AccessDenied.into()));
    sockets::tcp::HostTcpSocket::start_bind(&mut self.0.sockets(), this, network, local_address).await
  }
  meter_methods!(@all [sockets::tcp::HostTcpSocket] sockets;
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.finish-bind" fn finish_bind(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.start-connect" fn start_connect(this: Resource<sockets::tcp::TcpSocket>, network: Resource<sockets::network::Network>, remote_address: sockets::network::IpSocketAddress) -> SocketResult<()>)
  );
  fn finish_connect(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<(Resource<io::streams::InputStream>, Resource<io::streams::OutputStream>)> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.finish-connect")?;
    let (rx, tx) = sockets::tcp::HostTcpSocket::finish_connect(&mut self.0.sockets(), this)?;
    self.0.wasi_transient_resources.track_tcp_streams(rx.rep(), tx.rep());
    Ok((rx, tx))
  }
  meter_methods!(@all [sockets::tcp::HostTcpSocket] sockets;
    (async charge_socket "wasi:sockets/tcp.tcp-socket.start-listen" fn start_listen(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.finish-listen" fn finish_listen(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()>)
  );
  fn accept(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<(Resource<sockets::tcp::TcpSocket>, Resource<io::streams::InputStream>, Resource<io::streams::OutputStream>)> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.accept")?;
    let (sock, rx, tx) = sockets::tcp::HostTcpSocket::accept(&mut self.0.sockets(), this)?;
    self.0.wasi_transient_resources.track_tcp(sock.rep());
    self.0.wasi_transient_resources.track_tcp_streams(rx.rep(), tx.rep());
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
    self.0.wasi_transient_resources.track_pollable(res.rep());
    Ok(res)
  }
  fn drop(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> wasmtime::Result<()> {
    self.0.wasi_transient_resources.untrack_tcp(this.rep());
    sockets::tcp::HostTcpSocket::drop(&mut self.0.sockets(), this)
  }
}

impl sockets::udp_create_socket::Host for MeteredWasi<'_> {
  async fn create_udp_socket(&mut self, address_family: sockets::network::IpAddressFamily) -> SocketResult<Resource<sockets::udp::UdpSocket>> {
    self.charge_socket("wasi:sockets/udp-create-socket.create-udp-socket")?;
    let res = sockets::udp_create_socket::Host::create_udp_socket(&mut self.0.sockets(), address_family).await?;
    self.0.wasi_transient_resources.track_udp(res.rep());
    Ok(res)
  }
}

fn add_borrowed_io_poll(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("wasi:io/poll@0.2.12")?;
  inst.resource("pollable", ResourceType::host::<io::poll::Pollable>(), |mut store, rep| {
    store.data_mut().wasi_transient_resources.untrack_pollable(rep);
    io::poll::HostPollable::drop(&mut store.data_mut().wasi_table, Resource::new_own(rep))
  })?;
  inst.func_wrap_async("[method]pollable.ready", |mut store, (pollable,): (Resource<io::poll::Pollable>,)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:io/poll.pollable.ready") => ready_ret!(Err(err)));
    Box::new(async move { Ok((io::poll::HostPollable::ready(&mut store.data_mut().wasi_table, pollable).await?,)) })
  })?;
  inst.func_wrap_async("[method]pollable.block", |mut store, (pollable,): (Resource<io::poll::Pollable>,)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:io/poll.pollable.block") => ready_ret!(Err(err)));
    Box::new(async move { io::poll::HostPollable::block(&mut store.data_mut().wasi_table, pollable).await })
  })?;
  inst.func_wrap_async("poll", |mut store, (pollables,): (WasmList<Resource<io::poll::Pollable>>,)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:io/poll.poll") => ready_ret!(Err(err)));
    let max_res = store.data().wasi_table.max_capacity();
    if pollables.len() > max_res {
      ready_ret!(Err(wasmtime::Error::msg(format!("wasi:io/poll.poll handle count {} exceeds max_wasi_resources ({max_res})", pollables.len()))));
    }
    let mut lifted = Vec::with_capacity(pollables.len());
    for i in 0..pollables.len() {
      let_or!(Some(item) = pollables.get(&mut store, i) => break);
      match item {
        Ok(p) => lifted.push(p),
        Err(err) => ready_ret!(Err(err)),
      }
    }
    Box::new(async move { Ok((io::poll::Host::poll(&mut store.data_mut().wasi_table, lifted).await?,)) })
  })?;
  Ok(())
}

fn add_borrowed_io_streams(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("wasi:io/streams@0.2.12")?;
  inst.resource_async("input-stream", ResourceType::host::<io::streams::InputStream>(), |mut store, rep| {
    Box::new(async move {
      store.data_mut().wasi_transient_resources.untrack_input_stream(rep);
      io::streams::HostInputStream::drop(&mut store.data_mut().wasi_table, Resource::new_own(rep)).await
    })
  })?;
  inst.resource_async("output-stream", ResourceType::host::<io::streams::OutputStream>(), |mut store, rep| {
    Box::new(async move {
      store.data_mut().wasi_transient_resources.untrack_output_stream(rep);
      io::streams::HostOutputStream::drop(&mut store.data_mut().wasi_table, Resource::new_own(rep)).await
    })
  })?;
  macro_rules! wrap_stream_sync {
    ($wit:literal, $label:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*)) => {
      inst.func_wrap($wit, |mut store, ($($a,)*): ($($t,)*)| {
        charge_wasi_store(&mut store, $label)?;
        let res = io::streams::$tr::$meth(&mut store.data_mut().wasi_table, $($a),*);
        map_stream_result(store.data_mut(), res)
      })?;
    };
  }
  macro_rules! wrap_stream_async {
    ($wit:literal, $label:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*)) => {
      inst.func_wrap_async($wit, |mut store, ($($a,)*): ($($t,)*)| {
        when!(let Err(err) = charge_wasi_store(&mut store, $label) => ready_ret!(Err(err)));
        Box::new(async move {
          let res = io::streams::$tr::$meth(&mut store.data_mut().wasi_table, $($a),*).await;
          map_stream_result(store.data_mut(), res)
        })
      })?;
    };
  }
  wrap_stream_sync!("[method]input-stream.read", "wasi:io/streams.input-stream.read", HostInputStream::read(stream: Resource<io::streams::InputStream>, len: u64));
  wrap_stream_async!("[method]input-stream.blocking-read", "wasi:io/streams.input-stream.blocking-read", HostInputStream::blocking_read(stream: Resource<io::streams::InputStream>, len: u64));
  wrap_stream_sync!("[method]input-stream.skip", "wasi:io/streams.input-stream.skip", HostInputStream::skip(stream: Resource<io::streams::InputStream>, len: u64));
  wrap_stream_async!("[method]input-stream.blocking-skip", "wasi:io/streams.input-stream.blocking-skip", HostInputStream::blocking_skip(stream: Resource<io::streams::InputStream>, len: u64));
  inst.func_wrap("[method]input-stream.subscribe", |mut store, (stream,): (Resource<io::streams::InputStream>,)| {
    charge_wasi_store(&mut store, "wasi:io/streams.input-stream.subscribe")?;
    let res = io::streams::HostInputStream::subscribe(&mut store.data_mut().wasi_table, stream)?;
    store.data_mut().wasi_transient_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  wrap_stream_sync!("[method]output-stream.check-write", "wasi:io/streams.output-stream.check-write", HostOutputStream::check_write(stream: Resource<io::streams::OutputStream>));
  inst.func_wrap("[method]output-stream.write", |mut store, (stream, contents): (Resource<io::streams::OutputStream>, WasmList<u8>)| {
    charge_wasi_store(&mut store, "wasi:io/streams.output-stream.write")?;
    let (len, max) = (contents.len(), store.data().max_payload_bytes.max(super::store::STDIO_WRITE_BUDGET));
    bail_if!(len > max, Err(wasmtime::Error::msg(format!("wasi:io/streams.output-stream.write payload size {len} exceeds max_payload_bytes ({max})"))));
    let permit = match store.data_mut().wasi_table.get_mut(&stream) {
      Ok(s) => match s.check_write() {
        Ok(p) => p,
        Err(err) => return map_stream_result(store.data_mut(), Err(err)),
      },
      Err(err) => return Err(err.into()),
    };
    bail_if!(len > permit, Err(wasmtime::Error::msg(format!("wasi:io/streams.output-stream.write size {len} exceeds per-chunk limit ({permit})"))));
    let bytes = contents.as_le_slice(&store).to_vec();
    let res = io::streams::HostOutputStream::write(&mut store.data_mut().wasi_table, stream, bytes);
    map_stream_result(store.data_mut(), res)
  })?;
  inst.func_wrap_async("[method]output-stream.blocking-write-and-flush", |mut store, (stream, contents): (Resource<io::streams::OutputStream>, WasmList<u8>)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:io/streams.output-stream.blocking-write-and-flush") => ready_ret!(Err(err)));
    if contents.len() > MAX_WASI_BLOCKING_WRITE_BYTES {
      ready_ret!(Err(wasmtime::Error::msg("Buffer too large for blocking-write-and-flush (expected at most 4096)")));
    }
    let bytes = contents.as_le_slice(&store).to_vec();
    Box::new(async move {
      let res = io::streams::HostOutputStream::blocking_write_and_flush(&mut store.data_mut().wasi_table, stream, bytes).await;
      map_stream_result(store.data_mut(), res)
    })
  })?;
  wrap_stream_async!(
    "[method]output-stream.blocking-write-zeroes-and-flush",
    "wasi:io/streams.output-stream.blocking-write-zeroes-and-flush",
    HostOutputStream::blocking_write_zeroes_and_flush(stream: Resource<io::streams::OutputStream>, len: u64)
  );
  inst.func_wrap("[method]output-stream.subscribe", |mut store, (stream,): (Resource<io::streams::OutputStream>,)| {
    charge_wasi_store(&mut store, "wasi:io/streams.output-stream.subscribe")?;
    let res = io::streams::HostOutputStream::subscribe(&mut store.data_mut().wasi_table, stream)?;
    store.data_mut().wasi_transient_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  wrap_stream_sync!("[method]output-stream.write-zeroes", "wasi:io/streams.output-stream.write-zeroes", HostOutputStream::write_zeroes(stream: Resource<io::streams::OutputStream>, len: u64));
  wrap_stream_sync!("[method]output-stream.flush", "wasi:io/streams.output-stream.flush", HostOutputStream::flush(stream: Resource<io::streams::OutputStream>));
  wrap_stream_async!("[method]output-stream.blocking-flush", "wasi:io/streams.output-stream.blocking-flush", HostOutputStream::blocking_flush(stream: Resource<io::streams::OutputStream>));
  wrap_stream_sync!(
    "[method]output-stream.splice",
    "wasi:io/streams.output-stream.splice",
    HostOutputStream::splice(dst: Resource<io::streams::OutputStream>, src: Resource<io::streams::InputStream>, len: u64)
  );
  wrap_stream_async!(
    "[method]output-stream.blocking-splice",
    "wasi:io/streams.output-stream.blocking-splice",
    HostOutputStream::blocking_splice(dst: Resource<io::streams::OutputStream>, src: Resource<io::streams::InputStream>, len: u64)
  );
  Ok(())
}

fn add_borrowed_filesystem_types(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use filesystem::types::{Advice, Descriptor, DescriptorFlags, DirectoryEntryStream, Filesize, NewTimestamp, OpenFlags, PathFlags};
  let mut inst = linker.instance("wasi:filesystem/types@0.2.12")?;
  inst.resource("descriptor", ResourceType::host::<Descriptor>(), |mut store, rep| filesystem::types::HostDescriptor::drop(&mut store.data_mut().filesystem(), Resource::new_own(rep)))?;
  inst.resource("directory-entry-stream", ResourceType::host::<DirectoryEntryStream>(), |mut store, rep| {
    store.data_mut().wasi_transient_resources.untrack_dir_stream(rep);
    filesystem::types::HostDirectoryEntryStream::drop(&mut store.data_mut().filesystem(), Resource::new_own(rep))
  })?;
  inst.func_wrap("filesystem-error-code", |mut store, (err,): (Resource<io::error::Error>,)| {
    charge_wasi_store(&mut store, "wasi:filesystem/types.filesystem-error-code")?;
    Ok((filesystem::types::Host::filesystem_error_code(&mut store.data_mut().filesystem(), err)?,))
  })?;
  macro_rules! wrap_fs_async {
    ($wit:literal, $label:literal, $meth:ident ($($a:ident : $t:ty),*)) => {
      inst.func_wrap_async($wit, |mut store, ($($a,)*): ($($t,)*)| {
        when!(let Err(err) = charge_wasi_store(&mut store, $label) => ready_ret!(Err(err)));
        Box::new(async move {
          let res = filesystem::types::HostDescriptor::$meth(&mut store.data_mut().filesystem(), $($a),*).await;
          map_fs_result(store.data_mut(), res)
        })
      })?;
    };
  }
  wrap_fs_async!("[method]descriptor.advise", "wasi:filesystem/types.descriptor.advise", advise(fd: Resource<Descriptor>, offset: Filesize, len: Filesize, advice: Advice));
  wrap_fs_async!("[method]descriptor.sync-data", "wasi:filesystem/types.descriptor.sync-data", sync_data(fd: Resource<Descriptor>));
  wrap_fs_async!("[method]descriptor.get-flags", "wasi:filesystem/types.descriptor.get-flags", get_flags(fd: Resource<Descriptor>));
  wrap_fs_async!("[method]descriptor.get-type", "wasi:filesystem/types.descriptor.get-type", get_type(fd: Resource<Descriptor>));
  wrap_fs_async!("[method]descriptor.set-size", "wasi:filesystem/types.descriptor.set-size", set_size(fd: Resource<Descriptor>, size: Filesize));
  wrap_fs_async!("[method]descriptor.set-times", "wasi:filesystem/types.descriptor.set-times", set_times(fd: Resource<Descriptor>, atim: NewTimestamp, mtim: NewTimestamp));
  wrap_fs_async!("[method]descriptor.read", "wasi:filesystem/types.descriptor.read", read(fd: Resource<Descriptor>, len: Filesize, offset: Filesize));
  inst.func_wrap_async("[method]descriptor.write", |mut store, (fd, buf, offset): (Resource<Descriptor>, WasmList<u8>, Filesize)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.write") => ready_ret!(Err(err)));
    let (len, max) = (buf.len(), store.data().max_payload_bytes);
    if len > max {
      ready_ret!(Err(wasmtime::Error::msg(format!("wasi:filesystem/types.descriptor.write payload size {len} exceeds max_payload_bytes ({max})"))));
    }
    let bytes = buf.as_le_slice(&store).to_vec();
    Box::new(async move {
      let res = filesystem::types::HostDescriptor::write(&mut store.data_mut().filesystem(), fd, bytes, offset).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]descriptor.read-directory", |mut store, (fd,): (Resource<Descriptor>,)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.read-directory") => ready_ret!(Err(err)));
    Box::new(async move {
      let res = filesystem::types::HostDescriptor::read_directory(&mut store.data_mut().filesystem(), fd).await;
      if let Ok(ref dir_stream) = res {
        store.data_mut().wasi_transient_resources.track_dir_stream(dir_stream.rep());
      }
      map_fs_result(store.data_mut(), res)
    })
  })?;
  wrap_fs_async!("[method]descriptor.sync", "wasi:filesystem/types.descriptor.sync", sync(fd: Resource<Descriptor>));
  wrap_fs_async!("[method]descriptor.stat", "wasi:filesystem/types.descriptor.stat", stat(fd: Resource<Descriptor>));
  wrap_fs_async!("[method]descriptor.metadata-hash", "wasi:filesystem/types.descriptor.metadata-hash", metadata_hash(fd: Resource<Descriptor>));
  inst.func_wrap_async("[method]descriptor.is-same-object", |mut store, (fd, other): (Resource<Descriptor>, Resource<Descriptor>)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.is-same-object") => ready_ret!(Err(err)));
    Box::new(async move { Ok((filesystem::types::HostDescriptor::is_same_object(&mut store.data_mut().filesystem(), fd, other).await?,)) })
  })?;
  inst.func_wrap("[method]descriptor.read-via-stream", |mut store, (fd, offset): (Resource<Descriptor>, Filesize)| {
    charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.read-via-stream")?;
    let res = filesystem::types::HostDescriptor::read_via_stream(&mut store.data_mut().filesystem(), fd, offset);
    if let Ok(ref s) = res {
      store.data_mut().wasi_transient_resources.track_input_stream(s.rep());
    }
    map_fs_result(store.data_mut(), res)
  })?;
  inst.func_wrap("[method]descriptor.write-via-stream", |mut store, (fd, offset): (Resource<Descriptor>, Filesize)| {
    charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.write-via-stream")?;
    let res = filesystem::types::HostDescriptor::write_via_stream(&mut store.data_mut().filesystem(), fd, offset);
    if let Ok(ref s) = res {
      store.data_mut().wasi_transient_resources.track_output_stream(s.rep());
    }
    map_fs_result(store.data_mut(), res)
  })?;
  inst.func_wrap("[method]descriptor.append-via-stream", |mut store, (fd,): (Resource<Descriptor>,)| {
    charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.append-via-stream")?;
    let res = filesystem::types::HostDescriptor::append_via_stream(&mut store.data_mut().filesystem(), fd);
    if let Ok(ref s) = res {
      store.data_mut().wasi_transient_resources.track_output_stream(s.rep());
    }
    map_fs_result(store.data_mut(), res)
  })?;
  macro_rules! lift_path_or_ret {
    ($store:expr, $p:expr) => {
      match lift_fs_path(&$store, $p) {
        Ok(Ok(s)) => s,
        Ok(Err(code)) => ready_ret!(Ok((Err(code),))),
        Err(err) => ready_ret!(Err(err)),
      }
    };
  }
  macro_rules! wrap_fs_path1 {
    ($wit:literal, $label:literal, $meth:ident (fd: Resource<Descriptor>, path: WasmStr)) => {
      inst.func_wrap_async($wit, |mut store, (fd, path): (Resource<Descriptor>, WasmStr)| {
        when!(let Err(err) = charge_wasi_store(&mut store, $label) => ready_ret!(Err(err)));
        let path = lift_path_or_ret!(store, path);
        Box::new(async move {
          let res = filesystem::types::HostDescriptor::$meth(&mut store.data_mut().filesystem(), fd, path).await;
          map_fs_result(store.data_mut(), res)
        })
      })?;
    };
  }
  wrap_fs_path1!("[method]descriptor.create-directory-at", "wasi:filesystem/types.descriptor.create-directory-at", create_directory_at(fd: Resource<Descriptor>, path: WasmStr));
  wrap_fs_path1!("[method]descriptor.readlink-at", "wasi:filesystem/types.descriptor.readlink-at", readlink_at(fd: Resource<Descriptor>, path: WasmStr));
  wrap_fs_path1!("[method]descriptor.remove-directory-at", "wasi:filesystem/types.descriptor.remove-directory-at", remove_directory_at(fd: Resource<Descriptor>, path: WasmStr));
  wrap_fs_path1!("[method]descriptor.unlink-file-at", "wasi:filesystem/types.descriptor.unlink-file-at", unlink_file_at(fd: Resource<Descriptor>, path: WasmStr));
  inst.func_wrap_async("[method]descriptor.stat-at", |mut store, (fd, path_flags, path): (Resource<Descriptor>, PathFlags, WasmStr)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.stat-at") => ready_ret!(Err(err)));
    let path = lift_path_or_ret!(store, path);
    Box::new(async move {
      let res = filesystem::types::HostDescriptor::stat_at(&mut store.data_mut().filesystem(), fd, path_flags, path).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]descriptor.set-times-at", |mut store, (fd, path_flags, path, atim, mtim): (Resource<Descriptor>, PathFlags, WasmStr, NewTimestamp, NewTimestamp)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.set-times-at") => ready_ret!(Err(err)));
    let path = lift_path_or_ret!(store, path);
    Box::new(async move {
      let res = filesystem::types::HostDescriptor::set_times_at(&mut store.data_mut().filesystem(), fd, path_flags, path, atim, mtim).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]descriptor.link-at", |mut store, (fd, old_flags, old_path, new_fd, new_path): (Resource<Descriptor>, PathFlags, WasmStr, Resource<Descriptor>, WasmStr)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.link-at") => ready_ret!(Err(err)));
    let old_path = lift_path_or_ret!(store, old_path);
    let new_path = lift_path_or_ret!(store, new_path);
    Box::new(async move {
      let res = filesystem::types::HostDescriptor::link_at(&mut store.data_mut().filesystem(), fd, old_flags, old_path, new_fd, new_path).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]descriptor.open-at", |mut store, (fd, path_flags, path, oflags, flags): (Resource<Descriptor>, PathFlags, WasmStr, OpenFlags, DescriptorFlags)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.open-at") => ready_ret!(Err(err)));
    let path = lift_path_or_ret!(store, path);
    Box::new(async move {
      let res = filesystem::types::HostDescriptor::open_at(&mut store.data_mut().filesystem(), fd, path_flags, path, oflags, flags).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]descriptor.rename-at", |mut store, (fd, old_path, new_fd, new_path): (Resource<Descriptor>, WasmStr, Resource<Descriptor>, WasmStr)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.rename-at") => ready_ret!(Err(err)));
    let old_path = lift_path_or_ret!(store, old_path);
    let new_path = lift_path_or_ret!(store, new_path);
    Box::new(async move {
      let res = filesystem::types::HostDescriptor::rename_at(&mut store.data_mut().filesystem(), fd, old_path, new_fd, new_path).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]descriptor.symlink-at", |mut store, (fd, src_path, dest_path): (Resource<Descriptor>, WasmStr, WasmStr)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.symlink-at") => ready_ret!(Err(err)));
    let src_path = lift_path_or_ret!(store, src_path);
    let dest_path = lift_path_or_ret!(store, dest_path);
    Box::new(async move {
      let res = filesystem::types::HostDescriptor::symlink_at(&mut store.data_mut().filesystem(), fd, src_path, dest_path).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]descriptor.metadata-hash-at", |mut store, (fd, path_flags, path): (Resource<Descriptor>, PathFlags, WasmStr)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.metadata-hash-at") => ready_ret!(Err(err)));
    let path = lift_path_or_ret!(store, path);
    Box::new(async move {
      let res = filesystem::types::HostDescriptor::metadata_hash_at(&mut store.data_mut().filesystem(), fd, path_flags, path).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]directory-entry-stream.read-directory-entry", |mut store, (stream,): (Resource<DirectoryEntryStream>,)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.directory-entry-stream.read-directory-entry") => ready_ret!(Err(err)));
    Box::new(async move {
      let res = filesystem::types::HostDirectoryEntryStream::read_directory_entry(&mut store.data_mut().filesystem(), stream).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  Ok(())
}

fn add_borrowed_ip_name_lookup(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use sockets::{ip_name_lookup::ResolveAddressStream, network};
  let mut inst = linker.instance("wasi:sockets/ip-name-lookup@0.2.12")?;
  inst.resource_async("resolve-address-stream", ResourceType::host::<ResolveAddressStream>(), |mut store, rep| {
    Box::new(async move {
      store.data_mut().wasi_transient_resources.untrack_dns(rep);
      sockets::ip_name_lookup::HostResolveAddressStream::drop(&mut store.data_mut().sockets(), Resource::new_own(rep)).await
    })
  })?;
  inst.func_wrap("resolve-addresses", |mut store, (net, name): (Resource<network::Network>, WasmStr)| {
    charge_wasi_store(&mut store, "wasi:sockets/ip-name-lookup.resolve-addresses")?;
    let owned = {
      let host = name.to_str(&store)?;
      bail_if!(host.len() > MAX_HOST_IDENT_BYTES, Ok((Err(network::ErrorCode::InvalidArgument),)));
      bail_if!(!store.data().wasi_dns_policy.is_host_allowed(&host), Ok((Err(network::ErrorCode::AccessDenied),)));
      host.into_owned()
    };
    let res = sockets::ip_name_lookup::Host::resolve_addresses(&mut store.data_mut().sockets(), net, owned);
    if let Ok(ref s) = res {
      store.data_mut().wasi_transient_resources.track_dns(s.rep());
    }
    map_socket_result(store.data_mut(), res)
  })?;
  inst.func_wrap("[method]resolve-address-stream.resolve-next-address", |mut store, (this,): (Resource<ResolveAddressStream>,)| {
    charge_wasi_store(&mut store, "wasi:sockets/ip-name-lookup.resolve-address-stream.resolve-next-address")?;
    let rep = this.rep();
    loop {
      let res = sockets::ip_name_lookup::HostResolveAddressStream::resolve_next_address(&mut store.data_mut().sockets(), Resource::new_borrow(rep));
      match res {
        Ok(Some(ip)) if store.data().wasi_dns_policy.is_resolved_ip_allowed(wasi_ip_to_std(ip)) => return Ok((Ok(Some(ip)),)),
        Ok(Some(_)) => continue,
        Ok(None) => return Ok((Ok(None),)),
        Err(err) => return map_socket_result(store.data_mut(), Err(err)),
      }
    }
  })?;
  inst.func_wrap("[method]resolve-address-stream.subscribe", |mut store, (this,): (Resource<ResolveAddressStream>,)| {
    charge_wasi_store(&mut store, "wasi:sockets/ip-name-lookup.resolve-address-stream.subscribe")?;
    let res = sockets::ip_name_lookup::HostResolveAddressStream::subscribe(&mut store.data_mut().sockets(), this)?;
    store.data_mut().wasi_transient_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  Ok(())
}

fn add_borrowed_udp(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use sockets::{
    network,
    udp::{IncomingDatagramStream, OutgoingDatagram, OutgoingDatagramStream, UdpSocket},
  };
  let mut inst = linker.instance("wasi:sockets/udp@0.2.12")?;
  inst.resource("udp-socket", ResourceType::host::<UdpSocket>(), |mut store, rep| {
    store.data_mut().wasi_transient_resources.untrack_udp(rep);
    sockets::udp::HostUdpSocket::drop(&mut store.data_mut().sockets(), Resource::new_own(rep))
  })?;
  inst.resource_async("incoming-datagram-stream", ResourceType::host::<IncomingDatagramStream>(), |mut store, rep| {
    Box::new(async move {
      store.data_mut().wasi_transient_resources.untrack_udp_in(rep);
      sockets::udp::HostIncomingDatagramStream::drop(&mut store.data_mut().sockets(), Resource::new_own(rep)).await
    })
  })?;
  inst.resource_async("outgoing-datagram-stream", ResourceType::host::<OutgoingDatagramStream>(), |mut store, rep| {
    Box::new(async move {
      store.data_mut().wasi_transient_resources.untrack_udp_out(rep);
      sockets::udp::HostOutgoingDatagramStream::drop(&mut store.data_mut().sockets(), Resource::new_own(rep)).await
    })
  })?;
  inst.func_wrap_async("[method]udp-socket.start-bind", |mut store, (this, net, local_address): (Resource<UdpSocket>, Resource<network::Network>, network::IpSocketAddress)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:sockets/udp.udp-socket.start-bind") => ready_ret!(Err(err)));
    let implicit_outbound_bind = store.data().allow_outbound_udp && is_implicit_ephemeral_bind(local_address);
    if !store.data().has_bind_addrs && !implicit_outbound_bind {
      ready_ret!(Ok((Err(network::ErrorCode::AccessDenied),)));
    }
    Box::new(async move {
      let res = sockets::udp::HostUdpSocket::start_bind(&mut store.data_mut().sockets(), this, net, local_address).await;
      map_socket_result(store.data_mut(), res)
    })
  })?;
  macro_rules! wrap_udp_sync {
    ($wit:literal, $label:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*)) => {
      inst.func_wrap($wit, |mut store, ($($a,)*): ($($t,)*)| {
        charge_wasi_store(&mut store, $label)?;
        let res = sockets::udp::$tr::$meth(&mut store.data_mut().sockets(), $($a),*);
        map_socket_result(store.data_mut(), res)
      })?;
    };
  }
  wrap_udp_sync!("[method]udp-socket.finish-bind", "wasi:sockets/udp.udp-socket.finish-bind", HostUdpSocket::finish_bind(this: Resource<UdpSocket>));
  inst.func_wrap_async("[method]udp-socket.stream", |mut store, (this, remote_address): (Resource<UdpSocket>, Option<network::IpSocketAddress>)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:sockets/udp.udp-socket.stream") => ready_ret!(Err(err)));
    Box::new(async move {
      let res = sockets::udp::HostUdpSocket::stream(&mut store.data_mut().sockets(), this, remote_address).await;
      if let Ok((ref rx, ref tx)) = res {
        store.data_mut().wasi_transient_resources.track_udp_streams(rx.rep(), tx.rep());
      }
      map_socket_result(store.data_mut(), res)
    })
  })?;
  wrap_udp_sync!("[method]udp-socket.local-address", "wasi:sockets/udp.udp-socket.local-address", HostUdpSocket::local_address(this: Resource<UdpSocket>));
  wrap_udp_sync!("[method]udp-socket.remote-address", "wasi:sockets/udp.udp-socket.remote-address", HostUdpSocket::remote_address(this: Resource<UdpSocket>));
  inst.func_wrap("[method]udp-socket.address-family", |mut store, (this,): (Resource<UdpSocket>,)| {
    charge_wasi_store(&mut store, "wasi:sockets/udp.udp-socket.address-family")?;
    Ok((sockets::udp::HostUdpSocket::address_family(&mut store.data_mut().sockets(), this)?,))
  })?;
  wrap_udp_sync!("[method]udp-socket.unicast-hop-limit", "wasi:sockets/udp.udp-socket.unicast-hop-limit", HostUdpSocket::unicast_hop_limit(this: Resource<UdpSocket>));
  wrap_udp_sync!("[method]udp-socket.set-unicast-hop-limit", "wasi:sockets/udp.udp-socket.set-unicast-hop-limit", HostUdpSocket::set_unicast_hop_limit(this: Resource<UdpSocket>, value: u8));
  wrap_udp_sync!("[method]udp-socket.receive-buffer-size", "wasi:sockets/udp.udp-socket.receive-buffer-size", HostUdpSocket::receive_buffer_size(this: Resource<UdpSocket>));
  wrap_udp_sync!("[method]udp-socket.set-receive-buffer-size", "wasi:sockets/udp.udp-socket.set-receive-buffer-size", HostUdpSocket::set_receive_buffer_size(this: Resource<UdpSocket>, value: u64));
  wrap_udp_sync!("[method]udp-socket.send-buffer-size", "wasi:sockets/udp.udp-socket.send-buffer-size", HostUdpSocket::send_buffer_size(this: Resource<UdpSocket>));
  wrap_udp_sync!("[method]udp-socket.set-send-buffer-size", "wasi:sockets/udp.udp-socket.set-send-buffer-size", HostUdpSocket::set_send_buffer_size(this: Resource<UdpSocket>, value: u64));
  inst.func_wrap("[method]udp-socket.subscribe", |mut store, (this,): (Resource<UdpSocket>,)| {
    charge_wasi_store(&mut store, "wasi:sockets/udp.udp-socket.subscribe")?;
    let res = sockets::udp::HostUdpSocket::subscribe(&mut store.data_mut().sockets(), this)?;
    store.data_mut().wasi_transient_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  wrap_udp_sync!(
    "[method]incoming-datagram-stream.receive",
    "wasi:sockets/udp.incoming-datagram-stream.receive",
    HostIncomingDatagramStream::receive(this: Resource<IncomingDatagramStream>, max_results: u64)
  );
  inst.func_wrap("[method]incoming-datagram-stream.subscribe", |mut store, (this,): (Resource<IncomingDatagramStream>,)| {
    charge_wasi_store(&mut store, "wasi:sockets/udp.incoming-datagram-stream.subscribe")?;
    let res = sockets::udp::HostIncomingDatagramStream::subscribe(&mut store.data_mut().sockets(), this)?;
    store.data_mut().wasi_transient_resources.track_pollable(res.rep());
    Ok((res,))
  })?;
  wrap_udp_sync!("[method]outgoing-datagram-stream.check-send", "wasi:sockets/udp.outgoing-datagram-stream.check-send", HostOutgoingDatagramStream::check_send(this: Resource<OutgoingDatagramStream>));
  inst.func_wrap("[method]outgoing-datagram-stream.send", |mut store, (this, datagrams): (Resource<OutgoingDatagramStream>, WasmList<BorrowedOutgoingDatagram>)| {
    charge_wasi_store(&mut store, "wasi:sockets/udp.outgoing-datagram-stream.send")?;
    let count = datagrams.len();
    bail_if!(count > MAX_UDP_DATAGRAMS, Err(wasmtime::Error::msg("unpermitted: argument exceeds permitted size")));
    let max_total = store.data().max_payload_bytes;
    let max_single = MAX_UDP_DATAGRAM_BYTES.min(max_total);
    let (mut lifted, mut total_bytes) = (Vec::with_capacity(count), 0usize);
    for i in 0..count {
      let_or!(Some(item) = datagrams.get(&mut store, i) => break);
      let d = item?;
      let dlen = d.data.len();
      bail_if!(dlen > max_single, Ok((Err(network::ErrorCode::DatagramTooLarge),)));
      let Some(next_total) = total_bytes.checked_add(dlen) else {
        return Ok((Err(network::ErrorCode::DatagramTooLarge),));
      };
      bail_if!(next_total > max_total, Ok((Err(network::ErrorCode::DatagramTooLarge),)));
      total_bytes = next_total;
      lifted.push(OutgoingDatagram { data: d.data.as_le_slice(&store).to_vec(), remote_address: d.remote_address });
    }
    let res = sockets::udp::HostOutgoingDatagramStream::send(&mut store.data_mut().sockets(), this, lifted);
    map_socket_result(store.data_mut(), res)
  })?;
  inst.func_wrap("[method]outgoing-datagram-stream.subscribe", |mut store, (this,): (Resource<OutgoingDatagramStream>,)| {
    charge_wasi_store(&mut store, "wasi:sockets/udp.outgoing-datagram-stream.subscribe")?;
    let res = sockets::udp::HostOutgoingDatagramStream::subscribe(&mut store.data_mut().sockets(), this)?;
    store.data_mut().wasi_transient_resources.track_pollable(res.rep());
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
  add_borrowed_io_poll(linker)?;
  add_borrowed_io_streams(linker)?;
  add_borrowed_filesystem_types(linker)?;
  add_borrowed_ip_name_lookup(linker)?;
  add_borrowed_udp(linker)?;
  Ok(())
}
