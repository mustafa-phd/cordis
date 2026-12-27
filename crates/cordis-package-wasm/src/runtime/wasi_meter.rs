use super::capability::MAX_HOST_IDENT_BYTES;
use super::store::{TransientKind, WasmStoreState, reconcile_wasi_fuel};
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

consts! {
  const MAX_WASI_BLOCKING_WRITE_BYTES: usize = 4096; const MAX_WASI_FS_PATH_BYTES: usize = 4096;
  const MAX_UDP_DATAGRAMS: usize = 16; const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;
}

struct MeteredWasi<'a>(&'a mut WasmStoreState);
struct MeteredWasiData;
impl HasData for MeteredWasiData {
  type Data<'a> = MeteredWasi<'a>;
}
impl MeteredWasi<'_> {
  methods! {
    #[inline] fn charge(&self, import_name: &str) -> wasmtime::Result<()> => self.0.charge_wasi_host_call(import_name);
    #[inline] fn charge_socket(&self, import_name: &str) -> SocketResult<()> => self.0.charge_wasi_host_call(import_name).map_err(SocketError::trap);
    #[inline] fn check_random_len(&self, len: u64, import_name: &str) -> wasmtime::Result<()> => { let max = self.0.max_payload_bytes as u64; bail_if!(len > max, Err(wasmtime::Error::msg(format!("{import_name} requested {len} bytes, exceeding max_payload_bytes ({max})")))); Ok(()) };
    #[inline] fn track_pollable(&mut self, label: &str, f: impl FnOnce(&mut WasmStoreState) -> wasmtime::Result<Resource<io::poll::Pollable>>) -> wasmtime::Result<Resource<io::poll::Pollable>> => { self.charge(label)?; let res = f(self.0)?; self.0.wasi_transient_resources.track(TransientKind::Pollable, res.rep()); Ok(res) };
  }
}
methods! {
  #[inline] fn charge_wasi_store(store: &mut StoreContextMut<'_, WasmStoreState>, import_name: &str) -> wasmtime::Result<()> => { store.data().charge_wasi_host_call(import_name)?; reconcile_wasi_fuel(store) };
  #[inline] fn wasi_ip_to_std(ip: sockets::network::IpAddress) -> IpAddr => match ip { sockets::network::IpAddress::Ipv4((a, b, c, d)) => IpAddr::V4(Ipv4Addr::new(a, b, c, d)), sockets::network::IpAddress::Ipv6((a, b, c, d, e, f, g, h)) => IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h)) };
  #[inline] fn is_implicit_ephemeral_bind(addr: sockets::network::IpSocketAddress) -> bool => match addr { sockets::network::IpSocketAddress::Ipv4(a) => a.port == 0 && a.address == (0, 0, 0, 0), sockets::network::IpSocketAddress::Ipv6(a) => a.port == 0 && a.address == (0, 0, 0, 0, 0, 0, 0, 0) };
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
fn map_stream_result<T>(state: &mut WasmStoreState, res: StreamResult<T>) -> wasmtime::Result<(Result<T, io::streams::StreamError>,)> {
  match res {
    Ok(v) => Ok((Ok(v),)),
    Err(err) => {
      let se = io::streams::Host::convert_stream_error(&mut state.wasi_table, err)?;
      when!(let io::streams::StreamError::LastOperationFailed(ref err_res) = se => state.wasi_transient_resources.track(TransientKind::IoError, err_res.rep()));
      Ok((Err(se),))
    }
  }
}

#[inline]
fn lift_fs_path(store: &StoreContextMut<'_, WasmStoreState>, path: WasmStr) -> wasmtime::Result<Result<String, filesystem::types::ErrorCode>> {
  let s = path.to_str(store)?;
  let max = MAX_WASI_FS_PATH_BYTES.min(store.data().max_payload_bytes);
  bail_if!(s.len() > max, Ok(Err(filesystem::types::ErrorCode::NameTooLong)));
  Ok(Ok(s.into_owned()))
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

macro_rules! wasi_view {
  ($state:expr, table) => {
    &mut $state.wasi_table
  };
  ($state:expr, clocks) => {
    &mut $state.clocks()
  };
  ($state:expr, random) => {
    $state.random()
  };
  ($state:expr, cli) => {
    &mut $state.cli()
  };
  ($state:expr, fs) => {
    &mut $state.filesystem()
  };
  ($state:expr, sockets) => {
    &mut $state.sockets()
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
      $($tr)::+::$fn(wasi_view!(self.0, $view), $($a),*)
    }
  };
  (@one $($tr:ident)::+, $view:ident, (async $charge:ident $label:literal fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    async fn $fn(&mut self, $($a: $t),*) -> $ret {
      self.$charge($label)?;
      $($tr)::+::$fn(wasi_view!(self.0, $view), $($a),*).await
    }
  };
  (@one $($tr:ident)::+, $view:ident, (raw_sync fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    fn $fn(&mut self, $($a: $t),*) -> $ret {
      $($tr)::+::$fn(wasi_view!(self.0, $view), $($a),*)
    }
  };
  (@one $($tr:ident)::+, $view:ident, (sync_random $label:literal fn $fn:ident($a:ident : $t:ty) -> $ret:ty)) => {
    fn $fn(&mut self, $a: $t) -> $ret {
      self.charge($label)?;
      self.check_random_len($a, $label)?;
      $($tr)::+::$fn(wasi_view!(self.0, $view), $a)
    }
  };
  (@one $($tr:ident)::+, $view:ident, (pollable $label:literal fn $fn:ident($($a:ident : $t:ty),*))) => {
    fn $fn(&mut self, $($a: $t),*) -> wasmtime::Result<Resource<io::poll::Pollable>> {
      self.track_pollable($label, |s| $($tr)::+::$fn(wasi_view!(s, $view), $($a),*))
    }
  };
  (@one $($tr:ident)::+, $view:ident, (tcp_sock $charge:ident $wit:literal fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    fn $fn(&mut self, this: Resource<sockets::tcp::TcpSocket>, $($a: $t),*) -> $ret {
      self.$charge(concat!("wasi:sockets/tcp.tcp-socket.", $wit))?;
      $($tr)::+::$fn(wasi_view!(self.0, $view), this, $($a),*)
    }
  };
  (@one $($tr:ident)::+, $view:ident, (drop_track $kind:ident $t:ty)) => {
    fn drop(&mut self, this: Resource<$t>) -> wasmtime::Result<()> {
      self.0.wasi_transient_resources.untrack(TransientKind::$kind, this.rep());
      $($tr)::+::drop(wasi_view!(self.0, $view), this)
    }
  };
}

macro_rules! wrap_wasi {
  (sync $inst:expr, $view:ident, $map:ident, $pfx:literal; $($wit:literal, $op:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*);)+) => {
    $($inst.func_wrap($wit, |mut store, ($($a,)*): ($($t,)*)| {
      charge_wasi_store(&mut store, concat!($pfx, ".", $op))?;
      let res = $tr::$meth(wasi_view!(store.data_mut(), $view), $($a),*);
      $map(store.data_mut(), res)
    })?;)+
  };
  (async $inst:expr, $view:ident, $map:ident, $pfx:literal; $($wit:literal, $op:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*);)+) => {
    $($inst.func_wrap_async($wit, |mut store, ($($a,)*): ($($t,)*)| {
      when!(let Err(err) = charge_wasi_store(&mut store, concat!($pfx, ".", $op)) => ready_ret!(Err(err)));
      Box::new(async move {
        let res = $tr::$meth(wasi_view!(store.data_mut(), $view), $($a),*).await;
        $map(store.data_mut(), res)
      })
    })?;)+
  };
  (subscribe $inst:expr, $view:ident, $pfx:literal; $($wit:literal, $op:literal, $res_ty:ty, $($tr:ident)::+;)+) => {
    $($inst.func_wrap($wit, |mut store, (this,): (Resource<$res_ty>,)| {
      charge_wasi_store(&mut store, concat!($pfx, ".", $op))?;
      let res = $($tr)::+::subscribe(wasi_view!(store.data_mut(), $view), this)?;
      store.data_mut().wasi_transient_resources.track(TransientKind::Pollable, res.rep());
      Ok((res,))
    })?;)+
  };
  (raw_sync $inst:expr, $view:ident, $pfx:literal; $($wit:literal, $op:literal, $($func:ident)::+ ($($a:ident : $t:ty),*);)+) => {
    $($inst.func_wrap($wit, |mut store, ($($a,)*): ($($t,)*)| {
      charge_wasi_store(&mut store, concat!($pfx, ".", $op))?;
      Ok(($($func)::+(wasi_view!(store.data_mut(), $view), $($a),*)?,))
    })?;)+
  };
  (raw_async $inst:expr, $view:ident, $pfx:literal; $($wit:literal, $op:literal, $($func:ident)::+ ($($a:ident : $t:ty),*);)+) => {
    $($inst.func_wrap_async($wit, |mut store, ($($a,)*): ($($t,)*)| {
      when!(let Err(err) = charge_wasi_store(&mut store, concat!($pfx, ".", $op)) => ready_ret!(Err(err)));
      Box::new(async move { Ok(($($func)::+(wasi_view!(store.data_mut(), $view), $($a),*).await?,)) })
    })?;)+
  };
  (drop_sync $inst:expr, $view:ident, $wit:literal, $res_ty:ty, $kind:ident, $($tr:ident)::+) => {
    $inst.resource($wit, ResourceType::host::<$res_ty>(), |mut store, rep| {
      store.data_mut().wasi_transient_resources.untrack(TransientKind::$kind, rep);
      $($tr)::+::drop(wasi_view!(store.data_mut(), $view), Resource::new_own(rep))
    })?;
  };
  (drop_async $inst:expr, $view:ident, $wit:literal, $res_ty:ty, $kind:ident, $($tr:ident)::+) => {
    $inst.resource_async($wit, ResourceType::host::<$res_ty>(), |mut store, rep| {
      Box::new(async move {
        store.data_mut().wasi_transient_resources.untrack(TransientKind::$kind, rep);
        $($tr)::+::drop(wasi_view!(store.data_mut(), $view), Resource::new_own(rep)).await
      })
    })?;
  };
}

impl io::error::Host for MeteredWasi<'_> {}
meter_methods!(io::error::HostError, table;
  (sync charge "wasi:io/error.error.to-debug-string" fn to_debug_string(err: Resource<io::error::Error>) -> wasmtime::Result<String>)
  (drop_track IoError io::error::Error)
);
meter_methods!(clocks::wall_clock::Host, clocks;
  (sync charge "wasi:clocks/wall-clock.now" fn now() -> wasmtime::Result<clocks::wall_clock::Datetime>)
  (sync charge "wasi:clocks/wall-clock.resolution" fn resolution() -> wasmtime::Result<clocks::wall_clock::Datetime>)
);
meter_methods!(clocks::monotonic_clock::Host, clocks;
  (sync charge "wasi:clocks/monotonic-clock.now" fn now() -> wasmtime::Result<clocks::monotonic_clock::Instant>)
  (sync charge "wasi:clocks/monotonic-clock.resolution" fn resolution() -> wasmtime::Result<clocks::monotonic_clock::Instant>)
  (pollable "wasi:clocks/monotonic-clock.subscribe-instant" fn subscribe_instant(when: clocks::monotonic_clock::Instant))
  (pollable "wasi:clocks/monotonic-clock.subscribe-duration" fn subscribe_duration(when: clocks::monotonic_clock::Duration))
);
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
    self.0.wasi_transient_resources.track(TransientKind::Tcp, res.rep());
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
  fn finish_connect(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<(Resource<io::streams::InputStream>, Resource<io::streams::OutputStream>)> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.finish-connect")?;
    let (rx, tx) = sockets::tcp::HostTcpSocket::finish_connect(&mut self.0.sockets(), this)?;
    self.0.wasi_transient_resources.track(TransientKind::InputStream, rx.rep());
    self.0.wasi_transient_resources.track(TransientKind::OutputStream, tx.rep());
    Ok((rx, tx))
  }
  fn accept(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<(Resource<sockets::tcp::TcpSocket>, Resource<io::streams::InputStream>, Resource<io::streams::OutputStream>)> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.accept")?;
    let (sock, rx, tx) = sockets::tcp::HostTcpSocket::accept(&mut self.0.sockets(), this)?;
    self.0.wasi_transient_resources.track(TransientKind::Tcp, sock.rep());
    self.0.wasi_transient_resources.track(TransientKind::InputStream, rx.rep());
    self.0.wasi_transient_resources.track(TransientKind::OutputStream, tx.rep());
    Ok((sock, rx, tx))
  }
  meter_methods!(@all [sockets::tcp::HostTcpSocket] sockets;
    (tcp_sock charge_socket "finish-bind" fn finish_bind() -> SocketResult<()>)
    (tcp_sock charge_socket "start-connect" fn start_connect(network: Resource<sockets::network::Network>, remote_address: sockets::network::IpSocketAddress) -> SocketResult<()>)
    (async charge_socket "wasi:sockets/tcp.tcp-socket.start-listen" fn start_listen(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()>)
    (tcp_sock charge_socket "finish-listen" fn finish_listen() -> SocketResult<()>)
    (tcp_sock charge_socket "local-address" fn local_address() -> SocketResult<sockets::network::IpSocketAddress>)
    (tcp_sock charge_socket "remote-address" fn remote_address() -> SocketResult<sockets::network::IpSocketAddress>)
    (tcp_sock charge "is-listening" fn is_listening() -> wasmtime::Result<bool>)
    (tcp_sock charge "address-family" fn address_family() -> wasmtime::Result<sockets::network::IpAddressFamily>)
    (tcp_sock charge_socket "set-listen-backlog-size" fn set_listen_backlog_size(value: u64) -> SocketResult<()>)
    (tcp_sock charge_socket "keep-alive-enabled" fn keep_alive_enabled() -> SocketResult<bool>)
    (tcp_sock charge_socket "set-keep-alive-enabled" fn set_keep_alive_enabled(value: bool) -> SocketResult<()>)
    (tcp_sock charge_socket "keep-alive-idle-time" fn keep_alive_idle_time() -> SocketResult<u64>)
    (tcp_sock charge_socket "set-keep-alive-idle-time" fn set_keep_alive_idle_time(value: u64) -> SocketResult<()>)
    (tcp_sock charge_socket "keep-alive-interval" fn keep_alive_interval() -> SocketResult<u64>)
    (tcp_sock charge_socket "set-keep-alive-interval" fn set_keep_alive_interval(value: u64) -> SocketResult<()>)
    (tcp_sock charge_socket "keep-alive-count" fn keep_alive_count() -> SocketResult<u32>)
    (tcp_sock charge_socket "set-keep-alive-count" fn set_keep_alive_count(value: u32) -> SocketResult<()>)
    (tcp_sock charge_socket "hop-limit" fn hop_limit() -> SocketResult<u8>)
    (tcp_sock charge_socket "set-hop-limit" fn set_hop_limit(value: u8) -> SocketResult<()>)
    (tcp_sock charge_socket "receive-buffer-size" fn receive_buffer_size() -> SocketResult<u64>)
    (tcp_sock charge_socket "set-receive-buffer-size" fn set_receive_buffer_size(value: u64) -> SocketResult<()>)
    (tcp_sock charge_socket "send-buffer-size" fn send_buffer_size() -> SocketResult<u64>)
    (tcp_sock charge_socket "set-send-buffer-size" fn set_send_buffer_size(value: u64) -> SocketResult<()>)
    (tcp_sock charge_socket "shutdown" fn shutdown(shutdown_type: sockets::tcp::ShutdownType) -> SocketResult<()>)
    (pollable "wasi:sockets/tcp.tcp-socket.subscribe" fn subscribe(this: Resource<sockets::tcp::TcpSocket>))
    (drop_track Tcp sockets::tcp::TcpSocket)
  );
}
impl sockets::udp_create_socket::Host for MeteredWasi<'_> {
  async fn create_udp_socket(&mut self, address_family: sockets::network::IpAddressFamily) -> SocketResult<Resource<sockets::udp::UdpSocket>> {
    self.charge_socket("wasi:sockets/udp-create-socket.create-udp-socket")?;
    let res = sockets::udp_create_socket::Host::create_udp_socket(&mut self.0.sockets(), address_family).await?;
    self.0.wasi_transient_resources.track(TransientKind::Udp, res.rep());
    Ok(res)
  }
}

fn add_borrowed_io_poll(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("wasi:io/poll@0.2.12")?;
  wrap_wasi!(drop_sync inst, table, "pollable", io::poll::Pollable, Pollable, io::poll::HostPollable);
  wrap_wasi!(raw_async inst, table, "wasi:io/poll"; "[method]pollable.ready", "pollable.ready", io::poll::HostPollable::ready(pollable: Resource<io::poll::Pollable>););
  inst.func_wrap_async("[method]pollable.block", |mut store, (pollable,): (Resource<io::poll::Pollable>,)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:io/poll.pollable.block") => ready_ret!(Err(err)));
    Box::new(async move { io::poll::HostPollable::block(&mut store.data_mut().wasi_table, pollable).await })
  })?;
  inst.func_wrap_async("poll", |mut store, (pollables,): (WasmList<Resource<io::poll::Pollable>>,)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:io/poll.poll") => ready_ret!(Err(err)));
    let max_res = store.data().wasi_table.max_capacity();
    when!(pollables.len() > max_res => ready_ret!(Err(wasmtime::Error::msg(format!("wasi:io/poll.poll handle count {} exceeds max_wasi_resources ({max_res})", pollables.len())))));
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
  use io::streams::{HostInputStream, HostOutputStream, InputStream, OutputStream};
  let mut inst = linker.instance("wasi:io/streams@0.2.12")?;
  wrap_wasi!(drop_async inst, table, "input-stream", InputStream, InputStream, HostInputStream);
  wrap_wasi!(drop_async inst, table, "output-stream", OutputStream, OutputStream, HostOutputStream);
  wrap_wasi!(sync inst, table, map_stream_result, "wasi:io/streams";
    "[method]input-stream.read", "input-stream.read", HostInputStream::read(stream: Resource<InputStream>, len: u64);
    "[method]input-stream.skip", "input-stream.skip", HostInputStream::skip(stream: Resource<InputStream>, len: u64);
    "[method]output-stream.check-write", "output-stream.check-write", HostOutputStream::check_write(stream: Resource<OutputStream>);
    "[method]output-stream.write-zeroes", "output-stream.write-zeroes", HostOutputStream::write_zeroes(stream: Resource<OutputStream>, len: u64);
    "[method]output-stream.flush", "output-stream.flush", HostOutputStream::flush(stream: Resource<OutputStream>);
    "[method]output-stream.splice", "output-stream.splice", HostOutputStream::splice(dst: Resource<OutputStream>, src: Resource<InputStream>, len: u64);
  );
  wrap_wasi!(async inst, table, map_stream_result, "wasi:io/streams";
    "[method]input-stream.blocking-read", "input-stream.blocking-read", HostInputStream::blocking_read(stream: Resource<InputStream>, len: u64);
    "[method]input-stream.blocking-skip", "input-stream.blocking-skip", HostInputStream::blocking_skip(stream: Resource<InputStream>, len: u64);
    "[method]output-stream.blocking-write-zeroes-and-flush", "output-stream.blocking-write-zeroes-and-flush", HostOutputStream::blocking_write_zeroes_and_flush(stream: Resource<OutputStream>, len: u64);
    "[method]output-stream.blocking-flush", "output-stream.blocking-flush", HostOutputStream::blocking_flush(stream: Resource<OutputStream>);
    "[method]output-stream.blocking-splice", "output-stream.blocking-splice", HostOutputStream::blocking_splice(dst: Resource<OutputStream>, src: Resource<InputStream>, len: u64);
  );
  wrap_wasi!(subscribe inst, table, "wasi:io/streams";
    "[method]input-stream.subscribe", "input-stream.subscribe", InputStream, HostInputStream;
    "[method]output-stream.subscribe", "output-stream.subscribe", OutputStream, HostOutputStream;
  );
  inst.func_wrap("[method]output-stream.write", |mut store, (stream, contents): (Resource<OutputStream>, WasmList<u8>)| {
    charge_wasi_store(&mut store, "wasi:io/streams.output-stream.write")?;
    let (len, max) = (contents.len(), store.data().max_payload_bytes.max(super::store::STDIO_WRITE_BUDGET));
    bail_if!(len > max, Err(wasmtime::Error::msg(format!("wasi:io/streams.output-stream.write payload size {len} exceeds max_payload_bytes ({max})"))));
    let permit = match store.data_mut().wasi_table.get_mut(&stream)?.check_write() {
      Ok(p) => p,
      Err(err) => return map_stream_result(store.data_mut(), Err(err)),
    };
    bail_if!(len > permit, Err(wasmtime::Error::msg(format!("wasi:io/streams.output-stream.write size {len} exceeds per-chunk limit ({permit})"))));
    let bytes = contents.as_le_slice(&store).to_vec();
    let res = HostOutputStream::write(&mut store.data_mut().wasi_table, stream, bytes);
    map_stream_result(store.data_mut(), res)
  })?;
  inst.func_wrap_async("[method]output-stream.blocking-write-and-flush", |mut store, (stream, contents): (Resource<OutputStream>, WasmList<u8>)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:io/streams.output-stream.blocking-write-and-flush") => ready_ret!(Err(err)));
    when!(contents.len() > MAX_WASI_BLOCKING_WRITE_BYTES => ready_ret!(Err(wasmtime::Error::msg("Buffer too large for blocking-write-and-flush (expected at most 4096)"))));
    let bytes = contents.as_le_slice(&store).to_vec();
    Box::new(async move {
      let res = HostOutputStream::blocking_write_and_flush(&mut store.data_mut().wasi_table, stream, bytes).await;
      map_stream_result(store.data_mut(), res)
    })
  })?;
  Ok(())
}

fn add_borrowed_filesystem_types(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use filesystem::types::{Advice, Descriptor, DescriptorFlags, DirectoryEntryStream, Filesize, HostDescriptor, HostDirectoryEntryStream, NewTimestamp, OpenFlags, PathFlags};
  let mut inst = linker.instance("wasi:filesystem/types@0.2.12")?;
  inst.resource("descriptor", ResourceType::host::<Descriptor>(), |mut store, rep| HostDescriptor::drop(&mut store.data_mut().filesystem(), Resource::new_own(rep)))?;
  wrap_wasi!(drop_sync inst, fs, "directory-entry-stream", DirectoryEntryStream, DirStream, HostDirectoryEntryStream);
  wrap_wasi!(raw_sync inst, fs, "wasi:filesystem/types"; "filesystem-error-code", "filesystem-error-code", filesystem::types::Host::filesystem_error_code(err: Resource<io::error::Error>););
  wrap_wasi!(raw_async inst, fs, "wasi:filesystem/types"; "[method]descriptor.is-same-object", "descriptor.is-same-object", HostDescriptor::is_same_object(fd: Resource<Descriptor>, other: Resource<Descriptor>););
  wrap_wasi!(async inst, fs, map_fs_result, "wasi:filesystem/types";
    "[method]descriptor.advise", "descriptor.advise", HostDescriptor::advise(fd: Resource<Descriptor>, offset: Filesize, len: Filesize, advice: Advice);
    "[method]descriptor.sync-data", "descriptor.sync-data", HostDescriptor::sync_data(fd: Resource<Descriptor>);
    "[method]descriptor.get-flags", "descriptor.get-flags", HostDescriptor::get_flags(fd: Resource<Descriptor>);
    "[method]descriptor.get-type", "descriptor.get-type", HostDescriptor::get_type(fd: Resource<Descriptor>);
    "[method]descriptor.set-size", "descriptor.set-size", HostDescriptor::set_size(fd: Resource<Descriptor>, size: Filesize);
    "[method]descriptor.set-times", "descriptor.set-times", HostDescriptor::set_times(fd: Resource<Descriptor>, atim: NewTimestamp, mtim: NewTimestamp);
    "[method]descriptor.read", "descriptor.read", HostDescriptor::read(fd: Resource<Descriptor>, len: Filesize, offset: Filesize);
    "[method]descriptor.sync", "descriptor.sync", HostDescriptor::sync(fd: Resource<Descriptor>);
    "[method]descriptor.stat", "descriptor.stat", HostDescriptor::stat(fd: Resource<Descriptor>);
    "[method]descriptor.metadata-hash", "descriptor.metadata-hash", HostDescriptor::metadata_hash(fd: Resource<Descriptor>);
    "[method]directory-entry-stream.read-directory-entry", "directory-entry-stream.read-directory-entry", HostDirectoryEntryStream::read_directory_entry(stream: Resource<DirectoryEntryStream>);
  );
  inst.func_wrap_async("[method]descriptor.write", |mut store, (fd, buf, offset): (Resource<Descriptor>, WasmList<u8>, Filesize)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.write") => ready_ret!(Err(err)));
    let (len, max) = (buf.len(), store.data().max_payload_bytes);
    when!(len > max => ready_ret!(Err(wasmtime::Error::msg(format!("wasi:filesystem/types.descriptor.write payload size {len} exceeds max_payload_bytes ({max})")))));
    let bytes = buf.as_le_slice(&store).to_vec();
    Box::new(async move {
      let res = HostDescriptor::write(&mut store.data_mut().filesystem(), fd, bytes, offset).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]descriptor.read-directory", |mut store, (fd,): (Resource<Descriptor>,)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.read-directory") => ready_ret!(Err(err)));
    Box::new(async move {
      let res = HostDescriptor::read_directory(&mut store.data_mut().filesystem(), fd).await;
      when!(let Ok(ref s) = res => store.data_mut().wasi_transient_resources.track(TransientKind::DirStream, s.rep()));
      map_fs_result(store.data_mut(), res)
    })
  })?;
  macro_rules! wrap_fs_stream {
    ($($op:literal, $kind:ident, $meth:ident ($($a:ident : $t:ty),*);)+) => {
      $(inst.func_wrap(concat!("[method]descriptor.", $op), |mut store, ($($a,)*): ($($t,)*)| {
        charge_wasi_store(&mut store, concat!("wasi:filesystem/types.descriptor.", $op))?;
        let res = HostDescriptor::$meth(&mut store.data_mut().filesystem(), $($a),*);
        when!(let Ok(ref s) = res => store.data_mut().wasi_transient_resources.track(TransientKind::$kind, s.rep()));
        map_fs_result(store.data_mut(), res)
      })?;)+
    };
  }
  wrap_fs_stream!(
    "read-via-stream", InputStream, read_via_stream(fd: Resource<Descriptor>, offset: Filesize);
    "write-via-stream", OutputStream, write_via_stream(fd: Resource<Descriptor>, offset: Filesize);
    "append-via-stream", OutputStream, append_via_stream(fd: Resource<Descriptor>);
  );
  macro_rules! lift_path_or_ret {
    ($store:expr, $p:expr) => {
      match lift_fs_path(&$store, $p) {
        Ok(Ok(s)) => s,
        Ok(Err(code)) => ready_ret!(Ok((Err(code),))),
        Err(err) => ready_ret!(Err(err)),
      }
    };
  }
  macro_rules! wrap_fs_paths {
    ($($op:literal, $meth:ident ($($a:ident : $t:ty),*) lift [$($p:ident),+];)+) => {
      $(inst.func_wrap_async(concat!("[method]descriptor.", $op), |mut store, ($($a,)*): ($($t,)*)| {
        when!(let Err(err) = charge_wasi_store(&mut store, concat!("wasi:filesystem/types.descriptor.", $op)) => ready_ret!(Err(err)));
        $(let $p = lift_path_or_ret!(store, $p);)+
        Box::new(async move {
          let res = HostDescriptor::$meth(&mut store.data_mut().filesystem(), $($a),*).await;
          map_fs_result(store.data_mut(), res)
        })
      })?;)+
    };
  }
  wrap_fs_paths!(
    "create-directory-at", create_directory_at(fd: Resource<Descriptor>, path: WasmStr) lift [path];
    "readlink-at", readlink_at(fd: Resource<Descriptor>, path: WasmStr) lift [path];
    "remove-directory-at", remove_directory_at(fd: Resource<Descriptor>, path: WasmStr) lift [path];
    "unlink-file-at", unlink_file_at(fd: Resource<Descriptor>, path: WasmStr) lift [path];
    "stat-at", stat_at(fd: Resource<Descriptor>, path_flags: PathFlags, path: WasmStr) lift [path];
    "set-times-at", set_times_at(fd: Resource<Descriptor>, path_flags: PathFlags, path: WasmStr, atim: NewTimestamp, mtim: NewTimestamp) lift [path];
    "link-at", link_at(fd: Resource<Descriptor>, old_flags: PathFlags, old_path: WasmStr, new_fd: Resource<Descriptor>, new_path: WasmStr) lift [old_path, new_path];
    "open-at", open_at(fd: Resource<Descriptor>, path_flags: PathFlags, path: WasmStr, oflags: OpenFlags, flags: DescriptorFlags) lift [path];
    "rename-at", rename_at(fd: Resource<Descriptor>, old_path: WasmStr, new_fd: Resource<Descriptor>, new_path: WasmStr) lift [old_path, new_path];
    "symlink-at", symlink_at(fd: Resource<Descriptor>, src_path: WasmStr, dest_path: WasmStr) lift [src_path, dest_path];
    "metadata-hash-at", metadata_hash_at(fd: Resource<Descriptor>, path_flags: PathFlags, path: WasmStr) lift [path];
  );
  Ok(())
}

fn add_borrowed_ip_name_lookup(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use sockets::{
    ip_name_lookup::{HostResolveAddressStream, ResolveAddressStream},
    network,
  };
  let mut inst = linker.instance("wasi:sockets/ip-name-lookup@0.2.12")?;
  wrap_wasi!(drop_async inst, sockets, "resolve-address-stream", ResolveAddressStream, Dns, HostResolveAddressStream);
  inst.func_wrap("resolve-addresses", |mut store, (net, name): (Resource<network::Network>, WasmStr)| {
    charge_wasi_store(&mut store, "wasi:sockets/ip-name-lookup.resolve-addresses")?;
    let owned = {
      let host = name.to_str(&store)?;
      bail_if!(host.len() > MAX_HOST_IDENT_BYTES, Ok((Err(network::ErrorCode::InvalidArgument),)));
      bail_if!(!store.data().wasi_dns_policy.is_host_allowed(&host), Ok((Err(network::ErrorCode::AccessDenied),)));
      host.into_owned()
    };
    let res = sockets::ip_name_lookup::Host::resolve_addresses(&mut store.data_mut().sockets(), net, owned);
    when!(let Ok(ref s) = res => store.data_mut().wasi_transient_resources.track(TransientKind::Dns, s.rep()));
    map_socket_result(store.data_mut(), res)
  })?;
  inst.func_wrap("[method]resolve-address-stream.resolve-next-address", |mut store, (this,): (Resource<ResolveAddressStream>,)| {
    charge_wasi_store(&mut store, "wasi:sockets/ip-name-lookup.resolve-address-stream.resolve-next-address")?;
    let rep = this.rep();
    loop {
      match HostResolveAddressStream::resolve_next_address(&mut store.data_mut().sockets(), Resource::new_borrow(rep)) {
        Ok(Some(ip)) if store.data().wasi_dns_policy.is_resolved_ip_allowed(wasi_ip_to_std(ip)) => return Ok((Ok(Some(ip)),)),
        Ok(Some(_)) => continue,
        Ok(None) => return Ok((Ok(None),)),
        Err(err) => return map_socket_result(store.data_mut(), Err(err)),
      }
    }
  })?;
  wrap_wasi!(subscribe inst, sockets, "wasi:sockets/ip-name-lookup"; "[method]resolve-address-stream.subscribe", "resolve-address-stream.subscribe", ResolveAddressStream, HostResolveAddressStream;);
  Ok(())
}

fn add_borrowed_udp(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use sockets::{
    network,
    udp::{HostIncomingDatagramStream, HostOutgoingDatagramStream, HostUdpSocket, IncomingDatagramStream, OutgoingDatagram, OutgoingDatagramStream, UdpSocket},
  };
  let mut inst = linker.instance("wasi:sockets/udp@0.2.12")?;
  wrap_wasi!(drop_sync inst, sockets, "udp-socket", UdpSocket, Udp, HostUdpSocket);
  wrap_wasi!(drop_async inst, sockets, "incoming-datagram-stream", IncomingDatagramStream, UdpIn, HostIncomingDatagramStream);
  wrap_wasi!(drop_async inst, sockets, "outgoing-datagram-stream", OutgoingDatagramStream, UdpOut, HostOutgoingDatagramStream);
  inst.func_wrap_async("[method]udp-socket.start-bind", |mut store, (this, net, local_address): (Resource<UdpSocket>, Resource<network::Network>, network::IpSocketAddress)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:sockets/udp.udp-socket.start-bind") => ready_ret!(Err(err)));
    let implicit_outbound_bind = store.data().allow_outbound_udp && is_implicit_ephemeral_bind(local_address);
    when!(!store.data().has_bind_addrs && !implicit_outbound_bind => ready_ret!(Ok((Err(network::ErrorCode::AccessDenied),))));
    Box::new(async move {
      let res = HostUdpSocket::start_bind(&mut store.data_mut().sockets(), this, net, local_address).await;
      map_socket_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]udp-socket.stream", |mut store, (this, remote_address): (Resource<UdpSocket>, Option<network::IpSocketAddress>)| {
    when!(let Err(err) = charge_wasi_store(&mut store, "wasi:sockets/udp.udp-socket.stream") => ready_ret!(Err(err)));
    Box::new(async move {
      let res = HostUdpSocket::stream(&mut store.data_mut().sockets(), this, remote_address).await;
      if let Ok((ref rx, ref tx)) = res {
        let tr = &mut store.data_mut().wasi_transient_resources;
        tr.track(TransientKind::UdpIn, rx.rep());
        tr.track(TransientKind::UdpOut, tx.rep());
      }
      map_socket_result(store.data_mut(), res)
    })
  })?;
  wrap_wasi!(raw_sync inst, sockets, "wasi:sockets/udp"; "[method]udp-socket.address-family", "udp-socket.address-family", HostUdpSocket::address_family(this: Resource<UdpSocket>););
  wrap_wasi!(sync inst, sockets, map_socket_result, "wasi:sockets/udp";
    "[method]udp-socket.finish-bind", "udp-socket.finish-bind", HostUdpSocket::finish_bind(this: Resource<UdpSocket>);
    "[method]udp-socket.local-address", "udp-socket.local-address", HostUdpSocket::local_address(this: Resource<UdpSocket>);
    "[method]udp-socket.remote-address", "udp-socket.remote-address", HostUdpSocket::remote_address(this: Resource<UdpSocket>);
    "[method]udp-socket.unicast-hop-limit", "udp-socket.unicast-hop-limit", HostUdpSocket::unicast_hop_limit(this: Resource<UdpSocket>);
    "[method]udp-socket.set-unicast-hop-limit", "udp-socket.set-unicast-hop-limit", HostUdpSocket::set_unicast_hop_limit(this: Resource<UdpSocket>, value: u8);
    "[method]udp-socket.receive-buffer-size", "udp-socket.receive-buffer-size", HostUdpSocket::receive_buffer_size(this: Resource<UdpSocket>);
    "[method]udp-socket.set-receive-buffer-size", "udp-socket.set-receive-buffer-size", HostUdpSocket::set_receive_buffer_size(this: Resource<UdpSocket>, value: u64);
    "[method]udp-socket.send-buffer-size", "udp-socket.send-buffer-size", HostUdpSocket::send_buffer_size(this: Resource<UdpSocket>);
    "[method]udp-socket.set-send-buffer-size", "udp-socket.set-send-buffer-size", HostUdpSocket::set_send_buffer_size(this: Resource<UdpSocket>, value: u64);
    "[method]incoming-datagram-stream.receive", "incoming-datagram-stream.receive", HostIncomingDatagramStream::receive(this: Resource<IncomingDatagramStream>, max_results: u64);
    "[method]outgoing-datagram-stream.check-send", "outgoing-datagram-stream.check-send", HostOutgoingDatagramStream::check_send(this: Resource<OutgoingDatagramStream>);
  );
  wrap_wasi!(subscribe inst, sockets, "wasi:sockets/udp";
    "[method]udp-socket.subscribe", "udp-socket.subscribe", UdpSocket, HostUdpSocket;
    "[method]incoming-datagram-stream.subscribe", "incoming-datagram-stream.subscribe", IncomingDatagramStream, HostIncomingDatagramStream;
    "[method]outgoing-datagram-stream.subscribe", "outgoing-datagram-stream.subscribe", OutgoingDatagramStream, HostOutgoingDatagramStream;
  );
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
      let_or!(Some(next_total) = total_bytes.checked_add(dlen) => return Ok((Err(network::ErrorCode::DatagramTooLarge),)));
      bail_if!(next_total > max_total, Ok((Err(network::ErrorCode::DatagramTooLarge),)));
      total_bytes = next_total;
      lifted.push(OutgoingDatagram { data: d.data.as_le_slice(&store).to_vec(), remote_address: d.remote_address });
    }
    let res = HostOutgoingDatagramStream::send(&mut store.data_mut().sockets(), this, lifted);
    map_socket_result(store.data_mut(), res)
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
