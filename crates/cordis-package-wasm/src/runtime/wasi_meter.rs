use super::capability::MAX_HOST_IDENT_BYTES;
use super::store::{TransientKind, WasmStoreState, reconcile_wasi_fuel};
use std::{
  future::Future,
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
  pin::Pin,
};
use wasmtime::{
  StoreContextMut,
  component::{ComponentType, HasData, Lift, Linker, Resource, ResourceType, WasmList, WasmStr},
};
use wasmtime_wasi::{
  cli::WasiCliView,
  clocks::WasiClocksView,
  filesystem::WasiFilesystemView,
  p2::{
    FsResult, Pollable, SocketError, SocketResult, StreamResult,
    bindings::{cli, clocks, filesystem, io, random, sockets},
    subscribe as wasi_subscribe,
  },
  random::WasiRandomView,
  sockets::WasiSocketsView,
};

const MAX_WASI_BLOCKING_WRITE_BYTES: usize = 4096;
const MAX_WASI_FS_PATH_BYTES: usize = 4096;
const MAX_UDP_DATAGRAMS: usize = 16;
const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;
const MAX_DNS_SKIPPED_IPS_PER_CALL: usize = 64;
struct MeteredWasi<'a>(&'a mut WasmStoreState);
struct MeteredWasiData;
impl HasData for MeteredWasiData {
  type Data<'a> = MeteredWasi<'a>;
}
struct ConfinedClockPollable {
  ready: bool,
}

impl Pollable for ConfinedClockPollable {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    if self.ready { Box::pin(std::future::ready(())) } else { Box::pin(std::future::pending()) }
  }
}

fn push_confined_clock_pollable(state: &mut WasmStoreState, ready: bool) -> wasmtime::Result<Resource<io::poll::Pollable>> {
  let slot = usize::from(ready);
  let parent_rep = match state.confined_clock_pollable_parents[slot] {
    Some(rep) => rep,
    None => {
      let rep = state.wasi_table.push(ConfinedClockPollable { ready })?.rep();
      state.confined_clock_pollable_parents[slot] = Some(rep);
      rep
    }
  };
  wasi_subscribe(&mut state.wasi_table, Resource::<ConfinedClockPollable>::new_borrow(parent_rep))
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
  fn check_random_allowed(&self, import_name: &str) -> wasmtime::Result<()> {
    if !self.0.allow_random {
      return Err(wasmtime::Error::msg(format!("{import_name} denied by WASI random policy")));
    }
    Ok(())
  }
  #[inline]
  fn check_random_len(&self, len: u64, import_name: &str) -> wasmtime::Result<()> {
    let max = self.0.max_payload_bytes as u64;
    if len > max {
      return Err(wasmtime::Error::msg(format!("{import_name} requested {len} bytes, exceeding max_payload_bytes ({max})")));
    }
    Ok(())
  }
  #[inline]
  fn track_pollable(&mut self, label: &str, f: impl FnOnce(&mut WasmStoreState) -> wasmtime::Result<Resource<io::poll::Pollable>>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge(label)?;
    let res = f(self.0)?;
    self.0.wasi_transient_resources.track(TransientKind::Pollable, res.rep());
    Ok(res)
  }
}
#[inline]
fn charge_wasi_store(store: &mut StoreContextMut<'_, WasmStoreState>, import_name: &str) -> wasmtime::Result<()> {
  store.data().charge_wasi_host_call(import_name)?;
  reconcile_wasi_fuel(store)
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
#[inline]
fn lift_fs_path(store: &StoreContextMut<'_, WasmStoreState>, path: &WasmStr) -> wasmtime::Result<Result<String, filesystem::types::ErrorCode>> {
  let s = path.to_str(store)?;
  if s.len() > MAX_WASI_FS_PATH_BYTES.min(store.data().max_payload_bytes) {
    return Ok(Err(filesystem::types::ErrorCode::NameTooLong));
  }
  Ok(Ok(s.into_owned()))
}
#[inline]
fn map_wasi_err<T, E, O>(res: Result<T, E>, conv: impl FnOnce(E) -> wasmtime::Result<O>) -> wasmtime::Result<(Result<T, O>,)> {
  match res {
    Ok(v) => Ok((Ok(v),)),
    Err(e) => Ok((Err(conv(e)?),)),
  }
}
#[inline]
fn map_fs_result<T>(state: &mut WasmStoreState, res: FsResult<T>) -> wasmtime::Result<(Result<T, filesystem::types::ErrorCode>,)> {
  map_wasi_err(res, |e| filesystem::types::Host::convert_error_code(&mut state.filesystem(), e))
}
#[inline]
fn map_socket_result<T>(state: &mut WasmStoreState, res: SocketResult<T>) -> wasmtime::Result<(Result<T, sockets::network::ErrorCode>,)> {
  map_wasi_err(res, |e| sockets::network::Host::convert_error_code(&mut state.sockets(), e))
}
#[inline]
fn map_stream_result<T>(state: &mut WasmStoreState, res: StreamResult<T>) -> wasmtime::Result<(Result<T, io::streams::StreamError>,)> {
  map_wasi_err(res, |e| {
    let se = io::streams::Host::convert_stream_error(&mut state.wasi_table, e)?;
    if let io::streams::StreamError::LastOperationFailed(ref err_res) = se {
      state.wasi_transient_resources.track(TransientKind::IoError, err_res.rep());
    }
    Ok(se)
  })
}
#[derive(ComponentType, Lift)]
#[component(record)]
struct BorrowedOutgoingDatagram {
  data: WasmList<u8>,
  #[component(name = "remote-address")]
  remote_address: Option<sockets::network::IpSocketAddress>,
}
macro_rules! wasi_view {
  ($s:expr, table) => {
    &mut $s.wasi_table
  };
  ($s:expr, clocks) => {
    &mut $s.clocks()
  };
  ($s:expr, random) => {
    $s.random()
  };
  ($s:expr, cli) => {
    &mut $s.cli()
  };
  ($s:expr, fs) => {
    &mut $s.filesystem()
  };
  ($s:expr, sockets) => {
    &mut $s.sockets()
  };
}
macro_rules! meter_methods {
  ($($tr:ident)::+, $view:ident; $( $item:tt )*) => { impl $($tr)::+ for MeteredWasi<'_> { meter_methods!(@all [$($tr)::+] $view; $($item)*); } };
  (@all [$($tr:ident)::+] $view:ident;) => {};
  (@all [$($tr:ident)::+] $view:ident; $head:tt $($tail:tt)*) => { meter_methods!(@one $($tr)::+, $view, $head); meter_methods!(@all [$($tr)::+] $view; $($tail)*); };
  (@one $($tr:ident)::+, $view:ident, (sync $charge:ident $label:literal fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    fn $fn(&mut self, $($a: $t),*) -> $ret { self.$charge($label)?; $($tr)::+::$fn(wasi_view!(self.0, $view), $($a),*) }
  };
  (@one $($tr:ident)::+, $view:ident, (async $charge:ident $label:literal fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    async fn $fn(&mut self, $($a: $t),*) -> $ret { self.$charge($label)?; $($tr)::+::$fn(wasi_view!(self.0, $view), $($a),*).await }
  };
  (@one $($tr:ident)::+, $view:ident, (raw_sync fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    fn $fn(&mut self, $($a: $t),*) -> $ret { $($tr)::+::$fn(wasi_view!(self.0, $view), $($a),*) }
  };
  (@one $($tr:ident)::+, $view:ident, (sync_random $label:literal fn $fn:ident($a:ident : $t:ty) -> $ret:ty)) => {
    fn $fn(&mut self, $a: $t) -> $ret { self.charge($label)?; self.check_random_allowed($label)?; self.check_random_len($a, $label)?; $($tr)::+::$fn(wasi_view!(self.0, $view), $a) }
  };
  (@one $($tr:ident)::+, $view:ident, (sync_random0 $label:literal fn $fn:ident() -> $ret:ty)) => {
    fn $fn(&mut self) -> $ret { self.charge($label)?; self.check_random_allowed($label)?; $($tr)::+::$fn(wasi_view!(self.0, $view)) }
  };
  (@one $($tr:ident)::+, $view:ident, (pollable $label:literal fn $fn:ident($($a:ident : $t:ty),*))) => {
    fn $fn(&mut self, $($a: $t),*) -> wasmtime::Result<Resource<io::poll::Pollable>> { self.track_pollable($label, |s| $($tr)::+::$fn(wasi_view!(s, $view), $($a),*)) }
  };
  (@one $($tr:ident)::+, $view:ident, (tcp_sock $charge:ident $wit:literal fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    fn $fn(&mut self, this: Resource<sockets::tcp::TcpSocket>, $($a: $t),*) -> $ret {
      self.$charge(concat!("wasi:sockets/tcp.tcp-socket.", $wit))?;
      $($tr)::+::$fn(wasi_view!(self.0, $view), this, $($a),*)
    }
  };
  (@one $($tr:ident)::+, $view:ident, (tcp_prop $wit:literal, $get:ident, $set:ident, $t:ty)) => {
    meter_methods!(@one $($tr)::+, $view, (tcp_sock charge_socket $wit fn $get() -> SocketResult<$t>));
    fn $set(&mut self, this: Resource<sockets::tcp::TcpSocket>, value: $t) -> SocketResult<()> {
      self.charge_socket(concat!("wasi:sockets/tcp.tcp-socket.set-", $wit))?;
      $($tr)::+::$set(wasi_view!(self.0, $view), this, value)
    }
  };
  (@one $($tr:ident)::+, $view:ident, (drop_track $kind:ident $t:ty)) => {
    fn drop(&mut self, this: Resource<$t>) -> wasmtime::Result<()> {
      self.0.wasi_transient_resources.untrack(TransientKind::$kind, this.rep());
      $($tr)::+::drop(wasi_view!(self.0, $view), this)
    }
  };
}
macro_rules! meter_cli_getters {
  ($($mod:ident, $label:literal, $fn:ident -> $ret:ty;)+) => {
    $(impl cli::$mod::Host for MeteredWasi<'_> {
      fn $fn(&mut self) -> wasmtime::Result<$ret> {
        self.charge(concat!("wasi:cli/", $label))?;
        cli::$mod::Host::$fn(&mut self.0.cli())
      }
    })+
  };
}
macro_rules! meter_empty_drop {
  ($($mod:ident)::+, $host_res:ident, $view:ident, $res_ty:ident) => {
    impl $($mod)::+::Host for MeteredWasi<'_> {}
    meter_methods!($($mod)::+::$host_res, $view; (raw_sync fn drop(r: Resource<$($mod)::+::$res_ty>) -> wasmtime::Result<()>));
  };
}
macro_rules! wrap_wasi {
  (sync $inst:expr, $view:ident, $map:ident, $pfx:literal; $($op:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*);)+) => {
    wrap_wasi!(@sync $inst, $view, $map, $pfx; $($op, $tr::$meth($($a : $t),*);)+);
  };
  (sync_clamp $inst:expr, $view:ident, $map:ident, $pfx:literal, |$s:ident| $cap:expr; $($op:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*) clamp $clamped:ident;)+) => {
    wrap_wasi!(@sync $inst, $view, $map, $pfx; $($op, $tr::$meth($($a : $t),*) clamp $clamped |$s| $cap;)+);
  };
  (@sync $inst:expr, $view:ident, $map:ident, $pfx:literal; $($op:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*) $(clamp $clamped:ident |$s:ident| $cap:expr)?;)+) => {
    $($inst.func_wrap(concat!("[method]", $op), |mut store, ($($a,)*): ($($t,)*)| {
      charge_wasi_store(&mut store, concat!($pfx, ".", $op))?;
      $(let $clamped = $clamped.min({ let $s = store.data(); $cap });)?
      let res = $tr::$meth(wasi_view!(store.data_mut(), $view), $($a),*);
      $map(store.data_mut(), res)
    })?;)+
  };
  (async $inst:expr, $view:ident, $map:ident, $pfx:literal; $($op:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*);)+) => {
    wrap_wasi!(@async $inst, $view, $map, $pfx; $($op, $tr::$meth($($a : $t),*);)+);
  };
  (async_clamp $inst:expr, $view:ident, $map:ident, $pfx:literal, |$s:ident| $cap:expr; $($op:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*) clamp $clamped:ident;)+) => {
    wrap_wasi!(@async $inst, $view, $map, $pfx; $($op, $tr::$meth($($a : $t),*) clamp $clamped |$s| $cap;)+);
  };
  (@async $inst:expr, $view:ident, $map:ident, $pfx:literal; $($op:literal, $tr:ident :: $meth:ident ($($a:ident : $t:ty),*) $(clamp $clamped:ident |$s:ident| $cap:expr)?;)+) => {
    $($inst.func_wrap_async(concat!("[method]", $op), |mut store, ($($a,)*): ($($t,)*)| {
      if let Err(err) = charge_wasi_store(&mut store, concat!($pfx, ".", $op)) { ready_ret!(Err(err)); }
      $(let $clamped = $clamped.min({ let $s = store.data(); $cap });)?
      Box::new(async move {
        let res = $tr::$meth(wasi_view!(store.data_mut(), $view), $($a),*).await;
        $map(store.data_mut(), res)
      })
    })?;)+
  };
  (subscribe $inst:expr, $view:ident, $pfx:literal; $($op:literal, $res_ty:ty, $($tr:ident)::+;)+) => {
    $($inst.func_wrap(concat!("[method]", $op), |mut store, (this,): (Resource<$res_ty>,)| {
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
      if let Err(err) = charge_wasi_store(&mut store, concat!($pfx, ".", $op)) { ready_ret!(Err(err)); }
      Box::new(async move { Ok(($($func)::+(wasi_view!(store.data_mut(), $view), $($a),*).await?,)) })
    })?;)+
  };
  (sync_prop $inst:expr, $view:ident, $map:ident, $pfx:literal, $res_wit:literal, $tr:ident, $res_ty:ty; $($op:literal, $get:ident, $set:ident, $t:ty;)+) => {
    $(
      $inst.func_wrap(concat!("[method]", $res_wit, ".", $op), |mut store, (this,): (Resource<$res_ty>,)| {
        charge_wasi_store(&mut store, concat!($pfx, ".", $res_wit, ".", $op))?;
        let res = $tr::$get(wasi_view!(store.data_mut(), $view), this);
        $map(store.data_mut(), res)
      })?;
      $inst.func_wrap(concat!("[method]", $res_wit, ".set-", $op), |mut store, (this, value): (Resource<$res_ty>, $t)| {
        charge_wasi_store(&mut store, concat!($pfx, ".", $res_wit, ".set-", $op))?;
        let res = $tr::$set(wasi_view!(store.data_mut(), $view), this, value);
        $map(store.data_mut(), res)
      })?;
    )+
  };
  (drop_sync $inst:expr, $view:ident, $wit:literal, $res_ty:ty, $kind:ident, $($tr:ident)::+) => {
    $inst.resource($wit, ResourceType::host::<$res_ty>(), |mut store, rep| {
      store.data_mut().wasi_transient_resources.untrack(TransientKind::$kind, rep);
      $($tr)::+::drop(wasi_view!(store.data_mut(), $view), Resource::new_own(rep))
    })?;
  };
  (drop_async $inst:expr, $view:ident, $wit:literal, $res_ty:ty, $kind:ident, $($tr:ident)::+) => {
    $inst.resource_async($wit, ResourceType::host::<$res_ty>(), |mut store, rep| Box::new(async move {
      store.data_mut().wasi_transient_resources.untrack(TransientKind::$kind, rep);
      $($tr)::+::drop(wasi_view!(store.data_mut(), $view), Resource::new_own(rep)).await
    }))?;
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
impl clocks::monotonic_clock::Host for MeteredWasi<'_> {
  meter_methods!(@all [clocks::monotonic_clock::Host] clocks;
    (sync charge "wasi:clocks/monotonic-clock.now" fn now() -> wasmtime::Result<clocks::monotonic_clock::Instant>)
    (sync charge "wasi:clocks/monotonic-clock.resolution" fn resolution() -> wasmtime::Result<clocks::monotonic_clock::Instant>)
  );
  fn subscribe_instant(&mut self, when: clocks::monotonic_clock::Instant) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.subscribe_monotonic("wasi:clocks/monotonic-clock.subscribe-instant", when, true)
  }
  fn subscribe_duration(&mut self, when: clocks::monotonic_clock::Duration) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.subscribe_monotonic("wasi:clocks/monotonic-clock.subscribe-duration", when, false)
  }
}
impl MeteredWasi<'_> {
  fn subscribe_monotonic(&mut self, metric: &'static str, when: u64, instant: bool) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.track_pollable(metric, |s| {
      if !s.allow_monotonic_clock {
        push_confined_clock_pollable(s, when == 0)
      } else if instant {
        clocks::monotonic_clock::Host::subscribe_instant(&mut s.clocks(), when)
      } else {
        clocks::monotonic_clock::Host::subscribe_duration(&mut s.clocks(), when)
      }
    })
  }
}
meter_methods!(random::random::Host, random;
  (sync_random "wasi:random/random.get-random-bytes" fn get_random_bytes(len: u64) -> wasmtime::Result<Vec<u8>>)
  (sync_random0 "wasi:random/random.get-random-u64" fn get_random_u64() -> wasmtime::Result<u64>)
);
meter_methods!(random::insecure::Host, random;
  (sync_random "wasi:random/insecure.get-insecure-random-bytes" fn get_insecure_random_bytes(len: u64) -> wasmtime::Result<Vec<u8>>)
  (sync_random0 "wasi:random/insecure.get-insecure-random-u64" fn get_insecure_random_u64() -> wasmtime::Result<u64>)
);
meter_methods!(random::insecure_seed::Host, random;
  (sync_random0 "wasi:random/insecure-seed.insecure-seed" fn insecure_seed() -> wasmtime::Result<(u64, u64)>)
);
meter_cli_getters!(
  stdin, "stdin.get-stdin", get_stdin -> Resource<io::streams::InputStream>;
  stdout, "stdout.get-stdout", get_stdout -> Resource<io::streams::OutputStream>;
  stderr, "stderr.get-stderr", get_stderr -> Resource<io::streams::OutputStream>;
  terminal_stdin, "terminal-stdin.get-terminal-stdin", get_terminal_stdin -> Option<Resource<cli::terminal_input::TerminalInput>>;
  terminal_stdout, "terminal-stdout.get-terminal-stdout", get_terminal_stdout -> Option<Resource<cli::terminal_output::TerminalOutput>>;
  terminal_stderr, "terminal-stderr.get-terminal-stderr", get_terminal_stderr -> Option<Resource<cli::terminal_output::TerminalOutput>>;
);
meter_methods!(cli::environment::Host, cli;
  (sync charge "wasi:cli/environment.get-environment" fn get_environment() -> wasmtime::Result<Vec<(String, String)>>)
  (sync charge "wasi:cli/environment.get-arguments" fn get_arguments() -> wasmtime::Result<Vec<String>>)
  (sync charge "wasi:cli/environment.initial-cwd" fn initial_cwd() -> wasmtime::Result<Option<String>>)
);
meter_methods!(cli::exit::Host, cli;
  (sync charge "wasi:cli/exit.exit" fn exit(status: Result<(), ()>) -> wasmtime::Result<()>)
  (sync charge "wasi:cli/exit.exit-with-code" fn exit_with_code(status_code: u8) -> wasmtime::Result<()>)
);
meter_empty_drop!(cli::terminal_input, HostTerminalInput, cli, TerminalInput);
meter_empty_drop!(cli::terminal_output, HostTerminalOutput, cli, TerminalOutput);
meter_methods!(filesystem::preopens::Host, fs;
  (sync charge "wasi:filesystem/preopens.get-directories" fn get_directories() -> wasmtime::Result<Vec<(Resource<filesystem::types::Descriptor>, String)>>)
);
meter_methods!(sockets::network::Host, sockets;
  (raw_sync fn convert_error_code(err: SocketError) -> wasmtime::Result<sockets::network::ErrorCode>)
  (sync charge "wasi:sockets/network.network-error-code" fn network_error_code(err: Resource<io::error::Error>) -> wasmtime::Result<Option<sockets::network::ErrorCode>>)
);
meter_methods!(sockets::network::HostNetwork, sockets; (raw_sync fn drop(rep: Resource<sockets::network::Network>) -> wasmtime::Result<()>));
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
    if !self.0.has_bind_addrs && !implicit_outbound_bind {
      return Err(sockets::network::ErrorCode::AccessDenied.into());
    }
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
    (tcp_prop "keep-alive-enabled", keep_alive_enabled, set_keep_alive_enabled, bool)
    (tcp_prop "keep-alive-idle-time", keep_alive_idle_time, set_keep_alive_idle_time, u64)
    (tcp_prop "keep-alive-interval", keep_alive_interval, set_keep_alive_interval, u64)
    (tcp_prop "keep-alive-count", keep_alive_count, set_keep_alive_count, u32)
    (tcp_prop "hop-limit", hop_limit, set_hop_limit, u8)
    (tcp_prop "receive-buffer-size", receive_buffer_size, set_receive_buffer_size, u64)
    (tcp_prop "send-buffer-size", send_buffer_size, set_send_buffer_size, u64)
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
    if let Err(err) = charge_wasi_store(&mut store, "wasi:io/poll.pollable.block") {
      ready_ret!(Err(err));
    }
    Box::new(async move { io::poll::HostPollable::block(&mut store.data_mut().wasi_table, pollable).await })
  })?;
  inst.func_wrap_async("poll", |mut store, (pollables,): (WasmList<Resource<io::poll::Pollable>>,)| {
    if let Err(err) = charge_wasi_store(&mut store, "wasi:io/poll.poll") {
      ready_ret!(Err(err));
    }
    let max_res = store.data().wasi_table.max_capacity();
    if pollables.len() > max_res {
      ready_ret!(Err(wasmtime::Error::msg(format!("wasi:io/poll.poll handle count {} exceeds max_wasi_resources ({max_res})", pollables.len()))));
    }
    let mut lifted = Vec::with_capacity(pollables.len());
    for i in 0..pollables.len() {
      let Some(item) = pollables.get(&mut store, i) else {
        break;
      };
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
    "output-stream.check-write", HostOutputStream::check_write(stream: Resource<OutputStream>);
    "output-stream.flush", HostOutputStream::flush(stream: Resource<OutputStream>);
  );
  wrap_wasi!(sync_clamp inst, table, map_stream_result, "wasi:io/streams", |s| s.max_payload_bytes as u64;
    "input-stream.read", HostInputStream::read(stream: Resource<InputStream>, len: u64) clamp len;
    "input-stream.skip", HostInputStream::skip(stream: Resource<InputStream>, len: u64) clamp len;
    "output-stream.write-zeroes", HostOutputStream::write_zeroes(stream: Resource<OutputStream>, len: u64) clamp len;
    "output-stream.splice", HostOutputStream::splice(dst: Resource<OutputStream>, src: Resource<InputStream>, len: u64) clamp len;
  );
  wrap_wasi!(async inst, table, map_stream_result, "wasi:io/streams";
    "output-stream.blocking-flush", HostOutputStream::blocking_flush(stream: Resource<OutputStream>);
  );
  wrap_wasi!(async_clamp inst, table, map_stream_result, "wasi:io/streams", |s| s.max_payload_bytes as u64;
    "input-stream.blocking-read", HostInputStream::blocking_read(stream: Resource<InputStream>, len: u64) clamp len;
    "input-stream.blocking-skip", HostInputStream::blocking_skip(stream: Resource<InputStream>, len: u64) clamp len;
    "output-stream.blocking-splice", HostOutputStream::blocking_splice(dst: Resource<OutputStream>, src: Resource<InputStream>, len: u64) clamp len;
  );
  inst.func_wrap_async("[method]output-stream.blocking-write-zeroes-and-flush", |mut store, (stream, len): (Resource<OutputStream>, u64)| {
    if let Err(err) = charge_wasi_store(&mut store, "wasi:io/streams.output-stream.blocking-write-zeroes-and-flush") {
      ready_ret!(Err(err));
    }
    let max = MAX_WASI_BLOCKING_WRITE_BYTES.min(store.data().max_payload_bytes) as u64;
    if len > max {
      ready_ret!(Err(wasmtime::Error::msg(format!("Buffer too large for blocking-write-zeroes-and-flush (expected at most {max})"))));
    }
    Box::new(async move {
      let res = HostOutputStream::blocking_write_zeroes_and_flush(&mut store.data_mut().wasi_table, stream, len).await;
      map_stream_result(store.data_mut(), res)
    })
  })?;
  wrap_wasi!(subscribe inst, table, "wasi:io/streams";
    "input-stream.subscribe", InputStream, HostInputStream;
    "output-stream.subscribe", OutputStream, HostOutputStream;
  );
  inst.func_wrap("[method]output-stream.write", |mut store, (stream, contents): (Resource<OutputStream>, WasmList<u8>)| {
    charge_wasi_store(&mut store, "wasi:io/streams.output-stream.write")?;
    let (len, max) = (contents.len(), store.data().max_payload_bytes.max(super::store::STDIO_WRITE_BUDGET));
    if len > max {
      return Err(wasmtime::Error::msg(format!("wasi:io/streams.output-stream.write payload size {len} exceeds max_payload_bytes ({max})")));
    }
    let permit = match store.data_mut().wasi_table.get_mut(&stream)?.check_write() {
      Ok(p) => p,
      Err(err) => return map_stream_result(store.data_mut(), Err(err)),
    };
    if len > permit {
      return Err(wasmtime::Error::msg(format!("wasi:io/streams.output-stream.write size {len} exceeds per-chunk limit ({permit})")));
    }
    let bytes = contents.as_le_slice(&store).to_vec();
    let res = HostOutputStream::write(&mut store.data_mut().wasi_table, stream, bytes);
    map_stream_result(store.data_mut(), res)
  })?;
  inst.func_wrap_async("[method]output-stream.blocking-write-and-flush", |mut store, (stream, contents): (Resource<OutputStream>, WasmList<u8>)| {
    if let Err(err) = charge_wasi_store(&mut store, "wasi:io/streams.output-stream.blocking-write-and-flush") {
      ready_ret!(Err(err));
    }
    let max = MAX_WASI_BLOCKING_WRITE_BYTES.min(store.data().max_payload_bytes);
    if contents.len() > max {
      ready_ret!(Err(wasmtime::Error::msg(format!("Buffer too large for blocking-write-and-flush (expected at most {max})"))));
    }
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
  wrap_wasi!(drop_sync inst, fs, "descriptor", Descriptor, Descriptor, HostDescriptor);
  wrap_wasi!(drop_sync inst, fs, "directory-entry-stream", DirectoryEntryStream, DirStream, HostDirectoryEntryStream);
  wrap_wasi!(raw_sync inst, fs, "wasi:filesystem/types"; "filesystem-error-code", "filesystem-error-code", filesystem::types::Host::filesystem_error_code(err: Resource<io::error::Error>););
  wrap_wasi!(
    raw_async inst, fs, "wasi:filesystem/types";
    "[method]descriptor.is-same-object", "descriptor.is-same-object", HostDescriptor::is_same_object(fd: Resource<Descriptor>, other: Resource<Descriptor>);
  );
  wrap_wasi!(async inst, fs, map_fs_result, "wasi:filesystem/types";
    "descriptor.advise", HostDescriptor::advise(fd: Resource<Descriptor>, offset: Filesize, len: Filesize, advice: Advice);
    "descriptor.sync-data", HostDescriptor::sync_data(fd: Resource<Descriptor>);
    "descriptor.get-flags", HostDescriptor::get_flags(fd: Resource<Descriptor>);
    "descriptor.get-type", HostDescriptor::get_type(fd: Resource<Descriptor>);
    "descriptor.set-size", HostDescriptor::set_size(fd: Resource<Descriptor>, size: Filesize);
    "descriptor.set-times", HostDescriptor::set_times(fd: Resource<Descriptor>, atim: NewTimestamp, mtim: NewTimestamp);
    "descriptor.sync", HostDescriptor::sync(fd: Resource<Descriptor>);
    "descriptor.stat", HostDescriptor::stat(fd: Resource<Descriptor>);
    "descriptor.metadata-hash", HostDescriptor::metadata_hash(fd: Resource<Descriptor>);
    "directory-entry-stream.read-directory-entry", HostDirectoryEntryStream::read_directory_entry(stream: Resource<DirectoryEntryStream>);
  );
  wrap_wasi!(async_clamp inst, fs, map_fs_result, "wasi:filesystem/types", |s| s.max_payload_bytes as u64;
    "descriptor.read", HostDescriptor::read(fd: Resource<Descriptor>, len: Filesize, offset: Filesize) clamp len;
  );
  inst.func_wrap_async("[method]descriptor.write", |mut store, (fd, buf, offset): (Resource<Descriptor>, WasmList<u8>, Filesize)| {
    if let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.write") {
      ready_ret!(Err(err));
    }
    let (len, max) = (buf.len(), store.data().max_payload_bytes);
    if len > max {
      ready_ret!(Err(wasmtime::Error::msg(format!("wasi:filesystem/types.descriptor.write payload size {len} exceeds max_payload_bytes ({max})"))));
    }
    let bytes = buf.as_le_slice(&store).to_vec();
    Box::new(async move {
      let res = HostDescriptor::write(&mut store.data_mut().filesystem(), fd, bytes, offset).await;
      map_fs_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]descriptor.read-directory", |mut store, (fd,): (Resource<Descriptor>,)| {
    if let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.read-directory") {
      ready_ret!(Err(err));
    }
    Box::new(async move {
      let res = HostDescriptor::read_directory(&mut store.data_mut().filesystem(), fd).await;
      if let Ok(ref s) = res {
        store.data_mut().wasi_transient_resources.track(TransientKind::DirStream, s.rep());
      }
      map_fs_result(store.data_mut(), res)
    })
  })?;
  macro_rules! wrap_fs_stream {
    ($($op:literal, $kind:ident, $meth:ident ($($a:ident : $t:ty),*);)+) => {
      $(inst.func_wrap(concat!("[method]descriptor.", $op), |mut store, ($($a,)*): ($($t,)*)| {
        charge_wasi_store(&mut store, concat!("wasi:filesystem/types.descriptor.", $op))?;
        let res = HostDescriptor::$meth(&mut store.data_mut().filesystem(), $($a),*);
        if let Ok(ref s) = res { store.data_mut().wasi_transient_resources.track(TransientKind::$kind, s.rep()); }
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
      match lift_fs_path(&$store, &$p) {
        Ok(Ok(s)) => s,
        Ok(Err(code)) => ready_ret!(Ok((Err(code),))),
        Err(err) => ready_ret!(Err(err)),
      }
    };
  }
  macro_rules! wrap_fs_paths {
    ($($op:literal, $meth:ident ($($a:ident : $t:ty),*) lift [$($p:ident),+];)+) => {
      $(inst.func_wrap_async(concat!("[method]descriptor.", $op), |mut store, ($($a,)*): ($($t,)*)| {
        if let Err(err) = charge_wasi_store(&mut store, concat!("wasi:filesystem/types.descriptor.", $op)) { ready_ret!(Err(err)); }
        $(let $p = lift_path_or_ret!(store, $p);)+
        Box::new(async move {
          let res = HostDescriptor::$meth(&mut store.data_mut().filesystem(), $($a),*).await;
          map_fs_result(store.data_mut(), res)
        })
      })?;)+
    };
  }
  inst.func_wrap_async("[method]descriptor.open-at", |mut store, (fd, path_flags, path, oflags, flags): (Resource<Descriptor>, PathFlags, WasmStr, OpenFlags, DescriptorFlags)| {
    if let Err(err) = charge_wasi_store(&mut store, "wasi:filesystem/types.descriptor.open-at") {
      ready_ret!(Err(err));
    }
    let path = lift_path_or_ret!(store, path);
    Box::new(async move {
      let res = HostDescriptor::open_at(&mut store.data_mut().filesystem(), fd, path_flags, path, oflags, flags).await;
      if let Ok(ref desc) = res {
        store.data_mut().wasi_transient_resources.track(TransientKind::Descriptor, desc.rep());
      }
      map_fs_result(store.data_mut(), res)
    })
  })?;
  wrap_fs_paths!(
    "create-directory-at", create_directory_at(fd: Resource<Descriptor>, path: WasmStr) lift [path];
    "readlink-at", readlink_at(fd: Resource<Descriptor>, path: WasmStr) lift [path];
    "remove-directory-at", remove_directory_at(fd: Resource<Descriptor>, path: WasmStr) lift [path];
    "unlink-file-at", unlink_file_at(fd: Resource<Descriptor>, path: WasmStr) lift [path];
    "stat-at", stat_at(fd: Resource<Descriptor>, path_flags: PathFlags, path: WasmStr) lift [path];
    "set-times-at", set_times_at(fd: Resource<Descriptor>, path_flags: PathFlags, path: WasmStr, atim: NewTimestamp, mtim: NewTimestamp) lift [path];
    "link-at", link_at(fd: Resource<Descriptor>, old_flags: PathFlags, old_path: WasmStr, new_fd: Resource<Descriptor>, new_path: WasmStr) lift [old_path, new_path];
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
      if host.len() > MAX_HOST_IDENT_BYTES {
        return Ok((Err(network::ErrorCode::InvalidArgument),));
      }
      if !store.data().wasi_dns_policy.is_host_allowed(&host) {
        return Ok((Err(network::ErrorCode::AccessDenied),));
      }
      host.into_owned()
    };
    let res = sockets::ip_name_lookup::Host::resolve_addresses(&mut store.data_mut().sockets(), net, owned);
    if let Ok(ref s) = res {
      store.data_mut().wasi_transient_resources.track(TransientKind::Dns, s.rep());
    }
    map_socket_result(store.data_mut(), res)
  })?;
  inst.func_wrap("[method]resolve-address-stream.resolve-next-address", |mut store, (this,): (Resource<ResolveAddressStream>,)| {
    let rep = this.rep();
    let mut skipped = 0usize;
    loop {
      charge_wasi_store(&mut store, "wasi:sockets/ip-name-lookup.resolve-address-stream.resolve-next-address")?;
      match HostResolveAddressStream::resolve_next_address(&mut store.data_mut().sockets(), Resource::new_borrow(rep)) {
        Ok(Some(ip)) if store.data().wasi_dns_policy.is_resolved_ip_allowed(wasi_ip_to_std(ip)) => return Ok((Ok(Some(ip)),)),
        Ok(Some(_)) => {
          skipped += 1;
          if skipped >= MAX_DNS_SKIPPED_IPS_PER_CALL {
            return Ok((Err(network::ErrorCode::AccessDenied),));
          }
        }
        Ok(None) => return Ok((Ok(None),)),
        Err(err) => return map_socket_result(store.data_mut(), Err(err)),
      }
    }
  })?;
  wrap_wasi!(subscribe inst, sockets, "wasi:sockets/ip-name-lookup"; "resolve-address-stream.subscribe", ResolveAddressStream, HostResolveAddressStream;);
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
    if let Err(err) = charge_wasi_store(&mut store, "wasi:sockets/udp.udp-socket.start-bind") {
      ready_ret!(Err(err));
    }
    let implicit_outbound_bind = store.data().allow_outbound_udp && is_implicit_ephemeral_bind(local_address);
    if !store.data().has_bind_addrs && !implicit_outbound_bind {
      ready_ret!(Ok((Err(network::ErrorCode::AccessDenied),)));
    }
    Box::new(async move {
      let res = HostUdpSocket::start_bind(&mut store.data_mut().sockets(), this, net, local_address).await;
      map_socket_result(store.data_mut(), res)
    })
  })?;
  inst.func_wrap_async("[method]udp-socket.stream", |mut store, (this, remote_address): (Resource<UdpSocket>, Option<network::IpSocketAddress>)| {
    if let Err(err) = charge_wasi_store(&mut store, "wasi:sockets/udp.udp-socket.stream") {
      ready_ret!(Err(err));
    }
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
    "udp-socket.finish-bind", HostUdpSocket::finish_bind(this: Resource<UdpSocket>);
    "udp-socket.local-address", HostUdpSocket::local_address(this: Resource<UdpSocket>);
    "udp-socket.remote-address", HostUdpSocket::remote_address(this: Resource<UdpSocket>);
    "outgoing-datagram-stream.check-send", HostOutgoingDatagramStream::check_send(this: Resource<OutgoingDatagramStream>);
  );
  wrap_wasi!(sync_prop inst, sockets, map_socket_result, "wasi:sockets/udp", "udp-socket", HostUdpSocket, UdpSocket;
    "unicast-hop-limit", unicast_hop_limit, set_unicast_hop_limit, u8;
    "receive-buffer-size", receive_buffer_size, set_receive_buffer_size, u64;
    "send-buffer-size", send_buffer_size, set_send_buffer_size, u64;
  );
  wrap_wasi!(sync_clamp inst, sockets, map_socket_result, "wasi:sockets/udp", |_s| MAX_UDP_DATAGRAMS as u64;
    "incoming-datagram-stream.receive", HostIncomingDatagramStream::receive(this: Resource<IncomingDatagramStream>, max_results: u64) clamp max_results;
  );
  wrap_wasi!(subscribe inst, sockets, "wasi:sockets/udp";
    "udp-socket.subscribe", UdpSocket, HostUdpSocket;
    "incoming-datagram-stream.subscribe", IncomingDatagramStream, HostIncomingDatagramStream;
    "outgoing-datagram-stream.subscribe", OutgoingDatagramStream, HostOutgoingDatagramStream;
  );
  inst.func_wrap("[method]outgoing-datagram-stream.send", |mut store, (this, datagrams): (Resource<OutgoingDatagramStream>, WasmList<BorrowedOutgoingDatagram>)| {
    charge_wasi_store(&mut store, "wasi:sockets/udp.outgoing-datagram-stream.send")?;
    let count = datagrams.len();
    if count > MAX_UDP_DATAGRAMS {
      return Err(wasmtime::Error::msg("unpermitted: argument exceeds permitted size"));
    }
    let max_total = store.data().max_payload_bytes;
    let max_single = MAX_UDP_DATAGRAM_BYTES.min(max_total);
    let (mut lifted, mut total_bytes) = (Vec::with_capacity(count), 0usize);
    for i in 0..count {
      let Some(item) = datagrams.get(&mut store, i) else {
        break;
      };
      let d = item?;
      let dlen = d.data.len();
      if dlen > max_single {
        return Ok((Err(network::ErrorCode::DatagramTooLarge),));
      }
      let Some(next_total) = total_bytes.checked_add(dlen) else {
        return Ok((Err(network::ErrorCode::DatagramTooLarge),));
      };
      if next_total > max_total {
        return Ok((Err(network::ErrorCode::DatagramTooLarge),));
      }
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
  macro_rules! link_wasi { ($($($seg:ident)::+),+ $(,)?) => { $($($seg)::+::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;)+ }; }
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
    sockets::udp_create_socket
  );
  sockets::network::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, &Default::default(), view)?;
  add_borrowed_io_poll(linker)?;
  add_borrowed_io_streams(linker)?;
  add_borrowed_filesystem_types(linker)?;
  add_borrowed_ip_name_lookup(linker)?;
  add_borrowed_udp(linker)
}
