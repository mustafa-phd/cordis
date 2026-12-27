use super::store::WasmStoreState;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wasmtime::component::{HasData, Linker, Resource};
use wasmtime_wasi::{
  cli::WasiCliView,
  clocks::WasiClocksView,
  filesystem::WasiFilesystemView,
  p2::{
    FsError, FsResult, SocketError, SocketResult, StreamError, StreamResult,
    bindings::{cli, clocks, filesystem, io, random, sockets},
  },
  random::WasiRandomView,
  sockets::WasiSocketsView,
};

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
  fn charge_stream(&self, import_name: &str) -> StreamResult<()> {
    self.0.charge_wasi_host_call(import_name).map_err(StreamError::Trap)
  }
  #[inline]
  fn charge_fs(&self, import_name: &str) -> FsResult<()> {
    self.0.charge_wasi_host_call(import_name).map_err(FsError::trap)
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
  (@one $($tr:ident)::+, $view:ident, (raw_async fn $fn:ident($($a:ident : $t:ty),*) -> $ret:ty)) => {
    async fn $fn(&mut self, $($a: $t),*) -> $ret {
      $($tr)::+::$fn(meter_methods!(@view self, $view), $($a),*).await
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
meter_methods!(io::error::HostError, table;
  (sync charge "wasi:io/error.error.to-debug-string" fn to_debug_string(err: Resource<io::error::Error>) -> wasmtime::Result<String>)
  (raw_sync fn drop(err: Resource<io::error::Error>) -> wasmtime::Result<()>)
);
meter_methods!(io::poll::Host, table;
  (async charge "wasi:io/poll.poll" fn poll(pollables: Vec<Resource<io::poll::Pollable>>) -> wasmtime::Result<Vec<u32>>)
);
impl io::poll::HostPollable for MeteredWasi<'_> {
  meter_methods!(@all [io::poll::HostPollable] table;
    (async charge "wasi:io/poll.pollable.ready" fn ready(pollable: Resource<io::poll::Pollable>) -> wasmtime::Result<bool>)
    (async charge "wasi:io/poll.pollable.block" fn block(pollable: Resource<io::poll::Pollable>) -> wasmtime::Result<()>)
  );
  fn drop(&mut self, pollable: Resource<io::poll::Pollable>) -> wasmtime::Result<()> {
    self.0.wasi_socket_resources.untrack_pollable(pollable.rep());
    io::poll::HostPollable::drop(&mut self.0.wasi_table, pollable)
  }
}
meter_methods!(io::streams::Host, table;
  (raw_sync fn convert_stream_error(err: StreamError) -> wasmtime::Result<io::streams::StreamError>)
);
impl io::streams::HostInputStream for MeteredWasi<'_> {
  async fn drop(&mut self, stream: Resource<io::streams::InputStream>) -> wasmtime::Result<()> {
    self.0.wasi_socket_resources.untrack_tcp_in(stream.rep());
    io::streams::HostInputStream::drop(&mut self.0.wasi_table, stream).await
  }
  meter_methods!(@all [io::streams::HostInputStream] table;
    (sync charge_stream "wasi:io/streams.input-stream.read" fn read(stream: Resource<io::streams::InputStream>, len: u64) -> StreamResult<Vec<u8>>)
    (async charge_stream "wasi:io/streams.input-stream.blocking-read" fn blocking_read(stream: Resource<io::streams::InputStream>, len: u64) -> StreamResult<Vec<u8>>)
    (sync charge_stream "wasi:io/streams.input-stream.skip" fn skip(stream: Resource<io::streams::InputStream>, len: u64) -> StreamResult<u64>)
    (async charge_stream "wasi:io/streams.input-stream.blocking-skip" fn blocking_skip(stream: Resource<io::streams::InputStream>, len: u64) -> StreamResult<u64>)
  );
  fn subscribe(&mut self, stream: Resource<io::streams::InputStream>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:io/streams.input-stream.subscribe")?;
    let is_socket_stream = self.0.wasi_socket_resources.is_tcp_input_stream(stream.rep());
    let res = io::streams::HostInputStream::subscribe(&mut self.0.wasi_table, stream)?;
    when!(is_socket_stream => self.0.wasi_socket_resources.track_pollable(res.rep()));
    Ok(res)
  }
}
impl io::streams::HostOutputStream for MeteredWasi<'_> {
  async fn drop(&mut self, stream: Resource<io::streams::OutputStream>) -> wasmtime::Result<()> {
    self.0.wasi_socket_resources.untrack_tcp_out(stream.rep());
    io::streams::HostOutputStream::drop(&mut self.0.wasi_table, stream).await
  }
  meter_methods!(@all [io::streams::HostOutputStream] table;
    (sync charge_stream "wasi:io/streams.output-stream.check-write" fn check_write(stream: Resource<io::streams::OutputStream>) -> StreamResult<u64>)
    (sync charge_stream "wasi:io/streams.output-stream.write" fn write(stream: Resource<io::streams::OutputStream>, bytes: Vec<u8>) -> StreamResult<()>)
    (async charge_stream "wasi:io/streams.output-stream.blocking-write-and-flush" fn blocking_write_and_flush(stream: Resource<io::streams::OutputStream>, bytes: Vec<u8>) -> StreamResult<()>)
    (async charge_stream "wasi:io/streams.output-stream.blocking-write-zeroes-and-flush" fn blocking_write_zeroes_and_flush(stream: Resource<io::streams::OutputStream>, len: u64) -> StreamResult<()>)
  );
  fn subscribe(&mut self, stream: Resource<io::streams::OutputStream>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:io/streams.output-stream.subscribe")?;
    let is_socket_stream = self.0.wasi_socket_resources.is_tcp_output_stream(stream.rep());
    let res = io::streams::HostOutputStream::subscribe(&mut self.0.wasi_table, stream)?;
    when!(is_socket_stream => self.0.wasi_socket_resources.track_pollable(res.rep()));
    Ok(res)
  }
  meter_methods!(@all [io::streams::HostOutputStream] table;
    (sync charge_stream "wasi:io/streams.output-stream.write-zeroes" fn write_zeroes(stream: Resource<io::streams::OutputStream>, len: u64) -> StreamResult<()>)
    (sync charge_stream "wasi:io/streams.output-stream.flush" fn flush(stream: Resource<io::streams::OutputStream>) -> StreamResult<()>)
    (async charge_stream "wasi:io/streams.output-stream.blocking-flush" fn blocking_flush(stream: Resource<io::streams::OutputStream>) -> StreamResult<()>)
    (sync charge_stream "wasi:io/streams.output-stream.splice" fn splice(dst: Resource<io::streams::OutputStream>, src: Resource<io::streams::InputStream>, len: u64) -> StreamResult<u64>)
    (async charge_stream "wasi:io/streams.output-stream.blocking-splice" fn blocking_splice(dst: Resource<io::streams::OutputStream>, src: Resource<io::streams::InputStream>, len: u64) -> StreamResult<u64>)
  );
}

meter_methods!(clocks::wall_clock::Host, clocks;
  (sync charge "wasi:clocks/wall-clock.now" fn now() -> wasmtime::Result<clocks::wall_clock::Datetime>)
  (sync charge "wasi:clocks/wall-clock.resolution" fn resolution() -> wasmtime::Result<clocks::wall_clock::Datetime>)
);
meter_methods!(clocks::monotonic_clock::Host, clocks;
  (sync charge "wasi:clocks/monotonic-clock.now" fn now() -> wasmtime::Result<clocks::monotonic_clock::Instant>)
  (sync charge "wasi:clocks/monotonic-clock.resolution" fn resolution() -> wasmtime::Result<clocks::monotonic_clock::Instant>)
  (sync charge "wasi:clocks/monotonic-clock.subscribe-instant" fn subscribe_instant(when: clocks::monotonic_clock::Instant) -> wasmtime::Result<Resource<io::poll::Pollable>>)
  (sync charge "wasi:clocks/monotonic-clock.subscribe-duration" fn subscribe_duration(when: clocks::monotonic_clock::Duration) -> wasmtime::Result<Resource<io::poll::Pollable>>)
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
meter_methods!(filesystem::types::Host, fs;
  (raw_sync fn convert_error_code(err: FsError) -> wasmtime::Result<filesystem::types::ErrorCode>)
  (sync charge "wasi:filesystem/types.filesystem-error-code" fn filesystem_error_code(err: Resource<io::error::Error>) -> wasmtime::Result<Option<filesystem::types::ErrorCode>>)
);
meter_methods!(filesystem::types::HostDescriptor, fs;
  (async charge_fs "wasi:filesystem/types.descriptor.advise" fn advise(fd: Resource<filesystem::types::Descriptor>, offset: filesystem::types::Filesize, len: filesystem::types::Filesize, advice: filesystem::types::Advice) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.sync-data" fn sync_data(fd: Resource<filesystem::types::Descriptor>) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.get-flags" fn get_flags(fd: Resource<filesystem::types::Descriptor>) -> FsResult<filesystem::types::DescriptorFlags>)
  (async charge_fs "wasi:filesystem/types.descriptor.get-type" fn get_type(fd: Resource<filesystem::types::Descriptor>) -> FsResult<filesystem::types::DescriptorType>)
  (async charge_fs "wasi:filesystem/types.descriptor.set-size" fn set_size(fd: Resource<filesystem::types::Descriptor>, size: filesystem::types::Filesize) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.set-times" fn set_times(fd: Resource<filesystem::types::Descriptor>, atim: filesystem::types::NewTimestamp, mtim: filesystem::types::NewTimestamp) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.read" fn read(fd: Resource<filesystem::types::Descriptor>, len: filesystem::types::Filesize, offset: filesystem::types::Filesize) -> FsResult<(Vec<u8>, bool)>)
  (async charge_fs "wasi:filesystem/types.descriptor.write" fn write(fd: Resource<filesystem::types::Descriptor>, buf: Vec<u8>, offset: filesystem::types::Filesize) -> FsResult<filesystem::types::Filesize>)
  (async charge_fs "wasi:filesystem/types.descriptor.read-directory" fn read_directory(fd: Resource<filesystem::types::Descriptor>) -> FsResult<Resource<filesystem::types::DirectoryEntryStream>>)
  (async charge_fs "wasi:filesystem/types.descriptor.sync" fn sync(fd: Resource<filesystem::types::Descriptor>) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.create-directory-at" fn create_directory_at(fd: Resource<filesystem::types::Descriptor>, path: String) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.stat" fn stat(fd: Resource<filesystem::types::Descriptor>) -> FsResult<filesystem::types::DescriptorStat>)
  (async charge_fs "wasi:filesystem/types.descriptor.stat-at" fn stat_at(fd: Resource<filesystem::types::Descriptor>, path_flags: filesystem::types::PathFlags, path: String) -> FsResult<filesystem::types::DescriptorStat>)
  (async charge_fs "wasi:filesystem/types.descriptor.set-times-at" fn set_times_at(fd: Resource<filesystem::types::Descriptor>, path_flags: filesystem::types::PathFlags, path: String, atim: filesystem::types::NewTimestamp, mtim: filesystem::types::NewTimestamp) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.link-at" fn link_at(fd: Resource<filesystem::types::Descriptor>, old_path_flags: filesystem::types::PathFlags, old_path: String, new_descriptor: Resource<filesystem::types::Descriptor>, new_path: String) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.open-at" fn open_at(fd: Resource<filesystem::types::Descriptor>, path_flags: filesystem::types::PathFlags, path: String, oflags: filesystem::types::OpenFlags, flags: filesystem::types::DescriptorFlags) -> FsResult<Resource<filesystem::types::Descriptor>>)
  (raw_sync fn drop(fd: Resource<filesystem::types::Descriptor>) -> wasmtime::Result<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.readlink-at" fn readlink_at(fd: Resource<filesystem::types::Descriptor>, path: String) -> FsResult<String>)
  (async charge_fs "wasi:filesystem/types.descriptor.remove-directory-at" fn remove_directory_at(fd: Resource<filesystem::types::Descriptor>, path: String) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.rename-at" fn rename_at(fd: Resource<filesystem::types::Descriptor>, old_path: String, new_fd: Resource<filesystem::types::Descriptor>, new_path: String) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.symlink-at" fn symlink_at(fd: Resource<filesystem::types::Descriptor>, src_path: String, dest_path: String) -> FsResult<()>)
  (async charge_fs "wasi:filesystem/types.descriptor.unlink-file-at" fn unlink_file_at(fd: Resource<filesystem::types::Descriptor>, path: String) -> FsResult<()>)
  (sync charge_fs "wasi:filesystem/types.descriptor.read-via-stream" fn read_via_stream(fd: Resource<filesystem::types::Descriptor>, offset: filesystem::types::Filesize) -> FsResult<Resource<io::streams::InputStream>>)
  (sync charge_fs "wasi:filesystem/types.descriptor.write-via-stream" fn write_via_stream(fd: Resource<filesystem::types::Descriptor>, offset: filesystem::types::Filesize) -> FsResult<Resource<io::streams::OutputStream>>)
  (sync charge_fs "wasi:filesystem/types.descriptor.append-via-stream" fn append_via_stream(fd: Resource<filesystem::types::Descriptor>) -> FsResult<Resource<io::streams::OutputStream>>)
  (async charge "wasi:filesystem/types.descriptor.is-same-object" fn is_same_object(fd: Resource<filesystem::types::Descriptor>, other: Resource<filesystem::types::Descriptor>) -> wasmtime::Result<bool>)
  (async charge_fs "wasi:filesystem/types.descriptor.metadata-hash" fn metadata_hash(fd: Resource<filesystem::types::Descriptor>) -> FsResult<filesystem::types::MetadataHashValue>)
  (async charge_fs "wasi:filesystem/types.descriptor.metadata-hash-at" fn metadata_hash_at(fd: Resource<filesystem::types::Descriptor>, path_flags: filesystem::types::PathFlags, path: String) -> FsResult<filesystem::types::MetadataHashValue>)
);
meter_methods!(filesystem::types::HostDirectoryEntryStream, fs;
  (async charge_fs "wasi:filesystem/types.directory-entry-stream.read-directory-entry" fn read_directory_entry(stream: Resource<filesystem::types::DirectoryEntryStream>) -> FsResult<Option<filesystem::types::DirectoryEntry>>)
  (raw_sync fn drop(stream: Resource<filesystem::types::DirectoryEntryStream>) -> wasmtime::Result<()>)
);

meter_methods!(sockets::network::Host, sockets;
  (raw_sync fn convert_error_code(err: SocketError) -> wasmtime::Result<sockets::network::ErrorCode>)
  (sync charge "wasi:sockets/network.network-error-code" fn network_error_code(err: Resource<io::error::Error>) -> wasmtime::Result<Option<sockets::network::ErrorCode>>)
);
meter_methods!(sockets::network::HostNetwork, sockets; (raw_sync fn drop(this: Resource<sockets::network::Network>) -> wasmtime::Result<()>));
meter_methods!(sockets::instance_network::Host, sockets;
  (sync charge "wasi:sockets/instance-network.instance-network" fn instance_network() -> wasmtime::Result<Resource<sockets::network::Network>>)
);

impl sockets::ip_name_lookup::Host for MeteredWasi<'_> {
  fn resolve_addresses(&mut self, network: Resource<sockets::network::Network>, name: String) -> SocketResult<Resource<sockets::ip_name_lookup::ResolveAddressStream>> {
    self.charge_socket("wasi:sockets/ip-name-lookup.resolve-addresses")?;
    bail_if!(!self.0.wasi_dns_policy.is_host_allowed(&name), Err(SocketError::from(sockets::network::ErrorCode::AccessDenied)));
    let res = sockets::ip_name_lookup::Host::resolve_addresses(&mut self.0.sockets(), network, name)?;
    self.0.wasi_socket_resources.track_dns(res.rep());
    Ok(res)
  }
}
impl sockets::ip_name_lookup::HostResolveAddressStream for MeteredWasi<'_> {
  fn resolve_next_address(&mut self, this: Resource<sockets::ip_name_lookup::ResolveAddressStream>) -> SocketResult<Option<sockets::network::IpAddress>> {
    self.charge_socket("wasi:sockets/ip-name-lookup.resolve-address-stream.resolve-next-address")?;
    let rep = this.rep();
    loop {
      match sockets::ip_name_lookup::HostResolveAddressStream::resolve_next_address(&mut self.0.sockets(), Resource::new_borrow(rep))? {
        Some(ip) if self.0.wasi_dns_policy.is_resolved_ip_allowed(wasi_ip_to_std(ip)) => return Ok(Some(ip)),
        Some(_) => continue,
        None => return Ok(None),
      }
    }
  }
  fn subscribe(&mut self, this: Resource<sockets::ip_name_lookup::ResolveAddressStream>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:sockets/ip-name-lookup.resolve-address-stream.subscribe")?;
    let res = sockets::ip_name_lookup::HostResolveAddressStream::subscribe(&mut self.0.sockets(), this)?;
    self.0.wasi_socket_resources.track_pollable(res.rep());
    Ok(res)
  }
  async fn drop(&mut self, this: Resource<sockets::ip_name_lookup::ResolveAddressStream>) -> wasmtime::Result<()> {
    self.0.wasi_socket_resources.untrack_dns(this.rep());
    sockets::ip_name_lookup::HostResolveAddressStream::drop(&mut self.0.sockets(), this).await
  }
}

impl sockets::tcp_create_socket::Host for MeteredWasi<'_> {
  fn create_tcp_socket(&mut self, address_family: sockets::network::IpAddressFamily) -> SocketResult<Resource<sockets::tcp::TcpSocket>> {
    self.charge_socket("wasi:sockets/tcp-create-socket.create-tcp-socket")?;
    let res = sockets::tcp_create_socket::Host::create_tcp_socket(&mut self.0.sockets(), address_family)?;
    self.0.wasi_socket_resources.track_tcp(res.rep());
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
    self.0.wasi_socket_resources.track_tcp_streams(rx.rep(), tx.rep());
    Ok((rx, tx))
  }
  meter_methods!(@all [sockets::tcp::HostTcpSocket] sockets;
    (async charge_socket "wasi:sockets/tcp.tcp-socket.start-listen" fn start_listen(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/tcp.tcp-socket.finish-listen" fn finish_listen(this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()>)
  );
  fn accept(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<(Resource<sockets::tcp::TcpSocket>, Resource<io::streams::InputStream>, Resource<io::streams::OutputStream>)> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.accept")?;
    let (sock, rx, tx) = sockets::tcp::HostTcpSocket::accept(&mut self.0.sockets(), this)?;
    self.0.wasi_socket_resources.track_tcp(sock.rep());
    self.0.wasi_socket_resources.track_tcp_streams(rx.rep(), tx.rep());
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
    self.0.wasi_socket_resources.track_pollable(res.rep());
    Ok(res)
  }
  fn drop(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> wasmtime::Result<()> {
    self.0.wasi_socket_resources.untrack_tcp(this.rep());
    sockets::tcp::HostTcpSocket::drop(&mut self.0.sockets(), this)
  }
}

impl sockets::udp_create_socket::Host for MeteredWasi<'_> {
  async fn create_udp_socket(&mut self, address_family: sockets::network::IpAddressFamily) -> SocketResult<Resource<sockets::udp::UdpSocket>> {
    self.charge_socket("wasi:sockets/udp-create-socket.create-udp-socket")?;
    let res = sockets::udp_create_socket::Host::create_udp_socket(&mut self.0.sockets(), address_family).await?;
    self.0.wasi_socket_resources.track_udp(res.rep());
    Ok(res)
  }
}
impl sockets::udp::Host for MeteredWasi<'_> {}
impl sockets::udp::HostUdpSocket for MeteredWasi<'_> {
  async fn start_bind(&mut self, this: Resource<sockets::udp::UdpSocket>, network: Resource<sockets::network::Network>, local_address: sockets::network::IpSocketAddress) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/udp.udp-socket.start-bind")?;
    let implicit_outbound_bind = self.0.allow_outbound_udp && is_implicit_ephemeral_bind(local_address);
    bail_if!(!self.0.has_bind_addrs && !implicit_outbound_bind, Err(sockets::network::ErrorCode::AccessDenied.into()));
    sockets::udp::HostUdpSocket::start_bind(&mut self.0.sockets(), this, network, local_address).await
  }
  meter_methods!(@one sockets::udp::HostUdpSocket, sockets, (sync charge_socket "wasi:sockets/udp.udp-socket.finish-bind" fn finish_bind(this: Resource<sockets::udp::UdpSocket>) -> SocketResult<()>));
  async fn stream(
    &mut self, this: Resource<sockets::udp::UdpSocket>, remote_address: Option<sockets::network::IpSocketAddress>,
  ) -> SocketResult<(Resource<sockets::udp::IncomingDatagramStream>, Resource<sockets::udp::OutgoingDatagramStream>)> {
    self.charge_socket("wasi:sockets/udp.udp-socket.stream")?;
    let (rx, tx) = sockets::udp::HostUdpSocket::stream(&mut self.0.sockets(), this, remote_address).await?;
    self.0.wasi_socket_resources.track_udp_streams(rx.rep(), tx.rep());
    Ok((rx, tx))
  }
  meter_methods!(@all [sockets::udp::HostUdpSocket] sockets;
    (sync charge_socket "wasi:sockets/udp.udp-socket.local-address" fn local_address(this: Resource<sockets::udp::UdpSocket>) -> SocketResult<sockets::network::IpSocketAddress>)
    (sync charge_socket "wasi:sockets/udp.udp-socket.remote-address" fn remote_address(this: Resource<sockets::udp::UdpSocket>) -> SocketResult<sockets::network::IpSocketAddress>)
    (sync charge "wasi:sockets/udp.udp-socket.address-family" fn address_family(this: Resource<sockets::udp::UdpSocket>) -> wasmtime::Result<sockets::network::IpAddressFamily>)
    (sync charge_socket "wasi:sockets/udp.udp-socket.unicast-hop-limit" fn unicast_hop_limit(this: Resource<sockets::udp::UdpSocket>) -> SocketResult<u8>)
    (sync charge_socket "wasi:sockets/udp.udp-socket.set-unicast-hop-limit" fn set_unicast_hop_limit(this: Resource<sockets::udp::UdpSocket>, value: u8) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/udp.udp-socket.receive-buffer-size" fn receive_buffer_size(this: Resource<sockets::udp::UdpSocket>) -> SocketResult<u64>)
    (sync charge_socket "wasi:sockets/udp.udp-socket.set-receive-buffer-size" fn set_receive_buffer_size(this: Resource<sockets::udp::UdpSocket>, value: u64) -> SocketResult<()>)
    (sync charge_socket "wasi:sockets/udp.udp-socket.send-buffer-size" fn send_buffer_size(this: Resource<sockets::udp::UdpSocket>) -> SocketResult<u64>)
    (sync charge_socket "wasi:sockets/udp.udp-socket.set-send-buffer-size" fn set_send_buffer_size(this: Resource<sockets::udp::UdpSocket>, value: u64) -> SocketResult<()>)
  );
  fn subscribe(&mut self, this: Resource<sockets::udp::UdpSocket>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:sockets/udp.udp-socket.subscribe")?;
    let res = sockets::udp::HostUdpSocket::subscribe(&mut self.0.sockets(), this)?;
    self.0.wasi_socket_resources.track_pollable(res.rep());
    Ok(res)
  }
  fn drop(&mut self, this: Resource<sockets::udp::UdpSocket>) -> wasmtime::Result<()> {
    self.0.wasi_socket_resources.untrack_udp(this.rep());
    sockets::udp::HostUdpSocket::drop(&mut self.0.sockets(), this)
  }
}
impl sockets::udp::HostIncomingDatagramStream for MeteredWasi<'_> {
  meter_methods!(@all [sockets::udp::HostIncomingDatagramStream] sockets;
    (sync charge_socket "wasi:sockets/udp.incoming-datagram-stream.receive" fn receive(this: Resource<sockets::udp::IncomingDatagramStream>, max_results: u64) -> SocketResult<Vec<sockets::udp::IncomingDatagram>>)
  );
  fn subscribe(&mut self, this: Resource<sockets::udp::IncomingDatagramStream>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:sockets/udp.incoming-datagram-stream.subscribe")?;
    let res = sockets::udp::HostIncomingDatagramStream::subscribe(&mut self.0.sockets(), this)?;
    self.0.wasi_socket_resources.track_pollable(res.rep());
    Ok(res)
  }
  async fn drop(&mut self, this: Resource<sockets::udp::IncomingDatagramStream>) -> wasmtime::Result<()> {
    self.0.wasi_socket_resources.untrack_udp_in(this.rep());
    sockets::udp::HostIncomingDatagramStream::drop(&mut self.0.sockets(), this).await
  }
}
impl sockets::udp::HostOutgoingDatagramStream for MeteredWasi<'_> {
  meter_methods!(@all [sockets::udp::HostOutgoingDatagramStream] sockets;
    (sync charge_socket "wasi:sockets/udp.outgoing-datagram-stream.check-send" fn check_send(this: Resource<sockets::udp::OutgoingDatagramStream>) -> SocketResult<u64>)
    (sync charge_socket "wasi:sockets/udp.outgoing-datagram-stream.send" fn send(this: Resource<sockets::udp::OutgoingDatagramStream>, datagrams: Vec<sockets::udp::OutgoingDatagram>) -> SocketResult<u64>)
  );
  fn subscribe(&mut self, this: Resource<sockets::udp::OutgoingDatagramStream>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:sockets/udp.outgoing-datagram-stream.subscribe")?;
    let res = sockets::udp::HostOutgoingDatagramStream::subscribe(&mut self.0.sockets(), this)?;
    self.0.wasi_socket_resources.track_pollable(res.rep());
    Ok(res)
  }
  async fn drop(&mut self, this: Resource<sockets::udp::OutgoingDatagramStream>) -> wasmtime::Result<()> {
    self.0.wasi_socket_resources.untrack_udp_out(this.rep());
    sockets::udp::HostOutgoingDatagramStream::drop(&mut self.0.sockets(), this).await
  }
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
    io::poll,
    io::streams,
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
    filesystem::types,
    filesystem::preopens,
    sockets::instance_network,
    sockets::ip_name_lookup,
    sockets::tcp_create_socket,
    sockets::tcp,
    sockets::udp_create_socket,
    sockets::udp,
  );
  sockets::network::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, &Default::default(), view)?;
  Ok(())
}
