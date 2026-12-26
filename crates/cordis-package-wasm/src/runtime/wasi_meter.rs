use super::store::WasmStoreState;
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
}

impl io::error::Host for MeteredWasi<'_> {}

impl io::error::HostError for MeteredWasi<'_> {
  fn to_debug_string(&mut self, err: Resource<io::error::Error>) -> wasmtime::Result<String> {
    self.charge("wasi:io/error.error.to-debug-string")?;
    io::error::HostError::to_debug_string(&mut self.0.wasi_table, err)
  }

  fn drop(&mut self, err: Resource<io::error::Error>) -> wasmtime::Result<()> {
    io::error::HostError::drop(&mut self.0.wasi_table, err)
  }
}

impl io::poll::Host for MeteredWasi<'_> {
  async fn poll(&mut self, pollables: Vec<Resource<io::poll::Pollable>>) -> wasmtime::Result<Vec<u32>> {
    self.charge("wasi:io/poll.poll")?;
    io::poll::Host::poll(&mut self.0.wasi_table, pollables).await
  }
}

impl io::poll::HostPollable for MeteredWasi<'_> {
  async fn ready(&mut self, pollable: Resource<io::poll::Pollable>) -> wasmtime::Result<bool> {
    self.charge("wasi:io/poll.pollable.ready")?;
    io::poll::HostPollable::ready(&mut self.0.wasi_table, pollable).await
  }

  async fn block(&mut self, pollable: Resource<io::poll::Pollable>) -> wasmtime::Result<()> {
    self.charge("wasi:io/poll.pollable.block")?;
    io::poll::HostPollable::block(&mut self.0.wasi_table, pollable).await
  }

  fn drop(&mut self, pollable: Resource<io::poll::Pollable>) -> wasmtime::Result<()> {
    io::poll::HostPollable::drop(&mut self.0.wasi_table, pollable)
  }
}

impl io::streams::Host for MeteredWasi<'_> {
  fn convert_stream_error(&mut self, err: StreamError) -> wasmtime::Result<io::streams::StreamError> {
    io::streams::Host::convert_stream_error(&mut self.0.wasi_table, err)
  }
}

impl io::streams::HostInputStream for MeteredWasi<'_> {
  async fn drop(&mut self, stream: Resource<io::streams::InputStream>) -> wasmtime::Result<()> {
    io::streams::HostInputStream::drop(&mut self.0.wasi_table, stream).await
  }

  fn read(&mut self, stream: Resource<io::streams::InputStream>, len: u64) -> StreamResult<Vec<u8>> {
    self.charge_stream("wasi:io/streams.input-stream.read")?;
    io::streams::HostInputStream::read(&mut self.0.wasi_table, stream, len)
  }

  async fn blocking_read(&mut self, stream: Resource<io::streams::InputStream>, len: u64) -> StreamResult<Vec<u8>> {
    self.charge_stream("wasi:io/streams.input-stream.blocking-read")?;
    io::streams::HostInputStream::blocking_read(&mut self.0.wasi_table, stream, len).await
  }

  fn skip(&mut self, stream: Resource<io::streams::InputStream>, len: u64) -> StreamResult<u64> {
    self.charge_stream("wasi:io/streams.input-stream.skip")?;
    io::streams::HostInputStream::skip(&mut self.0.wasi_table, stream, len)
  }

  async fn blocking_skip(&mut self, stream: Resource<io::streams::InputStream>, len: u64) -> StreamResult<u64> {
    self.charge_stream("wasi:io/streams.input-stream.blocking-skip")?;
    io::streams::HostInputStream::blocking_skip(&mut self.0.wasi_table, stream, len).await
  }

  fn subscribe(&mut self, stream: Resource<io::streams::InputStream>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:io/streams.input-stream.subscribe")?;
    io::streams::HostInputStream::subscribe(&mut self.0.wasi_table, stream)
  }
}

impl io::streams::HostOutputStream for MeteredWasi<'_> {
  async fn drop(&mut self, stream: Resource<io::streams::OutputStream>) -> wasmtime::Result<()> {
    io::streams::HostOutputStream::drop(&mut self.0.wasi_table, stream).await
  }

  fn check_write(&mut self, stream: Resource<io::streams::OutputStream>) -> StreamResult<u64> {
    self.charge_stream("wasi:io/streams.output-stream.check-write")?;
    io::streams::HostOutputStream::check_write(&mut self.0.wasi_table, stream)
  }

  fn write(&mut self, stream: Resource<io::streams::OutputStream>, bytes: Vec<u8>) -> StreamResult<()> {
    self.charge_stream("wasi:io/streams.output-stream.write")?;
    io::streams::HostOutputStream::write(&mut self.0.wasi_table, stream, bytes)
  }

  async fn blocking_write_and_flush(&mut self, stream: Resource<io::streams::OutputStream>, bytes: Vec<u8>) -> StreamResult<()> {
    self.charge_stream("wasi:io/streams.output-stream.blocking-write-and-flush")?;
    io::streams::HostOutputStream::blocking_write_and_flush(&mut self.0.wasi_table, stream, bytes).await
  }

  async fn blocking_write_zeroes_and_flush(&mut self, stream: Resource<io::streams::OutputStream>, len: u64) -> StreamResult<()> {
    self.charge_stream("wasi:io/streams.output-stream.blocking-write-zeroes-and-flush")?;
    io::streams::HostOutputStream::blocking_write_zeroes_and_flush(&mut self.0.wasi_table, stream, len).await
  }

  fn subscribe(&mut self, stream: Resource<io::streams::OutputStream>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:io/streams.output-stream.subscribe")?;
    io::streams::HostOutputStream::subscribe(&mut self.0.wasi_table, stream)
  }

  fn write_zeroes(&mut self, stream: Resource<io::streams::OutputStream>, len: u64) -> StreamResult<()> {
    self.charge_stream("wasi:io/streams.output-stream.write-zeroes")?;
    io::streams::HostOutputStream::write_zeroes(&mut self.0.wasi_table, stream, len)
  }

  fn flush(&mut self, stream: Resource<io::streams::OutputStream>) -> StreamResult<()> {
    self.charge_stream("wasi:io/streams.output-stream.flush")?;
    io::streams::HostOutputStream::flush(&mut self.0.wasi_table, stream)
  }

  async fn blocking_flush(&mut self, stream: Resource<io::streams::OutputStream>) -> StreamResult<()> {
    self.charge_stream("wasi:io/streams.output-stream.blocking-flush")?;
    io::streams::HostOutputStream::blocking_flush(&mut self.0.wasi_table, stream).await
  }

  fn splice(&mut self, dst: Resource<io::streams::OutputStream>, src: Resource<io::streams::InputStream>, len: u64) -> StreamResult<u64> {
    self.charge_stream("wasi:io/streams.output-stream.splice")?;
    io::streams::HostOutputStream::splice(&mut self.0.wasi_table, dst, src, len)
  }

  async fn blocking_splice(&mut self, dst: Resource<io::streams::OutputStream>, src: Resource<io::streams::InputStream>, len: u64) -> StreamResult<u64> {
    self.charge_stream("wasi:io/streams.output-stream.blocking-splice")?;
    io::streams::HostOutputStream::blocking_splice(&mut self.0.wasi_table, dst, src, len).await
  }
}

impl clocks::wall_clock::Host for MeteredWasi<'_> {
  fn now(&mut self) -> wasmtime::Result<clocks::wall_clock::Datetime> {
    self.charge("wasi:clocks/wall-clock.now")?;
    clocks::wall_clock::Host::now(&mut self.0.clocks())
  }

  fn resolution(&mut self) -> wasmtime::Result<clocks::wall_clock::Datetime> {
    self.charge("wasi:clocks/wall-clock.resolution")?;
    clocks::wall_clock::Host::resolution(&mut self.0.clocks())
  }
}

impl clocks::monotonic_clock::Host for MeteredWasi<'_> {
  fn now(&mut self) -> wasmtime::Result<clocks::monotonic_clock::Instant> {
    self.charge("wasi:clocks/monotonic-clock.now")?;
    clocks::monotonic_clock::Host::now(&mut self.0.clocks())
  }

  fn resolution(&mut self) -> wasmtime::Result<clocks::monotonic_clock::Instant> {
    self.charge("wasi:clocks/monotonic-clock.resolution")?;
    clocks::monotonic_clock::Host::resolution(&mut self.0.clocks())
  }

  fn subscribe_instant(&mut self, when: clocks::monotonic_clock::Instant) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:clocks/monotonic-clock.subscribe-instant")?;
    clocks::monotonic_clock::Host::subscribe_instant(&mut self.0.clocks(), when)
  }

  fn subscribe_duration(&mut self, when: clocks::monotonic_clock::Duration) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:clocks/monotonic-clock.subscribe-duration")?;
    clocks::monotonic_clock::Host::subscribe_duration(&mut self.0.clocks(), when)
  }
}

impl random::random::Host for MeteredWasi<'_> {
  fn get_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
    self.charge("wasi:random/random.get-random-bytes")?;
    random::random::Host::get_random_bytes(self.0.random(), len)
  }

  fn get_random_u64(&mut self) -> wasmtime::Result<u64> {
    self.charge("wasi:random/random.get-random-u64")?;
    random::random::Host::get_random_u64(self.0.random())
  }
}

impl random::insecure::Host for MeteredWasi<'_> {
  fn get_insecure_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
    self.charge("wasi:random/insecure.get-insecure-random-bytes")?;
    random::insecure::Host::get_insecure_random_bytes(self.0.random(), len)
  }

  fn get_insecure_random_u64(&mut self) -> wasmtime::Result<u64> {
    self.charge("wasi:random/insecure.get-insecure-random-u64")?;
    random::insecure::Host::get_insecure_random_u64(self.0.random())
  }
}

impl random::insecure_seed::Host for MeteredWasi<'_> {
  fn insecure_seed(&mut self) -> wasmtime::Result<(u64, u64)> {
    self.charge("wasi:random/insecure-seed.insecure-seed")?;
    random::insecure_seed::Host::insecure_seed(self.0.random())
  }
}

impl cli::stdin::Host for MeteredWasi<'_> {
  fn get_stdin(&mut self) -> wasmtime::Result<Resource<io::streams::InputStream>> {
    self.charge("wasi:cli/stdin.get-stdin")?;
    cli::stdin::Host::get_stdin(&mut self.0.cli())
  }
}

impl cli::stdout::Host for MeteredWasi<'_> {
  fn get_stdout(&mut self) -> wasmtime::Result<Resource<io::streams::OutputStream>> {
    self.charge("wasi:cli/stdout.get-stdout")?;
    cli::stdout::Host::get_stdout(&mut self.0.cli())
  }
}

impl cli::stderr::Host for MeteredWasi<'_> {
  fn get_stderr(&mut self) -> wasmtime::Result<Resource<io::streams::OutputStream>> {
    self.charge("wasi:cli/stderr.get-stderr")?;
    cli::stderr::Host::get_stderr(&mut self.0.cli())
  }
}

impl cli::environment::Host for MeteredWasi<'_> {
  fn get_environment(&mut self) -> wasmtime::Result<Vec<(String, String)>> {
    self.charge("wasi:cli/environment.get-environment")?;
    cli::environment::Host::get_environment(&mut self.0.cli())
  }

  fn get_arguments(&mut self) -> wasmtime::Result<Vec<String>> {
    self.charge("wasi:cli/environment.get-arguments")?;
    cli::environment::Host::get_arguments(&mut self.0.cli())
  }

  fn initial_cwd(&mut self) -> wasmtime::Result<Option<String>> {
    self.charge("wasi:cli/environment.initial-cwd")?;
    cli::environment::Host::initial_cwd(&mut self.0.cli())
  }
}

impl cli::exit::Host for MeteredWasi<'_> {
  fn exit(&mut self, status: Result<(), ()>) -> wasmtime::Result<()> {
    self.charge("wasi:cli/exit.exit")?;
    cli::exit::Host::exit(&mut self.0.cli(), status)
  }

  fn exit_with_code(&mut self, status_code: u8) -> wasmtime::Result<()> {
    self.charge("wasi:cli/exit.exit-with-code")?;
    cli::exit::Host::exit_with_code(&mut self.0.cli(), status_code)
  }
}

impl cli::terminal_input::Host for MeteredWasi<'_> {}

impl cli::terminal_input::HostTerminalInput for MeteredWasi<'_> {
  fn drop(&mut self, r: Resource<cli::terminal_input::TerminalInput>) -> wasmtime::Result<()> {
    cli::terminal_input::HostTerminalInput::drop(&mut self.0.cli(), r)
  }
}

impl cli::terminal_output::Host for MeteredWasi<'_> {}

impl cli::terminal_output::HostTerminalOutput for MeteredWasi<'_> {
  fn drop(&mut self, r: Resource<cli::terminal_output::TerminalOutput>) -> wasmtime::Result<()> {
    cli::terminal_output::HostTerminalOutput::drop(&mut self.0.cli(), r)
  }
}

impl cli::terminal_stdin::Host for MeteredWasi<'_> {
  fn get_terminal_stdin(&mut self) -> wasmtime::Result<Option<Resource<cli::terminal_input::TerminalInput>>> {
    self.charge("wasi:cli/terminal-stdin.get-terminal-stdin")?;
    cli::terminal_stdin::Host::get_terminal_stdin(&mut self.0.cli())
  }
}

impl cli::terminal_stdout::Host for MeteredWasi<'_> {
  fn get_terminal_stdout(&mut self) -> wasmtime::Result<Option<Resource<cli::terminal_output::TerminalOutput>>> {
    self.charge("wasi:cli/terminal-stdout.get-terminal-stdout")?;
    cli::terminal_stdout::Host::get_terminal_stdout(&mut self.0.cli())
  }
}

impl cli::terminal_stderr::Host for MeteredWasi<'_> {
  fn get_terminal_stderr(&mut self) -> wasmtime::Result<Option<Resource<cli::terminal_output::TerminalOutput>>> {
    self.charge("wasi:cli/terminal-stderr.get-terminal-stderr")?;
    cli::terminal_stderr::Host::get_terminal_stderr(&mut self.0.cli())
  }
}

impl filesystem::preopens::Host for MeteredWasi<'_> {
  fn get_directories(&mut self) -> wasmtime::Result<Vec<(Resource<filesystem::types::Descriptor>, String)>> {
    self.charge("wasi:filesystem/preopens.get-directories")?;
    filesystem::preopens::Host::get_directories(&mut self.0.filesystem())
  }
}

impl filesystem::types::Host for MeteredWasi<'_> {
  fn convert_error_code(&mut self, err: FsError) -> wasmtime::Result<filesystem::types::ErrorCode> {
    filesystem::types::Host::convert_error_code(&mut self.0.filesystem(), err)
  }

  fn filesystem_error_code(&mut self, err: Resource<io::error::Error>) -> wasmtime::Result<Option<filesystem::types::ErrorCode>> {
    self.charge("wasi:filesystem/types.filesystem-error-code")?;
    filesystem::types::Host::filesystem_error_code(&mut self.0.filesystem(), err)
  }
}

impl filesystem::types::HostDescriptor for MeteredWasi<'_> {
  async fn advise(&mut self, fd: Resource<filesystem::types::Descriptor>, offset: filesystem::types::Filesize, len: filesystem::types::Filesize, advice: filesystem::types::Advice) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.advise")?;
    filesystem::types::HostDescriptor::advise(&mut self.0.filesystem(), fd, offset, len, advice).await
  }

  async fn sync_data(&mut self, fd: Resource<filesystem::types::Descriptor>) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.sync-data")?;
    filesystem::types::HostDescriptor::sync_data(&mut self.0.filesystem(), fd).await
  }

  async fn get_flags(&mut self, fd: Resource<filesystem::types::Descriptor>) -> FsResult<filesystem::types::DescriptorFlags> {
    self.charge_fs("wasi:filesystem/types.descriptor.get-flags")?;
    filesystem::types::HostDescriptor::get_flags(&mut self.0.filesystem(), fd).await
  }

  async fn get_type(&mut self, fd: Resource<filesystem::types::Descriptor>) -> FsResult<filesystem::types::DescriptorType> {
    self.charge_fs("wasi:filesystem/types.descriptor.get-type")?;
    filesystem::types::HostDescriptor::get_type(&mut self.0.filesystem(), fd).await
  }

  async fn set_size(&mut self, fd: Resource<filesystem::types::Descriptor>, size: filesystem::types::Filesize) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.set-size")?;
    filesystem::types::HostDescriptor::set_size(&mut self.0.filesystem(), fd, size).await
  }

  async fn set_times(&mut self, fd: Resource<filesystem::types::Descriptor>, atim: filesystem::types::NewTimestamp, mtim: filesystem::types::NewTimestamp) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.set-times")?;
    filesystem::types::HostDescriptor::set_times(&mut self.0.filesystem(), fd, atim, mtim).await
  }

  async fn read(&mut self, fd: Resource<filesystem::types::Descriptor>, len: filesystem::types::Filesize, offset: filesystem::types::Filesize) -> FsResult<(Vec<u8>, bool)> {
    self.charge_fs("wasi:filesystem/types.descriptor.read")?;
    filesystem::types::HostDescriptor::read(&mut self.0.filesystem(), fd, len, offset).await
  }

  async fn write(&mut self, fd: Resource<filesystem::types::Descriptor>, buf: Vec<u8>, offset: filesystem::types::Filesize) -> FsResult<filesystem::types::Filesize> {
    self.charge_fs("wasi:filesystem/types.descriptor.write")?;
    filesystem::types::HostDescriptor::write(&mut self.0.filesystem(), fd, buf, offset).await
  }

  async fn read_directory(&mut self, fd: Resource<filesystem::types::Descriptor>) -> FsResult<Resource<filesystem::types::DirectoryEntryStream>> {
    self.charge_fs("wasi:filesystem/types.descriptor.read-directory")?;
    filesystem::types::HostDescriptor::read_directory(&mut self.0.filesystem(), fd).await
  }

  async fn sync(&mut self, fd: Resource<filesystem::types::Descriptor>) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.sync")?;
    filesystem::types::HostDescriptor::sync(&mut self.0.filesystem(), fd).await
  }

  async fn create_directory_at(&mut self, fd: Resource<filesystem::types::Descriptor>, path: String) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.create-directory-at")?;
    filesystem::types::HostDescriptor::create_directory_at(&mut self.0.filesystem(), fd, path).await
  }

  async fn stat(&mut self, fd: Resource<filesystem::types::Descriptor>) -> FsResult<filesystem::types::DescriptorStat> {
    self.charge_fs("wasi:filesystem/types.descriptor.stat")?;
    filesystem::types::HostDescriptor::stat(&mut self.0.filesystem(), fd).await
  }

  async fn stat_at(&mut self, fd: Resource<filesystem::types::Descriptor>, path_flags: filesystem::types::PathFlags, path: String) -> FsResult<filesystem::types::DescriptorStat> {
    self.charge_fs("wasi:filesystem/types.descriptor.stat-at")?;
    filesystem::types::HostDescriptor::stat_at(&mut self.0.filesystem(), fd, path_flags, path).await
  }

  async fn set_times_at(
    &mut self, fd: Resource<filesystem::types::Descriptor>, path_flags: filesystem::types::PathFlags, path: String, atim: filesystem::types::NewTimestamp, mtim: filesystem::types::NewTimestamp,
  ) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.set-times-at")?;
    filesystem::types::HostDescriptor::set_times_at(&mut self.0.filesystem(), fd, path_flags, path, atim, mtim).await
  }

  async fn link_at(
    &mut self, fd: Resource<filesystem::types::Descriptor>, old_path_flags: filesystem::types::PathFlags, old_path: String, new_descriptor: Resource<filesystem::types::Descriptor>, new_path: String,
  ) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.link-at")?;
    filesystem::types::HostDescriptor::link_at(&mut self.0.filesystem(), fd, old_path_flags, old_path, new_descriptor, new_path).await
  }

  async fn open_at(
    &mut self, fd: Resource<filesystem::types::Descriptor>, path_flags: filesystem::types::PathFlags, path: String, oflags: filesystem::types::OpenFlags, flags: filesystem::types::DescriptorFlags,
  ) -> FsResult<Resource<filesystem::types::Descriptor>> {
    self.charge_fs("wasi:filesystem/types.descriptor.open-at")?;
    filesystem::types::HostDescriptor::open_at(&mut self.0.filesystem(), fd, path_flags, path, oflags, flags).await
  }

  fn drop(&mut self, fd: Resource<filesystem::types::Descriptor>) -> wasmtime::Result<()> {
    filesystem::types::HostDescriptor::drop(&mut self.0.filesystem(), fd)
  }

  async fn readlink_at(&mut self, fd: Resource<filesystem::types::Descriptor>, path: String) -> FsResult<String> {
    self.charge_fs("wasi:filesystem/types.descriptor.readlink-at")?;
    filesystem::types::HostDescriptor::readlink_at(&mut self.0.filesystem(), fd, path).await
  }

  async fn remove_directory_at(&mut self, fd: Resource<filesystem::types::Descriptor>, path: String) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.remove-directory-at")?;
    filesystem::types::HostDescriptor::remove_directory_at(&mut self.0.filesystem(), fd, path).await
  }

  async fn rename_at(&mut self, fd: Resource<filesystem::types::Descriptor>, old_path: String, new_fd: Resource<filesystem::types::Descriptor>, new_path: String) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.rename-at")?;
    filesystem::types::HostDescriptor::rename_at(&mut self.0.filesystem(), fd, old_path, new_fd, new_path).await
  }

  async fn symlink_at(&mut self, fd: Resource<filesystem::types::Descriptor>, src_path: String, dest_path: String) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.symlink-at")?;
    filesystem::types::HostDescriptor::symlink_at(&mut self.0.filesystem(), fd, src_path, dest_path).await
  }

  async fn unlink_file_at(&mut self, fd: Resource<filesystem::types::Descriptor>, path: String) -> FsResult<()> {
    self.charge_fs("wasi:filesystem/types.descriptor.unlink-file-at")?;
    filesystem::types::HostDescriptor::unlink_file_at(&mut self.0.filesystem(), fd, path).await
  }

  fn read_via_stream(&mut self, fd: Resource<filesystem::types::Descriptor>, offset: filesystem::types::Filesize) -> FsResult<Resource<io::streams::InputStream>> {
    self.charge_fs("wasi:filesystem/types.descriptor.read-via-stream")?;
    filesystem::types::HostDescriptor::read_via_stream(&mut self.0.filesystem(), fd, offset)
  }

  fn write_via_stream(&mut self, fd: Resource<filesystem::types::Descriptor>, offset: filesystem::types::Filesize) -> FsResult<Resource<io::streams::OutputStream>> {
    self.charge_fs("wasi:filesystem/types.descriptor.write-via-stream")?;
    filesystem::types::HostDescriptor::write_via_stream(&mut self.0.filesystem(), fd, offset)
  }

  fn append_via_stream(&mut self, fd: Resource<filesystem::types::Descriptor>) -> FsResult<Resource<io::streams::OutputStream>> {
    self.charge_fs("wasi:filesystem/types.descriptor.append-via-stream")?;
    filesystem::types::HostDescriptor::append_via_stream(&mut self.0.filesystem(), fd)
  }

  async fn is_same_object(&mut self, fd: Resource<filesystem::types::Descriptor>, other: Resource<filesystem::types::Descriptor>) -> wasmtime::Result<bool> {
    self.charge("wasi:filesystem/types.descriptor.is-same-object")?;
    filesystem::types::HostDescriptor::is_same_object(&mut self.0.filesystem(), fd, other).await
  }

  async fn metadata_hash(&mut self, fd: Resource<filesystem::types::Descriptor>) -> FsResult<filesystem::types::MetadataHashValue> {
    self.charge_fs("wasi:filesystem/types.descriptor.metadata-hash")?;
    filesystem::types::HostDescriptor::metadata_hash(&mut self.0.filesystem(), fd).await
  }

  async fn metadata_hash_at(&mut self, fd: Resource<filesystem::types::Descriptor>, path_flags: filesystem::types::PathFlags, path: String) -> FsResult<filesystem::types::MetadataHashValue> {
    self.charge_fs("wasi:filesystem/types.descriptor.metadata-hash-at")?;
    filesystem::types::HostDescriptor::metadata_hash_at(&mut self.0.filesystem(), fd, path_flags, path).await
  }
}

impl filesystem::types::HostDirectoryEntryStream for MeteredWasi<'_> {
  async fn read_directory_entry(&mut self, stream: Resource<filesystem::types::DirectoryEntryStream>) -> FsResult<Option<filesystem::types::DirectoryEntry>> {
    self.charge_fs("wasi:filesystem/types.directory-entry-stream.read-directory-entry")?;
    filesystem::types::HostDirectoryEntryStream::read_directory_entry(&mut self.0.filesystem(), stream).await
  }

  fn drop(&mut self, stream: Resource<filesystem::types::DirectoryEntryStream>) -> wasmtime::Result<()> {
    filesystem::types::HostDirectoryEntryStream::drop(&mut self.0.filesystem(), stream)
  }
}

impl sockets::network::Host for MeteredWasi<'_> {
  fn convert_error_code(&mut self, err: SocketError) -> wasmtime::Result<sockets::network::ErrorCode> {
    sockets::network::Host::convert_error_code(&mut self.0.sockets(), err)
  }

  fn network_error_code(&mut self, err: Resource<io::error::Error>) -> wasmtime::Result<Option<sockets::network::ErrorCode>> {
    self.charge("wasi:sockets/network.network-error-code")?;
    sockets::network::Host::network_error_code(&mut self.0.sockets(), err)
  }
}

impl sockets::network::HostNetwork for MeteredWasi<'_> {
  fn drop(&mut self, this: Resource<sockets::network::Network>) -> wasmtime::Result<()> {
    sockets::network::HostNetwork::drop(&mut self.0.sockets(), this)
  }
}

impl sockets::instance_network::Host for MeteredWasi<'_> {
  fn instance_network(&mut self) -> wasmtime::Result<Resource<sockets::network::Network>> {
    self.charge("wasi:sockets/instance-network.instance-network")?;
    sockets::instance_network::Host::instance_network(&mut self.0.sockets())
  }
}

impl sockets::ip_name_lookup::Host for MeteredWasi<'_> {
  fn resolve_addresses(&mut self, network: Resource<sockets::network::Network>, name: String) -> SocketResult<Resource<sockets::ip_name_lookup::ResolveAddressStream>> {
    self.charge_socket("wasi:sockets/ip-name-lookup.resolve-addresses")?;
    sockets::ip_name_lookup::Host::resolve_addresses(&mut self.0.sockets(), network, name)
  }
}

impl sockets::ip_name_lookup::HostResolveAddressStream for MeteredWasi<'_> {
  fn resolve_next_address(&mut self, this: Resource<sockets::ip_name_lookup::ResolveAddressStream>) -> SocketResult<Option<sockets::network::IpAddress>> {
    self.charge_socket("wasi:sockets/ip-name-lookup.resolve-address-stream.resolve-next-address")?;
    sockets::ip_name_lookup::HostResolveAddressStream::resolve_next_address(&mut self.0.sockets(), this)
  }

  fn subscribe(&mut self, this: Resource<sockets::ip_name_lookup::ResolveAddressStream>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:sockets/ip-name-lookup.resolve-address-stream.subscribe")?;
    sockets::ip_name_lookup::HostResolveAddressStream::subscribe(&mut self.0.sockets(), this)
  }

  async fn drop(&mut self, this: Resource<sockets::ip_name_lookup::ResolveAddressStream>) -> wasmtime::Result<()> {
    sockets::ip_name_lookup::HostResolveAddressStream::drop(&mut self.0.sockets(), this).await
  }
}

impl sockets::tcp_create_socket::Host for MeteredWasi<'_> {
  fn create_tcp_socket(&mut self, address_family: sockets::network::IpAddressFamily) -> SocketResult<Resource<sockets::tcp::TcpSocket>> {
    self.charge_socket("wasi:sockets/tcp-create-socket.create-tcp-socket")?;
    sockets::tcp_create_socket::Host::create_tcp_socket(&mut self.0.sockets(), address_family)
  }
}

impl sockets::tcp::Host for MeteredWasi<'_> {}

impl sockets::tcp::HostTcpSocket for MeteredWasi<'_> {
  async fn start_bind(&mut self, this: Resource<sockets::tcp::TcpSocket>, network: Resource<sockets::network::Network>, local_address: sockets::network::IpSocketAddress) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.start-bind")?;
    sockets::tcp::HostTcpSocket::start_bind(&mut self.0.sockets(), this, network, local_address).await
  }

  fn finish_bind(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.finish-bind")?;
    sockets::tcp::HostTcpSocket::finish_bind(&mut self.0.sockets(), this)
  }

  fn start_connect(&mut self, this: Resource<sockets::tcp::TcpSocket>, network: Resource<sockets::network::Network>, remote_address: sockets::network::IpSocketAddress) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.start-connect")?;
    sockets::tcp::HostTcpSocket::start_connect(&mut self.0.sockets(), this, network, remote_address)
  }

  fn finish_connect(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<(Resource<io::streams::InputStream>, Resource<io::streams::OutputStream>)> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.finish-connect")?;
    sockets::tcp::HostTcpSocket::finish_connect(&mut self.0.sockets(), this)
  }

  async fn start_listen(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.start-listen")?;
    sockets::tcp::HostTcpSocket::start_listen(&mut self.0.sockets(), this).await
  }

  fn finish_listen(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.finish-listen")?;
    sockets::tcp::HostTcpSocket::finish_listen(&mut self.0.sockets(), this)
  }

  fn accept(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<(Resource<sockets::tcp::TcpSocket>, Resource<io::streams::InputStream>, Resource<io::streams::OutputStream>)> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.accept")?;
    sockets::tcp::HostTcpSocket::accept(&mut self.0.sockets(), this)
  }

  fn local_address(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<sockets::network::IpSocketAddress> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.local-address")?;
    sockets::tcp::HostTcpSocket::local_address(&mut self.0.sockets(), this)
  }

  fn remote_address(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<sockets::network::IpSocketAddress> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.remote-address")?;
    sockets::tcp::HostTcpSocket::remote_address(&mut self.0.sockets(), this)
  }

  fn is_listening(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> wasmtime::Result<bool> {
    self.charge("wasi:sockets/tcp.tcp-socket.is-listening")?;
    sockets::tcp::HostTcpSocket::is_listening(&mut self.0.sockets(), this)
  }

  fn address_family(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> wasmtime::Result<sockets::network::IpAddressFamily> {
    self.charge("wasi:sockets/tcp.tcp-socket.address-family")?;
    sockets::tcp::HostTcpSocket::address_family(&mut self.0.sockets(), this)
  }

  fn set_listen_backlog_size(&mut self, this: Resource<sockets::tcp::TcpSocket>, value: u64) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.set-listen-backlog-size")?;
    sockets::tcp::HostTcpSocket::set_listen_backlog_size(&mut self.0.sockets(), this, value)
  }

  fn keep_alive_enabled(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<bool> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.keep-alive-enabled")?;
    sockets::tcp::HostTcpSocket::keep_alive_enabled(&mut self.0.sockets(), this)
  }

  fn set_keep_alive_enabled(&mut self, this: Resource<sockets::tcp::TcpSocket>, value: bool) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.set-keep-alive-enabled")?;
    sockets::tcp::HostTcpSocket::set_keep_alive_enabled(&mut self.0.sockets(), this, value)
  }

  fn keep_alive_idle_time(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u64> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.keep-alive-idle-time")?;
    sockets::tcp::HostTcpSocket::keep_alive_idle_time(&mut self.0.sockets(), this)
  }

  fn set_keep_alive_idle_time(&mut self, this: Resource<sockets::tcp::TcpSocket>, value: u64) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.set-keep-alive-idle-time")?;
    sockets::tcp::HostTcpSocket::set_keep_alive_idle_time(&mut self.0.sockets(), this, value)
  }

  fn keep_alive_interval(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u64> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.keep-alive-interval")?;
    sockets::tcp::HostTcpSocket::keep_alive_interval(&mut self.0.sockets(), this)
  }

  fn set_keep_alive_interval(&mut self, this: Resource<sockets::tcp::TcpSocket>, value: u64) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.set-keep-alive-interval")?;
    sockets::tcp::HostTcpSocket::set_keep_alive_interval(&mut self.0.sockets(), this, value)
  }

  fn keep_alive_count(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u32> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.keep-alive-count")?;
    sockets::tcp::HostTcpSocket::keep_alive_count(&mut self.0.sockets(), this)
  }

  fn set_keep_alive_count(&mut self, this: Resource<sockets::tcp::TcpSocket>, value: u32) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.set-keep-alive-count")?;
    sockets::tcp::HostTcpSocket::set_keep_alive_count(&mut self.0.sockets(), this, value)
  }

  fn hop_limit(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u8> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.hop-limit")?;
    sockets::tcp::HostTcpSocket::hop_limit(&mut self.0.sockets(), this)
  }

  fn set_hop_limit(&mut self, this: Resource<sockets::tcp::TcpSocket>, value: u8) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.set-hop-limit")?;
    sockets::tcp::HostTcpSocket::set_hop_limit(&mut self.0.sockets(), this, value)
  }

  fn receive_buffer_size(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u64> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.receive-buffer-size")?;
    sockets::tcp::HostTcpSocket::receive_buffer_size(&mut self.0.sockets(), this)
  }

  fn set_receive_buffer_size(&mut self, this: Resource<sockets::tcp::TcpSocket>, value: u64) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.set-receive-buffer-size")?;
    sockets::tcp::HostTcpSocket::set_receive_buffer_size(&mut self.0.sockets(), this, value)
  }

  fn send_buffer_size(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> SocketResult<u64> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.send-buffer-size")?;
    sockets::tcp::HostTcpSocket::send_buffer_size(&mut self.0.sockets(), this)
  }

  fn set_send_buffer_size(&mut self, this: Resource<sockets::tcp::TcpSocket>, value: u64) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.set-send-buffer-size")?;
    sockets::tcp::HostTcpSocket::set_send_buffer_size(&mut self.0.sockets(), this, value)
  }

  fn subscribe(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:sockets/tcp.tcp-socket.subscribe")?;
    sockets::tcp::HostTcpSocket::subscribe(&mut self.0.sockets(), this)
  }

  fn shutdown(&mut self, this: Resource<sockets::tcp::TcpSocket>, shutdown_type: sockets::tcp::ShutdownType) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/tcp.tcp-socket.shutdown")?;
    sockets::tcp::HostTcpSocket::shutdown(&mut self.0.sockets(), this, shutdown_type)
  }

  fn drop(&mut self, this: Resource<sockets::tcp::TcpSocket>) -> wasmtime::Result<()> {
    sockets::tcp::HostTcpSocket::drop(&mut self.0.sockets(), this)
  }
}

impl sockets::udp_create_socket::Host for MeteredWasi<'_> {
  async fn create_udp_socket(&mut self, address_family: sockets::network::IpAddressFamily) -> SocketResult<Resource<sockets::udp::UdpSocket>> {
    self.charge_socket("wasi:sockets/udp-create-socket.create-udp-socket")?;
    sockets::udp_create_socket::Host::create_udp_socket(&mut self.0.sockets(), address_family).await
  }
}

impl sockets::udp::Host for MeteredWasi<'_> {}

impl sockets::udp::HostUdpSocket for MeteredWasi<'_> {
  async fn start_bind(&mut self, this: Resource<sockets::udp::UdpSocket>, network: Resource<sockets::network::Network>, local_address: sockets::network::IpSocketAddress) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/udp.udp-socket.start-bind")?;
    sockets::udp::HostUdpSocket::start_bind(&mut self.0.sockets(), this, network, local_address).await
  }

  fn finish_bind(&mut self, this: Resource<sockets::udp::UdpSocket>) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/udp.udp-socket.finish-bind")?;
    sockets::udp::HostUdpSocket::finish_bind(&mut self.0.sockets(), this)
  }

  async fn stream(
    &mut self, this: Resource<sockets::udp::UdpSocket>, remote_address: Option<sockets::network::IpSocketAddress>,
  ) -> SocketResult<(Resource<sockets::udp::IncomingDatagramStream>, Resource<sockets::udp::OutgoingDatagramStream>)> {
    self.charge_socket("wasi:sockets/udp.udp-socket.stream")?;
    sockets::udp::HostUdpSocket::stream(&mut self.0.sockets(), this, remote_address).await
  }

  fn local_address(&mut self, this: Resource<sockets::udp::UdpSocket>) -> SocketResult<sockets::network::IpSocketAddress> {
    self.charge_socket("wasi:sockets/udp.udp-socket.local-address")?;
    sockets::udp::HostUdpSocket::local_address(&mut self.0.sockets(), this)
  }

  fn remote_address(&mut self, this: Resource<sockets::udp::UdpSocket>) -> SocketResult<sockets::network::IpSocketAddress> {
    self.charge_socket("wasi:sockets/udp.udp-socket.remote-address")?;
    sockets::udp::HostUdpSocket::remote_address(&mut self.0.sockets(), this)
  }

  fn address_family(&mut self, this: Resource<sockets::udp::UdpSocket>) -> wasmtime::Result<sockets::network::IpAddressFamily> {
    self.charge("wasi:sockets/udp.udp-socket.address-family")?;
    sockets::udp::HostUdpSocket::address_family(&mut self.0.sockets(), this)
  }

  fn unicast_hop_limit(&mut self, this: Resource<sockets::udp::UdpSocket>) -> SocketResult<u8> {
    self.charge_socket("wasi:sockets/udp.udp-socket.unicast-hop-limit")?;
    sockets::udp::HostUdpSocket::unicast_hop_limit(&mut self.0.sockets(), this)
  }

  fn set_unicast_hop_limit(&mut self, this: Resource<sockets::udp::UdpSocket>, value: u8) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/udp.udp-socket.set-unicast-hop-limit")?;
    sockets::udp::HostUdpSocket::set_unicast_hop_limit(&mut self.0.sockets(), this, value)
  }

  fn receive_buffer_size(&mut self, this: Resource<sockets::udp::UdpSocket>) -> SocketResult<u64> {
    self.charge_socket("wasi:sockets/udp.udp-socket.receive-buffer-size")?;
    sockets::udp::HostUdpSocket::receive_buffer_size(&mut self.0.sockets(), this)
  }

  fn set_receive_buffer_size(&mut self, this: Resource<sockets::udp::UdpSocket>, value: u64) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/udp.udp-socket.set-receive-buffer-size")?;
    sockets::udp::HostUdpSocket::set_receive_buffer_size(&mut self.0.sockets(), this, value)
  }

  fn send_buffer_size(&mut self, this: Resource<sockets::udp::UdpSocket>) -> SocketResult<u64> {
    self.charge_socket("wasi:sockets/udp.udp-socket.send-buffer-size")?;
    sockets::udp::HostUdpSocket::send_buffer_size(&mut self.0.sockets(), this)
  }

  fn set_send_buffer_size(&mut self, this: Resource<sockets::udp::UdpSocket>, value: u64) -> SocketResult<()> {
    self.charge_socket("wasi:sockets/udp.udp-socket.set-send-buffer-size")?;
    sockets::udp::HostUdpSocket::set_send_buffer_size(&mut self.0.sockets(), this, value)
  }

  fn subscribe(&mut self, this: Resource<sockets::udp::UdpSocket>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:sockets/udp.udp-socket.subscribe")?;
    sockets::udp::HostUdpSocket::subscribe(&mut self.0.sockets(), this)
  }

  fn drop(&mut self, this: Resource<sockets::udp::UdpSocket>) -> wasmtime::Result<()> {
    sockets::udp::HostUdpSocket::drop(&mut self.0.sockets(), this)
  }
}

impl sockets::udp::HostIncomingDatagramStream for MeteredWasi<'_> {
  fn receive(&mut self, this: Resource<sockets::udp::IncomingDatagramStream>, max_results: u64) -> SocketResult<Vec<sockets::udp::IncomingDatagram>> {
    self.charge_socket("wasi:sockets/udp.incoming-datagram-stream.receive")?;
    sockets::udp::HostIncomingDatagramStream::receive(&mut self.0.sockets(), this, max_results)
  }

  fn subscribe(&mut self, this: Resource<sockets::udp::IncomingDatagramStream>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:sockets/udp.incoming-datagram-stream.subscribe")?;
    sockets::udp::HostIncomingDatagramStream::subscribe(&mut self.0.sockets(), this)
  }

  async fn drop(&mut self, this: Resource<sockets::udp::IncomingDatagramStream>) -> wasmtime::Result<()> {
    sockets::udp::HostIncomingDatagramStream::drop(&mut self.0.sockets(), this).await
  }
}

impl sockets::udp::HostOutgoingDatagramStream for MeteredWasi<'_> {
  fn check_send(&mut self, this: Resource<sockets::udp::OutgoingDatagramStream>) -> SocketResult<u64> {
    self.charge_socket("wasi:sockets/udp.outgoing-datagram-stream.check-send")?;
    sockets::udp::HostOutgoingDatagramStream::check_send(&mut self.0.sockets(), this)
  }

  fn send(&mut self, this: Resource<sockets::udp::OutgoingDatagramStream>, datagrams: Vec<sockets::udp::OutgoingDatagram>) -> SocketResult<u64> {
    self.charge_socket("wasi:sockets/udp.outgoing-datagram-stream.send")?;
    sockets::udp::HostOutgoingDatagramStream::send(&mut self.0.sockets(), this, datagrams)
  }

  fn subscribe(&mut self, this: Resource<sockets::udp::OutgoingDatagramStream>) -> wasmtime::Result<Resource<io::poll::Pollable>> {
    self.charge("wasi:sockets/udp.outgoing-datagram-stream.subscribe")?;
    sockets::udp::HostOutgoingDatagramStream::subscribe(&mut self.0.sockets(), this)
  }

  async fn drop(&mut self, this: Resource<sockets::udp::OutgoingDatagramStream>) -> wasmtime::Result<()> {
    sockets::udp::HostOutgoingDatagramStream::drop(&mut self.0.sockets(), this).await
  }
}

pub(super) fn add_metered_wasi_p2_to_linker_async(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  fn view(state: &mut WasmStoreState) -> MeteredWasi<'_> {
    MeteredWasi(state)
  }
  io::error::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  io::poll::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  io::streams::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  clocks::wall_clock::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  clocks::monotonic_clock::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  random::random::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  random::insecure::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  random::insecure_seed::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  cli::stdin::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  cli::stdout::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  cli::stderr::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  cli::environment::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  cli::exit::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  cli::terminal_input::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  cli::terminal_output::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  cli::terminal_stdin::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  cli::terminal_stdout::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  cli::terminal_stderr::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  filesystem::types::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  filesystem::preopens::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  sockets::network::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, &Default::default(), view)?;
  sockets::instance_network::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  sockets::ip_name_lookup::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  sockets::tcp_create_socket::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  sockets::tcp::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  sockets::udp_create_socket::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  sockets::udp::add_to_linker::<WasmStoreState, MeteredWasiData>(linker, view)?;
  Ok(())
}
