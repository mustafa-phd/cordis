//! Shared Linux `inotify + eventfd + PollFd` reader loop, path assembly, and shutdown guard.

use rustix::{
  event::{EventfdFlags, PollFd, PollFlags, eventfd, poll},
  fd::OwnedFd,
  fs::inotify::{self, CreateFlags},
  io::Errno,
};
use std::{
  ffi::{CStr, OsStr},
  mem::MaybeUninit,
  ops::ControlFlow,
  os::unix::ffi::OsStrExt,
  path::{Path, PathBuf},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  thread::JoinHandle,
};

pub(in crate::local) enum InotifyInitError {
  Errno(Errno),
  Spawn(std::io::Error),
}

pub(in crate::local) fn assemble_event_path(base: &Path, file_name: Option<&CStr>) -> PathBuf {
  match file_name {
    Some(name) => {
      let name_bytes = name.to_bytes();
      let mut pb = PathBuf::with_capacity(base.as_os_str().len() + 1 + name_bytes.len());
      pb.push(base);
      pb.push(OsStr::from_bytes(name_bytes));
      pb
    }
    None => base.to_path_buf(),
  }
}

pub(in crate::local) enum InotifyStep<'a> {
  Event(inotify::Event<'a>),
  Again,
  Err(Errno),
}

pub(in crate::local) fn run_inotify_loop(fd: &OwnedFd, wake_fd: &OwnedFd, shutdown: &AtomicBool, mut on_step: impl FnMut(InotifyStep<'_>) -> ControlFlow<()>) {
  let mut buf = [MaybeUninit::<u8>::uninit(); 16 * 1024];
  'outer: while !shutdown.load(Ordering::Acquire) {
    let mut reader = inotify::Reader::new(fd, &mut buf);
    loop {
      if shutdown.load(Ordering::Acquire) {
        break 'outer;
      }
      let ev = match reader.next() {
        Ok(ev) => ev,
        Err(Errno::INTR) => continue,
        Err(Errno::AGAIN) => {
          let _ = on_step(InotifyStep::Again);
          break;
        }
        Err(e) => {
          if !shutdown.load(Ordering::Acquire) {
            let _ = on_step(InotifyStep::Err(e));
          }
          break 'outer;
        }
      };
      if shutdown.load(Ordering::Acquire) || on_step(InotifyStep::Event(ev)).is_break() {
        break 'outer;
      }
    }
    if shutdown.load(Ordering::Acquire) {
      break;
    }
    loop {
      let mut fds = [PollFd::new(fd, PollFlags::IN), PollFd::new(wake_fd, PollFlags::IN)];
      match poll(&mut fds, None) {
        Ok(_) => {
          if fds[1].revents().contains(PollFlags::IN) || shutdown.load(Ordering::Acquire) {
            break 'outer;
          }
          break;
        }
        Err(Errno::INTR) => {
          if shutdown.load(Ordering::Acquire) {
            break 'outer;
          }
        }
        Err(e) => {
          if !shutdown.load(Ordering::Acquire) {
            let _ = on_step(InotifyStep::Err(e));
          }
          break 'outer;
        }
      }
    }
  }
}

pub(in crate::local) struct InotifyThread {
  pub(in crate::local) fd: Arc<OwnedFd>,
  wake_fd: Arc<OwnedFd>,
  shutdown: Arc<AtomicBool>,
  reader: Option<JoinHandle<()>>,
}

impl InotifyThread {
  pub(in crate::local) fn start<F>(name: &str, shutdown: Arc<AtomicBool>, f: F) -> Result<Self, InotifyInitError>
  where
    F: FnOnce(Arc<OwnedFd>, Arc<OwnedFd>, Arc<AtomicBool>) + Send + 'static,
  {
    let fd = Arc::new(inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).map_err(InotifyInitError::Errno)?);
    let wake_fd = Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).map_err(InotifyInitError::Errno)?);
    let (r_fd, r_wake, r_sh) = (Arc::clone(&fd), Arc::clone(&wake_fd), Arc::clone(&shutdown));
    let reader = std::thread::Builder::new().name(name.into()).spawn(move || f(r_fd, r_wake, r_sh)).map_err(InotifyInitError::Spawn)?;
    Ok(Self { fd, wake_fd, shutdown, reader: Some(reader) })
  }

  pub(in crate::local) fn signal_shutdown(&self) {
    self.shutdown.store(true, Ordering::Release);
    let _ = rustix::io::write(&*self.wake_fd, &1u64.to_ne_bytes());
  }
}

impl Drop for InotifyThread {
  fn drop(&mut self) {
    self.signal_shutdown();
    if let Some(handle) = self.reader.take()
      && handle.thread().id() != std::thread::current().id()
    {
      let _ = handle.join();
    }
  }
}
