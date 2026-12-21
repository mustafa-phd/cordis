use std::time::Duration;

use crate::readers::ReaderError;

pub(super) const READ_STATE_MAX_RETRIES: usize = 5;
pub(super) const READ_STATE_RETRY_BASE_DELAY: Duration = Duration::from_millis(50);

fn is_transient_lock_error(err: &ReaderError) -> bool {
    let ReaderError::Io(io_err) = err else {
        return false;
    };
    if io_err.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        io_err.raw_os_error(),
        Some(libc::EBUSY | libc::EAGAIN | libc::ETXTBSY)
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(io_err.raw_os_error(), Some(32 | 33 | 170)) {
        return true;
    }
    false
}

pub(super) async fn retry_transient_lock<T, F, Fut>(
    max_retries: usize,
    base_delay: Duration,
    mut op: F,
) -> Result<T, ReaderError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, ReaderError>>,
{
    let mut attempt = 0;
    loop {
        match op().await {
            Ok(val) => return Ok(val),
            Err(err) if attempt < max_retries && is_transient_lock_error(&err) => {
                attempt += 1;
                let delay = base_delay.saturating_mul(attempt as u32);
                tokio::time::sleep(delay).await;
            }
            Err(err) => return Err(err),
        }
    }
}
