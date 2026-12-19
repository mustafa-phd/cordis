use std::time::Duration;

use ntex::client::Client;
use ntex::http::StatusCode;

/// Structured HTTP error distinguishing URL, header timeout, unreachable host,
/// non-2xx status, body timeout, and dropped body download errors.
#[derive(Debug, Clone)]
pub enum HttpError {
    InvalidUrl(String),
    HeaderTimeout(String),
    Unreachable(String),
    Status {
        status: u16,
        reason: String,
        url: String,
    },
    BodyTimeout(String),
    BodyDownload(String),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl(url) => write!(f, "invalid url {url}"),
            Self::HeaderTimeout(url) => write!(f, "timed out waiting for {url}"),
            Self::Unreachable(url) => write!(f, "unable to reach {url}"),
            Self::Status {
                status,
                reason,
                url,
            } => write!(
                f,
                "request failed with status code {status} {reason} from {url}"
            ),
            Self::BodyTimeout(url) => write!(f, "timed out downloading {url}"),
            Self::BodyDownload(url) => write!(f, "unable to download {url}"),
        }
    }
}

impl std::error::Error for HttpError {}

/// Validates that `url` starts with `http://` or `https://` and has a non-empty host.
pub fn is_valid_http_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    !host_port.is_empty() && !host_port.contains(char::is_whitespace)
}

/// Performs an HTTP GET request using `ntex::http::client::Client` and returns the full response body bytes.
pub async fn get_bytes(url: &str, timeout: Option<Duration>) -> Result<Vec<u8>, HttpError> {
    if !is_valid_http_url(url) {
        return Err(HttpError::InvalidUrl(url.to_string()));
    }

    let client = Client::new();

    let send_fut = client.get(url).send();
    let response = match timeout {
        Some(dur) => match tokio::time::timeout(dur, send_fut).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                if err.to_string().to_ascii_lowercase().contains("timeout") {
                    return Err(HttpError::HeaderTimeout(url.to_string()));
                }
                return Err(HttpError::Unreachable(url.to_string()));
            }
            Err(_) => return Err(HttpError::HeaderTimeout(url.to_string())),
        },
        None => match send_fut.await {
            Ok(resp) => resp,
            Err(err) => {
                if err.to_string().to_ascii_lowercase().contains("timeout") {
                    return Err(HttpError::HeaderTimeout(url.to_string()));
                }
                return Err(HttpError::Unreachable(url.to_string()));
            }
        },
    };

    let status = response.status();
    if !status.is_success() {
        let reason = status.canonical_reason().unwrap_or("").to_string();
        return Err(HttpError::Status {
            status: status.as_u16(),
            reason,
            url: url.to_string(),
        });
    }

    if status == StatusCode::NO_CONTENT {
        return Ok(Vec::new());
    }

    // Allow up to 128 MiB for template tarballs.
    let body_fut = response.body().limit(128 * 1024 * 1024);
    let body = match timeout {
        Some(dur) => match tokio::time::timeout(dur, body_fut).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => return Err(HttpError::BodyDownload(url.to_string())),
            Err(_) => return Err(HttpError::BodyTimeout(url.to_string())),
        },
        None => match body_fut.await {
            Ok(bytes) => bytes,
            Err(_) => return Err(HttpError::BodyDownload(url.to_string())),
        },
    };

    Ok(body.to_vec())
}
