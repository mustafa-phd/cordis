use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::{SocksDnsMode, SocksProxyDescriptor, SocksVersion};

use super::http_connect::{format_host_port, strip_ipv6_brackets};

/// Opens a TCP connection to a SOCKS proxy and completes the SOCKS4/4a or SOCKS5/5h handshake.
pub async fn open_socks_stream(
    proxy: &SocksProxyDescriptor,
    dest_host: &str,
    dest_port: u16,
    timeout: Duration,
) -> Result<TcpStream, io::Error> {
    if proxy.version == SocksVersion::V4 {
        validate_socks4_inputs(proxy, dest_host)?;
    }
    let fut = async {
        let addr = format_host_port(&proxy.host, proxy.port);
        let mut stream = TcpStream::connect(&addr).await?;
        match proxy.version {
            SocksVersion::V4 => negotiate_socks4(&mut stream, proxy, dest_host, dest_port).await?,
            SocksVersion::V5 => negotiate_socks5(&mut stream, proxy, dest_host, dest_port).await?,
        }
        Ok::<TcpStream, io::Error>(stream)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS proxy handshake timeout"))?
}

pub(super) fn validate_socks4_inputs(
    proxy: &SocksProxyDescriptor,
    dest_host: &str,
) -> Result<(), io::Error> {
    let user_bytes = proxy.username.as_deref().unwrap_or("").as_bytes();
    if user_bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SOCKS4 username must not contain NUL bytes",
        ));
    }
    let clean_host = strip_ipv6_brackets(dest_host);
    if clean_host.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SOCKS4 destination host must not contain NUL bytes",
        ));
    }
    Ok(())
}

/// Performs a SOCKS4 or SOCKS4a handshake on `stream`.
pub async fn negotiate_socks4(
    stream: &mut TcpStream,
    proxy: &SocksProxyDescriptor,
    dest_host: &str,
    dest_port: u16,
) -> Result<(), io::Error> {
    validate_socks4_inputs(proxy, dest_host)?;
    let clean_host = strip_ipv6_brackets(dest_host);
    let user_bytes = proxy.username.as_deref().unwrap_or("").as_bytes();
    let (ip_bytes, domain_bytes): ([u8; 4], Option<Vec<u8>>) =
        if let Ok(ipv4) = clean_host.parse::<Ipv4Addr>() {
            (ipv4.octets(), None)
        } else if proxy.dns == SocksDnsMode::Local {
            let resolved = resolve_ipv4(clean_host, dest_port).await?;
            (resolved.octets(), None)
        } else {
            // SOCKS4a: 0.0.0.1 signals a domain name follows the userId NUL terminator.
            ([0, 0, 0, 1], Some(clean_host.as_bytes().to_vec()))
        };

    let mut req =
        Vec::with_capacity(9 + user_bytes.len() + domain_bytes.as_ref().map_or(0, |d| d.len() + 1));
    req.push(0x04);
    req.push(0x01); // CONNECT
    req.extend_from_slice(&dest_port.to_be_bytes());
    req.extend_from_slice(&ip_bytes);
    req.extend_from_slice(user_bytes);
    req.push(0x00);
    if let Some(domain) = domain_bytes {
        req.extend_from_slice(&domain);
        req.push(0x00);
    }

    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut reply = [0u8; 8];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x00 || reply[1] != 0x5a {
        let code = reply[1];
        let reason = socks4_reply_reason(code);
        return Err(io::Error::other(format!(
            "SOCKS4 proxy rejected connection: 0x{code:02x} ({reason})"
        )));
    }
    Ok(())
}

/// Maps a SOCKS4/4a reply status byte to its human-readable reason string.
#[doc(hidden)]
pub fn socks4_reply_reason(code: u8) -> &'static str {
    match code {
        0x5b => "request rejected or failed",
        0x5c => "request rejected because SOCKS server cannot connect to identd on the client",
        0x5d => "request rejected because the client program and identd report different user-ids",
        _ => "unknown error",
    }
}

/// Maps an RFC 1928 SOCKS5 reply field byte (`REP`) to its human-readable reason string.
#[doc(hidden)]
pub fn socks5_reply_reason(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unassigned error",
    }
}

/// Performs a SOCKS5 or SOCKS5h handshake (including optional RFC 1929 auth) on `stream`.
pub async fn negotiate_socks5(
    stream: &mut TcpStream,
    proxy: &SocksProxyDescriptor,
    dest_host: &str,
    dest_port: u16,
) -> Result<(), io::Error> {
    let has_auth = proxy.username.is_some() || proxy.password.is_some();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    stream.flush().await?;

    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply).await?;
    if method_reply[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Invalid SOCKS5 version in greeting reply: {}",
                method_reply[0]
            ),
        ));
    }

    match method_reply[1] {
        0x00 => {}
        0x02 => {
            let u_bytes = proxy.username.as_deref().unwrap_or("").as_bytes();
            let p_bytes = proxy.password.as_deref().unwrap_or("").as_bytes();
            if u_bytes.len() > 255 || p_bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 credentials exceed maximum length",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
            auth_req.push(0x01);
            auth_req.push(u_bytes.len() as u8);
            auth_req.extend_from_slice(u_bytes);
            auth_req.push(p_bytes.len() as u8);
            auth_req.extend_from_slice(p_bytes);
            stream.write_all(&auth_req).await?;
            stream.flush().await?;

            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await?;
            if auth_reply[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 authentication failed",
                ));
            }
        }
        0xff => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 proxy rejected authentication methods",
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("Unsupported SOCKS5 authentication method: {other}"),
            ));
        }
    }

    let clean_host = strip_ipv6_brackets(dest_host);
    let resolved_ip: Option<IpAddr> = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        Some(ip)
    } else if proxy.dns == SocksDnsMode::Local {
        Some(resolve_any_ip(clean_host, dest_port).await?)
    } else {
        None
    };

    let mut connect_req = Vec::with_capacity(6 + clean_host.len());
    connect_req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    match resolved_ip {
        Some(IpAddr::V4(v4)) => {
            connect_req.push(0x01);
            connect_req.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            connect_req.push(0x04);
            connect_req.extend_from_slice(&v6.octets());
        }
        None => {
            let host_bytes = clean_host.as_bytes();
            if host_bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 destination hostname exceeds maximum length",
                ));
            }
            connect_req.push(0x03);
            connect_req.push(host_bytes.len() as u8);
            connect_req.extend_from_slice(host_bytes);
        }
    }
    connect_req.extend_from_slice(&dest_port.to_be_bytes());

    stream.write_all(&connect_req).await?;
    stream.flush().await?;

    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid SOCKS5 version in connect reply: {}", header[0]),
        ));
    }
    if header[1] != 0x00 {
        let code = header[1];
        let reason = socks5_reply_reason(code);
        return Err(io::Error::other(format!(
            "SOCKS5 proxy rejected connection: 0x{code:02x} ({reason})"
        )));
    }

    match header[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut skip = vec![0u8; usize::from(len_buf[0]) + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid SOCKS5 address type: {atyp}"),
            ));
        }
    }

    Ok(())
}

async fn resolve_ipv4(host: &str, port: u16) -> Result<Ipv4Addr, io::Error> {
    let addrs = tokio::net::lookup_host((host, port)).await?;
    for addr in addrs {
        if let IpAddr::V4(v4) = addr.ip() {
            return Ok(v4);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("no IPv4 address found for {host}"),
    ))
}

async fn resolve_any_ip(host: &str, port: u16) -> Result<IpAddr, io::Error> {
    let mut addrs = tokio::net::lookup_host((host, port)).await?;
    addrs.next().map(|a| a.ip()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no address for {host}"),
        )
    })
}
