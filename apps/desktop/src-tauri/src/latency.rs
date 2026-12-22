//! Rough round-trip time to a VPN server, for the location list.
//!
//! TCP servers: time a TCP handshake to the server's port. UDP servers don't
//! answer anything we can send without speaking OpenVPN, so use ICMP via the
//! system `ping`, which is setuid/cap-enabled on Ubuntu, or on Windows the
//! call behind it.

use std::time::{Duration, Instant};

use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::process::Command;

const TIMEOUT: Duration = Duration::from_secs(2);
/// The same for `ping -W`: seconds, but milliseconds on macOS.
#[cfg(unix)]
const WAIT: &str = if cfg!(target_os = "macos") {
    "2000"
} else {
    "2"
};

pub async fn probe(host: &str, port: u16, proto: &str) -> Option<u32> {
    if host.is_empty() || host.starts_with('-') || host.len() > 253 {
        return None;
    }
    if proto == "tcp" {
        tcp(host, port).await
    } else {
        icmp(host).await
    }
}

async fn tcp(host: &str, port: u16) -> Option<u32> {
    let start = Instant::now();
    let fut = TcpStream::connect((host, port));
    match tokio::time::timeout(TIMEOUT, fut).await {
        Ok(Ok(_)) => Some(start.elapsed().as_millis() as u32),
        _ => None,
    }
}

#[cfg(windows)]
async fn icmp(host: &str) -> Option<u32> {
    let mut found = tokio::time::timeout(TIMEOUT, tokio::net::lookup_host((host, 0)))
        .await
        .ok()?
        .ok()?;
    let ip = found.find_map(|a| match a.ip() {
        std::net::IpAddr::V4(ip) => Some(ip),
        std::net::IpAddr::V6(_) => None,
    })?;
    tauri::async_runtime::spawn_blocking(move || echo(ip))
        .await
        .ok()?
}

#[cfg(windows)]
fn echo(ip: std::net::Ipv4Addr) -> Option<u32> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IP_SUCCESS, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };
    let data = *b"portal latency check";
    // Room for a reply, its data, and an error message.
    let mut buf = [0u64; 32];
    // SAFETY: the buffers are as long as the call is told; a reply is only
    // read when there is one.
    unsafe {
        let icmp = IcmpCreateFile();
        if icmp == INVALID_HANDLE_VALUE {
            return None;
        }
        let replies = IcmpSendEcho(
            icmp,
            u32::from(ip).to_be(),
            data.as_ptr().cast(),
            data.len() as u16,
            std::ptr::null(),
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            TIMEOUT.as_millis() as u32,
        );
        IcmpCloseHandle(icmp);
        let reply = &*buf.as_ptr().cast::<ICMP_ECHO_REPLY>();
        (replies > 0 && reply.Status == IP_SUCCESS).then_some(reply.RoundTripTime)
    }
}

#[cfg(unix)]
async fn icmp(host: &str) -> Option<u32> {
    let out = tokio::time::timeout(
        TIMEOUT + Duration::from_millis(500),
        Command::new("ping")
            .args(["-c", "1", "-n", "-W", WAIT, "--", host])
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_ping(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(any(unix, test))]
fn parse_ping(text: &str) -> Option<u32> {
    let at = text.find("time=")? + 5;
    let rest = &text[at..];
    let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
    let ms: f64 = rest[..end].parse().ok()?;
    Some(ms.round() as u32)
}

#[cfg(test)]
mod tests {
    use super::parse_ping;

    #[test]
    fn parses_ping_output() {
        let out = "PING x (1.2.3.4) 56(84) bytes of data.\n64 bytes from 1.2.3.4: icmp_seq=1 ttl=55 time=48.3 ms\n";
        assert_eq!(parse_ping(out), Some(48));
        assert_eq!(parse_ping("no reply"), None);
    }
}
