//! Reaching the daemon: over the system bus on Linux, over a socket of its
//! own on macOS, over a named pipe on Windows. The interface is the same
//! [`crate::DaemonProxy`] on all of them.

use zbus::Connection;

/// Connect to the daemon, or with `session` to a development one started
/// with `portald --session`.
#[cfg(target_os = "linux")]
pub async fn connect(session: bool) -> zbus::Result<Connection> {
    if session {
        Connection::session().await
    } else {
        Connection::system().await
    }
}

/// Connect to the daemon, or with `session` to a development one started
/// with `portald --session`.
#[cfg(target_os = "macos")]
pub async fn connect(session: bool) -> zbus::Result<Connection> {
    let stream = tokio::net::UnixStream::connect(socket_path(session)).await?;
    zbus::connection::Builder::unix_stream(stream)
        .p2p()
        .build()
        .await
}

/// The daemon's socket.
#[cfg(target_os = "macos")]
pub fn socket_path(session: bool) -> std::path::PathBuf {
    if session {
        std::env::temp_dir().join("portald-session.sock")
    } else {
        crate::names::SOCKET_PATH.into()
    }
}

/// Connect to the daemon, or with `session` to a development one started
/// with `portald --session`.
#[cfg(windows)]
pub async fn connect(session: bool) -> zbus::Result<Connection> {
    let stream = crate::pipe::open(&pipe_name(session), !session).await?;
    let first = None;
    zbus::connection::Builder::socket(crate::pipe::Socket { stream, first })
        .p2p()
        .build()
        .await
}

/// The daemon's pipe.
#[cfg(windows)]
pub fn pipe_name(session: bool) -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    if session {
        format!("{}.session.{user}", crate::names::PIPE_NAME)
    } else {
        crate::names::PIPE_NAME.into()
    }
}
