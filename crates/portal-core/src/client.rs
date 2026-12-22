//! Reaching the daemon: over the system bus on Linux, over a socket of its
//! own on macOS. The interface is the same [`crate::DaemonProxy`] on both.

use zbus::Connection;

/// Connect to the daemon, or with `session` to a development one started
/// with `portald --session`.
#[cfg(not(target_os = "macos"))]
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
