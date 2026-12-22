//! macOS and Windows have no system bus, so clients talk to the daemon
//! directly: the same D-Bus interface, spoken over a Unix socket or a named
//! pipe with one peer per connection. The kernel says which user is on the
//! other end.

use std::time::Duration;
#[cfg(unix)]
use std::{os::unix::fs::PermissionsExt, path::Path};

use anyhow::{Context, Result};
use futures_util::StreamExt;
use portal_core::names::OBJECT_PATH;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast;
use tracing::{debug, warn};
use zbus::object_server::SignalEmitter;

use crate::dbus::DaemonIface;
use crate::manager::Notice;
#[cfg(windows)]
use crate::windows::{peer::Peer, wide};

/// Clients at once; the app and a few terminals need far less.
const MAX_CLIENTS: usize = 64;
/// How long a client may take to introduce itself.
const HANDSHAKE: Duration = Duration::from_secs(5);

/// Listen on `path`, replacing a socket an earlier run left behind. Every
/// user may connect; `iface` decides by user id what they can do.
#[cfg(unix)]
pub fn listen(path: &Path) -> Result<UnixListener> {
    let _ = std::fs::remove_file(path);
    let listener =
        UnixListener::bind(path).with_context(|| format!("listening on {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

#[cfg(unix)]
pub async fn serve(
    listener: UnixListener,
    notices: broadcast::Sender<Notice>,
    iface: impl Fn(u32) -> DaemonIface,
) {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CLIENTS));
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                warn!("accepting a client: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let (Ok(slot), Ok(peer)) = (slots.clone().try_acquire_owned(), stream.peer_cred()) else {
            debug!("refusing a client");
            continue;
        };
        let (iface, rx) = (iface(peer.uid()), notices.subscribe());
        tokio::spawn(async move {
            let builder = zbus::connection::Builder::unix_stream(stream);
            if let Err(e) = client(builder, iface, rx).await {
                debug!("client: {e:#}");
            }
            drop(slot);
        });
    }
}

/// The daemon's end of a pipe, waiting for a client.
#[cfg(windows)]
pub struct Listener {
    name: String,
    next: NamedPipeServer,
}

/// Listen on the pipe `name`, which nobody else may be doing. Every user of
/// this computer may connect; `iface` decides by who they are what they can
/// do.
#[cfg(windows)]
pub fn listen(name: &str) -> Result<Listener> {
    let next = instance(name, true).with_context(|| format!("listening on {name}"))?;
    Ok(Listener {
        name: name.to_string(),
        next,
    })
}

/// Another server end of the pipe.
#[cfg(windows)]
fn instance(name: &str, first: bool) -> std::io::Result<NamedPipeServer> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    // Everything for whoever runs the daemon, the system and
    // administrators; for logged-in users what a client needs.
    let access = portal_core::pipe::CLIENT_ACCESS;
    let sddl = wide(format!(
        "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)(A;;{access:#x};;;AU)"
    ));
    let mut sd = std::ptr::null_mut();
    // SAFETY: the descriptor is freed after its last use.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let pipe = ServerOptions::new()
            .first_pipe_instance(first)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast());
        LocalFree(sd);
        pipe
    }
}

#[cfg(windows)]
pub async fn serve(
    mut listener: Listener,
    notices: broadcast::Sender<Notice>,
    iface: impl Fn(Peer) -> DaemonIface + Clone + Send + Sync + 'static,
) {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CLIENTS));
    loop {
        // Waits for a free slot first: until there is one, clients are told
        // that the pipe is busy.
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        let connected = listener.next.connect().await;
        let next = loop {
            match instance(&listener.name, false) {
                Ok(p) => break p,
                Err(e) => {
                    warn!("opening another pipe: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        };
        let mut pipe = std::mem::replace(&mut listener.next, next);
        if let Err(e) = connected {
            debug!("accepting a client: {e}");
            continue;
        }
        let (iface, rx) = (iface.clone(), notices.subscribe());
        tokio::spawn(async move {
            let r = async {
                use tokio::io::AsyncReadExt;
                let first = tokio::time::timeout(HANDSHAKE, pipe.read_u8()).await??;
                let iface = iface(Peer::of(&pipe)?);
                let socket = portal_core::pipe::Socket {
                    stream: pipe,
                    first: Some(first),
                };
                let builder = zbus::connection::Builder::socket(socket);
                client(builder, iface, rx).await
            };
            if let Err(e) = r.await {
                debug!("client: {e:#}");
            }
            drop(slot);
        });
    }
}

/// Serve one client until it leaves.
async fn client(
    builder: zbus::connection::Builder<'_>,
    iface: DaemonIface,
    mut notices: broadcast::Receiver<Notice>,
) -> Result<()> {
    let build = builder
        .server(zbus::Guid::generate())?
        .p2p()
        .serve_at(OBJECT_PATH, iface)?
        .build();
    let conn = tokio::time::timeout(HANDSHAKE, build).await??;
    let emitter = SignalEmitter::new(&conn, OBJECT_PATH)?;
    // Ends with the connection. The calls themselves are answered by zbus.
    let mut incoming = zbus::MessageStream::from(&conn);
    loop {
        tokio::select! {
            m = incoming.next() => match m {
                Some(Ok(_)) => {}
                _ => return Ok(()),
            },
            n = notices.recv() => match n {
                Ok(n) => n.emit(&emitter).await?,
                // A client that can't keep up misses some.
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use portal_core::{DaemonProxy, Status};
    use tokio::sync::mpsc;

    use super::*;
    use crate::backend::Mock;
    use crate::dbus::Auth;
    use crate::manager::{Manager, Platform};
    use crate::profiles::ProfileStore;

    #[tokio::test]
    async fn clients_call_and_hear_the_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let platform = Platform {
            system: false,
            settings_path: dir.path().join("settings.json"),
            geoip_dir: dir.path().join("geoip"),
            blocklist_dir: dir.path().join("blocklists"),
        };
        let store = ProfileStore::open(dir.path().join("profiles")).unwrap();
        let mgr = Manager::spawn(store, Arc::new(Mock), tx, platform);
        let (notices, _) = broadcast::channel(64);
        let all = notices.clone();
        tokio::spawn(async move {
            while let Some(n) = rx.recv().await {
                let _ = all.send(n);
            }
        });
        #[cfg(unix)]
        let path = dir.path().join("portald.sock");
        #[cfg(windows)]
        let path = format!(r"\\.\pipe\portal-test-{}", std::process::id());
        let listener = listen(&path).unwrap();
        #[cfg(windows)]
        assert!(listen(&path).is_err(), "only one may answer");
        let cache_dir = dir.path().to_path_buf();
        tokio::spawn(serve(listener, notices.clone(), move |peer| {
            // SAFETY: always succeeds.
            #[cfg(unix)]
            assert_eq!(peer, unsafe { libc::getuid() });
            #[cfg(windows)]
            assert!(peer.may_control(), "{peer}");
            DaemonIface {
                mgr: mgr.clone(),
                auth: Auth::Anyone,
                cache_dir: cache_dir.clone(),
            }
        }));

        let connect = || async {
            #[cfg(unix)]
            let builder = {
                let s = UnixStream::connect(&path).await.unwrap();
                zbus::connection::Builder::unix_stream(s)
            };
            #[cfg(windows)]
            let builder = {
                let (stream, first) = (portal_core::pipe::open(&path, false).await, None);
                zbus::connection::Builder::socket(portal_core::pipe::Socket {
                    stream: stream.unwrap(),
                    first,
                })
            };
            builder.p2p().build().await.unwrap()
        };
        let (a, b) = (connect().await, connect().await);
        let (app, cli) = (
            DaemonProxy::new(&a).await.unwrap(),
            DaemonProxy::new(&b).await.unwrap(),
        );
        assert_eq!(app.version().await.unwrap(), env!("CARGO_PKG_VERSION"));
        let mut changes = app.receive_status_changed().await.unwrap();

        // One client acts, the other hears of it.
        let p = cli
            .import_profile("de.ovpn", "client\nremote de.example 1194\n")
            .await
            .unwrap();
        let p: portal_core::Profile = serde_json::from_str(&p).unwrap();
        cli.connect(&p.id, "{}").await.unwrap();
        let heard = tokio::time::timeout(Duration::from_secs(5), changes.next())
            .await
            .unwrap()
            .unwrap();
        let s: Status = serde_json::from_str(heard.args().unwrap().status()).unwrap();
        assert_eq!(s.profile_id.as_deref(), Some(p.id.as_str()));

        // Open files travel along; this one isn't a signed package.
        #[cfg(unix)]
        {
            let file = std::fs::File::open(dir.path()).unwrap();
            let err = cli.install_update((&file).into(), "").await.unwrap_err();
            assert!(err.to_string().contains("regular file"), "{err}");
        }
        #[cfg(windows)]
        {
            let err = cli.install_update(b"MZ", "").await.unwrap_err();
            assert!(err.to_string().contains("signature"), "{err}");
        }

        // A client that left doesn't hold up the others.
        drop((app, changes, a));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(notices.receiver_count(), 1);
        cli.disconnect().await.unwrap();
    }
}
