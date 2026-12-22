//! `portald`: owns the VPN connection. Runs as root under systemd on the
//! system bus (Linux), under launchd with a socket of its own (macOS), or as
//! a service with a named pipe (Windows); `--session --mock` runs it as a
//! normal user for UI work.

mod backend;
mod blocking;
mod dbus;
mod dns;
mod firewall;
mod gateway;
#[cfg(any(target_os = "macos", windows, test))]
mod ipc;
#[cfg(target_os = "macos")]
mod macos;
mod manager;
mod profiles;
mod split;
mod update;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::Arc;

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;
use clap::Parser;
#[cfg(target_os = "linux")]
use portal_core::names::{BUS_NAME, OBJECT_PATH};
use tokio::sync::mpsc;
use tracing::{info, warn};
#[cfg(target_os = "linux")]
use zbus::object_server::SignalEmitter;

use crate::backend::{Backend, Mock, OpenVpn};
use crate::dbus::{Auth, DaemonIface};
use crate::manager::{Manager, Notice, Platform, Shared};
use crate::profiles::ProfileStore;

#[cfg(target_os = "linux")]
mod defaults {
    pub const OPENVPN: &str = "/usr/sbin/openvpn";
    pub const STATE: &str = "/var/lib/portald";
    pub const RUNTIME: &str = "/run/portald";
    pub const CACHE: &str = "/var/cache/portald";
}

#[cfg(target_os = "macos")]
mod defaults {
    /// Ours: macOS has none, and Homebrew's could be replaced by any program
    /// the user runs.
    pub const OPENVPN: &str =
        "/Library/PrivilegedHelperTools/io.github.alimohammad0816.Portal/openvpn";
    pub const STATE: &str = "/var/db/portald";
    pub const RUNTIME: &str = "/var/run/portald";
    pub const CACHE: &str = "/var/db/portald/cache";
}

/// Everything is where the installer put it.
#[cfg(windows)]
mod defaults {
    use std::path::PathBuf;
    use std::sync::LazyLock;

    use crate::windows::{data_dir, install_dir};

    pub static OPENVPN: LazyLock<PathBuf> =
        LazyLock::new(|| install_dir().join("openvpn").join("openvpn.exe"));
    pub static STATE: LazyLock<PathBuf> = LazyLock::new(data_dir);
    pub static RUNTIME: LazyLock<PathBuf> = LazyLock::new(|| data_dir().join("run"));
    pub static CACHE: LazyLock<PathBuf> = LazyLock::new(|| data_dir().join("cache"));
}

#[derive(Parser, Debug)]
#[command(version, about = "Portal VPN daemon")]
struct Args {
    /// Use the session bus instead of the system bus (development).
    #[arg(long)]
    session: bool,
    /// Simulate connections instead of running OpenVPN (development).
    #[arg(long)]
    mock: bool,
    /// Where profiles are stored.
    #[arg(long, env = "STATE_DIRECTORY")]
    state_dir: Option<PathBuf>,
    /// Where management sockets live.
    #[arg(long, env = "RUNTIME_DIRECTORY")]
    runtime_dir: Option<PathBuf>,
    /// Where verified update packages are staged.
    #[arg(long, env = "CACHE_DIRECTORY")]
    cache_dir: Option<PathBuf>,
    /// OpenVPN binary.
    #[arg(long)]
    openvpn: Option<PathBuf>,
    #[cfg(windows)]
    #[command(subcommand)]
    command: Option<Command>,
}

#[cfg(windows)]
#[derive(clap::Subcommand, Debug, Clone, Copy)]
enum Command {
    /// Run as the Windows service.
    Service,
    /// Set up the service, drivers and network adapters (the installer
    /// does this).
    Install,
    /// Stop the service, for replacing its files.
    Stop,
    /// Take out everything `install` set up.
    Uninstall {
        /// Remove profiles and settings too.
        #[arg(long)]
        purge: bool,
    },
}

fn owned(p: &std::path::Path) -> PathBuf {
    p.to_path_buf()
}

fn user_dir(env: &str, fallback: &str) -> PathBuf {
    std::env::var_os(env)
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(fallback)))
        .unwrap_or_else(std::env::temp_dir)
}

fn log_filter() -> tracing_subscriber::EnvFilter {
    tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "portald=info".into())
}

#[cfg(windows)]
fn main() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Some(Command::Service) => windows::service::run(serve),
        Some(Command::Install) => noted(
            windows::setup::install(),
            &windows::data_dir().join("install.log"),
        ),
        Some(Command::Stop) => windows::setup::stop_service(),
        Some(Command::Uninstall { purge }) => noted(
            windows::setup::uninstall(purge),
            &std::env::temp_dir().join("portal-uninstall.log"),
        ),
        None => {
            tracing_subscriber::fmt()
                .with_env_filter(log_filter())
                .with_target(false)
                .init();
            let (_stop, stopped) = tokio::sync::oneshot::channel();
            start(args, stopped)
        }
    }
}

/// Keep the reason of a failure: the installer has no place to show it.
#[cfg(windows)]
fn noted(result: Result<()>, log: &std::path::Path) -> Result<()> {
    if let Err(e) = &result {
        let _ = std::fs::write(log, format!("{e:#}\r\n"));
    }
    result
}

/// The service's own `main`.
#[cfg(windows)]
fn serve(stopped: tokio::sync::oneshot::Receiver<()>) -> Result<()> {
    let args = Args::parse();
    let log = windows::log::LogFile::open(&windows::data_dir().join("portald.log"))?;
    tracing_subscriber::fmt()
        .with_env_filter(log_filter())
        .with_target(false)
        .with_ansi(false)
        .with_writer(move || log.clone())
        .init();
    start(args, stopped)
}

#[cfg(windows)]
fn start(args: Args, stopped: tokio::sync::oneshot::Receiver<()>) -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(args, async move {
            if stopped.await.is_err() {
                // Not a service.
                std::future::pending::<()>().await;
            }
        }))
}

#[cfg(unix)]
fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(log_filter())
        .with_target(false)
        // launchd writes our output to a file.
        .with_ansi(cfg!(target_os = "linux") || std::io::stdout().is_terminal())
        .init();

    let args = Args::parse();
    #[cfg(target_os = "macos")]
    if !args.session {
        macos::join_group()?;
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate())?;
            run(args, async move {
                term.recv().await;
            })
            .await
        })
}

/// Run until `stopped` or Ctrl+C.
async fn run(args: Args, stopped: impl Future<Output = ()>) -> Result<()> {
    let (state_dir, runtime_dir, cache_dir) = if args.session {
        (
            args.state_dir
                .unwrap_or_else(|| user_dir("XDG_DATA_HOME", ".local/share").join("portald")),
            args.runtime_dir
                .unwrap_or_else(|| user_dir("XDG_RUNTIME_DIR", ".cache").join("portald")),
            args.cache_dir
                .unwrap_or_else(|| user_dir("XDG_CACHE_HOME", ".cache").join("portald")),
        )
    } else {
        (
            args.state_dir
                .unwrap_or_else(|| owned(defaults::STATE.as_ref())),
            args.runtime_dir
                .unwrap_or_else(|| owned(defaults::RUNTIME.as_ref())),
            args.cache_dir
                .unwrap_or_else(|| owned(defaults::CACHE.as_ref())),
        )
    };
    info!("portald {}", update::current_version());

    #[cfg(target_os = "macos")]
    if !args.session {
        macos::private_dirs(&[&state_dir, &runtime_dir, &cache_dir])?;
        macos::clean_up();
        tokio::spawn(macos::trim_log());
    }

    #[cfg(windows)]
    if !args.session {
        std::fs::create_dir_all(&runtime_dir)?;
        windows::clean_up(&runtime_dir);
    }

    let store = ProfileStore::open(state_dir.join("profiles"))?;
    let backend: Arc<dyn Backend> = if args.mock {
        warn!("mock backend: connections are simulated");
        Arc::new(Mock)
    } else {
        let openvpn = args
            .openvpn
            .unwrap_or_else(|| owned(defaults::OPENVPN.as_ref()));
        Arc::new(OpenVpn::new(openvpn, runtime_dir))
    };

    let (notice_tx, notice_rx) = mpsc::unbounded_channel();
    let platform = Platform {
        system: !args.session,
        settings_path: state_dir.join("settings.json"),
        geoip_dir: cache_dir.join("geoip"),
        blocklist_dir: cache_dir.join("blocklists"),
    };
    let mgr = Manager::spawn(store, backend, notice_tx, platform);
    publish(args.session, mgr.clone(), cache_dir, notice_rx).await?;

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = stopped => {}
    }
    info!("shutting down");
    let handle = mgr.lock().await.begin_disconnect();
    if let Some(h) = handle {
        h.stop().await;
    }
    mgr.lock().await.shutdown();
    Ok(())
}

/// Offer the manager to clients on the bus.
#[cfg(target_os = "linux")]
async fn publish(
    session: bool,
    mgr: Shared,
    cache_dir: PathBuf,
    mut notices: mpsc::UnboundedReceiver<Notice>,
) -> Result<()> {
    let auth = if session { Auth::Anyone } else { Auth::Polkit };
    let iface = DaemonIface {
        mgr,
        auth,
        cache_dir,
    };
    let builder = if session {
        zbus::connection::Builder::session()?
    } else {
        zbus::connection::Builder::system()?
    };
    let conn = builder
        .name(BUS_NAME)?
        .serve_at(OBJECT_PATH, iface)?
        .build()
        .await
        .context("connecting to D-Bus (is the bus policy installed?)")?;
    info!(
        "listening on the {} bus as {BUS_NAME}",
        if session { "session" } else { "system" }
    );
    tokio::spawn(async move {
        let Ok(emitter) = SignalEmitter::new(&conn, OBJECT_PATH) else {
            return;
        };
        while let Some(n) = notices.recv().await {
            if let Err(e) = n.emit(&emitter).await {
                warn!("emitting signal: {e}");
            }
        }
    });
    Ok(())
}

/// Offer the manager to clients on our socket or pipe.
#[cfg(any(target_os = "macos", windows))]
async fn publish(
    session: bool,
    mgr: Shared,
    cache_dir: PathBuf,
    mut notices: mpsc::UnboundedReceiver<Notice>,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    let path = portal_core::client::socket_path(session);
    #[cfg(windows)]
    let path = portal_core::client::pipe_name(session);
    let listener = ipc::listen(&path)?;
    info!("listening on {path:?}");
    let (tx, _) = tokio::sync::broadcast::channel(256);
    let all = tx.clone();
    tokio::spawn(async move {
        while let Some(n) = notices.recv().await {
            // Fails while nobody listens, which is fine.
            let _ = all.send(n);
        }
    });
    tokio::spawn(ipc::serve(listener, tx, move |peer| DaemonIface {
        mgr: mgr.clone(),
        auth: if session {
            Auth::Anyone
        } else {
            Auth::Peer(peer)
        },
        cache_dir: cache_dir.clone(),
    }));
    Ok(())
}
