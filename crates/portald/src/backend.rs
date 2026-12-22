//! Running one VPN session. [`OpenVpn`] drives a real `openvpn` process over
//! its management socket; [`Mock`] simulates one so the GUI can be developed
//! and tested without root.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
#[cfg(windows)]
use portal_core::names::TAP_IFACE;
use portal_core::names::TUNNEL_IFACE;
use portal_core::{InputKind, InputRequest};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::{Notify, mpsc, oneshot};
use tracing::{debug, warn};

/// What a session reports back to the manager.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// OpenVPN state change (`>STATE:`).
    State {
        name: String,
        tunnel_ip: Option<String>,
        server_ip: Option<String>,
    },
    /// Cumulative byte counters (`>BYTECOUNT:`).
    Bytes {
        rx: u64,
        tx: u64,
    },
    Log(String),
    /// The addresses OpenVPN is about to try.
    #[cfg_attr(not(windows), allow(dead_code))]
    Remotes(Vec<std::net::IpAddr>),
    /// Something went wrong; the session is about to end.
    Fatal(String),
    /// The tunnel's DNS was configured (or failed to be). Sent by the
    /// manager's own DNS task, not by a backend.
    DnsApplied {
        servers: Vec<String>,
        /// The physical network's resolvers, for split DNS.
        direct: Vec<std::net::IpAddr>,
        result: Result<(), String>,
    },
    /// The machine's routes changed (split tunneling's watcher).
    RoutesChanged,
    /// The physical network's resolvers after such a change.
    DirectDns(Vec<std::net::IpAddr>),
    /// Country IP ranges were loaded (manager's own task).
    GeoLoaded {
        countries: Vec<String>,
        networks: Vec<String>,
    },
    /// A blocklist was loaded, or failed to (manager's own task).
    BlocklistLoaded {
        id: String,
        result: Result<crate::blocking::Loaded, String>,
    },
    /// OpenVPN wants something we weren't given. With `live` the session
    /// keeps waiting for [`SessionHandle::answer`]; otherwise it is ending
    /// and has to be started again with the answer. `crv1` carries a
    /// dynamic challenge's state id and username for that restart.
    NeedsInput {
        request: InputRequest,
        live: bool,
        crv1: Option<(String, String)>,
    },
    /// The server wants the user to sign in on this web page.
    AuthUrl(String),
    /// The session is over.
    Exited,
}

pub type Credentials = portal_core::Secrets;

/// What to run.
#[derive(Debug, Clone, Default)]
pub struct Launch {
    /// Full config text (sanitized profile plus the app's additions).
    pub config: String,
    /// Extra command-line options.
    pub args: Vec<String>,
    /// Turn off data channel offload, where OpenVPN has it.
    pub disable_dco: bool,
}

pub struct SessionHandle {
    stop: Option<oneshot::Sender<()>>,
    done: oneshot::Receiver<()>,
    input: Option<mpsc::UnboundedSender<String>>,
}

impl SessionHandle {
    /// Send the answer to a pending challenge (`>INFOMSG:CR_TEXT`).
    pub fn answer(&self, response: &str) -> bool {
        self.input.as_ref().is_some_and(|tx| {
            tx.send(format!("cr-response {}\n", base64(response.as_bytes())))
                .is_ok()
        })
    }

    /// Ask the session to end and wait until it has, up to a few seconds.
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(8), &mut self.done).await;
    }
}

pub type EventTx = mpsc::UnboundedSender<(u64, Event)>;

/// OpenVPN confirms a command at once, unless it's busy.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(1);
/// How often it's reminded, before the next command goes out regardless.
const COMMAND_TRIES: u32 = 5;
/// How long OpenVPN gets to act on a management `signal SIGTERM`.
const STOP_GRACE: Duration = Duration::from_secs(3);
/// And then on a real SIGTERM, before it's killed.
#[cfg(unix)]
const KILL_GRACE: Duration = Duration::from_secs(2);

pub trait Backend: Send + Sync {
    fn start(
        &self,
        seq: u64,
        launch: Launch,
        creds: Credentials,
        events: EventTx,
    ) -> Result<SessionHandle>;
}

// ---------------------------------------------------------------- OpenVPN --

pub struct OpenVpn {
    pub binary: PathBuf,
    pub runtime_dir: PathBuf,
    /// OpenVPN 2.7+ runs its own DNS hook unless told not to; we configure
    /// DNS ourselves.
    pub disable_dns_updown: bool,
    /// OpenVPN 2.6+ knows `--disable-dco`.
    pub has_dco: bool,
}

impl OpenVpn {
    pub fn new(binary: PathBuf, runtime_dir: PathBuf) -> Self {
        let help = std::process::Command::new(&binary)
            .arg("--help")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        Self {
            binary,
            runtime_dir,
            disable_dns_updown: help.contains("--dns-updown"),
            has_dco: help.contains("--disable-dco"),
        }
    }
}

/// How to start OpenVPN for one session.
struct Run {
    binary: PathBuf,
    config: PathBuf,
    dev_type: String,
    args: Vec<String>,
    disable_dns_updown: bool,
    disable_dco: bool,
}

impl Run {
    fn spawn(&self, door: &Door, dco: bool) -> Result<Child> {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("--config").arg(&self.config);
        // Options after --config override the profile's: a fixed device
        // name lets the firewall and DNS find the tunnel.
        cmd.args(["--dev", TUNNEL_IFACE, "--dev-type", &self.dev_type]);
        if cfg!(target_os = "macos") {
            // Without this it takes the first free number.
            cmd.args(["--dev-node", TUNNEL_IFACE]);
        }
        #[cfg(windows)]
        {
            // Each kind of adapter has its own driver.
            cmd.args(["--dev-node", if dco { TUNNEL_IFACE } else { TAP_IFACE }]);
            // OpenVPN would set the DNS itself; we do that, by what its log
            // says was pushed.
            for option in ["dhcp-option", "dns ", "block-outside-dns", "register-dns"] {
                cmd.args(["--pull-filter", "ignore", option]);
            }
            cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        }
        if self.disable_dns_updown {
            cmd.args(["--dns-updown", "disable"]);
        }
        if self.disable_dco || (cfg!(windows) && !dco) {
            cmd.arg("--disable-dco");
        }
        cmd.args(&self.args);
        cmd.arg("--management")
            .args(door.address())
            .args(["--management-hold", "--management-query-passwords"])
            .args(["--auth-retry", "none", "--auth-nocache"])
            .args(["--verb", "3", "--suppress-timestamps"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = cmd
            .spawn()
            .with_context(|| format!("starting {}", self.binary.display()))?;
        #[cfg(windows)]
        if let Some(h) = child.raw_handle() {
            crate::windows::job::adopt(h);
        }
        Ok(child)
    }
}

/// Where the daemon and OpenVPN meet to talk: a socket in a private folder
/// that OpenVPN listens on.
#[cfg(unix)]
struct Door(PathBuf);

#[cfg(unix)]
impl Door {
    fn open(dir: &std::path::Path, seq: u64) -> Result<Door> {
        let path = dir.join(format!("mgmt-{seq}.sock"));
        let _ = std::fs::remove_file(&path);
        Ok(Door(path))
    }

    fn address(&self) -> [std::ffi::OsString; 2] {
        [self.0.clone().into(), "unix".into()]
    }

    async fn meet(&self, child: &mut Child) -> Result<UnixStream> {
        for _ in 0..100 {
            if let Ok(s) = UnixStream::connect(&self.0).await {
                return Ok(s);
            }
            check_running(child)?;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        anyhow::bail!("OpenVPN did not open its management socket")
    }
}

#[cfg(unix)]
impl Drop for Door {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Where the daemon and OpenVPN meet to talk. On Windows OpenVPN only knows
/// TCP, which any program could use, so the daemon does the listening and
/// looks at who called.
#[cfg(windows)]
struct Door(tokio::net::TcpListener);

#[cfg(windows)]
impl Door {
    fn open(_dir: &std::path::Path, _seq: u64) -> Result<Door> {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        Ok(Door(tokio::net::TcpListener::from_std(listener)?))
    }

    fn address(&self) -> [std::ffi::OsString; 3] {
        let port = self.0.local_addr().map(|a| a.port()).unwrap_or_default();
        [
            "127.0.0.1".into(),
            port.to_string().into(),
            "--management-client".into(),
        ]
    }

    async fn meet(&self, child: &mut Child) -> Result<tokio::net::TcpStream> {
        for _ in 0..200 {
            let wait = Duration::from_millis(50);
            if let Ok(caller) = tokio::time::timeout(wait, self.0.accept()).await {
                let (stream, peer) = caller?;
                let us = stream.local_addr()?;
                let caller = crate::windows::iphlp::connections()?
                    .into_iter()
                    .find(|c| c.local == peer && c.peer == us);
                if caller.is_some_and(|c| Some(c.pid) == child.id()) {
                    return Ok(stream);
                }
                warn!("refusing a program that isn't OpenVPN");
                continue;
            }
            check_running(child)?;
        }
        anyhow::bail!("OpenVPN did not open its management connection")
    }
}

fn check_running(child: &mut Child) -> Result<()> {
    if let Some(status) = child.try_wait()? {
        anyhow::bail!("OpenVPN exited before it was ready ({status}). Check the log for details.");
    }
    Ok(())
}

/// What OpenVPN's log says about data channel offload. Some options rule it
/// out, and only OpenVPN knows which. Elsewhere it goes on without; on
/// Windows that takes another adapter, so it's started again.
#[derive(Default)]
struct Offload {
    /// The options have been looked at.
    ready: Notify,
    refused: Notify,
}

impl Offload {
    fn read(&self, line: &str) {
        if line.starts_with("library versions:") {
            self.ready.notify_one();
        }
        let line = line.to_ascii_lowercase();
        if line.contains("data channel offload") && line.contains("disabl") {
            self.refused.notify_one();
        }
    }
}

/// Pass OpenVPN's output on as log lines.
fn forward_log(
    from: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    seq: u64,
    events: &EventTx,
    offload: Arc<Offload>,
) {
    let events = events.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(from).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            offload.read(&line);
            let _ = events.send((seq, Event::Log(line)));
        }
    });
}

impl Backend for OpenVpn {
    fn start(
        &self,
        seq: u64,
        launch: Launch,
        creds: Credentials,
        events: EventTx,
    ) -> Result<SessionHandle> {
        // Again, right before it matters: the profile may have been saved by
        // a version that let more through.
        let portal_core::ovpn::ParsedConfig {
            dev_type,
            sanitized: config,
            ..
        } = portal_core::ovpn::sanitize(&launch.config).context("This profile can't be used")?;
        std::fs::create_dir_all(&self.runtime_dir)
            .with_context(|| format!("creating {}", self.runtime_dir.display()))?;
        let door = Door::open(&self.runtime_dir, seq)?;
        if cfg!(target_os = "macos") && dev_type == "tap" {
            anyhow::bail!("This profile needs a bridged (tap) tunnel, which macOS doesn't have.");
        }
        if launch.disable_dco && !self.has_dco {
            let _ = events.send((
                seq,
                Event::Log("This OpenVPN has no DCO; nothing to turn off.".into()),
            ));
        }
        // Without it, Windows needs the other adapter.
        let mut dco = self.has_dco && !launch.disable_dco && dev_type != "tap";
        let run = Run {
            binary: self.binary.clone(),
            config: self.runtime_dir.join(format!("session-{seq}.ovpn")),
            dev_type,
            args: launch.args,
            disable_dns_updown: self.disable_dns_updown,
            disable_dco: launch.disable_dco && self.has_dco,
        };
        #[cfg(windows)]
        let runtime_dir = self.runtime_dir.clone();

        let (stop_tx, mut stop_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let (input_tx, mut input_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let finish = |events: &EventTx, done_tx: oneshot::Sender<()>| {
                let _ = events.send((seq, Event::Exited));
                let _ = done_tx.send(());
            };
            // Resolve the servers' names here, quickly and all at once:
            // OpenVPN tries one name at a time and a resolver that doesn't
            // answer costs it 20 seconds each, during which it can't even
            // be told to stop.
            let text = tokio::select! {
                text = pin_remote_hosts(config, seq, &events) => text,
                _ = &mut stop_rx => return finish(&events, done_tx),
            };
            #[cfg(windows)]
            let text = {
                let remotes = tokio::select! {
                    ips = remote_addresses(&text) => ips,
                    _ = &mut stop_rx => return finish(&events, done_tx),
                };
                crate::windows::remember_servers(&runtime_dir, &remotes);
                crate::windows::ready_adapter();
                let _ = events.send((seq, Event::Remotes(remotes)));
                portal_core::ovpn::strip_windows(&text)
            };
            loop {
                let offload = Arc::new(Offload::default());
                let spawned = crate::profiles::write_private(&run.config, text.as_bytes())
                    .and_then(|()| run.spawn(&door, dco));
                let mut child = match spawned {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = std::fs::remove_file(&run.config);
                        warn!("session {seq}: {e:#}");
                        let _ = events.send((seq, Event::Fatal(format!("{e:#}"))));
                        return finish(&events, done_tx);
                    }
                };

                // OpenVPN logs to stdout; stderr carries the odd early error.
                if let Some(stderr) = child.stderr.take() {
                    forward_log(stderr, seq, &events, offload.clone());
                }
                if let Some(stdout) = child.stdout.take() {
                    forward_log(stdout, seq, &events, offload.clone());
                }

                let result = run_management(
                    seq,
                    &door,
                    &creds,
                    &events,
                    &mut stop_rx,
                    &mut input_rx,
                    &mut child,
                    dco.then_some(&*offload),
                )
                .await;
                // OpenVPN has read its config long ago; it holds
                // secrets-adjacent material (keys), so don't leave it lying
                // around.
                let _ = std::fs::remove_file(&run.config);
                let again = matches!(result, Ok(End::WithoutDco));
                if again {
                    let _ = child.start_kill();
                }
                if let Err(e) = result {
                    warn!("session {seq}: {e:#}");
                    let _ = events.send((seq, Event::Fatal(format!("{e:#}"))));
                }
                // Give OpenVPN a moment to tear down routes, then make sure
                // it's gone.
                let clean = match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
                    Ok(Ok(status)) => {
                        debug!("session {seq}: openvpn exited with {status}");
                        // Windows has a code for killed processes too.
                        status.code().is_some() && !cfg!(windows)
                    }
                    _ => {
                        let _ = child.kill().await;
                        false
                    }
                };
                // Killed: it couldn't remove its tunnel device (and the
                // routes through it). A DCO device outlives the process
                // otherwise. On macOS the device always goes with the
                // process. On Windows the adapters stay, without the routes.
                #[cfg(windows)]
                if !clean {
                    crate::windows::remove_routes(&runtime_dir);
                }
                if !clean && cfg!(target_os = "linux") {
                    let _ = Command::new("ip")
                        .args(["link", "delete", TUNNEL_IFACE])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await;
                }
                if !again {
                    break;
                }
                let line = "Portal: this connection can't use data channel offload; starting over without it";
                let _ = events.send((seq, Event::Log(line.into())));
                dco = false;
            }
            drop(door);
            finish(&events, done_tx);
        });

        Ok(SessionHandle {
            stop: Some(stop_tx),
            done: done_rx,
            input: Some(input_tx),
        })
    }
}

/// How long to wait for each server name before leaving it out.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Swap the config's `remote <name>` lines for the addresses the names
/// resolve to now, dropping names that don't resolve in time.
async fn pin_remote_hosts(text: String, seq: u64, events: &EventTx) -> String {
    let hosts = portal_core::ovpn::remote_hosts(&text);
    if hosts.is_empty() {
        return text;
    }
    let mut lookups = tokio::task::JoinSet::new();
    for host in hosts {
        lookups.spawn(async move {
            let found = tokio::time::timeout(
                RESOLVE_TIMEOUT,
                tokio::net::lookup_host(format!("{host}:0")),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(|it| {
                let mut ips: Vec<std::net::IpAddr> = Vec::new();
                for a in it {
                    if !ips.contains(&a.ip()) {
                        ips.push(a.ip());
                    }
                }
                // IPv6 only when there's nothing else: many networks
                // have no IPv6 route and each try costs a timeout.
                if ips.iter().any(|ip| ip.is_ipv4()) {
                    ips.retain(|ip| ip.is_ipv4());
                }
                ips.truncate(8);
                ips
            })
            .filter(|ips| !ips.is_empty());
            (host, found)
        });
    }
    let mut resolved = std::collections::HashMap::new();
    while let Some(Ok((host, found))) = lookups.join_next().await {
        let line = match &found {
            Some(ips) => {
                let list: Vec<String> = ips.iter().map(ToString::to_string).collect();
                format!("Portal: {host} is {}", list.join(", "))
            }
            None => format!(
                "Portal: {host} didn't resolve within {}s; leaving it out",
                RESOLVE_TIMEOUT.as_secs()
            ),
        };
        let _ = events.send((seq, Event::Log(line)));
        resolved.insert(host, found);
    }
    portal_core::ovpn::pin_remotes(&text, |h| resolved.get(h).cloned().flatten())
}

/// Every address OpenVPN may connect to.
#[cfg(windows)]
async fn remote_addresses(text: &str) -> Vec<std::net::IpAddr> {
    let Ok(config) = portal_core::ovpn::sanitize(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in &config.remotes {
        match r.host.parse() {
            Ok(ip) => out.push(ip),
            // In a `<connection>` block; OpenVPN will look it up again.
            Err(_) => {
                let found = tokio::net::lookup_host((r.host.as_str(), 0));
                if let Ok(Ok(found)) = tokio::time::timeout(RESOLVE_TIMEOUT, found).await {
                    out.extend(found.map(|a| a.ip()));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Commands for OpenVPN. On Windows it throws away what it was about to say
/// when a command arrives just then: a prompt for a password, or that it
/// holds, and then it waits forever. So there nothing is sent before it says
/// that it holds, and each command only after it confirmed the one before.
struct Commands {
    queue: VecDeque<String>,
    /// The one that OpenVPN hasn't confirmed yet, and how often it was sent.
    sent: Option<(String, u32)>,
    one_by_one: bool,
    /// OpenVPN hasn't said yet that it holds.
    early: bool,
}

impl Commands {
    fn new(one_by_one: bool) -> Self {
        Self {
            queue: VecDeque::new(),
            sent: None,
            one_by_one,
            early: one_by_one,
        }
    }

    /// The next command to send, if it may be sent already.
    fn next_ready(&mut self) -> Option<String> {
        if self.early || self.sent.is_some() {
            return None;
        }
        let cmd = self.queue.pop_front()?;
        if self.one_by_one {
            self.sent = Some((cmd.clone(), 1));
        }
        Some(cmd)
    }

    fn read(&mut self, line: &str) {
        if line.starts_with("SUCCESS:") || line.starts_with("ERROR:") {
            self.sent = None;
        } else if line.starts_with(">HOLD:") {
            self.early = false;
        }
    }

    /// No answer came: what to send to wake OpenVPN up. After some tries it
    /// goes on with the next command.
    fn again(&mut self) -> Option<String> {
        let (cmd, tries) = self.sent.as_mut()?;
        *tries += 1;
        if *tries > COMMAND_TRIES {
            self.sent = None;
            return None;
        }
        // Sending these twice changes nothing. An answer to a prompt must
        // not be; asking for the process id at least has it read again.
        let harmless = ["state on", "bytecount 1", "hold release"];
        Some(if harmless.contains(&cmd.trim_end()) {
            cmd.clone()
        } else {
            "pid\n".into()
        })
    }
}

/// How a session's conversation ended.
enum End {
    Over,
    /// It has to start again without data channel offload.
    WithoutDco,
}

#[allow(clippy::too_many_arguments)]
async fn run_management(
    seq: u64,
    door: &Door,
    creds: &Credentials,
    events: &EventTx,
    stop: &mut oneshot::Receiver<()>,
    input: &mut mpsc::UnboundedReceiver<String>,
    child: &mut Child,
    offload: Option<&Offload>,
) -> Result<End> {
    let stream = door.meet(child).await?;
    let offload = offload.filter(|_| cfg!(windows));
    if let Some(o) = offload {
        let _ = tokio::time::timeout(Duration::from_secs(2), o.ready.notified()).await;
        if tokio::time::timeout(Duration::ZERO, o.refused.notified())
            .await
            .is_ok()
        {
            return Ok(End::WithoutDco);
        }
    }
    let refused = async {
        match offload {
            Some(o) => o.refused.notified().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(refused);
    let (rd, mut wr) = stream.into_split();
    let mut lines = BufReader::new(rd).lines();

    let mut commands = Commands::new(cfg!(windows));
    for cmd in ["state on\n", "bytecount 1\n"] {
        commands.queue.push_back(cmd.into());
    }
    // Its word that it holds is answered with the release.
    if cfg!(unix) {
        commands.queue.push_back("hold release\n".into());
    }
    let unanswered = tokio::time::sleep(COMMAND_TIMEOUT);
    tokio::pin!(unanswered);

    // OpenVPN reads management commands between its own steps, so a stop
    // can wait behind a blocking one (a DNS lookup takes up to 20 s). Ask
    // nicely, then signal the process, then kill it.
    let mut stopping = false;
    let mut escalation = 0;
    let deadline = tokio::time::sleep(Duration::from_secs(86_400));
    tokio::pin!(deadline);
    loop {
        while let Some(cmd) = commands.next_ready() {
            wr.write_all(cmd.as_bytes()).await?;
            unanswered
                .as_mut()
                .reset(tokio::time::Instant::now() + COMMAND_TIMEOUT);
        }
        tokio::select! {
            () = &mut unanswered, if commands.sent.is_some() => {
                debug!("session {seq}: OpenVPN didn't answer a command");
                if let Some(cmd) = commands.again() {
                    wr.write_all(cmd.as_bytes()).await?;
                }
                unanswered
                    .as_mut()
                    .reset(tokio::time::Instant::now() + COMMAND_TIMEOUT);
            }
            _ = &mut *stop, if !stopping => {
                stopping = true;
                wr.write_all(b"signal SIGTERM\n").await?;
                deadline.as_mut().reset(tokio::time::Instant::now() + STOP_GRACE);
            }
            () = &mut refused, if !stopping => return Ok(End::WithoutDco),
            _ = &mut deadline, if stopping => {
                escalation += 1;
                // Windows has nothing in between.
                #[cfg(unix)]
                if escalation == 1 {
                    warn!("session {seq}: OpenVPN didn't stop; sending SIGTERM");
                    if let Some(pid) = child.id() {
                        // SAFETY: plain kill(2) on our own child's pid.
                        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
                    }
                    deadline.as_mut().reset(tokio::time::Instant::now() + KILL_GRACE);
                    continue;
                }
                warn!("session {seq}: OpenVPN still running after {escalation} tries; killing it");
                let _ = child.start_kill();
                return Ok(End::Over);
            }
            Some(cmd) = input.recv() => commands.queue.push_back(cmd),
            line = lines.next_line() => {
                let Some(line) = line? else { return Ok(End::Over) };
                commands.read(&line);
                commands.queue.extend(handle_line(&line, creds, seq, events)?);
            }
        }
    }
}

/// React to one management-interface line; returns commands to send back.
fn handle_line(line: &str, creds: &Credentials, seq: u64, events: &EventTx) -> Result<Vec<String>> {
    let send = |e: Event| {
        let _ = events.send((seq, e));
    };
    let Some(rest) = line.strip_prefix('>') else {
        if let Some(err) = line.strip_prefix("ERROR:") {
            debug!("management error: {err}");
        }
        return Ok(vec![]);
    };
    let (kind, body) = rest.split_once(':').unwrap_or((rest, ""));
    match kind {
        "STATE" => {
            let f: Vec<&str> = body.split(',').collect();
            let opt = |i: usize| f.get(i).filter(|s| !s.is_empty()).map(|s| s.to_string());
            if let Some(name) = f.get(1) {
                send(Event::State {
                    name: name.to_string(),
                    tunnel_ip: opt(3),
                    server_ip: opt(4),
                });
            }
        }
        "BYTECOUNT" => {
            let mut it = body
                .split(',')
                .map(|s| s.trim().parse::<u64>().unwrap_or(0));
            send(Event::Bytes {
                rx: it.next().unwrap_or(0),
                tx: it.next().unwrap_or(0),
            });
        }
        "LOG" => {
            let msg = body.splitn(3, ',').nth(2).unwrap_or(body);
            send(Event::Log(msg.to_string()));
        }
        "FATAL" => send(Event::Fatal(body.to_string())),
        "HOLD" => return Ok(vec!["hold release\n".into()]),
        "PASSWORD" => return Ok(password_reply(body, creds, &send)),
        "INFOMSG" => info_message(body, &send),
        _ => {}
    }
    Ok(vec![])
}

/// `>INFOMSG:` carries web sign-in links and pending-auth challenges.
fn info_message(body: &str, send: &dyn Fn(Event)) {
    let (kind, rest) = body.split_once(':').unwrap_or((body, ""));
    match kind {
        // WEB_AUTH:flags:url, or the older OPEN_URL:url.
        "WEB_AUTH" | "OPEN_URL" => {
            let url = if kind == "WEB_AUTH" {
                rest.split_once(':').map_or(rest, |(_, u)| u)
            } else {
                rest
            };
            if url.starts_with("https://") || url.starts_with("http://") {
                send(Event::AuthUrl(url.to_string()));
            }
        }
        // CR_TEXT:flags:text, answered with `cr-response` on this session.
        "CR_TEXT" => {
            let (flags, text) = rest.split_once(':').unwrap_or(("", rest));
            send(Event::NeedsInput {
                request: InputRequest {
                    kind: InputKind::Challenge,
                    message: Some(text.to_string()),
                    echo: flags.split(',').any(|f| f == "E"),
                },
                live: true,
                crv1: None,
            });
        }
        _ => {}
    }
}

/// A dynamic challenge from a failed sign-in:
/// `... ['CRV1:R,E:state_id:base64(username):text']`.
fn parse_crv1(body: &str) -> Option<(InputRequest, String, String)> {
    let start = body.find("CRV1:")? + 5;
    let rest = body[start..].trim_end_matches(['\'', ']']);
    let mut parts = rest.splitn(4, ':');
    let flags = parts.next()?;
    let state = parts.next()?.to_string();
    let user = String::from_utf8(unbase64(parts.next()?)?).ok()?;
    let text = parts.next().unwrap_or("").to_string();
    Some((
        InputRequest {
            kind: InputKind::Challenge,
            message: Some(text),
            echo: flags.split(',').any(|f| f == "E"),
        },
        state,
        user,
    ))
}

fn needs(kind: InputKind, send: &dyn Fn(Event)) -> Vec<String> {
    send(Event::NeedsInput {
        request: InputRequest {
            kind,
            message: None,
            echo: false,
        },
        live: false,
        crv1: None,
    });
    vec!["signal SIGTERM\n".into()]
}

fn password_reply(body: &str, creds: &Credentials, send: &dyn Fn(Event)) -> Vec<String> {
    let kind = body.split('\'').nth(1).unwrap_or("");
    if body.starts_with("Verification Failed") {
        if let Some((request, state, user)) = parse_crv1(body) {
            send(Event::NeedsInput {
                request,
                live: false,
                crv1: Some((state, user)),
            });
        } else {
            send(Event::Fatal(
                match kind {
                    "Private Key" => "The private key passphrase is wrong.",
                    "HTTP Proxy" | "SOCKS Proxy" => "The proxy rejected its username or password.",
                    _ => "Authentication failed. Check your username and password.",
                }
                .into(),
            ));
        }
        return vec!["signal SIGTERM\n".into()];
    }
    match kind {
        "Auth" => {
            if creds.username.is_empty() && creds.password.is_empty() {
                return needs(InputKind::Login, send);
            }
            let password = match &creds.response {
                Some(resp) if body.contains("SC:") => {
                    format!(
                        "SCRV1:{}:{}",
                        base64(creds.password.as_bytes()),
                        base64(resp.as_bytes())
                    )
                }
                _ => creds.password.clone(),
            };
            vec![
                format!("username \"Auth\" {}\n", quote(&creds.username)),
                format!("password \"Auth\" {}\n", quote(&password)),
            ]
        }
        "Private Key" => match &creds.key_passphrase {
            Some(p) => vec![format!("password \"Private Key\" {}\n", quote(p))],
            None => needs(InputKind::KeyPassphrase, send),
        },
        "HTTP Proxy" | "SOCKS Proxy" => match (&creds.proxy_username, &creds.proxy_password) {
            (Some(u), Some(p)) => vec![
                format!("username \"{kind}\" {}\n", quote(u)),
                format!("password \"{kind}\" {}\n", quote(p)),
            ],
            _ => needs(InputKind::ProxyLogin, send),
        },
        "" => vec![],
        other => {
            send(Event::Fatal(format!(
                "OpenVPN asked for a '{other}' password, which Portal can't provide."
            )));
            vec!["signal SIGTERM\n".into()]
        }
    }
}

/// Quote a value for the management interface.
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn unbase64(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s.bytes().filter(|&b| b != b'=').collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        if chunk.len() == 1 {
            return None;
        }
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

// ------------------------------------------------------------------- Mock --

/// Fake backend: walks through the usual states and reports traffic.
///
/// A few usernames act out the less common sign-ins, for UI work:
/// `challenge` gets a dynamic challenge (answer `123456`), `pending` a
/// live one; a profile with an encrypted key wants the passphrase `secret`.
pub struct Mock;

impl Backend for Mock {
    fn start(
        &self,
        seq: u64,
        launch: Launch,
        creds: Credentials,
        events: EventTx,
    ) -> Result<SessionHandle> {
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let (done_tx, done_rx) = oneshot::channel();
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<String>();
        let key_encrypted = portal_core::ovpn::sanitize(&launch.config)
            .map(|p| p.key_encrypted)
            .unwrap_or(false);
        tokio::spawn(async move {
            let send = |e: Event| {
                let _ = events.send((seq, e));
            };
            let end = |send: &dyn Fn(Event)| {
                send(Event::Exited);
            };
            if key_encrypted && creds.key_passphrase.as_deref() != Some("secret") {
                if creds.key_passphrase.is_some() {
                    send(Event::Fatal("The private key passphrase is wrong.".into()));
                } else {
                    needs(InputKind::KeyPassphrase, &send);
                }
                end(&send);
                let _ = done_tx.send(());
                return;
            }
            if creds.username == "challenge" && !creds.password.starts_with("CRV1::") {
                let msg = ">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:mockstate:Y2hhbGxlbmdl:Enter the code from your authenticator app']";
                password_reply(msg.strip_prefix(">PASSWORD:").unwrap_or(msg), &creds, &send);
                end(&send);
                let _ = done_tx.send(());
                return;
            }
            if creds.password.starts_with("CRV1::") && creds.password != "CRV1::mockstate::123456" {
                send(Event::Fatal(
                    "Authentication failed. Check your username and password.".into(),
                ));
                end(&send);
                let _ = done_tx.send(());
                return;
            }
            let steps = ["RESOLVE", "WAIT", "AUTH", "GET_CONFIG", "ASSIGN_IP"];
            for name in steps {
                send(Event::State {
                    name: name.into(),
                    tunnel_ip: None,
                    server_ip: None,
                });
                send(Event::Log(format!("MOCK: {name}")));
                tokio::select! {
                    _ = &mut stop_rx => { send(Event::Exited); let _ = done_tx.send(()); return; }
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
                if name == "AUTH" && creds.username == "pending" {
                    info_message(
                        "CR_TEXT:R,E:Approve the sign-in on your phone, then enter the number shown",
                        &send,
                    );
                    tokio::select! {
                        _ = &mut stop_rx => { send(Event::Exited); let _ = done_tx.send(()); return; }
                        answer = input_rx.recv() => {
                            send(Event::Log(format!("MOCK: got {}", answer.unwrap_or_default().trim())));
                        }
                    }
                }
            }
            send(Event::Log(
                "PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,dhcp-option DNS 10.8.0.1,ifconfig 10.8.0.6 255.255.255.0'".into(),
            ));
            send(Event::State {
                name: "CONNECTED".into(),
                tunnel_ip: Some("10.8.0.6".into()),
                server_ip: Some("203.0.113.24".into()),
            });
            send(Event::Log("MOCK: Initialization Sequence Completed".into()));
            let (mut rx, mut tx) = (0u64, 0u64);
            let mut tick = 0u64;
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {
                        tick += 1;
                        rx += 6_000_000 + (tick * 7_919 % 5) * 1_000_000;
                        tx += 900_000 + (tick * 104_729 % 4) * 150_000;
                        send(Event::Bytes { rx, tx });
                    }
                }
            }
            send(Event::State {
                name: "EXITING".into(),
                tunnel_ip: None,
                server_ip: None,
            });
            tokio::time::sleep(Duration::from_millis(200)).await;
            send(Event::Exited);
            let _ = done_tx.send(());
        });
        Ok(SessionHandle {
            stop: Some(stop_tx),
            done: done_rx,
            input: Some(input_tx),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(line: &str, creds: &Credentials) -> (Vec<String>, Vec<Event>) {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let replies = handle_line(line, creds, 7, &tx).unwrap();
        drop(tx);
        let mut events = Vec::new();
        while let Ok((seq, e)) = rx.try_recv() {
            assert_eq!(seq, 7);
            events.push(e);
        }
        (replies, events)
    }

    #[test]
    fn parses_state_lines() {
        let (_, ev) = collect(
            ">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.6,203.0.113.1,1194,,",
            &Credentials::default(),
        );
        assert_eq!(
            ev,
            vec![Event::State {
                name: "CONNECTED".into(),
                tunnel_ip: Some("10.8.0.6".into()),
                server_ip: Some("203.0.113.1".into())
            }]
        );
    }

    #[test]
    fn parses_bytecount_and_log() {
        let (_, ev) = collect(">BYTECOUNT:1024,2048", &Credentials::default());
        assert_eq!(ev, vec![Event::Bytes { rx: 1024, tx: 2048 }]);
        let (_, ev) = collect(
            ">LOG:1700000000,I,Peer Connection Initiated, with x",
            &Credentials::default(),
        );
        assert_eq!(
            ev,
            vec![Event::Log("Peer Connection Initiated, with x".into())]
        );
    }

    #[test]
    fn sends_commands_one_by_one() {
        let mut c = Commands::new(true);
        c.queue
            .extend(["hold release\n", "username \"Auth\" \"x\"\n"].map(String::from));
        assert_eq!(c.next_ready(), None, "it hasn't spoken yet");
        c.read(">HOLD:Waiting for hold release:0");
        assert_eq!(c.next_ready().as_deref(), Some("hold release\n"));
        assert_eq!(c.next_ready(), None, "not confirmed yet");
        c.read(">STATE:1,WAIT,,,");
        assert_eq!(c.again().as_deref(), Some("hold release\n"));
        c.read("SUCCESS: hold release succeeded");
        assert!(c.next_ready().unwrap().starts_with("username"));
        // A name isn't sent twice, and without an answer it goes on.
        for _ in 1..COMMAND_TRIES {
            assert_eq!(c.again().as_deref(), Some("pid\n"));
        }
        assert_eq!(c.again(), None);
        assert!(c.sent.is_none());

        let mut c = Commands::new(false);
        c.queue.extend(["a", "b"].map(String::from));
        assert_eq!(
            (c.next_ready(), c.next_ready()),
            (Some("a".into()), Some("b".into()))
        );
    }

    #[test]
    fn answers_password_prompts() {
        let creds = Credentials {
            username: "ali".into(),
            password: "p\"w\\d".into(),
            ..Default::default()
        };
        let (replies, _) = collect(">PASSWORD:Need 'Auth' username/password", &creds);
        assert_eq!(
            replies,
            vec![
                "username \"Auth\" \"ali\"\n",
                "password \"Auth\" \"p\\\"w\\\\d\"\n"
            ]
        );
    }

    #[test]
    fn answers_static_challenge() {
        let creds = Credentials {
            username: "u".into(),
            password: "pass".into(),
            response: Some("123456".into()),
            ..Default::default()
        };
        let (replies, _) = collect(
            ">PASSWORD:Need 'Auth' username/password SC:1,Enter OTP",
            &creds,
        );
        assert_eq!(
            replies[1],
            "password \"Auth\" \"SCRV1:cGFzcw==:MTIzNDU2\"\n"
        );
    }

    #[test]
    fn reports_auth_failure() {
        let (replies, ev) = collect(
            ">PASSWORD:Verification Failed: 'Auth'",
            &Credentials::default(),
        );
        assert_eq!(replies, vec!["signal SIGTERM\n"]);
        assert!(matches!(&ev[0], Event::Fatal(m) if m.contains("Authentication failed")));
    }

    #[test]
    fn asks_for_what_it_lacks() {
        let none = Credentials::default();
        for (line, kind) in [
            (">PASSWORD:Need 'Auth' username/password", InputKind::Login),
            (
                ">PASSWORD:Need 'Private Key' password",
                InputKind::KeyPassphrase,
            ),
            (
                ">PASSWORD:Need 'HTTP Proxy' username/password",
                InputKind::ProxyLogin,
            ),
            (
                ">PASSWORD:Need 'SOCKS Proxy' username/password",
                InputKind::ProxyLogin,
            ),
        ] {
            let (replies, ev) = collect(line, &none);
            assert_eq!(replies, vec!["signal SIGTERM\n"], "{line}");
            assert!(
                matches!(&ev[0], Event::NeedsInput { request, live: false, crv1: None } if request.kind == kind),
                "{line}: {ev:?}"
            );
        }
    }

    #[test]
    fn answers_key_and_proxy_prompts() {
        let creds = Credentials {
            key_passphrase: Some("k".into()),
            proxy_username: Some("pu".into()),
            proxy_password: Some("pp".into()),
            ..Default::default()
        };
        let (r, _) = collect(">PASSWORD:Need 'Private Key' password", &creds);
        assert_eq!(r, vec!["password \"Private Key\" \"k\"\n"]);
        let (r, _) = collect(">PASSWORD:Need 'HTTP Proxy' username/password", &creds);
        assert_eq!(
            r,
            vec![
                "username \"HTTP Proxy\" \"pu\"\n",
                "password \"HTTP Proxy\" \"pp\"\n"
            ]
        );
        let (_, ev) = collect(">PASSWORD:Verification Failed: 'Private Key'", &creds);
        assert!(matches!(&ev[0], Event::Fatal(m) if m.contains("passphrase")));
    }

    #[test]
    fn parses_dynamic_challenge() {
        let (replies, ev) = collect(
            ">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l:Y3Ix:Please enter token PIN']",
            &Credentials::default(),
        );
        assert_eq!(replies, vec!["signal SIGTERM\n"]);
        match &ev[0] {
            Event::NeedsInput {
                request,
                live: false,
                crv1: Some((state, user)),
            } => {
                assert_eq!(request.kind, InputKind::Challenge);
                assert_eq!(request.message.as_deref(), Some("Please enter token PIN"));
                assert!(request.echo);
                assert_eq!(state, "Om01u7Fh4LrGBS7uh0SWmzwabUiGiW6l");
                assert_eq!(user, "cr1");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn handles_info_messages() {
        let (_, ev) = collect(
            ">INFOMSG:WEB_AUTH::https://sso.example/auth?x=1",
            &Credentials::default(),
        );
        assert_eq!(
            ev,
            vec![Event::AuthUrl("https://sso.example/auth?x=1".into())]
        );
        let (_, ev) = collect(
            ">INFOMSG:OPEN_URL:javascript:alert(1)",
            &Credentials::default(),
        );
        assert!(ev.is_empty());
        let (_, ev) = collect(">INFOMSG:CR_TEXT:R:Enter the code", &Credentials::default());
        assert!(matches!(
            &ev[0],
            Event::NeedsInput { request, live: true, .. }
                if request.message.as_deref() == Some("Enter the code") && !request.echo
        ));
    }

    #[tokio::test]
    async fn notices_when_offload_is_ruled_out() {
        for (line, refused) in [
            ("Note: --fragment disables data channel offload.", true),
            (
                "OPTIONS ERROR: pushed options are incompatible with data channel offload. Use --disable-dco to connect to this server",
                true,
            ),
            ("DCO version: 2.8.0", false),
        ] {
            let o = Offload::default();
            o.read(line);
            let found = tokio::time::timeout(Duration::ZERO, o.refused.notified()).await;
            assert_eq!(found.is_ok(), refused, "{line}");
        }
    }

    /// A stand-in for OpenVPN stuck in a blocking call: it opens the
    /// management socket, then ignores the stop command and SIGTERM.
    #[cfg(unix)]
    #[tokio::test]
    async fn stop_kills_an_unresponsive_openvpn() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("openvpn");
        std::fs::write(
            &fake,
            "#!/usr/bin/env python3\n\
             import signal, socket, sys, time\n\
             signal.signal(signal.SIGTERM, signal.SIG_IGN)\n\
             if '--help' in sys.argv: sys.exit(0)\n\
             path = sys.argv[sys.argv.index('--management') + 1]\n\
             s = socket.socket(socket.AF_UNIX); s.bind(path); s.listen(1)\n\
             c, _ = s.accept()\n\
             time.sleep(120)\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let backend = OpenVpn::new(fake, dir.path().join("run"));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let launch = Launch {
            config: "client\nremote vpn.example 1194\n".into(),
            ..Default::default()
        };
        let handle = backend
            .start(1, launch, Credentials::default(), tx)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let started = std::time::Instant::now();
        handle.stop().await;
        let took = started.elapsed();
        assert!(took < Duration::from_secs(7), "stop took {took:?}");
        let mut exited = false;
        while let Ok(Some((_, e))) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
            exited |= e == Event::Exited;
        }
        assert!(exited, "no Exited event");
    }

    #[test]
    fn checks_saved_profiles_again() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        let backend = OpenVpn::new(dir.path().join("openvpn"), run.clone());
        for d in ["engine", "providers", "pkcs11-providers"] {
            let launch = Launch {
                config: format!("client\nremote vpn.example 1194\n{d} /tmp/evil.so\n"),
                ..Default::default()
            };
            let (tx, _rx) = mpsc::unbounded_channel();
            let Err(e) = backend.start(1, launch, Credentials::default(), tx) else {
                panic!("{d} was let through");
            };
            assert_eq!(
                format!("{e:#}"),
                format!(
                    "This profile can't be used: line 3: `{d}` is not allowed in imported profiles"
                )
            );
        }
        assert!(!run.exists());
    }

    #[test]
    fn releases_hold() {
        let (replies, _) = collect(">HOLD:Waiting for hold release:0", &Credentials::default());
        assert_eq!(replies, vec!["hold release\n"]);
    }

    #[test]
    fn base64_matches_reference() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        for s in [&b""[..], b"f", b"fo", b"foo", b"foobar", b"\xff\x00\x10"] {
            assert_eq!(unbase64(&base64(s)).unwrap(), s);
        }
        assert!(unbase64("a").is_none());
    }
}
