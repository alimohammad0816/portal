//! macOS: one anchor of the packet filter that the daemon owns, holding both
//! the kill switch and the rules that keep split traffic on its side. Every
//! change replaces the whole anchor in one `pfctl -f` transaction. The
//! anchor sits under `com.apple/`, which the system's own `/etc/pf.conf`
//! evaluates, so no file of the system is changed.
//!
//! No rule keeps state: each packet is judged by the rules as they are now,
//! also those of connections that were open before.

use std::net::{IpAddr, SocketAddrV4};

use portal_core::SplitMode;

use super::{LAN_V4, LAN_V6, Plan};

/// Group the daemon runs as (and OpenVPN with it), so rules can tell their
/// traffic apart. The number needs no entry in the user database; only root
/// can take it.
pub const DAEMON_GID: u32 = 5470;

/// Split tunneling's part of the rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    pub mode: SplitMode,
    /// The tunnel's interface and the addresses on it.
    pub iface: String,
    pub tunnel: Vec<IpAddr>,
    pub capture_dns: Option<SocketAddrV4>,
    /// Everything split now: networks and looked-up addresses.
    pub v4: Vec<String>,
    pub v6: Vec<String>,
}

fn table(name: &str, items: &[String]) -> String {
    format!("table <{name}> persist {{ {} }}\n", items.join(" "))
}

/// The anchor's contents; empty when there's nothing to enforce.
pub fn ruleset(plan: &Plan, split: Option<&Split>) -> String {
    if plan.is_empty() && split.is_none() {
        return String::new();
    }
    let iface = split.map_or(plan.iface.as_str(), |s| s.iface.as_str());
    let mut s = String::new();
    // In the order pf insists on: tables, translation, filter rules.
    if let Some(sp) = split {
        s.push_str(&table("split4", &sp.v4));
        s.push_str(&table("split6", &sp.v6));
        let own: Vec<String> = sp.tunnel.iter().map(ToString::to_string).collect();
        s.push_str(&table("own", &own));
    }
    const DNS: &str = "inet proto { tcp udp } from any to ! 127.0.0.0/8 port 53";
    let capture = split.and_then(|sp| sp.capture_dns);
    if let Some(to) = capture {
        // Captured lookups arrive over lo0 (see below). They get a loopback
        // source, or the answer would be sent into the tunnel instead of
        // back to the app.
        s.push_str(&format!("nat on lo0 {DNS} -> 127.0.0.1\n"));
        // A redirection also rewrites what its target sends. Without this,
        // the answers to lookups made at the proxy itself get lost.
        s.push_str("no rdr on lo0 inet from any to 127.0.0.0/8\n");
        s.push_str(&format!(
            "rdr on lo0 {DNS} -> {} port {}\n",
            to.ip(),
            to.port()
        ));
    }

    let mut rule = |r: &str| {
        s.push_str(r);
        s.push('\n');
    };
    rule("pass quick on lo0 all no state");
    // The daemon's own traffic: OpenVPN reaching the server, and the split
    // DNS proxy asking the physical network's resolvers.
    rule(&format!(
        "pass out quick proto {{ tcp udp }} all group {DAEMON_GID} no state"
    ));
    if capture.is_some() {
        rule(&format!(
            "pass out quick route-to (lo0 127.0.0.1) {DNS} no state"
        ));
    }

    if let Some(sp) = split {
        if sp.mode == SplitMode::Exclude {
            // Split traffic has its own routes. When those are missing (no
            // network, no IPv6) it would enter the tunnel: refuse it.
            for (family, set) in [("inet", "split4"), ("inet6", "split6")] {
                rule(&format!(
                    "block return out quick on {iface} {family} from any to <{set}>"
                ));
            }
        }
        // A connection whose destination changed sides keeps the source
        // address of the other one. Refusing its packets makes the app
        // reconnect.
        if !sp.tunnel.is_empty() {
            rule(&format!(
                "block return out quick on ! {iface} proto {{ tcp udp }} from <own> to any"
            ));
            rule(&format!(
                "block return out quick on {iface} proto {{ tcp udp }} from ! <own> to any"
            ));
        }
    }
    rule(&format!("pass out quick on {iface} all no state"));

    if plan.is_empty() {
        return s;
    }
    if plan.connected && plan.dns_guard {
        // DNS (plain and DoT) may only leave through the tunnel.
        rule("block return out quick proto { tcp udp } from any to any port { 53 853 }");
    }
    if let Some(sp) = split
        && plan.connected
    {
        match sp.mode {
            // Split traffic is meant to go around the tunnel.
            SplitMode::Exclude => {
                rule("pass out quick inet from any to <split4> no state");
                rule("pass out quick inet6 from any to <split6> no state");
            }
            // Only split traffic uses the tunnel; the kill switch guards
            // just that.
            SplitMode::Include if plan.block => {
                rule("block return out quick inet from any to <split4>");
                rule("block return out quick inet6 from any to <split6>");
                return s;
            }
            SplitMode::Include => {}
        }
    }

    // Keeps the link itself working: neighbor discovery and multicast
    // memberships.
    const ND: &str =
        "pass out quick inet6 proto ipv6-icmp all icmp6-type { 133 135 136 143 } no state";
    let lan = |rule: &mut dyn FnMut(&str)| {
        rule(&format!(
            "pass out quick inet6 from any to {{ {LAN_V6} }} no state"
        ));
    };
    if plan.block {
        if !plan.connected {
            // The system's resolver looks up the server's name.
            rule(
                "pass out quick proto { tcp udp } from any to any port 53 user _mdnsresponder no state",
            );
        }
        rule("pass out quick inet proto udp from any port 68 to any port 67 no state");
        rule("pass out quick inet6 proto udp from any port 546 to any port 547 no state");
        rule(ND);
        if plan.allow_lan {
            rule(&format!(
                "pass out quick inet from any to {{ {LAN_V4} }} no state"
            ));
            lan(&mut rule);
        }
        rule("block return out quick all");
    } else if plan.connected && plan.block_ipv6 && plan.split != Some(SplitMode::Include) {
        if plan.allow_lan {
            lan(&mut rule);
        }
        rule(ND);
        rule("block return out quick inet6 all");
    }
    s
}

#[cfg(target_os = "macos")]
pub use self::system::*;

#[cfg(target_os = "macos")]
mod system {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::sync::{Mutex, MutexGuard};

    use anyhow::{Context, Result, bail};
    use tracing::{debug, warn};

    use super::*;

    /// Sorts before the system's own anchors, so nothing passes ahead of us.
    pub const ANCHOR: &str = "com.apple/000.portal";
    /// Holds our reference to the enabled packet filter, so one that a crash
    /// left behind can be given back.
    const TOKEN_FILE: &str = "/var/run/portald.pf-token";

    #[derive(Default)]
    struct State {
        plan: Plan,
        split: Option<Split>,
        token: Option<String>,
    }

    static STATE: Mutex<Option<State>> = Mutex::new(None);

    /// The current state; a token left by an earlier run counts as ours.
    fn state() -> MutexGuard<'static, Option<State>> {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        st.get_or_insert_with(|| State {
            token: std::fs::read_to_string(TOKEN_FILE).ok(),
            ..State::default()
        });
        st
    }

    /// Run `pfctl`, returning stdout and stderr (it reports on both).
    pub fn pfctl(args: &[&str], stdin: Option<&str>) -> Result<String> {
        let mut child = Command::new("/sbin/pfctl")
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("running pfctl")?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(text.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        let err = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            // The notes about ALTQ appear on every run.
            let why: Vec<&str> = err.lines().filter(|l| !l.contains("ALTQ")).collect();
            bail!("pfctl: {}", why.join("; "));
        }
        Ok(format!("{}{err}", String::from_utf8_lossy(&out.stdout)))
    }

    /// The main rules must lead to our anchor, and pf must be on.
    fn ensure_running(st: &mut State) -> Result<()> {
        let hooked = || pfctl(&["-sr"], None).is_ok_and(|r| r.contains("anchor \"com.apple/*\""));
        if !hooked() {
            debug!("loading /etc/pf.conf");
            pfctl(&["-f", "/etc/pf.conf"], None)?;
            if !hooked() {
                bail!("/etc/pf.conf doesn't evaluate the \"com.apple/*\" anchor");
            }
        }
        let on = pfctl(&["-si"], None).is_ok_and(|i| i.contains("Status: Enabled"));
        if on && st.token.is_some() {
            return Ok(());
        }
        let out = pfctl(&["-E"], None)?;
        let token = out
            .lines()
            .find_map(|l| l.strip_prefix("Token : "))
            .context("pfctl gave no token")?
            .trim()
            .to_string();
        if let Err(e) = std::fs::write(TOKEN_FILE, &token) {
            warn!("writing {TOKEN_FILE}: {e}");
        }
        st.token = Some(token);
        Ok(())
    }

    fn enforce(st: &mut State, plan: Plan, split: Option<Split>) -> Result<()> {
        let rules = ruleset(&plan, split.as_ref());
        if rules.is_empty() {
            let r = pfctl(&["-a", ANCHOR, "-F", "all"], None);
            if let Some(token) = st.token.take() {
                let _ = pfctl(&["-X", token.trim()], None);
                let _ = std::fs::remove_file(TOKEN_FILE);
            }
            r?;
        } else {
            ensure_running(st)?;
            pfctl(&["-a", ANCHOR, "-f", "-"], Some(&rules))?;
        }
        (st.plan, st.split) = (plan, split);
        Ok(())
    }

    /// Replace the kill switch's part of the rules.
    pub fn load(plan: &Plan) -> Result<()> {
        let mut guard = state();
        let st = guard.as_mut().expect("just filled");
        let split = st.split.clone();
        enforce(st, plan.clone(), split)
    }

    /// Replace split tunneling's part of the rules.
    pub fn load_split(split: Option<Split>) -> Result<()> {
        let mut guard = state();
        let st = guard.as_mut().expect("just filled");
        let plan = st.plan.clone();
        enforce(st, plan, split)
    }

    /// Split more addresses without loading everything again.
    pub fn add_split(v4: &[String], v6: &[String]) -> Result<()> {
        let mut guard = state();
        let Some(split) = guard.as_mut().and_then(|s| s.split.as_mut()) else {
            return Ok(());
        };
        for (name, have, new) in [("split4", &mut split.v4, v4), ("split6", &mut split.v6, v6)] {
            let new: Vec<&str> = new
                .iter()
                .filter(|n| !have.contains(n))
                .map(String::as_str)
                .collect();
            if new.is_empty() {
                continue;
            }
            let args = ["-a", ANCHOR, "-t", name, "-T", "add"];
            pfctl(&[&args[..], &new].concat(), None)?;
            have.extend(new.iter().map(|n| (*n).to_string()));
        }
        Ok(())
    }

    /// Processes are told apart by group here, see [`DAEMON_GID`].
    pub fn own_cgroup() -> Option<String> {
        None
    }

    pub fn resolver_cgroup() -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Plan {
        Plan {
            iface: "utun147".into(),
            allow_lan: true,
            block_ipv6: true,
            dns_guard: true,
            ..Plan::default()
        }
    }

    fn split(mode: SplitMode) -> Split {
        Split {
            mode,
            iface: "utun147".into(),
            tunnel: vec!["10.8.0.6".parse().unwrap(), "fd00::6".parse().unwrap()],
            capture_dns: (mode == SplitMode::Exclude).then(|| "127.0.0.153:53".parse().unwrap()),
            v4: vec!["5.0.0.0/8".into(), "1.2.3.4".into()],
            v6: vec![],
        }
    }

    fn plans() -> Vec<(Plan, Option<Split>)> {
        let on = |mode| Plan {
            block: true,
            connected: true,
            split: Some(mode),
            ..base()
        };
        vec![
            (
                Plan {
                    block: true,
                    ..base()
                },
                None,
            ),
            (
                Plan {
                    block: true,
                    allow_lan: false,
                    ..base()
                },
                None,
            ),
            (
                Plan {
                    block: true,
                    connected: true,
                    ..base()
                },
                None,
            ),
            (
                Plan {
                    connected: true,
                    ..base()
                },
                None,
            ),
            (on(SplitMode::Exclude), Some(split(SplitMode::Exclude))),
            (on(SplitMode::Include), Some(split(SplitMode::Include))),
            // Split tunneling with everything else off.
            (
                Plan {
                    connected: true,
                    block_ipv6: false,
                    dns_guard: false,
                    split: Some(SplitMode::Exclude),
                    ..base()
                },
                Some(split(SplitMode::Exclude)),
            ),
        ]
    }

    fn at(s: &str, what: &str) -> usize {
        s.find(what)
            .unwrap_or_else(|| panic!("no `{what}` in\n{s}"))
    }

    #[test]
    fn nothing_to_enforce_is_no_rules() {
        assert!(ruleset(&Plan::default(), None).is_empty());
        let off = Plan {
            connected: true,
            block_ipv6: false,
            dns_guard: false,
            ..base()
        };
        assert!(ruleset(&off, None).is_empty());
        assert!(!ruleset(&off, Some(&split(SplitMode::Exclude))).is_empty());
    }

    #[test]
    fn kill_switch_while_connecting() {
        let s = ruleset(
            &Plan {
                block: true,
                ..base()
            },
            None,
        );
        assert!(s.contains("group 5470 no state"));
        assert!(s.contains("port 53 user _mdnsresponder"));
        assert!(s.contains("192.168.0.0/16"));
        assert!(!s.contains("{ 53 853 }"), "no DNS guard before the tunnel");
        assert!(s.ends_with("block return out quick all\n"));
        assert!(!s.contains("keep state"));
    }

    #[test]
    fn kill_switch_while_connected() {
        let s = ruleset(
            &Plan {
                block: true,
                connected: true,
                ..base()
            },
            None,
        );
        assert!(!s.contains("_mdnsresponder"), "lookups use the tunnel now");
        assert!(at(&s, "group 5470") < at(&s, "{ 53 853 }"));
        assert!(at(&s, "on utun147 all") < at(&s, "{ 53 853 }"));
    }

    #[test]
    fn excluded_traffic_is_refused_on_the_tunnel() {
        let (plan, sp) = plans().remove(4);
        let s = ruleset(&plan, sp.as_ref());
        let guard = at(
            &s,
            "block return out quick on utun147 inet from any to <split4>",
        );
        assert!(guard < at(&s, "pass out quick on utun147 all"));
        assert!(at(&s, "pass out quick inet from any to <split4>") < at(&s, "out quick all\n"));
        assert!(at(&s, "group 5470") < at(&s, "route-to"));
        assert!(at(&s, "no rdr on lo0") < at(&s, "\nrdr on lo0"));
        assert!(at(&s, "\nrdr on lo0") < at(&s, "pass quick on lo0"));
    }

    #[test]
    fn include_mode_guards_only_split_traffic() {
        let (plan, sp) = plans().remove(5);
        let s = ruleset(&plan, sp.as_ref());
        assert!(s.contains("block return out quick inet from any to <split4>"));
        assert!(!s.contains("block return out quick all"));
        assert!(!s.contains("route-to"));
    }

    /// Have the real `pfctl` read every variant (without loading it).
    #[cfg(target_os = "macos")]
    #[test]
    fn pfctl_accepts_the_rules() {
        for (plan, sp) in plans() {
            let rules = ruleset(&plan, sp.as_ref());
            let r = pfctl(&["-n", "-a", ANCHOR, "-f", "-"], Some(&rules));
            match r {
                Err(e) if e.to_string().contains("Permission denied") => {
                    eprintln!("skipping: pfctl needs root here");
                    return;
                }
                r => r.map(|_| ()).unwrap_or_else(|e| panic!("{e:#}\n{rules}")),
            }
        }
    }
}
