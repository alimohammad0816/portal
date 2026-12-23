# Portal

An OpenVPN client for Linux, macOS (Apple Silicon) and Windows with the conveniences of commercial VPN apps:
import your own `.ovpn` profiles, switch locations in one click, and use
split tunneling and a kill switch that apply without reconnecting.

<p align="center">
  <img src="docs/screenshots/main.png" width="260" alt="Main window, connected to Frankfurt">
  <img src="docs/screenshots/split.png" width="260" alt="Split tunneling settings: mode, apps, sites and countries">
  <img src="docs/screenshots/network.png" width="260" alt="Kill switch and network settings">
</p>

## Layout

```
crates/portal-core    shared types, D-Bus contract, .ovpn parser and sanitizer
crates/portald        privileged daemon: runs OpenVPN, exposes io.github.alimohammad0816.Portal.Daemon1
crates/portal-cli     `portal` command-line client
apps/desktop          Tauri 2 + React + shadcn/ui desktop app (src-tauri is the Rust side)
packaging             systemd unit, D-Bus policy, polkit actions, macOS package, Windows installer
Casks                 Homebrew cask (this repository is its own tap)
scripts               dev install script
```

```
desktop app / portal CLI  ──D-Bus (polkit)──►  portald (root, systemd)
                                                 └─ openvpn  ◄─ management socket
```

On macOS and Windows the same interface runs over a socket or pipe of the
daemon's own, see [macOS](#macos-1) and [Windows](#windows-1).

The GUI never runs as root. `portald` drives `openvpn` over its management
socket (state, traffic counters, credential prompts, logs) and broadcasts
`StatusChanged` / `LogLine` signals.

### Profile security

`portald` runs OpenVPN as root, so an imported profile could otherwise run
code as root. Imports are sanitized: script hooks (`up`, `down`,
`script-security`, ...), options that load a library (`plugin`, `engine`,
`providers`, `pkcs11-providers`, `show-pkcs11-ids`), management and logging
directives, and anything that reads or writes an arbitrary path are rejected.
Keys and certificates must be inline; the app and CLI read referenced files
as the user and embed them before sending the profile to the daemon. The same
checks apply to a profile's extra options, and again each time a saved
profile connects.

## Sign-in

Everything a server or profile can ask for is supported, and each secret
can be saved in your keyring (the Keychain on macOS, Credential Manager on
Windows):

- username and password, with a static one-time code (`static-challenge`);
- a passphrase for an encrypted private key (asked up front when the key is
  visibly encrypted, otherwise the first time OpenVPN needs it);
- dynamic challenges (`CRV1`, e.g. a token PIN after the password) and
  pending-auth challenges (`CR_TEXT`), answered in a dialog;
- web sign-in (`WEB_AUTH` / `OPEN_URL`), opened in your browser;
- the username and password of the proxy you connect through.

## Profiles

Import `.ovpn`/`.conf` files or a whole folder (it and its subfolders one
level deep), by drag and drop or from Settings › Profiles. Per profile you
can rename it, group it, set its country, turn off data channel offload
(DCO), and add extra OpenVPN directives (`mssfix 1400`, ...).

To reach servers from networks that only let web traffic out, set a
connection proxy (HTTP or SOCKS5, optionally with a password) in
Settings › Network, or `portal settings proxy=http://proxy.lan:3128
proxy-auth=on`. It replaces any proxy the profile names.

## Development

System packages (Ubuntu 26.04):

```bash
sudo apt install rustup build-essential pkg-config libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev libxdo-dev
```

```bash
rustup default stable
```

Run the tests:

```bash
cargo test --workspace
```

### UI only, no root

Run a simulated daemon on your session bus and point the app at it:

```bash
cargo run -p portald -- --session --mock
```

```bash
cd apps/desktop && pnpm install && PORTAL_SESSION_BUS=1 pnpm tauri dev
```

Opening `pnpm dev` in a plain browser also works: the UI falls back to
built-in sample data.

### Real connections

Install the daemon with its systemd unit, D-Bus policy and polkit actions
(asks for sudo), then start the app normally:

```bash
scripts/install-dev.sh
```

```bash
cd apps/desktop && pnpm tauri dev
```

CLI:

```bash
portal import ~/Downloads/de-fra.ovpn
```

```bash
portal connect de-fra
```

## Install

### Linux

Every release has packages for amd64 (x86_64) and arm64 (aarch64). They
need systemd with systemd-resolved, and glibc 2.35 or newer.

| Distribution | File | Install |
| --- | --- | --- |
| Ubuntu 22.04+, Debian 12+, Mint, Pop!_OS | `portal_X.Y.Z_amd64.deb` / `_arm64.deb` | `sudo apt install ./portal_X.Y.Z_amd64.deb` |
| Fedora, openSUSE Tumbleweed | `portal-X.Y.Z-1.x86_64.rpm` / `.aarch64.rpm` | `sudo dnf install ./portal-X.Y.Z-1.x86_64.rpm` or `sudo zypper install ./portal-…rpm` |
| Arch, Manjaro, EndeavourOS | `portal-X.Y.Z-1-x86_64.pkg.tar.zst` | `sudo pacman -U ./portal-X.Y.Z-1-x86_64.pkg.tar.zst` |

Each package contains the app, the `portal` CLI and the `portald` service,
which starts right away. On Arch, also run
`sudo systemctl enable --now systemd-resolved`. The release's `PKGBUILD`
(with `portal.install`) builds the Arch package from the `.deb` with
`makepkg -si` and suits the AUR.

Removing: `sudo apt purge portal` removes everything, including saved
profiles. `dnf remove`, `zypper remove` and `pacman -R` keep the profiles
in `/var/lib/portald`.

There's no AppImage, Flatpak or Snap: Portal needs a root service,
D-Bus and polkit policies and firewall access, which those formats can't
install.

### macOS

Portal runs on Macs with Apple Silicon (M1 and later) and macOS 26 or
newer. With [Homebrew](https://brew.sh):

```bash
brew tap alimohammad0816/portal https://github.com/alimohammad0816/portal
```

```bash
brew install --cask alimohammad0816/portal/portal
```

Without Homebrew, in Terminal:

```bash
curl -fLo ~/Downloads/portal.pkg https://github.com/alimohammad0816/portal/releases/latest/download/portal-macos-arm64.pkg && sudo installer -pkg ~/Downloads/portal.pkg -target /
```

The package isn't signed with an Apple developer certificate, so macOS
refuses to open one downloaded with a browser. If you did that, open it
once, then allow it under System Settings › Privacy & Security › **Open
Anyway**. The two ways above don't need this.

A new release gets its macOS package a little after the others. If the
download isn't found (404), try again later.

It contains the app, the `portal` command, the `portald` service and an
OpenVPN of its own; nothing else is needed. Updates install from the app,
as on Linux. After one, macOS may ask whether Portal may use the passwords
it saved in the Keychain, because without that certificate it can't tell
that the new version is the same app: choose **Always Allow**.

Removing: `brew uninstall --cask portal` (add `--zap` for profiles and
settings too), or without Homebrew:

```bash
sudo "/Library/PrivilegedHelperTools/io.github.alimohammad0816.Portal/uninstall.sh"
```

It keeps the profiles in `/var/db/portald`; `--purge` removes them as well.

Not available on macOS:

- **Split tunneling by app**, and `portal bypass`. macOS only lets a network
  extension tell apps apart, and those need a paid Apple developer account.
  Domains, IP ranges and countries work.
- **Apply** for open connections: added and removed rules both take effect
  right away, and connections that end up on the wrong side are reset.
- **Data channel offload (DCO)**: macOS's kernel doesn't have it.
- **Bridged (`tap`) profiles**.
- The GNOME quick settings tile; Portal sits in the menu bar instead.

### Windows

Portal runs on 64-bit PCs with an Intel or AMD processor and Windows 11 or
Windows 10 22H2. In PowerShell:

```powershell
irm https://raw.githubusercontent.com/alimohammad0816/portal/main/packaging/windows/install.ps1 | iex
```

Or download `portal-X.Y.Z-x64-setup.exe` from the
[latest release](https://github.com/alimohammad0816/portal/releases/latest)
and open it. It isn't signed with a paid certificate, so SmartScreen warns
about a file downloaded with a browser: choose **More info**, then **Run
anyway**. The command above doesn't raise that question. If Smart App
Control is on, Windows 11 refuses unsigned programs altogether, and has no
exception for a single one.

It contains the app, the `portal` command, the `portald` service, and
OpenVPN with its two network drivers (signed by Microsoft); nothing else is
needed, and an OpenVPN you already have is left alone. Open a new terminal
to use `portal`. Updates install from the app, as on Linux.

Removing: Settings › Apps › Installed apps › Portal. It asks whether to
remove your profiles and settings too. Without questions:

```powershell
& "$env:ProgramFiles\Portal\uninstall.exe" /S /PURGE
```

Leave out `/PURGE` to keep profiles and settings.

Not available on Windows:

- **Split tunneling by app before Windows 11 24H2.** Windows 10 and older
  versions of 11 have no way to do it without a driver of our own, so the
  app doesn't offer it there. Domains, IP ranges and countries work
  everywhere. Where apps can be split, a rule covers that program only, not
  the ones it starts, and apps from the Microsoft Store can't be picked.
- `portal bypass`.
- **Apply** for open connections: as on macOS, rules take effect right away.
- **Bridged (`tap`) profiles.**
- The GNOME quick settings tile; Portal sits in the notification area.

## Releases and updates

`.github/workflows/release.yml` runs on every `v*` tag. It builds the
`.deb` and `.rpm` on Ubuntu 22.04 for amd64 and arm64, makes the Arch
package from the amd64 `.deb`, and installs each package in fresh Ubuntu
22.04 and 24.04, Debian 12, Fedora, openSUSE Tumbleweed and Arch containers
(checking files, libraries and that the binaries start). Only when all of
them pass does it sign the packages with minisign and publish them with
`SHA256SUMS` as a GitHub release. Pushes to `main` that touch packaging run
the same builds and tests without publishing.

The macOS package is built by `.github/workflows/macos.yml` on an Apple
Silicon runner, with OpenVPN and its libraries built from their pinned
sources. `packaging/ci/macos-test.sh` then installs it on macOS 26,
connects to an OpenVPN server on the same machine, and checks DNS, the kill
switch, split tunneling, recovery after a crash, and that disconnecting and
uninstalling leave nothing behind. CI does this for every push to `main`.

GitHub can take long to find a free Mac, so a release doesn't wait for one:
it goes out with the other packages, and the macOS package of its commit's CI
run is added once that run's test passes. Until then, Macs that have Portal
aren't offered the update. If no Mac is free, CI fails with "not acquired by
Runner", and `.github/workflows/retry.yml` asks again by itself for up to five
hours. If the test itself fails, the release stays without a macOS package.

To publish an existing tag with the current workflow, choose **Run workflow**
on the Release workflow and enter the tag.

The Windows installer is built by `.github/workflows/windows.yml`, around
the OpenVPN project's own pinned builds. `packaging/ci/windows-test.ps1`
then installs it on Windows Server 2025, which has Windows 11 24H2's network
features, and Windows Server 2022, which has Windows 10's. It connects to an
OpenVPN server in WSL and checks the same things as on macOS, and the app's
window. If that fails, the other systems' packages are still published,
without the Windows installer.

Each package records its format in `/usr/lib/portal/package-format`. The
app checks the latest release every few hours (it can be turned off under
Settings › General), shows an **Update** button, downloads the package for
its own format and architecture as the user, and passes it to `portald`.
The service installs it with apt, dnf, zypper, pacman or `installer` (or
runs it, on Windows), only when it is
signed with the release key in `packaging/update-key.pub`, is named
`portal`, and is newer than what's installed. The install runs in its own
systemd unit (or session, on macOS), so it survives the service restarting itself.

To publish a version:

```bash
scripts/release.sh 0.2.0
```

To let installed apps update themselves, add the contents of the minisign
secret key (`~/.config/tunnel-release/minisign.key`) as a repository secret
named `MINISIGN_SECRET_KEY`. Without it, releases are still built and can be
downloaded and installed by hand, but they're unsigned and the in-app
updater skips them. Keep that file safe: losing it means installed apps
can't verify new releases, and anyone who has it can ship updates.

## Firewall and DNS

The kill switch is one nftables table, `inet portal`, owned by `portald`
and replaced atomically on every change. While it's active, outgoing
traffic may only use the tunnel interface (`portal0`), loopback, DHCP and
neighbor discovery, the LAN (if allowed), and the daemon's own cgroup (so
OpenVPN can reach the server). While connecting, systemd-resolved may also
resolve the server's name.

- **Automatic** (default): on while connecting and connected; if the tunnel
  drops, traffic stays blocked until you reconnect or press Unblock.
- **Always on**: blocks everything outside the VPN even when disconnected.
  The table stays in place across service restarts and is removed when the
  package is removed.
- **Off**.

DNS goes through systemd-resolved: once connected, the tunnel link gets the
pushed (or your custom) servers and the `~.` routing domain. With DNS leak
protection on, port 53 and 853 are rejected everywhere except the tunnel.
IPv6 outside the tunnel can be blocked separately for IPv4-only VPNs.

From the CLI:

```bash
portal settings firewall=always lan=off dns=1.1.1.1,9.9.9.9
```

## Split tunneling

Pick apps, domains, IPs/networks and whole countries, then either
**exclude** them from the VPN (everything else uses it) or use the VPN
**only** for them. Rule changes apply to the running connection; switching
between the two modes reconnects.

| Rule | Matches |
|---|---|
| `sabtira.ir` | only `sabtira.ir` |
| `api.sabtira.ir` | only `api.sabtira.ir` |
| `*.sabtira.ir` | every subdomain (`www.sabtira.ir`, `a.b.sabtira.ir`), not `sabtira.ir` itself |
| `*.ir` | every `.ir` domain |
| `185.143.232.0/22`, `1.2.3.4` | that network or address |
| Iran (country) | every IP range registered to Iran |

For a whole site, add both `sabtira.ir` and `*.sabtira.ir`. Rules saved by
0.1.5 and earlier, where a domain also covered its subdomains, are turned
into that pair on upgrade, so they keep matching the same names.

Open connections follow added rules right away: apps keep the addresses
they already looked up, so those are split too, and connections the
change would strand are closed so their apps reconnect on the right side.
Removed rules and app changes leave working connections alone until you
press **Apply** in the split settings (or run `portal split apply`).

How it works (`crates/portald/src/split`):

- An nftables table, `inet portalsplit`, marks split packets in a
  `route` chain (so the kernel re-routes them) and masquerades them, since
  sockets pick their source address before the mark is set. Connection
  tracking keeps a flow on the side it started on.
- Policy routing sends marked packets elsewhere. Exclude: `main` without
  the tunnel's routes (LAN routes still apply), then a table with the
  physical gateway, which follows network changes (another Wi-Fi, a cable
  pulled and put back). While there is no physical network, excluded
  traffic fails rather than use the tunnel. Include: OpenVPN runs with `--route-noexec`, and marked
  packets use a table whose default route is the tunnel.
- Domains: systemd-resolved sends the tunnel's lookups to a small forwarder
  on `127.0.0.153`. Split names are asked on the side they'll use (so CDNs
  answer with nearby servers) and their addresses go into an nft set for at
  least an hour before the answer is returned. Addresses are remembered
  across reconnects and changes of location, and listed names are looked up
  as soon as the VPN is up and every 20 minutes after, since apps keep using addresses they already
  have. In exclude mode, plain DNS lookups sent to any other server are
  redirected to the forwarder too, so domain rules don't depend on every
  app using systemd-resolved.
- IPv6: when the physical network has none, only the tunnel could carry it,
  so excluded names get no IPv6 addresses and excluded IPv6 traffic is
  refused, which makes apps use IPv4.
- Not covered: a browser set to a DNS-over-HTTPS server hides its lookups
  from domain rules (turn off "secure DNS", or list the browser, network or
  country instead), and so do containers and virtual machines, whose
  traffic is forwarded rather than sent by this computer.
- Open connections: `ss -K` closes the affected sockets (never
  OpenVPN's own), which apps see as a reset.
- Apps: processes are found by executable once a second and moved into the
  `/sys/fs/cgroup/portal-split` cgroup, which the rules match.
  `portal bypass -- <command>` starts anything in it directly.
- Countries: RIR delegation lists (ipverse, ipdeny as a fallback), cached in
  `/var/cache/portald/geoip` and refreshed weekly.

```bash
portal split add '*.ir' country:IR /usr/bin/telegram-desktop
```

```bash
portal split on
```

The routing tests run against the real kernel in a throwaway network
namespace:

```bash
cargo test -p portald --no-run && unshare -rn target/debug/deps/portald-* --ignored --test-threads=1 net::linux::tests::netns
```

`netns_excluded_domain_stays_outside` runs the whole chain and also creates
a cgroup, so it needs real root (as in CI): `sudo unshare -n … netns`.

## macOS

The daemon, its interface and the settings are the same; what touches the
system differs (`macos.rs`, `pf.rs` and `scutil.rs` next to their Linux
counterparts):

- **Service**: `portald` runs as root under launchd and listens on
  `/var/run/portald.sock`. The kernel tells it which user connects: the one
  at the screen, administrators and root may control the VPN, others only
  see its status. It logs to `/var/log/portald.log`.
- **Firewall**: one anchor of the packet filter, `com.apple/000.portal`,
  which the stock `/etc/pf.conf` already evaluates, so no system file
  changes. The daemon and OpenVPN run with a group id of their own (5470),
  which is how the rules know their traffic. The tunnel is `utun147`.
- **DNS**: one entry in the system's dynamic store that answers for every
  name while connected (for the listed names in Only listed mode). Removing
  it restores what was there.
- **Split tunneling**: every listed network and looked-up address gets a
  route through the physical gateway (into the tunnel in Only listed mode).
  Routes disappear with their network, so the packet filter also refuses
  excluded destinations on the tunnel; the routes are put back when the
  network changes. Plain DNS lookups to other servers are redirected to the
  forwarder, as on Linux.

To see what is in force:

```bash
sudo pfctl -a com.apple/000.portal -s rules
```

## Windows

The daemon, its interface and the settings are the same here too; the
Windows parts are in `crates/portald/src/windows`, `wfp.rs` and `nrpt.rs`:

- **Service**: `portald` runs as the system and listens on a named pipe.
  Administrators and whoever is signed in at the screen or over Remote
  Desktop may control the VPN; other accounts only see its status. Its
  settings and log are in `C:\Program Files\Portal\data`, which only
  administrators can open.
- **Adapters**: `Portal`, for OpenVPN's data channel offload, and `Portal
  TAP`, for profiles and servers that can't use it. OpenVPN runs in a job
  that ends with the service, and routes it left behind are removed. On
  `Portal`, NetBIOS and the check for duplicate addresses are off: each
  would hold a new connection up for three seconds.
- **Firewall**: a sublayer of the Windows Filtering Platform with the same
  rules as on Linux. If the service crashes, the rules stay until it is
  back, a second later; those of Always on mode also survive a restart of
  the PC.
- **DNS**: one rule in the Name Resolution Policy Table that sends every
  name to the tunnel's servers (or the listed names, in Only listed mode).
  While split tunneling or blocking runs, programs that ask a DNS server of
  their own choosing are refused, where Linux redirects them.
- **Split tunneling**: routes with metric 5470 through the physical gateway
  (into the tunnel in Only listed mode), and filters that refuse excluded
  destinations on the tunnel while such a route is missing. Apps use the
  connection policies that Windows 11 24H2 added.

To see what is in force:

```powershell
Get-NetRoute | Where-Object RouteMetric -eq 5470; Get-DnsClientNrptRule; netsh wfp show filters file=portal.xml
```

## Blocking

Block ads, trackers and other categories for every app on the computer
while you're connected, the way a filtering DNS resolver does. Each
category is a public list:

| Category | List |
|---|---|
| Malware & phishing | HaGeZi Threat Intelligence Feeds (mini) |
| Ads & trackers | HaGeZi Multi PRO |
| Social networks | HaGeZi Social Networks |
| Adult content | HaGeZi NSFW |
| Gambling | HaGeZi Gambling (mini) |
| Scams & fakes | HaGeZi Fake |
| Other VPNs & proxies | HaGeZi Encrypted DNS/VPN/Tor/Proxy Bypass |
| Crypto miners | NoCoin |

A listed domain is blocked with all its subdomains. **Always allow** and
**Also block** take your own domains in the split rule syntax
(`example.com` is just that name, `*.example.com` its subdomains). The
names of the VPN server you're connected to are never blocked.

How it works: the same forwarder on `127.0.0.153` that split tunneling
uses runs whenever blocking is on, and answers blocked names itself with
`0.0.0.0` / `::` (or no records for other types), also when an allowed
name is a CNAME for a blocked one. Lists are downloaded by the service,
cached in `/var/cache/portald/blocklists` and downloaded again once they're
a day old (checked hourly, connected or not); **Update now** fetches them
right away. They stay in memory as sorted 64-bit hashes, about 5 MB with every category on.
Browsers set to their own DNS-over-HTTPS skip it, so keep DNS leak
protection on.

## Everyday conveniences

- **Saved passwords** live in your keyring (GNOME Keyring, KWallet, ...)
  through the Secret Service API, or in the macOS Keychain or the Windows
  Credential Manager. The app hands them straight to the
  service; they never reach the web view. A password the server rejects is
  forgotten, so the next attempt asks again.
- **Start at login, connect on start, connect on untrusted networks.**
  Portal watches the primary network connection; joining a network
  that isn't on your trusted list connects the last (or chosen) location.
  Profiles with one-time codes still ask. macOS shows Wi-Fi names only to
  apps that may use your location, so Portal asks for that when you want to
  trust a Wi-Fi network; without it, every Wi-Fi network is untrusted.
- **Exit location on the map**, from ipwho.is through the tunnel (can be
  turned off).
- **Proxy gateway**: one port on your LAN address speaking SOCKS5 and HTTP,
  so phones and TVs can use the VPN. It only runs while connected and only
  serves private addresses.
- **GNOME quick settings tile** (`portal@alimohammad0816.github.io`, installed with the
  package): status, recent locations, firewall and split toggles. Turn it
  on in the Extensions app, or:

```bash
gnome-extensions enable portal@alimohammad0816.github.io
```

## Roadmap

1. Done: import, connect/disconnect, location list with latency, live
   status, tray, logs, signed updates.
2. Done: kill switch, DNS leak protection, IPv6 leak blocking, allow-LAN.
3. Done: split tunneling by app, domain, IP/network and country.
4. Done: saved passwords, start at login, trusted networks, exit location,
   proxy gateway, GNOME quick settings tile.
5. Done: key passphrases, dynamic and web sign-in, connection proxy,
   folder import, DCO and extra options per profile.
6. Done: blocking ads, trackers and other categories through DNS.

## License

Portal is free software, licensed under the
[GNU General Public License v3.0 or later](LICENSE). You may use, study,
share and modify it; if you distribute a modified version, its source code
must be released under the same license.
