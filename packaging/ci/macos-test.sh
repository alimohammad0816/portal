#!/bin/bash
# Install the package on this Mac and use it for real: connect to an OpenVPN
# server running on the same machine and check DNS, the firewall, split
# tunneling and that disconnecting puts everything back. Needs passwordless
# sudo and changes the network, so it's for CI runners.
#
#   packaging/ci/macos-test.sh portal-macos-arm64.pkg
set -u
pkg=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
id=io.github.alimohammad0816.Portal
helper=/Library/PrivilegedHelperTools/$id
work=$(mktemp -d)
passed=()
failed=()

check() { # name, command...
  local name=$1
  shift
  if "$@" >"$work/out" 2>&1; then
    passed+=("$name")
    echo "ok    $name"
  else
    failed+=("$name")
    echo "FAIL  $name"
    sed 's/^/      /' "$work/out" | tail -8
  fi
}
not() { ! "$@"; }
# Run a check again until it holds or the seconds are over.
within() {
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < end)) || return 1
    sleep 0.5
  done
}
state_is() { portal status | head -1 | tee /dev/stderr | grep -q "^$1"; }
via() { route -n get "$1" | tee /dev/stderr | grep -q "interface: $2"; }
fetch() { curl -4 -sS -o /dev/null -m "${T:-8}" "$@"; }
resolves() { dscacheutil -q host -a name "$1" | tee /dev/stderr | grep -q "${2:-ip_address}"; }
ip_of() { dscacheutil -q host -a name "$1" | sed -n 's/^ip_address: //p' | head -1; }
anchor() { sudo pfctl -a com.apple/000.portal -sr 2>/dev/null; }
# No packet to $1 may show up on interface $2 while the rest runs.
unseen_on() {
  local ip=$1 on=$2 pid
  shift 2
  sudo tcpdump -n -i "$on" -c 1 host "$ip" >"$work/seen" 2>/dev/null &
  pid=$!
  sleep 1
  "$@"
  local r=$?
  sleep 1
  sudo pkill -x tcpdump
  wait "$pid" 2>/dev/null
  cat "$work/seen"
  [[ $r == 0 ]] && ! grep -q "$ip" "$work/seen"
}

echo "--- install"
check "installs" sudo installer -pkg "$pkg" -target /
check "app is signed whole" codesign --verify --deep --strict /Applications/Portal.app
check "files belong to root" test -z "$(find "$helper" /Library/LaunchDaemons/$id.Daemon.plist /Applications/Portal.app ! -user root)"
only_system_libs() { ! otool -L "$helper"/{portald,portal,openvpn} | grep $'^\t' | grep -vE '^\s+/(usr/lib|System/Library)/'; }
check "needs no other libraries" only_system_libs
check "service answers" within 15 portal status
check "command line starts" portal --version
check "service runs in its own group" test "$(ps -axo gid,comm | awk '/\/portald$/ {print $1}')" = 5470
check "other accounts can't control it" not sudo -u nobody portal settings firewall=off
check "other accounts see the status" sudo -u nobody portal status

echo "--- a server"
nic=$(route -n get default | awk '/interface:/ {print $2}')
gw=$(route -n get default | awk '/gateway:/ {print $2}')
me=$(ipconfig getifaddr "$nic")
scutil --dns >"$work/dns-before"
netstat -rn -f inet | awk 'NR > 4 {print $1, $2, $4}' | grep -E '^(default|0/|128)' >"$work/routes-before"
cd "$work"
ssl=/usr/bin/openssl
{
  $ssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=ca -keyout ca.key -out ca.crt
  for n in server client; do
    $ssl req -newkey rsa:2048 -nodes -subj "/CN=$n" -keyout $n.key -out $n.csr
    $ssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -out $n.crt
  done
} 2>/dev/null
# The client's addresses aren't on the server's interface: both are on this
# machine and would get in each other's way.
cat >server.conf <<EOF
dev-type tun
dev tun
dev-node utun200
mode server
tls-server
proto udp4
port 11940
topology subnet
ifconfig 10.9.0.1 255.255.255.0
ifconfig-pool 10.8.0.4 10.8.0.100 255.255.255.0
push "topology subnet"
push "route-gateway 10.8.0.1"
push "redirect-gateway def1"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.4.4"
keepalive 2 8
ca ca.crt
cert server.crt
key server.key
dh none
EOF
{
  printf 'client\ndev tun\nproto udp4\nremote %s 11940\nnobind\nkeepalive 2 8\n' "$me"
  for f in ca:ca.crt cert:client.crt key:client.key; do
    echo "<${f%%:*}>"
    cat "${f#*:}"
    echo "</${f%%:*}>"
  done
} >Test.ovpn
server_up() {
  sudo sh -c "cd $work && nohup $helper/openvpn --config server.conf --log-append server.log --writepid server.pid >/dev/null 2>&1 &"
  within 10 sudo grep -q "Initialization Sequence Completed" server.log
}
server_down() {
  sudo kill "$(sudo cat server.pid)"
  sudo rm -f server.log
}
# The server passes the tunnel's traffic on to the internet, and the answers
# back into the tunnel (left alone, they'd be delivered right here). Its
# packets are forwarded, not sent by a program, so the kill switch needs to
# be told. Its translations are bound to the interface, or they'd be applied
# to the client's packets too.
sudo sysctl -q net.inet.ip.forwarding=1 >/dev/null
cat >nat.conf <<EOF
nat on $nic inet from 10.8.0.0/24 to any -> $me
pass in quick on utun200 route-to ($nic $gw) inet from 10.8.0.0/24 to any tag TESTSERVER keep state (if-bound)
pass out quick on $nic reply-to (utun200 10.9.0.2) tagged TESTSERVER keep state (if-bound)
pass out quick on utun200 all no state
EOF
check "test server starts" server_up
sudo pfctl -q -E -a com.apple/000.a-test -f nat.conf 2>/dev/null

echo "--- full tunnel"
check "imports a profile" portal import Test.ovpn
check "connects" portal connect Test
check "uses utun147" ifconfig utun147
check "traffic goes into the tunnel" via 1.0.0.1 utun147
check "DNS is the tunnel's" within 10 sh -c 'scutil --dns | grep -A12 "^resolver" | grep -q "nameserver\[0\] : 1.1.1.1"'
check "names resolve" within 10 resolves example.com
check "the internet works through the tunnel" fetch https://example.com/
# Not 1.0.0.1: the system asks that for names on its own, through the tunnel,
# and the test's server passes it on from here.
check "nothing of it leaves directly" unseen_on 149.112.112.112 "$nic" not fetch --interface "$nic" https://149.112.112.112/
check "a socket bound to the network is refused" not fetch --interface "$nic" https://1.0.0.1/
check "status shows the tunnel address" sh -c 'portal status | grep -q "ip 10.8.0."'

echo "--- service crash"
sudo pkill -9 -x portald
check "comes back after a crash" within 20 state_is disconnected
check "leaves no OpenVPN behind" within 10 not ifconfig utun147
check "DNS is back after a crash" within 5 resolves example.org
check "connects again" portal connect Test

echo "--- kill switch"
server_down
check "notices that the server is gone" within 25 state_is connecting
check "blocks the internet meanwhile" not fetch https://1.0.0.1/
server_up
check "reconnects by itself" within 40 state_is connected
check "works after reconnecting" within 10 fetch https://example.com/

echo "--- split: everything but the listed"
direct=9.9.9.9
check "takes rules" portal split add $direct 'example.net' '*.wikipedia.org' country:IR
check "turns on while connected" portal split on
check "listed address goes directly" within 15 via $direct "$nic"
check "its traffic never enters the tunnel" unseen_on $direct utun147 fetch https://$direct/
check "listed name resolves" within 10 resolves example.net
check "listed name goes directly" via "$(ip_of example.net)" "$nic"
check "listed name loads" fetch https://example.net/
check "listed subdomain goes directly" via "$(ip_of en.wikipedia.org)" "$nic"
check "the rest stays in the tunnel" via 1.0.0.1 utun147
check "the rest still loads" fetch https://www.apple.com/
check "country ranges are routed" within 40 sh -c "[ \$(netstat -rn -f inet | grep -c ' $nic') -gt 1000 ]"
check "an Iranian address goes directly" via 2.144.0.1 "$nic"
ask() { dig +time=3 +tries=1 +short "$@" | tee /dev/stderr | grep -q .; }
check "other DNS servers' lookups are answered" ask @8.8.8.8 de.wikipedia.org
check "and routed" via "$(dig +time=3 +tries=1 +short @8.8.8.8 fr.wikipedia.org | tail -1)" "$nic"
check "lookups over TCP too" ask +tcp @8.8.8.8 it.wikipedia.org
# What's left when a route is missing: the packet filter refuses it.
# Portal soon puts it back, so ask right after taking it away.
refused_without_route() {
  sudo route -q -n delete -host $direct >/dev/null 2>&1
  fetch https://$direct/
  [[ $? == 7 ]] # refused, rather than timed out
}
check "without its route it's refused, not tunneled" unseen_on $direct utun147 refused_without_route
check "the route comes back" within 40 via $direct "$nic"
check "refuses app rules" not portal split add /Applications/Safari.app
portal split remove country:IR >/dev/null
check "a removed country's routes go" within 20 sh -c "[ \$(netstat -rn -f inet | grep -c ' $nic') -lt 200 ]"

echo "--- split: only the listed"
portal split mode include >/dev/null
portal disconnect
check "connects in this mode" portal connect Test
check "listed address uses the tunnel" within 10 via $direct utun147
check "listed name uses the tunnel" sh -c "dscacheutil -q host -a name example.net >/dev/null; sleep 1; route -n get \$(dscacheutil -q host -a name example.net | sed -n 's/^ip_address: //p' | head -1) | grep -q utun147"
check "listed name loads" fetch https://example.net/
check "the rest goes directly" via 1.0.0.1 "$nic"
check "the rest loads" fetch https://www.apple.com/
portal split off >/dev/null
portal split mode exclude >/dev/null

echo "--- after disconnecting"
check "disconnects" portal disconnect
check "is disconnected" within 10 state_is disconnected
check "the tunnel is gone" within 5 not ifconfig utun147
check "the firewall is empty" test -z "$(anchor)"
check "routes are as before" sh -c "netstat -rn -f inet | awk 'NR > 4 {print \$1, \$2, \$4}' | grep -E '^(default|0/|128)' | diff - '$work/routes-before'"
check "DNS is as before" sh -c "scutil --dns | diff - '$work/dns-before'"
check "the internet works" fetch https://example.com/

echo "--- always-on firewall"
portal settings firewall=always >/dev/null
check "blocks while disconnected" not fetch https://1.0.0.1/
check "connects through it" portal connect Test
check "works through it" within 10 fetch https://example.com/
portal disconnect
portal settings firewall=auto >/dev/null
check "can be lifted" within 5 fetch https://1.0.0.1/

echo "--- app"
open /Applications/Portal.app
check "app starts" within 20 pgrep -x portal-desktop
sleep 8
check "app keeps running" pgrep -x portal-desktop
screencapture -x -t png "$work/screen.png" 2>/dev/null
cp "$work/screen.png" "${SHOT:-/dev/null}" 2>/dev/null
pkill -x portal-desktop

echo "--- install over, then remove"
portal connect Test >/dev/null
check "installs over a running connection" sudo installer -pkg "$pkg" -target /
check "service answers again" within 20 portal status
check "keeps profiles" sh -c 'portal list | grep -q Test'
sudo sed -n '1,$p' /var/log/portald.log >"$work/portald.log"
check "uninstalls" sudo "$helper/uninstall.sh" --purge
check "nothing is left" test -z "$(ls -d "$helper" /Applications/Portal.app /Library/LaunchDaemons/$id.Daemon.plist /var/db/portald /usr/local/bin/portal 2>/dev/null)"
check "the internet works without it" fetch https://example.com/

server_down
sudo pfctl -q -a com.apple/000.a-test -F all 2>/dev/null
if ((${#failed[@]})); then
  echo "--- service log"
  cut -c12-220 "$work/portald.log" | grep -v "settings changed" | tail -50
fi
echo
echo "${#passed[@]} passed, ${#failed[@]} failed"
if ((${#failed[@]})); then
  printf 'failed: %s\n' "${failed[@]}"
  exit 1
fi
