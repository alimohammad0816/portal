#!/bin/sh
# Set up the test's VPN server in a fresh Alpine under WSL. OpenVPN 2.7 hands
# the tunnel's packets to fakenet.py, which plays the internet, so this needs
# no tunnel device (WSL 1 has none).
#   windows-server.sh ADDRESS OUTPUT_FOLDER
set -e
address=${1:-$(ip -4 -o addr show eth0 | awk '{ sub("/.*", "", $4); print $4 }')}
out=$2
here=$(dirname "$0")
printf 'https://dl-cdn.alpinelinux.org/alpine/edge/%s\n' main community >/etc/apk/repositories
apk add -q --no-progress --upgrade openvpn openssl python3 apk-tools musl
mkdir -p /srv/vpn
cd /srv/vpn
cp "$here/fakenet.py" .
chmod +x fakenet.py
{
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=ca -keyout ca.key -out ca.crt
  for n in server client; do
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$n" -keyout $n.key -out $n.csr
    openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -out $n.crt
  done
} 2>/dev/null
cat >server.conf <<EOF
dev tun
dev-node unix:/srv/vpn/fakenet.py
script-security 2
proto udp4
local $address
port 11940
topology subnet
server 10.8.0.0 255.255.255.0
server-ipv6 fd00:8::/64
# "local": the server is on the client's own network.
push "redirect-gateway def1 ipv6 local"
push "dhcp-option DNS 10.8.0.1"
keepalive 2 8
data-ciphers AES-256-GCM:AES-256-CBC
ca ca.crt
cert server.crt
key server.key
dh none
EOF
profile() {
  printf 'client\ndev tun\nproto udp4\nremote %s 11940\nnobind\nkeepalive 2 8\n' "$address"
  # Left over from other clients; Portal does this itself.
  printf 'block-outside-dns\nregister-dns\n'
  for f in ca:ca.crt cert:client.crt key:client.key; do
    echo "<${f%%:*}>"
    cat "${f#*:}"
    echo "</${f%%:*}>"
  done
}
profile >"$out/Test.ovpn"
# This cipher rules out data channel offload.
{ echo 'data-ciphers AES-256-GCM:AES-256-CBC'; profile; } >"$out/Old.ovpn"
openvpn --version | head -1
