#!/usr/bin/env python3
"""A pretend internet behind the test's VPN server.

OpenVPN 2.7 starts this in place of a tunnel device (`--dev-node unix:...`)
and hands over the tunnel's packets. Whatever address they're for, it plays
that host: it answers DNS lookups, pings, and HTTP requests, whose reply says
"via-tunnel" and which address it was meant for. So a test can tell exactly
what went through the VPN. Every destination is noted in seen.log.
"""

import ipaddress
import os
import socket
import struct
import zlib

# WSL 1 can't tell Python what kind of socket it is.
tun = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM, 0, int(os.environ["TUNTAP_SOCKET_FD"]))
seen = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "seen.log"), "w")
known = set()


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def send(src, dst, proto, payload, at):
    """Send with its checksum put at offset `at`."""
    pseudo = src + dst + struct.pack("!IHBB", len(payload), 0, 0, proto)
    if proto == 1:
        pseudo = b""
    total = checksum(pseudo + payload)
    payload = payload[:at] + struct.pack("!H", total or 0xFFFF) + payload[at + 2 :]
    if len(src) == 4:
        head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 0, 0x4000, 64, proto, 0)
        head += src + dst
        head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    else:
        head = struct.pack("!IHBB", 6 << 28, len(payload), proto, 64) + src + dst
    try:
        tun.send(head + payload)
    except OSError:
        pass


def fake_address(name, v6):
    """An address nobody else has, the same each time."""
    n = zlib.crc32(name.lower()) & 0xFFFF
    if v6:
        return socket.inet_pton(socket.AF_INET6, f"2001:db8::{n:x}")
    return bytes([198, 18]) + struct.pack("!H", n)


def dns(query):
    if len(query) < 17:
        return None
    end, labels = 12, []
    while query[end]:
        labels.append(query[end + 1 : end + 1 + query[end]])
        end += query[end] + 1
    kind = struct.unpack("!H", query[end + 1 : end + 3])[0]
    name = b".".join(labels)
    log(f"dns {name.decode(errors='replace')}")
    answer = b""
    if kind in (1, 28):
        data = fake_address(name, kind == 28)
        answer = struct.pack("!HHHIH", 0xC00C, kind, 1, 30, len(data)) + data
    head = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1 if answer else 0, 0, 0)
    return head + query[12 : end + 5] + answer


def tcp(src, dst, seg):
    sport, dport, seq, ack, off, flags = struct.unpack("!HHIIBB", seg[:14])
    data = seg[(off >> 4) * 4 :]

    def reply(flags, seq, ack, body=b""):
        opts = b"\x02\x04\x04\xb0" if flags & 2 else b""
        head = struct.pack(
            "!HHIIBBHHH", dport, sport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
            (20 + len(opts)) << 2, flags, 65000, 0, 0,
        )
        send(dst, src, 6, head + opts + body, 16)

    if flags & 4:
        return
    if flags & 2:
        reply(0x12, 1000, seq + 1)
    elif data and dport == 53:
        out = dns(data[2:])
        if out:
            out = struct.pack("!H", len(out)) + out
            reply(0x18, ack, seq + len(data), out)
    elif data:
        text = f"via-tunnel {ipaddress.ip_address(dst)}\n".encode()
        out = (
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\n"
            + b"Content-Length: %d\r\n\r\n" % len(text) + text
        )
        reply(0x19, ack, seq + len(data), out)
    elif flags & 1:
        reply(0x11, ack, seq + 1)


def log(line):
    if line not in known:
        known.add(line)
        print(line, file=seen, flush=True)


def handle(p):
    if p[0] >> 4 == 4:
        size, proto = (p[0] & 15) * 4, p[9]
        src, dst = p[12:16], p[16:20]
    else:
        size, proto = 40, p[6]
        src, dst = p[8:24], p[24:40]
    body = p[size:]
    port = struct.unpack("!H", body[2:4])[0] if proto in (6, 17) else 0
    log(f"{ipaddress.ip_address(dst)} {proto} {port}")
    if proto == 6:
        tcp(src, dst, body)
    elif proto == 17 and port == 53:
        out = dns(body[8:])
        if out:
            head = struct.pack("!HHHH", 53, struct.unpack("!H", body[:2])[0], 8 + len(out), 0)
            send(dst, src, 17, head + out, 6)
    elif proto == 1 and body[0] == 8:
        send(dst, src, 1, b"\0\0\0\0" + body[4:], 2)
    elif proto == 58 and body[0] == 128:
        send(dst, src, 58, b"\x81\0\0\0" + body[4:], 2)


if __name__ == "__main__":
    while True:
        packet = tun.recv(65536)
        if not packet:
            break
        try:
            handle(packet)
        except (IndexError, struct.error, ValueError) as e:
            log(f"bad packet: {e}")
