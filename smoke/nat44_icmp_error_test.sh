#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Scott Pettit

# ICMP errors about packets that dynamic NAT translated reach the sender of these
# packets and quote them as they were sent (RFC 5508, REQ-3 to REQ-6).

. $(dirname $0)/_init.sh

port_add p0
port_add p1 mtu 1400
grcli address add 172.16.0.1/24 iface p0
grcli address add 10.99.0.1/24 iface p1
grcli route add 0.0.0.0/0 via 172.16.0.2
grcli route add 10.99.1.0/24 via 10.99.0.99
grcli snat44 add interface p0 subnet 10.99.0.0/16 replace 172.16.0.1
grcli conntrack config set max 1024 new-timeout 60 \
	established-udp-timeout 60 established-tcp-timeout 60

for n in 0 1; do
	netns_add n$n
	move_to_netns x-p$n n$n
	ip netns exec n$n sysctl -qw net.ipv4.ip_forward=0
done
ip -n n0 addr add 172.16.0.2/24 dev x-p0
ip -n n1 addr add 10.99.0.99/24 dev x-p1
ip -n n1 route add default via 10.99.0.1
# A link with a smaller MTU, behind the outside namespace.
ip -n n0 link add far type dummy
ip -n n0 link set far mtu 1300 up
ip -n n0 addr add 192.0.2.1/24 dev far

ip netns exec n0 arping -c1 -I x-p0 172.16.0.1
ip netns exec n1 ping -i0.01 -c3 -n 192.0.2.1

# Send datagrams that are too big until Linux learns the MTU of the path.
cat > $tmp/pmtu.py <<'EOF'
import socket
import sys
import time

IP_MTU_DISCOVER, IP_PMTUDISC_DO, IP_MTU = 10, 2, 14

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)
s.settimeout(10)
if sys.argv[1] == "client":
    s.connect(("192.0.2.9", 9999))
else:
    s.bind(("192.0.2.1", 7777))
    s.connect(s.recvfrom(100)[1])
for _ in range(50):
    try:
        s.send(bytes(int(sys.argv[2])))
    except OSError:
        pass
    time.sleep(0.1)
    if s.getsockopt(socket.IPPROTO_IP, IP_MTU) == int(sys.argv[3]):
        sys.exit(0)
sys.exit("path MTU not learned")
EOF

# The host inside gets an error from a router outside.
ip netns exec n0 sysctl -qw net.ipv4.ip_forward=1
ip netns exec n1 python3 $tmp/pmtu.py client 1350 1300 ||
	fail "no path MTU discovery from inside"
ip netns exec n0 sysctl -qw net.ipv4.ip_forward=0

# The server outside gets an error from grout.
ip netns exec n0 python3 $tmp/pmtu.py server 1450 1400 &
server=$!
wait_listeners --netns n0 7777
echo hello | ip netns exec n1 socat -u - UDP4:192.0.2.1:7777
wait $server || fail "no path MTU discovery from outside"

# Compare every byte of the errors. The namespaces have neither of the addresses in
# the packets and do not forward, so that they do not answer.
cat > $tmp/errors.py <<'EOF'
import json
import os
import socket
import subprocess
import time

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

PUBLIC, INSIDE, PEER = "172.16.0.1", "10.99.1.98", "203.0.113.3"
OTHER_IN, OTHER_OUT = "10.88.0.1", "198.51.100.7"
OUT, IN = 0, 1


def grcli(*args):
    return json.loads(subprocess.check_output(["grcli", "-j", *args]))


def open_port(n):
    with open(f"/run/netns/n{n}") as f:
        os.setns(f.fileno(), os.CLONE_NEWNET)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    s.bind((f"x-p{n}", 0))
    s.settimeout(0.1)
    return s


macs = [grcli("interface", "show", "name", f"p{n}")["mac"] for n in (OUT, IN)]
ports = [open_port(n) for n in (OUT, IN)]


def send(port, packet):
    src = ports[port].getsockname()[4]
    ports[port].send(bytes(Ether(src=src, dst=macs[port]) / packet))


def receive(port, wanted, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            data = ports[port].recv(2000)
        except TimeoutError:
            continue
        if data[:6] == ports[port].getsockname()[4]:
            packet = IP(data[14 : 14 + IP(data[14:]).len])
            if wanted(packet):
                return packet
    return None


def drain():
    for port in OUT, IN:
        receive(port, lambda p: False, 0.1)


def is_error(p):
    return p.proto == 1 and p[IP].payload.type not in (0, 8)


def rebuild(packet, **fields):
    """Set header fields and update the checksum."""
    packet = IP(bytes(packet))
    for name, value in fields.items():
        setattr(packet, name, value)
    del packet.chksum
    return bytes(packet)


def check(name, error, src, dst, icmp, quoted):
    assert error, f"{name}: no error received"
    print(name, error.summary())
    assert (error.src, error.dst) == (src, dst), f"{name}: {error.src} > {error.dst}"
    data = bytes(error)[error.ihl * 4 :]
    assert data[:2] == bytes(icmp)[:2], f"{name}: wrong type or code"
    assert data[4:8] == bytes(icmp)[4:8], f"{name}: wrong MTU or pointer"
    assert data[8:] == quoted[: len(data) - 8] and len(data) >= 36, (
        f"{name}: not quoted as sent\n{data[8:].hex()}\n{quoted.hex()}"
    )
    fixed = IP(bytes(error))
    del fixed.chksum, fixed[ICMP].chksum
    assert bytes(fixed) == bytes(error), f"{name}: wrong checksum"


number = 6000


def connect(request, reply, **fields):
    """
    Open a connection. Return its first packet as sent inside and as received
    outside, and the answer as sent outside.
    """
    global number
    number += 1
    drain()
    sent = IP(bytes(IP(src=INSIDE, dst=PEER) / request(number) / bytes(33)))
    send(IN, sent)
    received = receive(OUT, lambda p: p.src == PUBLIC and not is_error(p))
    assert received, "nothing sent outside"
    ident = received[ICMP].id if ICMP in received else received.sport
    answer = IP(src=PEER, dst=PUBLIC, **fields) / reply(ident) / bytes(33)
    return sent, received, IP(bytes(answer))


PROTOCOLS = {
    "UDP": (
        lambda n: UDP(sport=n, dport=9999),
        lambda n: UDP(sport=9999, dport=n),
    ),
    "UDP without checksum": (
        lambda n: UDP(sport=n, dport=9999, chksum=0),
        lambda n: UDP(sport=9999, dport=n, chksum=0),
    ),
    "TCP": (
        lambda n: TCP(sport=n, dport=9999, flags="S"),
        lambda n: TCP(sport=9999, dport=n, flags="SA", ack=1),
    ),
    "ICMP echo": (
        lambda n: ICMP(type=8, id=n),
        lambda n: ICMP(type=0, id=n),
    ),
}
NOP = b"\1\1\1\0"

for name, (request, reply) in PROTOCOLS.items():
    # Many routers only quote 8 bytes after the IP header.
    for icmp, size, options in (
        (ICMP(type=3, code=4, nexthopmtu=1300), None, b""),
        (ICMP(type=11), 28, b""),
        (ICMP(type=12, ptr=8), None, NOP),
    ):
        # From a router outside, about the first packet.
        sent, received, answer = connect(request, reply)
        error = IP(src=OTHER_OUT, dst=PUBLIC, options=options) / icmp
        send(OUT, error / Raw(bytes(received)[:size]))
        check(
            f"{name} from outside",
            receive(IN, is_error),
            OTHER_OUT,
            INSIDE,
            icmp,
            rebuild(sent, ttl=63),
        )

        # From a router inside that no rule covers, about the answer.
        send(OUT, answer)
        received = receive(IN, lambda p: p.src == PEER)
        assert received, f"{name}: answer not received inside"
        error = IP(src=OTHER_IN, dst=PEER, options=options) / icmp
        send(IN, error / Raw(bytes(received)[:size]))
        check(
            f"{name} from inside",
            receive(OUT, is_error),
            PUBLIC,
            PEER,
            icmp,
            rebuild(answer, ttl=63),
        )

    # From grout itself, about the answer.
    _, _, answer = connect(request, reply, ttl=1)
    send(OUT, answer)
    check(
        f"{name} from grout",
        receive(OUT, is_error),
        PUBLIC,
        PEER,
        ICMP(type=11),
        bytes(answer),
    )

# Errors that are broken or that are about no connection are not translated.
sent, received, answer = connect(*PROTOCOLS["UDP"])
send(OUT, answer)
answer = receive(IN, lambda p: p.src == PEER)
assert answer, "answer not received inside"

for port, src, dst, good in (OUT, PEER, PUBLIC, received), (IN, INSIDE, PEER, answer):
    ip = IP(src=src, dst=dst)
    unreach = ip / ICMP(type=3, code=1)
    quoted = bytes(good)
    udp = quoted[20:]
    for name, packet in {
        "redirect": ip / ICMP(type=5, code=1, gw="10.99.0.97") / Raw(quoted),
        "wrong checksum": ip / ICMP(type=3, code=1, chksum=1) / Raw(quoted),
        "wrong quoted checksum": unreach / Raw(quoted[:10] + b"\0\1" + quoted[12:]),
        "short quote": unreach / Raw(quoted[:27]),
        "short quoted options": unreach / Raw(rebuild(good, ihl=15)[:32]),
        "short quoted header": unreach / Raw(rebuild(good, ihl=4)),
        "quoted fragment": unreach / Raw(rebuild(good, frag=5)),
        "first fragment": IP(src=src, dst=dst, flags="MF", proto=1)
        / Raw(bytes(unreach / Raw(quoted + bytes(3)))[20:]),
        "other port": unreach / Raw(rebuild(good)[:20] + b"\0\1\0\1" + udp[4:]),
        "other peer": unreach / Raw(rebuild(good, **{
            "dst" if port == OUT else "src": "203.0.113.4"
        })),
        "wrong direction": unreach / Raw(rebuild(good, src=good.dst, dst=good.src)),
    }.items():
        drain()
        send(port, packet)
        leaked = receive(1 - port, lambda p: p.proto == 1, 0.5)
        assert not leaked, f"{name}: translated: {leaked.summary()}"

    # A valid error does not keep the connection in the table.
    drain()
    for _ in range(8):
        send(port, unreach / Raw(quoted))
        assert receive(1 - port, is_error), "valid error not translated"
        time.sleep(0.3)

ages = [
    int(c["last_update"])
    for c in grcli("conntrack", "show")
    if c["flow"] == "fwd" and int(c["sport"]) == number
]
assert ages and ages[0] >= 3, f"connection refreshed by the errors: {ages}"
EOF
python3 $tmp/errors.py || fail "wrong ICMP error"

# grout still gets the errors about its own packets, which use the same address.
cat > $tmp/local.py <<'EOF'
import socket
import subprocess

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("172.16.0.1", 5555))
s.connect(("172.16.0.2", 9999))
s.settimeout(5)
subprocess.check_call(["ip", "netns", "exec", "n0", "python3", "-c", """
from scapy.layers.inet import ICMP, IP, UDP
from scapy.sendrecv import send

quoted = IP(src='172.16.0.1', dst='172.16.0.2') / UDP(sport=5555, dport=9999)
send(IP(dst='172.16.0.1') / ICMP(type=3, code=3) / quoted, verbose=0)
"""])
try:
    s.recv(1)
except ConnectionRefusedError:
    pass
EOF
python3 $tmp/local.py || fail "error about a packet of grout not received"
