#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2024 Robin Jarry

. $(dirname $0)/_init.sh

port_add p0
port_add p1
grcli address add 172.16.0.1/24 iface p0
grcli address add 10.99.0.1/24 iface p1
grcli snat44 add interface p0 subnet 10.99.0.0/24 replace 172.16.0.1
grcli snat44 show
grcli conntrack show
grcli conntrack config set max 1024 closed-timeout 2

for n in 0 1; do
	p=x-p$n
	ns=n$n
	netns_add $ns
	move_to_netns $p $ns
done

ip -n n0 addr add 172.16.0.2/24 dev x-p0
ip -n n1 addr add 10.99.0.99/24 dev x-p1
ip -n n1 route add default via 10.99.0.1

ip netns exec n1 ping -i0.01 -c3 -n 172.16.0.2

ip netns exec n0 socat -v -4 TCP4-LISTEN:1234,reuseaddr EXEC:/usr/bin/rev &
sleep 0.2
echo foobar | ip netns exec n1 socat - TCP4:172.16.0.2:1234,shut-down > $tmp/response
[ "$(cat $tmp/response)" = raboof ] || fail "bad TCP response from server"

ip netns exec n0 socat -v -4 UDP4-RECVFROM:1234,reuseaddr EXEC:/usr/bin/rev &
sleep 0.2
echo foobar | ip netns exec n1 socat - UDP4:172.16.0.2:1234,shut-down > $tmp/response
[ "$(cat $tmp/response)" = raboof ] || fail "bad UDP response from server"

grcli conntrack show
grcli conntrack config show

sleep 3

grcli conntrack show
grcli conntrack config show

grcli conntrack flush
grcli conntrack show

# Only what a rule covers is translated. Everything else goes out unchanged.
grcli address add 10.98.0.1/24 iface p1
ip -n n1 addr add 10.98.0.99/24 dev x-p1
ip -n n0 route add 10.98.0.0/24 via 172.16.0.1

ip netns exec n0 ping -i0.01 -c3 -W1 -n 172.16.0.1 || fail "no answer from the router"
ip netns exec n1 ping -i0.01 -c3 -W1 -I 10.98.0.99 -n 172.16.0.2 ||
	fail "subnet without a rule not routed"

# The first packet to a new neighbour waits for ARP after it was translated.
ip -n n0 addr add 172.16.0.3/24 dev x-p0
ip netns exec n1 ping -c1 -W2 -I 10.99.0.99 -n 172.16.0.3 ||
	fail "first packet to a new neighbour lost"

# GRE, later fragments and most ICMP can't be translated. They pass without a rule,
# and are dropped with one, because the inside address must not get out. An ICMP
# error must not get it out either, in the packet that it quotes.
ip netns exec n0 tcpdump -lnn -i x-p0 'ip[8] = 41' > $tmp/passed 2> $tmp/tcpdump &
SECONDS=0
until grep -q 'listening on' $tmp/tcpdump; do
	[ "$SECONDS" -lt 10 ] || fail "tcpdump did not start"
	sleep 0.1
done
grcli stats reset
ip netns exec n1 python3 -c "
from scapy.layers.inet import ICMP, IP, UDP
from scapy.sendrecv import send

def tx(src, payload, **kwargs):
    send(IP(src=src, dst='172.16.0.2', ttl=42, **kwargs) / payload, verbose=0)

def error(dst):
    return ICMP(type=11) / IP(src='172.16.0.2', dst=dst) / UDP()

tx('10.99.0.99', bytes(64), proto=17, frag=100)
tx('10.99.0.99', bytes(64), proto=47)
tx('10.99.0.99', error('10.98.0.99'))
tx('10.98.0.99', error('10.99.0.99'))
tx('10.98.0.99', bytes(64), proto=17, frag=100)
tx('10.98.0.99', bytes(64), proto=47)
tx('10.98.0.99', error('10.98.0.99'))
"
SECONDS=0
until [ "$(grep -c '10.98.0.99 > 172.16.0.2' $tmp/passed)" -ge 3 ]; do
	[ "$SECONDS" -lt 10 ] || fail "packets that no rule covers not forwarded"
	sleep 0.1
done
cat $tmp/passed
[ "$(grep -c ' > ' $tmp/passed)" -eq 3 ] || fail "packets that a rule covers forwarded"
grcli -j stats show software brief pattern ip_output_drop |
	jq -e '.ip_output_drop == 4' ||
	fail "packets that a rule covers not dropped"

# The same for an error of the router itself, about an answer that NAT let in.
grcli conntrack config set new-timeout 60 established-udp-timeout 60
ip netns exec n1 python3 -c "
from scapy.layers.inet import IP, UDP
from scapy.sendrecv import send

send(IP(src='10.99.0.99', dst='172.16.0.2') / UDP(sport=5000, dport=9999), verbose=0)
"
port=$(grcli -j conntrack show | jq '.[] | select(.flow == "rev" and .sport == 9999) | .dport')
[ -n "$port" ] || fail "no conntrack for the translated packet"
grcli stats reset
ip netns exec n0 python3 -c "
from scapy.layers.inet import IP, UDP
from scapy.sendrecv import send

send(IP(dst='172.16.0.1', ttl=1) / UDP(sport=9999, dport=$port), verbose=0)
"
SECONDS=0
until grcli -j stats show software brief pattern ip_error_ttl_exceeded |
	jq -e '.ip_error_ttl_exceeded == 1' >/dev/null
do
	[ "$SECONDS" -lt 5 ] || fail "answer with a TTL of 1 not received"
	sleep 0.1
done
grcli -j stats show software brief pattern ip_output_drop |
	jq -e '.ip_output_drop == 1' ||
	fail "ICMP error with an inside address in it sent"

# A rule may cover its own replacement address. What has that address already is
# not translated, or not a second time.
grcli conntrack flush
grcli snat44 del interface p0 subnet 10.99.0.0/24 replace 172.16.0.1
grcli snat44 add interface p0 subnet 0.0.0.0/0 replace 172.16.0.1
ip netns exec n0 ping -i0.01 -c3 -W1 -n 172.16.0.1 ||
	fail "no answer from the router with a rule for everything"
ip -n n0 addr add 172.16.0.4/24 dev x-p0
ip netns exec n1 ping -c1 -W2 -I 10.99.0.99 -n 172.16.0.4 ||
	fail "first packet to a new neighbour lost with a rule for everything"

# The same for the replacement address of a second rule, behind one that covers it.
grcli address add 172.16.5.1/24 iface p0
grcli snat44 add interface p0 subnet 10.99.0.0/24 replace 172.16.5.1
ip -n n0 addr add 172.16.5.2/24 dev x-p0
ip netns exec n0 ping -i0.01 -c3 -W1 -I 172.16.5.2 -n 172.16.5.1 ||
	fail "no answer from the address of the second rule"
