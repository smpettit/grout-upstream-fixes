// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2025 Robin Jarry
// Copyright (c) 2026 Scott Pettit

#include "conntrack.h"
#include "mbuf.h"
#include "nat.h"
#include "nat_datapath.h"

#include <gr_net_types.h>

#include <rte_icmp.h>
#include <rte_ip4.h>
#include <rte_tcp.h>
#include <rte_udp.h>

// RFC 792: an ICMP error quotes the IP header of the packet that caused it and at
// least the next 64 bits.
#define QUOTED_L4_LEN 8

struct conn *nat44_icmp_error_lookup(
	const struct iface *iface,
	const struct rte_mbuf *m,
	conn_flow_t wanted_flow
) {
	const struct rte_ipv4_hdr *quoted, *ip = rte_pktmbuf_mtod(m, const struct rte_ipv4_hdr *);
	const uint16_t icmp_off = rte_ipv4_hdr_len(ip);
	const struct rte_icmp_hdr *icmp;
	uint16_t len, l4_off, sum;
	struct conn_key key;
	struct conn *conn;
	conn_flow_t flow;

	// The checksum of a fragmented error cannot be verified.
	if (ip->next_proto_id != IPPROTO_ICMP
	    || ip->fragment_offset & RTE_BE16(RTE_IPV4_HDR_OFFSET_MASK | RTE_IPV4_HDR_MF_FLAG))
		return NULL;

	// All that is modified must be in the first segment.
	len = RTE_MIN(rte_pktmbuf_data_len(m), rte_be_to_cpu_16(ip->total_length));
	if (len < icmp_off + sizeof(*icmp) + sizeof(*quoted))
		return NULL;

	icmp = rte_pktmbuf_mtod_offset(m, const struct rte_icmp_hdr *, icmp_off);
	switch (icmp->icmp_type) {
	case RTE_ICMP_TYPE_DEST_UNREACHABLE:
	case RTE_ICMP_TYPE_TTL_EXCEEDED:
	case RTE_ICMP_TYPE_PARAM_PROBLEM:
		break;
	default:
		return NULL;
	}

	quoted = PAYLOAD(icmp);
	l4_off = icmp_off + sizeof(*icmp) + rte_ipv4_hdr_len(quoted);
	if (quoted->version != IPVERSION || rte_ipv4_hdr_len(quoted) < sizeof(*quoted)
	    || quoted->fragment_offset & RTE_BE16(RTE_IPV4_HDR_OFFSET_MASK)
	    || len < l4_off + QUOTED_L4_LEN || rte_ipv4_cksum(quoted) != 0)
		return NULL;

	// An error goes to the sender of the packet and to nobody else. It may come
	// from any address, because a router on the path may have sent it.
	if (ip->dst_addr != quoted->src_addr)
		return NULL;

	// The error goes in the opposite direction of the packet that it quotes.
	key = (struct conn_key) {
		.iface_id = iface->id,
		.af = GR_AF_IP4,
		.proto = quoted->next_proto_id,
		.src = quoted->dst_addr,
		.dst = quoted->src_addr,
	};
	switch (quoted->next_proto_id) {
	case IPPROTO_TCP: {
		const struct rte_tcp_hdr *tcp = rte_pktmbuf_mtod_offset(
			m, const struct rte_tcp_hdr *, l4_off
		);
		key.src_id = tcp->dst_port;
		key.dst_id = tcp->src_port;
		break;
	}
	case IPPROTO_UDP: {
		const struct rte_udp_hdr *udp = rte_pktmbuf_mtod_offset(
			m, const struct rte_udp_hdr *, l4_off
		);
		key.src_id = udp->dst_port;
		key.dst_id = udp->src_port;
		break;
	}
	case IPPROTO_ICMP: {
		const struct rte_icmp_hdr *echo = rte_pktmbuf_mtod_offset(
			m, const struct rte_icmp_hdr *, l4_off
		);
		if (echo->icmp_type != RTE_ICMP_TYPE_ECHO_REQUEST
		    && echo->icmp_type != RTE_ICMP_TYPE_ECHO_REPLY)
			return NULL;
		key.src_id = echo->icmp_ident;
		key.dst_id = echo->icmp_ident;
		break;
	}
	default:
		return NULL;
	}

	conn = gr_conn_lookup(&key, &flow);
	if (conn == NULL || flow != wanted_flow)
		return NULL;

	if (rte_raw_cksum_mbuf(m, icmp_off, rte_be_to_cpu_16(ip->total_length) - icmp_off, &sum) < 0
	    || sum != 0xffff)
		return NULL;

	return conn;
}

void nat44_icmp_error_translate(struct rte_mbuf *m, const struct nat44 *nat, conn_flow_t flow) {
	const struct rte_ipv4_hdr *ip = rte_pktmbuf_mtod(m, const struct rte_ipv4_hdr *);
	const uint16_t len = RTE_MIN(rte_pktmbuf_data_len(m), rte_be_to_cpu_16(ip->total_length));
	struct rte_icmp_hdr *icmp = rte_pktmbuf_mtod_offset(
		m, struct rte_icmp_hdr *, rte_ipv4_hdr_len(ip)
	);
	struct rte_ipv4_hdr *quoted = PAYLOAD(icmp);
	const uint16_t l4_off = rte_ipv4_hdr_len(ip) + sizeof(*icmp) + rte_ipv4_hdr_len(quoted);
	const bool fwd = flow == CONN_FLOW_FWD;
	rte_be16_t *id, *cksum, old_cksum;
	uint16_t id_off, cksum_off = 0;
	ip4_addr_t old_addr, new_addr;
	rte_be16_t new_id;

	// The quoted packet went in the opposite direction: to the inside host if the
	// error comes from inside, from the inside host if it comes from outside.
	old_addr = fwd ? quoted->dst_addr : quoted->src_addr;
	new_addr = fwd ? nat->tran_addr : nat->orig_addr;
	new_id = fwd ? nat->tran_id : nat->orig_id;

	switch (quoted->next_proto_id) {
	case IPPROTO_TCP:
		id_off = fwd ? offsetof(struct rte_tcp_hdr, dst_port) :
			       offsetof(struct rte_tcp_hdr, src_port);
		// Many routers quote only 8 bytes, without the checksum.
		if (len >= l4_off + offsetof(struct rte_tcp_hdr, tcp_urp))
			cksum_off = offsetof(struct rte_tcp_hdr, cksum);
		break;
	case IPPROTO_UDP: {
		const struct rte_udp_hdr *udp = rte_pktmbuf_mtod_offset(
			m, const struct rte_udp_hdr *, l4_off
		);
		id_off = fwd ? offsetof(struct rte_udp_hdr, dst_port) :
			       offsetof(struct rte_udp_hdr, src_port);
		if (udp->dgram_cksum != 0)
			cksum_off = offsetof(struct rte_udp_hdr, dgram_cksum);
		break;
	}
	default: // ICMP echo
		id_off = offsetof(struct rte_icmp_hdr, icmp_ident);
		cksum_off = offsetof(struct rte_icmp_hdr, icmp_cksum);
		break;
	}
	id = rte_pktmbuf_mtod_offset(m, rte_be16_t *, l4_off + id_off);

	// The checksum of the error covers the quoted packet with its checksums.
	if (cksum_off != 0) {
		cksum = rte_pktmbuf_mtod_offset(m, rte_be16_t *, l4_off + cksum_off);
		old_cksum = *cksum;
		if (quoted->next_proto_id != IPPROTO_ICMP)
			*cksum = fixup_checksum_32(*cksum, old_addr, new_addr);
		*cksum = fixup_checksum_16(*cksum, *id, new_id);
		if (quoted->next_proto_id == IPPROTO_UDP && *cksum == RTE_BE16(0))
			*cksum = RTE_BE16(0xffff);
		icmp->icmp_cksum = fixup_checksum_16(icmp->icmp_cksum, old_cksum, *cksum);
	}
	icmp->icmp_cksum = fixup_checksum_16(icmp->icmp_cksum, *id, new_id);
	*id = new_id;

	old_cksum = quoted->hdr_checksum;
	quoted->hdr_checksum = fixup_checksum_32(old_cksum, old_addr, new_addr);
	icmp->icmp_cksum = fixup_checksum_16(icmp->icmp_cksum, old_cksum, quoted->hdr_checksum);
	icmp->icmp_cksum = fixup_checksum_32(icmp->icmp_cksum, old_addr, new_addr);
	if (fwd)
		quoted->dst_addr = new_addr;
	else
		quoted->src_addr = new_addr;
}
