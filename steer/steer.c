// Marks a client's IKE and ESP packets for the router's table of the VPNK that is to get them: by the SA's SPI, which
// the VPNK holding the SA put into steer_sas, or else by the label of the SPI a VPNK chose, for an SA it has not
// reported yet, or else, for an SA no VPNK holds yet, by the client's address, which the operator puts into
// steer_clients to move it, or else by a hash of that address into steer_buckets.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

// The maps are pinned under their names in /sys/fs/bpf and outlive the program: loading it again keeps what they hold.

#define BUCKETS 16
#define LABELS 16
#define IKE_INITIATOR 0x08

// By address, an IPv4 one as IPv4-mapped IPv6 address, ::ffff:a.b.c.d.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct in6_addr);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} steer_clients SEC(".maps");

// By the initiator's IKE SPI or the ESP SPI, in wire order and padded to eight bytes.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} steer_sas SEC(".maps");

// Marks by a hash of the sender's address, so that all of a client's packets, and those of clients behind one NAT,
// reach the same VPNK. A bucket of 0 leaves the packet to the router's own route.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, BUCKETS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} steer_buckets SEC(".maps");

// Marks by the top four bits of the SPI the VPNK chose, its label (charon.spi_label, spi_min). A label of 0 leaves the
// packet to the next map.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, LABELS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} steer_vpnks SEC(".maps");

struct ike_header {
	__u64 initiator, responder;
	__u8 next, version, exchange, flags;
};

static __u32 bucket(const struct in6_addr *addr)
{
	const __u32 *w = addr->in6_u.u6_addr32;
	__u32 h = w[0] ^ w[1] ^ w[2] ^ w[3];

	h ^= h >> 16;
	h *= 0x45d9f3b;
	h ^= h >> 16;
	return h % BUCKETS;
}

SEC("tc")
int steer(struct __sk_buff *skb)
{
	struct in6_addr src = {};
	struct ike_header ike;
	struct udphdr udp;
	__u32 l4, header = 0, marker, *mark;
	// The SPI the VPNK chose: the responder's IKE SPI unless the client sends as responder, the ESP SPI.
	__u64 spi = 0, own = 0;
	__u8 proto;

	if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip6;

		if (bpf_skb_load_bytes(skb, ETH_HLEN, &ip6, sizeof(ip6)))
			return TC_ACT_OK;
		src = ip6.saddr;
		proto = ip6.nexthdr;
		l4 = ETH_HLEN + sizeof(ip6);
	} else if (skb->protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;

		if (bpf_skb_load_bytes(skb, ETH_HLEN, &ip, sizeof(ip)))
			return TC_ACT_OK;
		src.in6_u.u6_addr32[2] = bpf_htonl(0xffff);
		src.in6_u.u6_addr32[3] = ip.saddr;
		proto = ip.protocol;
		l4 = ETH_HLEN + ip.ihl * 4;
	} else {
		return TC_ACT_OK;
	}

	if (proto == IPPROTO_ESP) {
		bpf_skb_load_bytes(skb, l4, &spi, 4);
		own = spi;
	} else if (proto == IPPROTO_UDP && !bpf_skb_load_bytes(skb, l4, &udp, sizeof(udp))) {
		if (udp.dest == bpf_htons(500)) {
			header = l4 + sizeof(udp);
		} else if (udp.dest == bpf_htons(4500) && !bpf_skb_load_bytes(skb, l4 + sizeof(udp), &marker, 4)) {
			// IKE behind a zero non-ESP marker (RFC 3948), ESP in UDP otherwise.
			if (marker)
				spi = own = marker;
			else
				header = l4 + sizeof(udp) + 4;
		}
	}
	if (header && !bpf_skb_load_bytes(skb, header, &ike, sizeof(ike))) {
		spi = ike.initiator;
		// Zero in an IKE_SA_INIT request: no VPNK chose one yet.
		own = ike.flags & IKE_INITIATOR ? ike.responder : ike.initiator;
	}
	if (!spi)
		return TC_ACT_OK;

	mark = bpf_map_lookup_elem(&steer_sas, &spi);
	if (!mark && own) {
		__u32 label = *(__u8 *)&own >> 4;

		mark = bpf_map_lookup_elem(&steer_vpnks, &label);
		if (mark && !*mark)
			mark = 0;
	}
	if (!mark)
		mark = bpf_map_lookup_elem(&steer_clients, &src);
	if (!mark) {
		__u32 i = bucket(&src);

		mark = bpf_map_lookup_elem(&steer_buckets, &i);
	}
	if (mark && *mark)
		skb->mark = *mark;
	return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
