// Marks a client's IKE and ESP packets for the router's table of the VPNK that is to get them: by the SA's SPI, which
// the VPNK holding the SA put into steer_sas, or else, for an SA no VPNK holds yet, by the client's address, which the
// operator puts into steer_clients to move it, or else by a hash of that address into steer_buckets.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

// The maps are pinned under their names in /sys/fs/bpf and outlive the program: loading it again keeps what they hold.

#define L4 (sizeof(struct ethhdr) + sizeof(struct ipv6hdr))
#define PAYLOAD (L4 + sizeof(struct udphdr))
#define BUCKETS 16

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
	struct ipv6hdr ip6;
	struct udphdr udp;
	__u32 marker, *mark;
	__u64 spi = 0;

	if (skb->protocol != bpf_htons(ETH_P_IPV6) ||
	    bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &ip6, sizeof(ip6)))
		return TC_ACT_OK;

	if (ip6.nexthdr == IPPROTO_ESP) {
		bpf_skb_load_bytes(skb, L4, &spi, 4);
	} else if (ip6.nexthdr == IPPROTO_UDP && !bpf_skb_load_bytes(skb, L4, &udp, sizeof(udp))) {
		if (udp.dest == bpf_htons(500)) {
			bpf_skb_load_bytes(skb, PAYLOAD, &spi, 8);
		} else if (udp.dest == bpf_htons(4500) && !bpf_skb_load_bytes(skb, PAYLOAD, &marker, 4)) {
			// IKE behind a zero non-ESP marker (RFC 3948), ESP in UDP otherwise.
			if (marker)
				spi = marker;
			else
				bpf_skb_load_bytes(skb, PAYLOAD + 4, &spi, 8);
		}
	}
	if (!spi)
		return TC_ACT_OK;

	mark = bpf_map_lookup_elem(&steer_sas, &spi);
	if (!mark)
		mark = bpf_map_lookup_elem(&steer_clients, &ip6.saddr);
	if (!mark) {
		__u32 i = bucket(&ip6.saddr);

		mark = bpf_map_lookup_elem(&steer_buckets, &i);
	}
	if (mark && *mark)
		skb->mark = *mark;
	return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
