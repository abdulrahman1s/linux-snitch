/* SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * Two questions that only the kernel can answer: which process sends this packet, and
 * how much went over each connection. Deciding is not done here but in the queue of
 * netfilter, as nothing in here could wait for a person. */
#include "types.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

/* The network namespace of the computer itself. Others are those of containers. */
const volatile u32 host_namespace = 0;

/* Without the local address: a socket may not have chosen one when it sends. */
struct flow {
	struct in6_addr remote; /* IPv4 as ::ffff:1.2.3.4 */
	u16 local_port;
	u16 remote_port;
	u8 protocol;
	u8 host;
	u16 unused;
};

struct owner {
	u64 cgroup;
	u32 pid;
	u32 user;
	char name[16];
};

struct traffic {
	u64 sent;
	u64 received;
};

#define PACKET_DNS 1
#define PACKET_TLS 2
#define PACKET_DATA 2048

struct packet {
	struct flow flow;
	u32 kind;
	u32 length;
	u8 data[PACKET_DATA];
};

struct program {
	char path[256];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow);
	__type(value, struct owner);
} owners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow);
	__type(value, struct traffic);
} traffic SEC(".maps");

/* What each process started as, for those that are gone when someone asks. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, u32);
	__type(value, struct program);
} programs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} packets SEC(".maps");

static __always_inline void set_v4(struct in6_addr *to, __be32 address)
{
	__builtin_memset(to, 0, sizeof(*to));
	to->bytes[10] = to->bytes[11] = 0xff;
	__builtin_memcpy(&to->bytes[12], &address, 4);
}

static __always_inline void remember(struct flow *flow)
{
	struct owner owner = {
		.cgroup = bpf_get_current_cgroup_id(),
		.pid = bpf_get_current_pid_tgid() >> 32,
		.user = (u32)bpf_get_current_uid_gid(),
	};
	bpf_get_current_comm(owner.name, sizeof(owner.name));
	bpf_map_update_elem(&owners, flow, &owner, BPF_ANY);
}

static __always_inline void from_socket(struct flow *flow, struct sock *sk, u8 protocol)
{
	flow->protocol = protocol;
	flow->host = sk->__sk_common.skc_net.net->ns.inum == host_namespace;
	flow->local_port = sk->__sk_common.skc_num;
	flow->remote_port = bpf_ntohs(sk->__sk_common.skc_dport);
	if (sk->__sk_common.skc_family == AF_INET6)
		BPF_CORE_READ_INTO(&flow->remote, sk, __sk_common.skc_v6_daddr);
	else
		set_v4(&flow->remote, sk->__sk_common.skc_daddr);
}

/* The addresses are known by now, and the first packet is sent in here. */
SEC("fentry/tcp_connect")
int BPF_PROG(tcp_connect, struct sock *sk)
{
	struct flow flow = {};
	from_socket(&flow, sk, IPPROTO_TCP);
	remember(&flow);
	return 0;
}

static __always_inline int datagram(struct sock *sk, struct msghdr *msg, u8 protocol, bool ports)
{
	struct flow flow = {};
	struct sockaddr_in6 name = {};
	from_socket(&flow, sk, protocol);
	/* A socket that is not connected gets the address with each message. */
	void *given = msg->msg_name;
	if (given) {
		bpf_probe_read_kernel(&name, sizeof(struct sockaddr_in), given);
		if (name.family == AF_INET6) {
			bpf_probe_read_kernel(&name, sizeof(name), given);
			flow.remote = name.address;
			flow.remote_port = bpf_ntohs(name.port);
		} else if (name.family == AF_INET || sk->__sk_common.skc_family == AF_INET) {
			set_v4(&flow.remote, ((struct sockaddr_in *)&name)->address);
			flow.remote_port = bpf_ntohs(name.port);
		}
	}
	if (!ports)
		flow.local_port = flow.remote_port = 0;
	remember(&flow);
	return 0;
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(udp_sendmsg, struct sock *sk, struct msghdr *msg)
{
	return datagram(sk, msg, IPPROTO_UDP, true);
}

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(udpv6_sendmsg, struct sock *sk, struct msghdr *msg)
{
	return datagram(sk, msg, IPPROTO_UDP, true);
}

/* ping, with either of the sockets that it can use. */
SEC("fentry/raw_sendmsg")
int BPF_PROG(raw_sendmsg, struct sock *sk, struct msghdr *msg)
{
	return datagram(sk, msg, IPPROTO_ICMP, false);
}

SEC("fentry/rawv6_sendmsg")
int BPF_PROG(rawv6_sendmsg, struct sock *sk, struct msghdr *msg)
{
	return datagram(sk, msg, IPPROTO_ICMPV6, false);
}

SEC("fentry/ping_v4_sendmsg")
int BPF_PROG(ping_v4_sendmsg, struct sock *sk, struct msghdr *msg)
{
	return datagram(sk, msg, IPPROTO_ICMP, false);
}

SEC("fentry/ping_v6_sendmsg")
int BPF_PROG(ping_v6_sendmsg, struct sock *sk, struct msghdr *msg)
{
	return datagram(sk, msg, IPPROTO_ICMPV6, false);
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(process_exec, struct task_struct *task, int old_pid, struct linux_binprm *bprm)
{
	static const struct program empty;
	u32 pid = task->tgid;
	bpf_map_update_elem(&programs, &pid, &empty, BPF_ANY);
	struct program *program = bpf_map_lookup_elem(&programs, &pid);
	if (program)
		bpf_probe_read_kernel_str(program->path, sizeof(program->path), bprm->filename);
	return 0;
}

static __always_inline void copy_packet(struct __sk_buff *skb, struct flow *flow, u32 kind, u32 start)
{
	u32 length = skb->len;
	if (length <= start)
		return;
	length -= start;
	if (length > PACKET_DATA)
		length = PACKET_DATA;
	struct packet *packet = bpf_ringbuf_reserve(&packets, sizeof(*packet), 0);
	if (!packet)
		return;
	packet->flow = *flow;
	packet->kind = kind;
	packet->length = length;
	/* For the verifier, which has lost the limits by now. */
	barrier_var(length);
	if (length == 0 || length > PACKET_DATA || bpf_skb_load_bytes(skb, start, packet->data, length))
		bpf_ringbuf_discard(packet, 0);
	else
		bpf_ringbuf_submit(packet, 0);
}

/* The verifier allows no offset on the socket of a packet, so its start is copied. */
static __always_inline bool of_host(void *sk)
{
	u8 start[128];
	u32 at = bpf_core_field_offset(struct sock, __sk_common.skc_net.net);
	if (!sk || at > sizeof(start) - sizeof(void *) ||
	    bpf_probe_read_kernel(start, sizeof(start), sk))
		return false;
	struct net *net = *(struct net **)(start + at);
	return BPF_CORE_READ(net, ns.inum) == host_namespace;
}

static __always_inline int count(struct __sk_buff *skb, bool out)
{
	struct flow flow = {};
	u32 start;
	__be16 ports[2] = {};

	if (skb->protocol == bpf_htons(0x0800)) {
		u8 header[20];
		if (bpf_skb_load_bytes(skb, 0, header, sizeof(header)))
			return 1;
		/* Later parts of a packet have no ports. */
		if ((header[6] & 0x1f) || header[7])
			return 1;
		start = (header[0] & 0x0f) * 4;
		flow.protocol = header[9];
		__be32 address;
		__builtin_memcpy(&address, out ? &header[16] : &header[12], 4);
		set_v4(&flow.remote, address);
	} else if (skb->protocol == bpf_htons(0x86dd)) {
		u8 next;
		if (bpf_skb_load_bytes(skb, 6, &next, 1) ||
		    bpf_skb_load_bytes(skb, out ? 24 : 8, &flow.remote, 16))
			return 1;
		start = 40;
		flow.protocol = next;
	} else {
		return 1;
	}

	bool tcp = flow.protocol == IPPROTO_TCP, udp = flow.protocol == IPPROTO_UDP;
	if (tcp || udp) {
		if (bpf_skb_load_bytes(skb, start, ports, sizeof(ports)))
			return 1;
		flow.local_port = bpf_ntohs(ports[out ? 0 : 1]);
		flow.remote_port = bpf_ntohs(ports[out ? 1 : 0]);
	}

	flow.host = of_host(skb->sk);

	/* Answers of a name server, also of one on this computer. */
	if (udp && !out && flow.remote_port == 53)
		copy_packet(skb, &flow, PACKET_DNS, start + 8);
	/* The loopback device is the first one everywhere. */
	if (skb->ifindex == 1)
		return 1;

	/* The start of a TLS connection has the name of the server. */
	if (tcp && out && flow.remote_port == 443) {
		u8 offset, hello[6];
		if (!bpf_skb_load_bytes(skb, start + 12, &offset, 1)) {
			u32 data = start + (offset >> 4) * 4;
			if (!bpf_skb_load_bytes(skb, data, hello, sizeof(hello)) && hello[0] == 22 &&
			    hello[1] == 3 && hello[5] == 1)
				copy_packet(skb, &flow, PACKET_TLS, data);
		}
	}

	struct traffic *now = bpf_map_lookup_elem(&traffic, &flow);
	if (!now) {
		struct traffic none = {};
		bpf_map_update_elem(&traffic, &flow, &none, BPF_NOEXIST);
		now = bpf_map_lookup_elem(&traffic, &flow);
		if (!now)
			return 1;
	}
	__sync_fetch_and_add(out ? &now->sent : &now->received, skb->len);
	return 1;
}

SEC("cgroup_skb/egress")
int count_sent(struct __sk_buff *skb)
{
	return count(skb, true);
}

SEC("cgroup_skb/ingress")
int count_received(struct __sk_buff *skb)
{
	return count(skb, false);
}
