/* SPDX-License-Identifier: GPL-2.0 */
/*
 * netgate-ksu eBPF enforcement object: sock_addr hooks.
 *
 * Hooks (attached to cgroup v2 root -> all tasks):
 *   connect4/6 : policy decision per connect() -> EPERM or allow
 *   sendmsg4/6 : same for unconnected UDP sendto(), per datagram
 * DNS (53/853) is rewritten to the userspace gate on loopback before any
 * policy applies; the gate decides per name and opens the answers.
 *
 * Byte-order conventions (bpf_sock_addr on little-endian aarch64):
 *   user_ip4 / daddr keys hold the raw s_addr u32 as stored in memory
 *   (127.0.0.1 == 0x0100007F), user_port holds the raw port bytes
 *   (53 == 0x3500). IPv6 words follow the same raw-memory convention, so
 *   a policy key of 16 address bytes equals memcpy of user_ip6[0..3].
 */
#include "netgate_common.h"

/*
 * NDK uapi struct bpf_sock_addr predates later fields; the on-device
 * kernel (6.6) layout we rely on is pinned explicitly here.
 */
struct ng_addr_ctx {
	__u32 user_family;   /* 0  */
	__u32 user_ip4;      /* 4  read/write */
	__u32 user_ip6[4];   /* 8  read/write */
	__u32 user_port;     /* 24 read/write */
	__u32 family;        /* 28 read */
	__u32 type;          /* 32 read */
	__u32 protocol;      /* 36 read */
	__u32 msg_src_ip4;   /* 40 read-only */
	__u32 msg_src_ip6[4];/* 44 read-only */
	__u64 sk;            /* 60 PTR_TO_BTF_ID(struct bpf_sock), read */
};

static __always_inline u32 port_of(u32 raw) { return (u32)my_htons((u16)raw); }

/* connect/sendmsg decision. Returns 1 allow, 0 deny (-> EPERM). */
static __always_inline int decide(u32 uid, u32 dport, u32 fam, u32 proto,
                                  const void *daddr)
{
	u32 z = 0, rule = 0;
	struct ng_flags *f = map_lookup(&flags, &z);
	u64 now = ktime_ns();
	int allow;
	u8 reason;

	if (!f)
		return 1;
	if (f->mode == NG_MODE_MONITOR) {
		allow = 1;
		reason = NG_EV_MONITOR;
	} else {
		/* no verdict (privileged uid, no rule): deny at the syscall —
		 * fast EPERM instead of a DD-chain drop and a connect timeout */
		allow = ng_policy(uid, fam, daddr, proto, dport, now, f, &rule) == 1;
		reason = allow ? NG_EV_ALLOW : NG_EV_DENY;
		bump_rule(rule);
	}
	bump_stats(uid, allow);
	maybe_emit(uid, fam, daddr, proto, dport, reason, rule, now, 1);
	return allow;
}

static __always_inline int v4_is_loopback(u32 raw) { return (raw & 0xffu) == 127u; }
static __always_inline int v6_is_loopback(const u32 *w)
{
	return (w[0] | w[1] | w[2]) == 0 && w[3] == my_htonl(1u);
}

/* system plumbing for privileged uids: DHCP (both directions of the 67/68
 * pair), DHCPv6, NTP — connect-time only; apps unchanged */
static __always_inline int sys_plumbing(u32 uid, u32 dp)
{
	return uid < NG_FIRST_APP_UID &&
	       (dp == 67u || dp == 68u || dp == 546u || dp == 547u || dp == 123u);
}

static __always_inline int hook4(struct ng_addr_ctx *ctx, u32 proto)
{
	u32 uid = (u32)(cur_uid_gid() & 0xffffffffu);
	u32 ip = ctx->user_ip4;
	u32 dp = port_of(ctx->user_port);

	{ u32 ci = proto == 6 ? 0 : 1; u64 *c = map_lookup(&hcount, &ci);
	  if (c) __sync_fetch_and_add(c, 1); }

	if (!ip)
		return 1; /* wildcard / connected sendmsg */
	if (v4_is_loopback(ip))
		return 1;
	if (sys_plumbing(uid, dp))
		return 1;
	if (dp == 53 || dp == 853) {
		u64 ck = sock_cookie(ctx);
		if (map_lookup(&exempt, &ck)) /* gate upstream */
			return 1;
		ctx->user_ip4 = NG_GATE4;
		ctx->user_port = my_htons(NG_GATE_PORT);
		return 1;
	}
	return decide(uid, dp, 4, proto, &ip);
}

static __always_inline int hook6(struct ng_addr_ctx *ctx, u32 proto)
{
	u32 uid = (u32)(cur_uid_gid() & 0xffffffffu);
	u32 ip6[4];
	u32 dp = port_of(ctx->user_port);
	int i, zero = 1;

	for (i = 0; i < 4; i++) {
		ip6[i] = ctx->user_ip6[i];
		if (ip6[i])
			zero = 0;
	}
	if (zero)
		return 1;
	if (v6_is_loopback(ip6))
		return 1;
	if (sys_plumbing(uid, dp))
		return 1;
	if (dp == 53 || dp == 853) {
		u64 ck = sock_cookie(ctx);
		if (map_lookup(&exempt, &ck))
			return 1;
		ctx->user_ip6[0] = 0;
		ctx->user_ip6[1] = 0;
		ctx->user_ip6[2] = 0;
		ctx->user_ip6[3] = my_htonl(1u);
		ctx->user_port = my_htons(NG_GATE_PORT);
		return 1;
	}
	return decide(uid, dp, 6, proto, ip6);
}

SEC("cgroup/connect4")
int ng_connect4(struct ng_addr_ctx *ctx)
{
	return hook4(ctx, ctx->protocol & 0xff);
}

SEC("cgroup/connect6")
int ng_connect6(struct ng_addr_ctx *ctx)
{
	return hook6(ctx, ctx->protocol & 0xff);
}

SEC("cgroup/sendmsg4")
int ng_sendmsg4(struct ng_addr_ctx *ctx)
{
	return hook4(ctx, 17 /* IPPROTO_UDP */);
}

SEC("cgroup/sendmsg6")
int ng_sendmsg6(struct ng_addr_ctx *ctx)
{
	return hook6(ctx, 17);
}

char LICENSE[] SEC("license") = "GPL";
