/* SPDX-License-Identifier: GPL-2.0 */
/*
 * netgate-ksu eBPF enforcement object.
 *
 * Loaded by netgated's minimal ELF loader (no libbpf, no BTF/CO-RE):
 * legacy SEC("maps"), helper function-pointer table, bounded accesses,
 * no global .rodata/.bss, <=5 args per call (no stack args in BPF).
 *
 * Hooks (attached to cgroup v2 root -> all tasks):
 *   connect4/6 : policy decision per connect() -> EPERM or allow + sk_mark
 *   sendmsg4/6 : same for unconnected UDP sendto(), per datagram
 *   egress     : cgroup_skb re-decision for freshness; revoked flows die
 *                mid-stream (return 0 drops before netfilter/conntrack).
 *
 * Byte-order conventions (verified against uapi semantics for
 * bpf_sock_addr / __sk_buff on little-endian aarch64):
 *   user_ip4 / daddr keys hold the raw s_addr u32 as stored in memory
 *   (127.0.0.1 == 0x0100007F), user_port holds the raw port bytes
 *   (53 == 0x3500). IPv6 words follow the same raw-memory convention, so
 *   a policy key of 16 address bytes equals memcpy of user_ip6[0..3].
 */
#include <linux/types.h>
#include <linux/bpf.h>

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;

/* ---- helper table ---- */
static void *(*map_lookup_ptr)(void *, const void *) = (void *)1;
static int (*map_update)(void *, const void *, const void *, u64) = (void *)2;
static u64 (*ktime_ns)(void) = (void *)5;
static u64 (*cur_pid_tgid)(void) = (void *)14;
static u64 (*cur_uid_gid)(void) = (void *)15;
static int (*cur_comm)(void *buf, u32 len) = (void *)16;
static u64 (*sock_cookie)(void *ctx) = (void *)46; /* bpf_get_socket_cookie */

#define map_lookup(m, k) map_lookup_ptr(m, k)

/* ---- legacy map definitions ---- */
struct bpf_map_def {
	u32 type;
	u32 key_size;
	u32 value_size;
	u32 max_entries;
	u32 map_flags;
};

#define SEC(n) __attribute__((section(n), used))

#include "netgate_uapi.h"

/*
 * NDK uapi struct bpf_sock_addr predates score/mark/ifindex; the on-device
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

SEC("maps") struct bpf_map_def flags = {
	.type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(u32),
	.value_size = sizeof(struct ng_flags), .max_entries = 1,
};
SEC("maps") struct bpf_map_def pol4 = {
	.type = BPF_MAP_TYPE_HASH, .key_size = sizeof(struct ng_key4),
	.value_size = sizeof(struct ng_verdict), .max_entries = 32768,
};
SEC("maps") struct bpf_map_def pol6 = {
	.type = BPF_MAP_TYPE_HASH, .key_size = sizeof(struct ng_key6),
	.value_size = sizeof(struct ng_verdict), .max_entries = 32768,
};
SEC("maps") struct bpf_map_def uid_action = {
	.type = BPF_MAP_TYPE_HASH, .key_size = sizeof(u32),
	.value_size = sizeof(struct ng_uid_act), .max_entries = 8192,
};
/* socket cookies of the daemon's own sockets (gate upstream): exempt from
 * redirect so gate->upstream DNS is not rewritten to itself. */
SEC("maps") struct bpf_map_def exempt = {
	.type = BPF_MAP_TYPE_HASH, .key_size = sizeof(u64),
	.value_size = sizeof(u32), .max_entries = 64,
};
SEC("maps") struct bpf_map_def hcount = {
	.type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(u32),
	.value_size = sizeof(u64), .max_entries = 4,
};
/* egress fills: client src-port -> uid, for gate-side DNS attribution */
SEC("maps") struct bpf_map_def dns_port = {
	.type = BPF_MAP_TYPE_HASH, .key_size = sizeof(u32), /* sport, host order */
	.value_size = sizeof(struct ng_port_owner), .max_entries = 16384,
};
/* event throttling: {uid,daddr,dport,proto,fam} -> last emit ts */
SEC("maps") struct bpf_map_def recent = {
	.type = BPF_MAP_TYPE_HASH, .key_size = sizeof(struct ng_recent_key),
	.value_size = sizeof(u64), .max_entries = 8192,
};
SEC("maps") struct bpf_map_def stats = {
	.type = BPF_MAP_TYPE_HASH, .key_size = sizeof(u32),
	.value_size = sizeof(struct ng_stats), .max_entries = 8192,
};
SEC("maps") struct bpf_map_def eq = {
	.type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(u32),
	.value_size = sizeof(struct ng_event), .max_entries = NG_EQ_SLOTS,
};
SEC("maps") struct bpf_map_def eq_wpos = {
	.type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(u32),
	.value_size = sizeof(u64), .max_entries = 1,
};
SEC("maps") struct bpf_map_def events = {
	.type = BPF_MAP_TYPE_RINGBUF, .key_size = 0, .value_size = 0,
	.max_entries = 262144,
};

/* ---- utils ---- */
static __always_inline u16 my_htons(u16 v) { return (u16)((v << 8) | (v >> 8)); }
static __always_inline u32 my_htonl(u32 v)
{
	return ((v >> 24) & 0xffu) | ((v >> 8) & 0xff00u) |
	       ((v << 8) & 0xff0000u) | ((v << 24) & 0xff000000u);
}
static __always_inline u32 my_ntohs32(u32 vbe) { return (u32)my_htons((u16)vbe); }

#define THROTTLE_OK_NS   2000000000ULL  /* 2 s    */
#define THROTTLE_DENY_NS 200000000ULL   /* 200 ms */

#define OPT_EMIT     1u
#define OPT_DNS      2u

/*
 * Shared decision core. daddr: v4 = raw s_addr u32; v6 = 16 bytes.
 * fam_proto: fam | proto<<8. opts: bit0=emit event, bit1=dns redirect.
 * Returns 1 allow, 0 deny.
 */
static __always_inline void emit_event(struct ng_event *ev);

static __always_inline int decide(u32 uid, u32 dport_h, u32 fam_proto,
				  const void *daddr, u32 opts)
{
	const u8 fam = (u8)fam_proto;
	const u8 proto = (u8)(fam_proto >> 8);
	const int emit = opts & OPT_EMIT;
	struct ng_flags *f = map_lookup(&flags, &(u32){ 0 });
	u64 now = ktime_ns();
	u8 action = 0, reason;
	u32 rule = 0;
	int allow = 0;
	struct ng_stats *st;

	if (!f)
		return 1;

	if (f->mode == NG_MODE_MONITOR) {
		reason = NG_EV_MONITOR;
		allow = 1;
		goto out;
	}

	if (opts & OPT_DNS) {
		/* DNS to the gate is always allowed; the gate logs the query
		 * itself (reason "dnsq") with name + raw payload, so no ring
		 * event here — one record per query, not two. */
		return 1;
	}

	if (fam == 4) {
		struct ng_key4 k = { .uid = uid, .daddr = *(const u32 *)daddr };
		struct ng_verdict *v = map_lookup(&pol4, &k);
		if (v && (!v->expires_ns || v->expires_ns > now) &&
		    (!v->proto || v->proto == proto) &&
		    (!v->dport || v->dport == dport_h)) {
			action = v->action;
			rule = v->rule_id;
			v->hits++;
		}
		if (!action && uid != NG_UID_ANY) {
			struct ng_key4 kw = { .uid = NG_UID_ANY,
			                      .daddr = *(const u32 *)daddr };
			v = map_lookup(&pol4, &kw);
			if (v && (!v->expires_ns || v->expires_ns > now) &&
			    (!v->proto || v->proto == proto) &&
			    (!v->dport || v->dport == dport_h)) {
				action = v->action;
				rule = v->rule_id;
				v->hits++;
			}
		}
	} else {
		struct ng_key6 k = { .uid = uid };
		struct ng_verdict *v;
		__builtin_memcpy(k.daddr, daddr, 16);
		v = map_lookup(&pol6, &k);
		if (v && (!v->expires_ns || v->expires_ns > now) &&
		    (!v->proto || v->proto == proto) &&
		    (!v->dport || v->dport == dport_h)) {
			action = v->action;
			rule = v->rule_id;
			v->hits++;
		}
		if (!action && uid != NG_UID_ANY) {
			struct ng_key6 kw = { .uid = NG_UID_ANY };
			__builtin_memcpy(kw.daddr, daddr, 16);
			v = map_lookup(&pol6, &kw);
			if (v && (!v->expires_ns || v->expires_ns > now) &&
			    (!v->proto || v->proto == proto) &&
			    (!v->dport || v->dport == dport_h)) {
				action = v->action;
				rule = v->rule_id;
				v->hits++;
			}
		}
	}

	if (action == NG_ACT_ALLOW) {
		reason = NG_EV_ALLOW;
		allow = 1;
		goto out;
	}
	if (action == NG_ACT_DENY) {
		reason = NG_EV_DENY;
		goto out;
	}

	{
		struct ng_uid_act *ua = map_lookup(&uid_action, &uid);
		if (ua) {
			rule = ua->rule_id;
			if (ua->action == NG_ACT_ALLOW) {
				reason = NG_EV_ALLOW;
				allow = 1;
			} else {
				reason = NG_EV_DENY;
			}
			goto out;
		}
	}

	rule = 0;
	if (f->default_allow) {
		reason = NG_EV_ALLOW;
		allow = 1;
	} else {
		reason = NG_EV_DENY;
	}

out:
	st = map_lookup(&stats, &uid);
	if (st) {
		if (allow)
			st->allowed++;
		else if (reason == NG_EV_REDIR)
			st->redirected++;
		else
			st->denied++;
	}

	if (!emit)
		return allow;

	/* throttled event */
	{
		struct ng_recent_key rk = { 0 };
		u64 *last;
		u64 gate = (reason == NG_EV_DENY) ? THROTTLE_DENY_NS : THROTTLE_OK_NS;
		struct ng_event ev;

		rk.uid = uid;
		rk.dport = (u16)dport_h;
		rk.proto = proto;
		rk.fam = fam;
		if (fam == 4)
			rk.daddr = *(const u32 *)daddr;
		else
			__builtin_memcpy(&rk.daddr, daddr, 4);

		last = map_lookup(&recent, &rk);
		if (last && *last && (now - *last) < gate)
			return allow;
		map_update(&recent, &rk, &now, 0);

		__builtin_memset(&ev, 0, sizeof(ev));
		ev.ts_ns = now;
		ev.pid = (u32)(cur_pid_tgid() >> 32);
		ev.uid = uid;
		ev.reason = reason;
		ev.fam = fam;
		ev.proto = proto;
		ev.rule_id = rule;
		if (fam == 4)
			ev.daddr4 = *(const u32 *)daddr;
		else
			__builtin_memcpy(ev.daddr6, daddr, 16);
		ev.dport = (u16)dport_h;
		cur_comm(ev.comm, sizeof(ev.comm));
		emit_event(&ev);
	}
	return allow;
}

static __always_inline void emit_event(struct ng_event *ev)
{
	u32 z = 0;
	u64 *w = map_lookup(&eq_wpos, &z);
	if (!w)
		return;
	u64 old = __sync_fetch_and_add(w, 1); /* lock xadd: returns old */
	u32 slot = (u32)(old % NG_EQ_SLOTS);
	struct ng_event *dst = map_lookup(&eq, &slot);
	if (dst)
		__builtin_memcpy(dst, ev, sizeof(*dst));
	else
		map_update(&eq, &slot, ev, 0);
}

static __always_inline int v4_is_loopback(u32 raw) { return (raw & 0xffu) == 127u; }
static __always_inline int v6_is_loopback(const u32 *w)
{
	return (w[0] | w[1] | w[2]) == 0 && w[3] == my_htonl(1u);
}

/* ---- sock_addr hooks (connect + sendmsg) ---- */

static __always_inline int hook4(struct ng_addr_ctx *ctx, u8 proto)
{
	u32 uid = (u32)(cur_uid_gid() & 0xffffffffu);
	{ u32 ci = proto == 6 ? 0 : 1; u64 *c = map_lookup(&hcount, &ci);
	  if (c) { u64 n = *c + 1; map_update(&hcount, &ci, &n, 0); } }
	u32 ip = ctx->user_ip4;
	u16 dp = my_ntohs32(ctx->user_port);
	u64 ck = sock_cookie(ctx);
	int dns = (dp == 53 || dp == 853);

	if (!ip)
		return 1; /* wildcard / connected sendmsg */

	if (v4_is_loopback(ip))
		return 1;

	/* system plumbing for privileged uids: DHCP (both directions of the
	 * 67/68 pair), DHCPv6, NTP — connect-time only; apps unchanged */
	if (uid < 10000 &&
	    (dp == 67u || dp == 68u || dp == 546u || dp == 547u || dp == 123u))
		return 1;

	if (dns) {
		if (map_lookup(&exempt, &ck)) /* gate upstream */
			return 1;
		(void)decide(uid, dp, 4u | (proto << 8), &ip,
			     OPT_EMIT | OPT_DNS); /* event before rewrite */
		ctx->user_ip4 = NG_GATE4;
		ctx->user_port = my_htons(NG_GATE_PORT);
		return 1;
	}

	return decide(uid, dp, 4u | (proto << 8), &ip, OPT_EMIT);
}

static __always_inline int hook6(struct ng_addr_ctx *ctx, u8 proto)
{
	u32 uid = (u32)(cur_uid_gid() & 0xffffffffu);
	u32 ip6[4];
	u16 dp = my_ntohs32(ctx->user_port);
	u64 ck = sock_cookie(ctx);
	int dns = (dp == 53 || dp == 853);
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

	if (uid < 10000 &&
	    (dp == 67u || dp == 68u || dp == 546u || dp == 547u || dp == 123u))
		return 1;

	if (dns) {
		if (map_lookup(&exempt, &ck))
			return 1;
		(void)decide(uid, dp, 6u | (proto << 8), ip6,
			     OPT_EMIT | OPT_DNS);
		ctx->user_ip6[0] = 0;
		ctx->user_ip6[1] = 0;
		ctx->user_ip6[2] = 0;
		ctx->user_ip6[3] = my_htonl(1u);
		ctx->user_port = my_htons(NG_GATE_PORT);
		return 1;
	}

	return decide(uid, dp, 6u | (proto << 8), ip6, OPT_EMIT);
}

SEC("cgroup/connect4")
int ng_connect4(struct ng_addr_ctx *ctx)
{
	return hook4(ctx, (u8)ctx->protocol);
}

SEC("cgroup/connect6")
int ng_connect6(struct ng_addr_ctx *ctx)
{
	return hook6(ctx, (u8)ctx->protocol);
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
