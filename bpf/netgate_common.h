/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Shared by both BPF objects: helper table, legacy map definitions and the
 * policy lookup every hook uses. Each object gets its own copy of the map
 * definitions; netgated's loader creates a map the first time it sees its
 * name and reuses the fd for every later object, so the definitions here
 * are the single source of truth for map shapes.
 *
 * Built for netgated's minimal ELF loader: no libbpf, no BTF/CO-RE,
 * legacy SEC("maps"), helpers called through numbered function pointers.
 */
#ifndef _NETGATE_COMMON_H
#define _NETGATE_COMMON_H

#include <linux/types.h>
#include <linux/bpf.h>

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;

/* ---- helper table (ids from include/uapi/linux/bpf.h) ----
 * NG_HOST_TEST (tests/unit) leaves the pointers unset so the host test can
 * point them at an in-memory map emulation and run the policy logic. */
#ifndef NG_HOST_TEST
#define NG_HELPER(ret, name, args, id) static ret (*name) args = (void *)id
#else
#define NG_HELPER(ret, name, args, id) static ret (*name) args
#endif
NG_HELPER(void *, map_lookup_ptr, (void *, const void *), 1);
NG_HELPER(long, map_update, (void *, const void *, const void *, u64), 2);
NG_HELPER(long, map_delete, (void *, const void *), 3);
NG_HELPER(u64, ktime_ns, (void), 5);
NG_HELPER(u32, cur_cpu, (void), 8);
NG_HELPER(u64, cur_pid_tgid, (void), 14);
NG_HELPER(u64, cur_uid_gid, (void), 15);
NG_HELPER(long, cur_comm, (void *buf, u32 len), 16);
NG_HELPER(long, skb_load_bytes, (const void *skb, u32 off, void *to, u32 len), 26);
NG_HELPER(u64, sock_cookie, (void *ctx), 46);
NG_HELPER(u32, sock_uid, (void *ctx), 47);

#define map_lookup(m, k) map_lookup_ptr(m, k)

struct bpf_map_def {
	u32 type;
	u32 key_size;
	u32 value_size;
	u32 max_entries;
	u32 map_flags;
};

#define SEC(n) __attribute__((section(n), used))

#include "netgate_uapi.h"

/* ---- maps ---- */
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
/* CIDR ip rules: the longest prefix wins inside one uid scope */
SEC("maps") struct bpf_map_def cidr4 = {
	.type = BPF_MAP_TYPE_LPM_TRIE, .key_size = sizeof(struct ng_lpm4),
	.value_size = sizeof(struct ng_verdict), .max_entries = 4096,
	.map_flags = BPF_F_NO_PREALLOC,
};
SEC("maps") struct bpf_map_def cidr6 = {
	.type = BPF_MAP_TYPE_LPM_TRIE, .key_size = sizeof(struct ng_lpm6),
	.value_size = sizeof(struct ng_verdict), .max_entries = 4096,
	.map_flags = BPF_F_NO_PREALLOC,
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
/* redirected DNS sockets: socket cookie -> the server the app asked. The
 * recvmsg hooks give the gate's replies that source back: Android's
 * DnsResolver drops a reply whose source is not the server it queried
 * (res_send: res_ourserver_p), which made every lookup time out. LRU: one
 * entry per resolver socket, never freed explicitly. */
SEC("maps") struct bpf_map_def dnsnat = {
	.type = BPF_MAP_TYPE_LRU_HASH, .key_size = sizeof(u64),
	.value_size = sizeof(struct ng_dnsnat), .max_entries = 16384,
};
/* traffic accounting, see struct ng_flow (netgate_uapi.h) */
SEC("maps") struct bpf_map_def flows = {
	.type = BPF_MAP_TYPE_LRU_HASH, .key_size = sizeof(struct ng_flow_key),
	.value_size = sizeof(struct ng_flow), .max_entries = NG_FLOW_MAX,
};
/* hook invocation counters (diagnostics, `netgated mapdump`): one slot per
 * CPU, so cores never fight over one cache line on every packet */
SEC("maps") struct bpf_map_def hcount = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY, .key_size = sizeof(u32),
	.value_size = sizeof(u64), .max_entries = 4,
};
/* egress fills: client src-port -> socket uid, for gate-side DNS
 * attribution. LRU: ephemeral ports churn far past any fixed size. */
SEC("maps") struct bpf_map_def dns_port = {
	.type = BPF_MAP_TYPE_LRU_HASH, .key_size = sizeof(u32),
	.value_size = sizeof(struct ng_port_owner), .max_entries = 16384,
};
/* event throttling: {uid,daddr,dport,proto,fam} -> last emit ts */
SEC("maps") struct bpf_map_def recent = {
	.type = BPF_MAP_TYPE_LRU_HASH, .key_size = sizeof(struct ng_recent_key),
	.value_size = sizeof(u64), .max_entries = 16384,
};
SEC("maps") struct bpf_map_def stats = {
	.type = BPF_MAP_TYPE_HASH, .key_size = sizeof(u32),
	.value_size = sizeof(struct ng_stats), .max_entries = 8192,
};
/* per-rule decision counters (connect/sendmsg hooks); survive rebuilds */
SEC("maps") struct bpf_map_def rhits = {
	.type = BPF_MAP_TYPE_HASH, .key_size = sizeof(u32),
	.value_size = sizeof(u64), .max_entries = 16384,
};
/* event FIFO: ringbuf consumer pages cannot be mmapped from the ksu
 * domain (FINDINGS §3), so events go through a syscall-readable array,
 * one ring per CPU (emit_event); eq_wpos holds each CPU's write position */
SEC("maps") struct bpf_map_def eq = {
	.type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(u32),
	.value_size = sizeof(struct ng_event), .max_entries = NG_EQ_SLOTS,
};
SEC("maps") struct bpf_map_def eq_wpos = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY, .key_size = sizeof(u32),
	.value_size = sizeof(u64), .max_entries = 1,
};

/* ---- utils ---- */
static __always_inline __attribute__((unused)) u16 my_htons(u16 v) { return (u16)((v << 8) | (v >> 8)); }
static __always_inline __attribute__((unused)) u32 my_htonl(u32 v)
{
	return ((v >> 24) & 0xffu) | ((v >> 8) & 0xff00u) |
	       ((v << 8) & 0xff0000u) | ((v << 24) & 0xff000000u);
}

#define THROTTLE_OK_NS   2000000000ULL  /* 2 s    */
#define THROTTLE_DENY_NS 200000000ULL   /* 200 ms */

/* Every CPU writes its own ring: kernels before 5.12 have no atomic
 * fetch-add (the verifier refuses it: "BPF_STX uses reserved fields"), and
 * no core waits for another one's cache line. A program preempted between
 * reading its counter and storing the event may share the slot with one
 * that ran meanwhile; each event carries its position (seq) and the reader
 * takes a slot only when seq matches, so a lost slot is skipped, never read
 * twice. The counter moves after the store and only by xadd (result unused:
 * no fetch). */
static __always_inline __attribute__((unused)) void emit_event(struct ng_event *ev)
{
	u32 z = 0, cpu = cur_cpu();
	if (cpu >= NG_EQ_CPUS)
		return;
	u64 *w = map_lookup(&eq_wpos, &z); /* this CPU's counter */
	if (!w)
		return;
	u64 pos = *w;
	u32 slot = cpu * NG_EQ_PER_CPU + (u32)(pos % NG_EQ_PER_CPU);
	ev->seq = (u32)pos;
	struct ng_event *dst = map_lookup(&eq, &slot);
	if (dst)
		__builtin_memcpy(dst, ev, sizeof(*dst));
	else
		map_update(&eq, &slot, ev, 0);
	__sync_fetch_and_add(w, 1);
}

/* throttle key: v6 addresses fold all four words, so different hosts in
 * one /32 prefix are not mistaken for the same flow */
static __always_inline __attribute__((unused)) u32 addr_fold(u32 fam, const void *daddr)
{
	if (fam == 4)
		return *(const u32 *)daddr;
	const u32 *w = daddr;
	return w[0] ^ w[1] ^ w[2] ^ w[3];
}

static __always_inline __attribute__((unused)) int vmatch(const struct ng_verdict *v, u32 proto,
                                  u32 dport, u64 now)
{
	return v && (!v->expires_ns || v->expires_ns > now) &&
	       (!v->proto || v->proto == proto) &&
	       (!v->dport || v->dport == dport);
}

/*
 * The policy, identical for every hook:
 *   uid_action KILL  -> deny (app has no network; rules ignored)
 *   pol{4,6}[uid,ip] -> its verdict      (ip rules, learned DNS answers)
 *   cidr{4,6}[uid]   -> longest prefix   (subnet rules of the app)
 *   pol{4,6}[ANY,ip] -> its verdict      (uid-wildcard rows)
 *   cidr{4,6}[ANY]   -> longest prefix   (uid-wildcard subnets)
 *   uid_action       -> allow / deny     (per-app default)
 * The app's own rules come before uid-wildcard ones; inside one scope the
 * exact address (a /32 or /128) beats any subnet. A subnet row whose port
 * or proto does not match ends the scope (an LPM trie returns one entry).
 *   app uid          -> flags.default_allow
 *   privileged uid   -> allow if flags.sys_allow ("system" bucket mode),
 *                       else -1: no verdict (connect denies, egress
 *                       leaves it to the DD chain's plumbing rows)
 * Returns 1 allow, 0 deny, -1 no verdict. *rule = deciding rule id.
 */
static __always_inline __attribute__((unused)) int ng_policy(u32 uid, u32 fam, const void *daddr,
                                     u32 proto, u32 dport, u64 now,
                                     const struct ng_flags *f, u32 *rule)
{
	struct ng_uid_act *ua = map_lookup(&uid_action, &uid);
	struct ng_verdict *v;

	*rule = 0;
	if (ua && ua->action == NG_ACT_KILL) {
		*rule = ua->rule_id;
		return 0;
	}
	v = 0;
	if (fam == 4) {
		struct ng_key4 k = { .daddr = *(const u32 *)daddr };
		struct ng_lpm4 c = { .prefixlen = 64 };
		__builtin_memcpy(c.daddr, daddr, 4);
#pragma unroll
		for (int s = 0; s < 2 && !v; s++) {
			k.uid = c.uid = s ? NG_UID_ANY : uid;
			v = map_lookup(&pol4, &k);
			if (!vmatch(v, proto, dport, now)) {
				v = map_lookup(&cidr4, &c);
				if (!vmatch(v, proto, dport, now))
					v = 0;
			}
		}
	} else {
		struct ng_key6 k = { .pad = 0 };
		struct ng_lpm6 c = { .prefixlen = 160 };
		__builtin_memcpy(k.daddr, daddr, 16);
		__builtin_memcpy(c.daddr, daddr, 16);
#pragma unroll
		for (int s = 0; s < 2 && !v; s++) {
			k.uid = c.uid = s ? NG_UID_ANY : uid;
			v = map_lookup(&pol6, &k);
			if (!vmatch(v, proto, dport, now)) {
				v = map_lookup(&cidr6, &c);
				if (!vmatch(v, proto, dport, now))
					v = 0;
			}
		}
	}
	if (v) {
		*rule = v->rule_id;
		return v->action == NG_ACT_ALLOW;
	}
	if (ua) {
		*rule = ua->rule_id;
		return ua->action == NG_ACT_ALLOW;
	}
	if (uid >= NG_FIRST_APP_UID)
		return f->default_allow ? 1 : 0;
	return f->sys_allow ? 1 : -1;
}

static __always_inline __attribute__((unused)) void bump_rule(u32 rule)
{
	if (!rule)
		return;
	u64 *h = map_lookup(&rhits, &rule);
	if (h) {
		__sync_fetch_and_add(h, 1);
		return;
	}
	u64 one = 1;
	map_update(&rhits, &rule, &one, BPF_NOEXIST);
}

static __always_inline __attribute__((unused)) void bump_stats(u32 uid, int allow)
{
	struct ng_stats *st = map_lookup(&stats, &uid);
	if (st) {
		if (allow)
			__sync_fetch_and_add(&st->allowed, 1);
		else
			__sync_fetch_and_add(&st->denied, 1);
		return;
	}
	struct ng_stats ns = { 0 };
	if (allow)
		ns.allowed = 1;
	else
		ns.denied = 1;
	map_update(&stats, &uid, &ns, BPF_NOEXIST);
}

/* throttled monitor event; pid/comm only exist in task context */
static __always_inline __attribute__((unused)) void maybe_emit(u32 uid, u32 fam, const void *daddr,
                                       u32 proto, u32 dport, u8 reason,
                                       u32 rule, u64 now, int task_ctx)
{
	struct ng_recent_key rk = { 0 };
	u64 *last;
	u64 gate = (reason == NG_EV_DENY) ? THROTTLE_DENY_NS : THROTTLE_OK_NS;
	struct ng_event ev;

	rk.uid = uid;
	rk.dport = (u16)dport;
	rk.proto = (u8)proto;
	rk.fam = (u8)fam;
	rk.daddr = addr_fold(fam, daddr);
	last = map_lookup(&recent, &rk);
	if (last && *last && (now - *last) < gate)
		return;
	map_update(&recent, &rk, &now, 0);

	__builtin_memset(&ev, 0, sizeof(ev));
	ev.ts_ns = now;
	ev.uid = uid;
	ev.reason = reason;
	ev.fam = (u8)fam;
	ev.proto = (u8)proto;
	ev.rule_id = rule;
	if (fam == 4)
		ev.daddr4 = *(const u32 *)daddr;
	else
		__builtin_memcpy(ev.daddr6, daddr, 16);
	ev.dport = (u16)dport;
	if (task_ctx) {
		ev.pid = (u32)(cur_pid_tgid() >> 32);
		cur_comm(ev.comm, sizeof(ev.comm));
	}
	emit_event(&ev);
}

/* Count one packet (or one refused attempt) on its flow. `verdict` 0
 * leaves the flow's verdict as it is (ingress has none of its own). The
 * counters are atomic; first_ns/lport/verdict are plain stores, a racing
 * CPU can only overwrite them with an equally current value. */
static __always_inline __attribute__((unused)) void flow_acct(
	u64 cookie, u32 uid, u32 fam, const void *raddr, u32 proto, u32 rport,
	u32 lport, u32 len, int kind, u32 verdict, u32 rule, u64 now)
{
	struct ng_flow_key k;
	struct ng_flow *f;

	__builtin_memset(&k, 0, sizeof(k));
	k.cookie = cookie;
	if (fam == 4)
		__builtin_memcpy(k.raddr, raddr, 4);
	else
		__builtin_memcpy(k.raddr, raddr, 16);
	k.rport = (u16)rport;
	k.proto = (u8)proto;
	k.fam = (u8)fam;
	f = map_lookup(&flows, &k);
	if (!f) {
		struct ng_flow n;
		__builtin_memset(&n, 0, sizeof(n));
		n.uid = uid;
		n.first_ns = now;
		n.last_ns = now;
		n.lport = (u16)lport;
		map_update(&flows, &k, &n, BPF_NOEXIST);
		f = map_lookup(&flows, &k);
		if (!f)
			return;
	}
	f->last_ns = now;
	if (verdict) {
		f->verdict = (u8)verdict;
		f->rule_id = rule;
	}
	if (!f->lport && lport)
		f->lport = (u16)lport;
	if (kind == NG_FL_TX) {
		__sync_fetch_and_add(&f->tx_bytes, len);
		__sync_fetch_and_add(&f->tx_pkts, 1);
	} else if (kind == NG_FL_RX) {
		__sync_fetch_and_add(&f->rx_bytes, len);
		__sync_fetch_and_add(&f->rx_pkts, 1);
	} else if (kind == NG_FL_DROP) {
		__sync_fetch_and_add(&f->drops, 1);
	} else {
		__sync_fetch_and_add(&f->refused, 1);
	}
}

#endif /* _NETGATE_COMMON_H */
