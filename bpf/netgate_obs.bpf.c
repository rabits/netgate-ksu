/* SPDX-License-Identifier: GPL-2.0
 * netgate-ksu eBPF observability object (CGROUP_SKB egress, root cgroup).
 * Authoritative per-packet layer: decides by SOCKET uid, stamps allowed
 * packets with the firewall mark (DD netfilter accepts the mark), records
 * app DNS source ports for gate attribution. No task-context helpers
 * (CGROUP_SKB cannot use get_current_*): events carry pid=0.
 */
#include <linux/types.h>
#include <linux/bpf.h>

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;

static void *(*map_lookup_ptr)(void *, const void *) = (void *)1;
static int (*map_update)(void *, const void *, const void *, u64) = (void *)2;
static u64 (*ktime_ns)(void) = (void *)5;
static u32 (*sock_uid)(void *ctx) = (void *)47;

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

/* All maps except dns_port are owned by the enforcement object; the
 * loader reuses their fds by name (bp_load_object is idempotent on maps
 * that already exist). Sizes here must match netgate.bpf.c. */
SEC("maps") struct bpf_map_def flags = {
	.type = 1, .key_size = 4, .value_size = 16, .max_entries = 1,
};
SEC("maps") struct bpf_map_def pol4 = {
	.type = 2, .key_size = 8, .value_size = 16, .max_entries = 32768,
};
SEC("maps") struct bpf_map_def pol6 = {
	.type = 2, .key_size = 24, .value_size = 16, .max_entries = 32768,
};
SEC("maps") struct bpf_map_def uid_action = {
	.type = 2, .key_size = 4, .value_size = 8, .max_entries = 8192,
};
SEC("maps") struct bpf_map_def dns_port = {
	.type = 2, .key_size = 4, .value_size = 12, .max_entries = 16384,
};
SEC("maps") struct bpf_map_def recent = {
	.type = 2, .key_size = 12, .value_size = 8, .max_entries = 8192,
};
SEC("maps") struct bpf_map_def stats = {
	.type = 2, .key_size = 4, .value_size = 32, .max_entries = 8192,
};
SEC("maps") struct bpf_map_def eq = {
	.type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(u32),
	.value_size = sizeof(struct ng_event), .max_entries = NG_EQ_SLOTS,
};
SEC("maps") struct bpf_map_def eq_wpos = {
	.type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(u32),
	.value_size = sizeof(u64), .max_entries = 1,
};
SEC("maps") struct bpf_map_def hcount = {
	.type = 1, .key_size = 4, .value_size = 8, .max_entries = 4,
};
SEC("maps") struct bpf_map_def events = {
	.type = 27, .key_size = 0, .value_size = 0, .max_entries = 262144,
};

static __always_inline u16 my_htons(u16 v) { return (u16)((v << 8) | (v >> 8)); }

#define THROTTLE_OK_NS   2000000000ULL
#define THROTTLE_DENY_NS 200000000ULL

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

SEC("cgroup/egress")
int ng_egress(struct __sk_buff *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	u32 ip4 = 0;
	u8 daddr6[16];
	u8 proto = 0;
	u16 dp = 0, sp = 0;
	int fam = 0;
	u32 uid = sock_uid(ctx);
	{ u32 ci = 2; u64 *c = map_lookup(&hcount, &ci);
	  if (c) { u64 n = *c + 1; map_update(&hcount, &ci, &n, 0); } }
	struct ng_flags *f = map_lookup(&flags, &(u32){ 0 });
	__u32 zero = 0;

	(void)zero;
	__builtin_memset(daddr6, 0, sizeof(daddr6));

	if ((u16)ctx->protocol == 0x0008u) {
		u8 *b = data;
		u8 ihl;
		if (data + 20 > data_end)
			return 1;
		ihl = (b[0] & 0xfu) * 4u;
		if (ihl < 20u || data + ihl > data_end)
			return 1;
		proto = b[9];
		__builtin_memcpy(&ip4, b + 16, 4);
		fam = 4;
		if (proto == 6 || proto == 17) {
			u16 *ports = (void *)(data + ihl);
			if (data + ihl + 4 <= data_end) {
				sp = my_htons(ports[0]);
				dp = my_htons(ports[1]);
			}
		}
	} else if ((u16)ctx->protocol == 0xdd86u) {
		u8 *b = data;
		if (data + 40 > data_end)
			return 1;
		proto = b[6];
		__builtin_memcpy(daddr6, b + 24, 16);
		fam = 6;
		if (proto == 6 || proto == 17) {
			u16 *ports = (void *)(data + 40);
			if (data + 40 + 4 <= data_end) {
				sp = my_htons(ports[0]);
				dp = my_htons(ports[1]);
			}
		}
	}

	/* loopback plumbing: record app DNS src ports for the gate */
	if (fam == 4 && v4_is_loopback(ip4)) {
		if (dp == 53 && uid >= 10000) {
			struct ng_port_owner po = { .uid = uid, .ts_ns = ktime_ns() };
			u32 pkey = sp;
			map_update(&dns_port, &pkey, &po, 0);
		}
		return 1;
	}
	if (fam == 6 && daddr6[12] == 0 && daddr6[13] == 0 &&
	    daddr6[14] == 0 && daddr6[15] == 1)
		return 1;

	if (!f)
		return 1;

	if (f->mode == NG_MODE_MONITOR) {
		/* pass-through, but stamp so the DD netfilter layer agrees */
		ctx->mark = NG_MARK(uid);
		return 1;
	}

	/* policy: pol{4,6} exact, then ANY-uid rows, then uid_action,
	 * then default. Privileged uids with no explicit verdict are left
	 * unmarked: the DD chain's static system rules decide for them. */
	int allow = 0;
	int verdict = 0;
	u32 rule = 0;
	u64 now = ktime_ns();
	if (fam == 4) {
		struct ng_key4 k = { .uid = uid, .daddr = ip4 };
		struct ng_verdict *v = map_lookup(&pol4, &k);
		if (v && (!v->expires_ns || v->expires_ns > now) &&
		    (!v->proto || v->proto == proto) &&
		    (!v->dport || v->dport == dp)) {
			allow = v->action == NG_ACT_ALLOW;
			verdict = 1;
			rule = v->rule_id;
			v->hits++;
		} else {
			if (uid != NG_UID_ANY) {
				struct ng_key4 kw = { .uid = NG_UID_ANY, .daddr = ip4 };
				v = map_lookup(&pol4, &kw);
			} else
				v = 0;
			if (v && (!v->expires_ns || v->expires_ns > now) &&
			    (!v->proto || v->proto == proto) &&
			    (!v->dport || v->dport == dp)) {
				allow = v->action == NG_ACT_ALLOW;
				verdict = 1;
				rule = v->rule_id;
				v->hits++;
			} else {
				struct ng_uid_act *ua = map_lookup(&uid_action, &uid);
				if (ua) {
					allow = ua->action == NG_ACT_ALLOW;
					verdict = 1;
				} else if (uid >= 10000) {
					allow = f->default_allow;
					verdict = 1;
				}
			}
		}
	} else {
		struct ng_key6 k = { .uid = uid };
		struct ng_verdict *v;
		__builtin_memcpy(k.daddr, daddr6, 16);
		v = map_lookup(&pol6, &k);
		if (v && (!v->expires_ns || v->expires_ns > now) &&
		    (!v->proto || v->proto == proto) &&
		    (!v->dport || v->dport == dp)) {
			allow = v->action == NG_ACT_ALLOW;
			verdict = 1;
			rule = v->rule_id;
			v->hits++;
		} else {
			if (uid != NG_UID_ANY) {
				struct ng_key6 kw = { .uid = NG_UID_ANY };
				__builtin_memcpy(kw.daddr, daddr6, 16);
				v = map_lookup(&pol6, &kw);
			} else
				v = 0;
			if (v && (!v->expires_ns || v->expires_ns > now) &&
			    (!v->proto || v->proto == proto) &&
			    (!v->dport || v->dport == dp)) {
				allow = v->action == NG_ACT_ALLOW;
				verdict = 1;
				rule = v->rule_id;
				v->hits++;
			} else {
				struct ng_uid_act *ua = map_lookup(&uid_action, &uid);
				if (ua) {
					allow = ua->action == NG_ACT_ALLOW;
					verdict = 1;
				} else if (uid >= 10000) {
					allow = f->default_allow;
					verdict = 1;
				}
			}
		}
	}

	if (!verdict)
		return 1; /* no explicit call: privileged traffic -> DD sys rules */
	(void)verdict;

	/* throttled event + stats */
	{
		struct ng_recent_key rk = { 0 };
		struct ng_stats *st;
		u64 *last;
		u64 gate = allow ? THROTTLE_OK_NS : THROTTLE_DENY_NS;
		rk.uid = uid;
		rk.dport = dp;
		rk.proto = proto;
		rk.fam = fam;
		if (fam == 4)
			rk.daddr = ip4;
		else
			__builtin_memcpy(&rk.daddr, daddr6, 4);
		st = map_lookup(&stats, &uid);
		if (st) {
			if (allow)
				st->allowed++;
			else
				st->denied++;
		}
		last = map_lookup(&recent, &rk);
		if (!last || (now - *last) >= gate) {
			struct ng_event ev;
			map_update(&recent, &rk, &now, 0);
			__builtin_memset(&ev, 0, sizeof(ev));
			ev.ts_ns = now;
			ev.uid = uid;
			ev.reason = allow ? NG_EV_ALLOW : NG_EV_DENY;
			ev.fam = fam;
			ev.proto = proto;
			ev.dport = dp;
			ev.rule_id = rule;
			if (fam == 4)
				ev.daddr4 = ip4;
			else
				__builtin_memcpy(ev.daddr6, daddr6, 16);
			emit_event(&ev);
		}
	}

	if (allow) {
		ctx->mark = NG_MARK(uid);
		return 1;
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
