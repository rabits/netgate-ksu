/* SPDX-License-Identifier: GPL-2.0
 * netgate-ksu eBPF packet-path object.
 *
 *   cgroup/egress   per-packet re-validation by SOCKET uid after netfilter
 *                   (revoked rule / expired learned IP / killed app drops
 *                   mid-stream), stamps the mark, records app DNS source
 *                   ports for gate attribution, emits egress events,
 *                   counts sent/dropped bytes per flow.
 *   cgroup/ingress  counts received bytes per flow. Never drops.
 *   socket/ng_xt4/6 xt_bpf matchers for the DD chain: the netfilter layer
 *                   runs BEFORE cgroup egress on this kernel and must
 *                   decide on its own, so DD asks the same maps through
 *                   `-m bpf --object-pinned .../prog_ng_xt4 -j ACCEPT`.
 *                   No iptables rule per learned IP, one source of truth.
 *
 * Maps are created by netgate.bpf.o (loaded first); the loader reuses them
 * by name. Shapes come from netgate_common.h.
 */
#include "netgate_common.h"

static __always_inline int v4_is_loopback(u32 raw) { return (raw & 0xffu) == 127u; }
static __always_inline int v6_is_lo(const u8 *a)
{
	const u32 *w = (const u32 *)a;
	return (w[0] | w[1] | w[2]) == 0 && w[3] == my_htonl(1u);
}

static __always_inline struct ng_port_owner port_owner(u32 uid, u32 mark)
{
	struct ng_port_owner po;
	__builtin_memset(&po, 0, sizeof(po));
	po.uid = uid;
	po.mark = mark;
	po.ts_ns = ktime_ns();
	return po;
}

/* ---------------- cgroup egress ---------------- */

SEC("cgroup/egress")
int ng_egress(struct __sk_buff *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	u32 ip4 = 0;
	u8 daddr6[16];
	u32 proto = 0, dp = 0, sp = 0, fam = 0, z = 0, rule = 0;
	u32 uid = sock_uid(ctx);
	struct ng_flags *f = map_lookup(&flags, &z);

	{ u32 ci = 2; u64 *c = map_lookup(&hcount, &ci);
	  if (c) __sync_fetch_and_add(c, 1); }
	__builtin_memset(daddr6, 0, sizeof(daddr6));

	if ((u16)ctx->protocol == 0x0008u) {
		u8 *b = data;
		u32 ihl;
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
	} else {
		return 1;
	}

	/* loopback plumbing: record DNS source ports for the gate. netd's
	 * resolver fchown()s its sockets to the requesting app, so the socket
	 * uid here is the app even though the sender task is netd. It also
	 * marks them with the network it resolves for (netId in the low 16
	 * bits); the gate answers each lookup from that network's servers.
	 * port_owner() zeroes the whole value first: the 5.10 verifier refuses
	 * a map value with uninitialized stack bytes. */
	if (fam == 4 && v4_is_loopback(ip4)) {
		if (dp == 53) {
			struct ng_port_owner po = port_owner(uid, ctx->mark);
			u32 pkey = sp;
			map_update(&dns_port, &pkey, &po, 0);
		}
		return 1;
	}
	if (fam == 6 && daddr6[12] == 0 && daddr6[13] == 0 &&
	    daddr6[14] == 0 && daddr6[15] == 1 && daddr6[0] == 0) {
		if (dp == 53) {
			struct ng_port_owner po = port_owner(uid, ctx->mark);
			u32 pkey = sp;
			map_update(&dns_port, &pkey, &po, 0);
		}
		return 1;
	}

	u64 now = ktime_ns();
	const void *daddr = fam == 4 ? (const void *)&ip4 : (const void *)daddr6;
	u32 fv;
	int ret = 1;

	if (!f) {
		fv = NG_FV_PASS;
	} else if (f->mode == NG_MODE_MONITOR) {
		/* pass-through, stamp so the DD netfilter layer agrees */
		ctx->mark = NG_MARK(uid);
		fv = NG_FV_PASS;
	} else {
		int v = ng_policy(uid, fam, daddr, proto, dp, now, f, &rule);
		if (v < 0) {
			fv = NG_FV_SYS; /* privileged, no rule: DD sys rows let it out */
		} else {
			/* mid-stream drops only: allowed connections were reported
			 * by the connect/sendmsg hooks, re-reporting every running
			 * flow cost a throttle lookup per packet */
			if (!v)
				maybe_emit(uid, fam, daddr, proto, dp, NG_EV_DENY, rule, now, 0);
			if (v) {
				ctx->mark = NG_MARK(uid);
				fv = NG_FV_ALLOW;
			} else {
				bump_stats(uid, 0); /* mid-stream drops; allows count at connect */
				fv = NG_FV_DENY;
				ret = 0;
			}
		}
	}
	if (f && f->acct)
		flow_acct(sock_cookie(ctx), uid, fam, daddr, proto, dp, sp, ctx->len,
		          ret ? NG_FL_TX : NG_FL_DROP, fv, rule, now);
	return ret;
}

/* ---------------- cgroup ingress ----------------
 * Runs from sk_filter on the receiving socket, skb data at the network
 * header. Only counts, and only while the network map records
 * (flags.acct); always returns 1. */

SEC("cgroup/ingress")
int ng_ingress(struct __sk_buff *ctx)
{
	u32 z = 0;
	struct ng_flags *f = map_lookup(&flags, &z);
	if (!f || !f->acct)
		return 1;
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	u8 saddr[16];
	u32 proto, sp = 0, dp = 0, fam;
	u8 *b = data;

	__builtin_memset(saddr, 0, sizeof(saddr));
	if ((u16)ctx->protocol == 0x0008u) {
		u32 ihl;
		if (data + 20 > data_end)
			return 1;
		ihl = (b[0] & 0xfu) * 4u;
		if (ihl < 20u || data + ihl > data_end)
			return 1;
		proto = b[9];
		__builtin_memcpy(saddr, b + 12, 4);
		if (v4_is_loopback(*(u32 *)saddr))
			return 1;
		fam = 4;
		if ((proto == 6 || proto == 17) && data + ihl + 4 <= data_end) {
			u16 *ports = (void *)(data + ihl);
			sp = my_htons(ports[0]);
			dp = my_htons(ports[1]);
		}
	} else if ((u16)ctx->protocol == 0xdd86u) {
		if (data + 40 > data_end)
			return 1;
		proto = b[6];
		__builtin_memcpy(saddr, b + 8, 16);
		if (v6_is_lo(saddr))
			return 1;
		fam = 6;
		if ((proto == 6 || proto == 17) && data + 40 + 4 <= data_end) {
			u16 *ports = (void *)(data + 40);
			sp = my_htons(ports[0]);
			dp = my_htons(ports[1]);
		}
	} else {
		return 1;
	}
	flow_acct(sock_cookie(ctx), sock_uid(ctx), fam, saddr, proto, sp, dp,
	          ctx->len, NG_FL_RX, NG_FV_NONE, 0, ktime_ns());
	return 1;
}

/* ---------------- xt_bpf matchers (DD chain) ----------------
 * Socket-filter context inside netfilter OUTPUT: skb data starts at the
 * network header, no direct packet access -> skb_load_bytes. Return
 * non-zero = "match" = ACCEPT in DD. */

static __always_inline int xt_decide(void *skb, u32 fam, const void *daddr,
                                     u32 proto, u32 dp)
{
	u32 z = 0, rule = 0;
	struct ng_flags *f = map_lookup(&flags, &z);
	if (!f)
		return 0;
	if (f->mode == NG_MODE_MONITOR)
		return 1;
	return ng_policy(sock_uid(skb), fam, daddr, proto, dp, ktime_ns(), f,
	                 &rule) == 1;
}

SEC("socket/ng_xt4")
int ng_xt4(struct __sk_buff *skb)
{
	u8 h[20];
	u8 pt[4];
	u32 daddr, proto, ihl, dp = 0;

	if (skb_load_bytes(skb, 0, h, sizeof(h)) < 0)
		return 0;
	if ((h[0] >> 4) != 4)
		return 0;
	ihl = (h[0] & 0xfu) * 4u;
	proto = h[9];
	__builtin_memcpy(&daddr, h + 16, 4);
	if ((proto == 6 || proto == 17) && ihl >= 20u && ihl <= 60u &&
	    skb_load_bytes(skb, ihl, pt, sizeof(pt)) == 0)
		dp = ((u32)pt[2] << 8) | pt[3];
	return xt_decide(skb, 4, &daddr, proto, dp);
}

SEC("socket/ng_xt6")
int ng_xt6(struct __sk_buff *skb)
{
	u8 h[40];
	u8 pt[4];
	u32 proto, dp = 0;

	if (skb_load_bytes(skb, 0, h, sizeof(h)) < 0)
		return 0;
	if ((h[0] >> 4) != 6)
		return 0;
	proto = h[6];
	if ((proto == 6 || proto == 17) &&
	    skb_load_bytes(skb, 40, pt, sizeof(pt)) == 0)
		dp = ((u32)pt[2] << 8) | pt[3];
	return xt_decide(skb, 6, h + 24, proto, dp);
}

char LICENSE[] SEC("license") = "GPL";
