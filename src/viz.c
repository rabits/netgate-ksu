/* viz.c — history behind the Monitor's network map: what every app sends
 * and receives and where, where its lookups went and what was refused,
 * kept in memory for the last N seconds (policy viz_retention_s, 0 = off)
 * so the WebUI can pause, rewind and drill into one app or destination.
 * Nothing here is written to disk.
 *
 * When it records (policy viz_capture): "auto" = while the WebUI map is
 * open (a viz API call in the last VIZ_LINGER_MS), "always", or "off".
 * Recording drives flags.acct: without it the BPF programs skip the per-flow
 * counting and this file reads nothing, so a closed map costs nothing. The
 * recorded stretches are kept as spans so the timeline can tell "nothing
 * happened" from "nothing was recorded". Memory is given back once the
 * last recorded second has aged out of the retention window.
 *
 * Sources:
 *   flows map (BPF)  per socket + remote endpoint: bytes and packets each
 *                    way, dropped packets, refused connects (struct
 *                    ng_flow). Read once a second; the counters become
 *                    per-second deltas ("records"), one frame per read.
 *   DNS gate         one entry per finished lookup: who asked, the verdict,
 *                    where the answer came from (cache, which server, or
 *                    refused), latency, the first addresses (viz_dns()).
 *
 * Bounded memory: VF_MAX flows, VREC_CAP records, VDNS_CAP lookups. When a
 * ring is full the oldest seconds go first; replies carry "oldest" so the
 * UI knows how far back it can go. A record names its flow by slot and
 * generation: a slot reused for another flow invalidates the old records.
 */
#include "ng.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VF_MAX     16384
#define VF_HB      16384            /* hash buckets, power of 2          */
#define VREC_CAP   (1u << 18)       /* 262144 x 24 B = 6 MiB             */
#define VFR_CAP    3700             /* frames: 1 per second, 1 h + slack */
#define VDNS_CAP   8192
#define POLL_MS    1000
#define SWEEP_MS   10000
#define KIDLE_NS   60000000000LL    /* drop kernel entries idle 60 s     */
#define SERIES_MAX 600
#define SPAN_CAP   64               /* recorded stretches remembered     */

typedef struct {
	struct ng_flow_key k;
	uint32_t uid, rule_id;
	uint16_t lport, gen;
	uint8_t used, verdict, gate, host_tries;
	int hnext;                       /* hash chain; free list when unused */
	int lprev, lnext;                /* recency list, most recent first   */
	uint64_t kfirst;                 /* kernel first_ns (a new entry under
	                                    the same key restarts its counters) */
	uint64_t ktx, krx;               /* kernel counters at the last read  */
	uint32_t ktxp, krxp, kdrops, krefused;
	uint64_t ttx, trx;               /* totals since the flow appeared    */
	uint32_t ttxp, trxp, tdrops, trefused;
	long long first_ms, last_ms;     /* wall clock; last = last activity  */
	char host[96];
} vflow;

typedef struct {
	uint16_t slot, gen;
	uint32_t tx, rx, txp, rxp;
	uint16_t drops, refused;
} vrec;

typedef struct {
	long long ts;                    /* wall ms of the read closing it    */
	uint64_t r0;                     /* first record (absolute index)     */
	uint32_t nr;
	uint64_t tx, rx;
	uint32_t blocked;                /* dropped packets + refused attempts */
} vframe;

typedef struct {
	long long ts;                    /* when the query arrived            */
	uint32_t uid, rule_id;
	uint16_t qtype, lat_ms;
	uint8_t verdict, via, rcode, nans, asked, n_addr;
	uint8_t afam[VIZ_DNS_ADDRS];
	uint8_t addr[VIZ_DNS_ADDRS][16];
	char server[48];
	char qname[100];
} vdns;

typedef struct {
	uint64_t tx, rx;
	uint32_t txp, rxp, drops, refused;
	int touched;
} vagg;

static vflow *vf;
static int hhead[VF_HB];
static int n_used;
static int lru_head = -1, lru_tail = -1, free_head = -1;
static struct ng_flow_key *bk, *bdel; /* one read of the kernel map */
static struct ng_flow *bv;
static vrec *vr;
static uint64_t vr_n;                /* records ever written */
static vframe fr[VFR_CAP];
static int fr_head, fr_n;            /* ring: fr_head = next write */
static vdns *vd;
static int vd_head, vd_n;
static vagg *agg;
static int *touched;
static long long last_poll, last_sweep, last_poll_ns;
static uint64_t polls;
static int live;                     /* buffers allocated (history exists) */
static int rec;                      /* recording now: flags.acct = 1      */
static long long rec_since, last_view_ms;
static struct { long long t0, t1; } span[SPAN_CAP];
static int span_head, span_n;        /* ring: span_head = next write */
static int (*cookie_gate)(uint64_t) = dns_upstream_of_cookie;

/* ---------- lifecycle ---------- */

static void viz_free(void)
{
	free(vf);
	free(vr);
	free(vd);
	free(agg);
	free(touched);
	free(bk);
	free(bv);
	free(bdel);
	vf = NULL;
	vr = NULL;
	vd = NULL;
	agg = NULL;
	touched = NULL;
	bk = bdel = NULL;
	bv = NULL;
	live = 0;
}

void viz_clear(void)
{
	if (vf) {
		memset(vf, 0, sizeof(vflow) * VF_MAX);
		for (int s = 0; s < VF_MAX; s++)
			vf[s].hnext = s + 1 < VF_MAX ? s + 1 : -1;
	}
	free_head = vf ? 0 : -1;
	lru_head = lru_tail = -1;
	for (int i = 0; i < VF_HB; i++)
		hhead[i] = -1;
	n_used = 0;
	vr_n = 0;
	fr_head = fr_n = 0;
	vd_head = vd_n = 0;
	span_head = span_n = 0;
	if (rec) { /* keep recording: a fresh span from here */
		span[0].t0 = span[0].t1 = now_ms();
		span_head = span_n = 1;
	}
	polls = 0;
}

static int viz_alloc(void)
{
	vf = calloc(VF_MAX, sizeof *vf);
	vr = calloc(VREC_CAP, sizeof *vr);
	vd = calloc(VDNS_CAP, sizeof *vd);
	agg = calloc(VF_MAX, sizeof *agg);
	touched = calloc(VF_MAX, sizeof *touched);
	bk = calloc(NG_FLOW_MAX, sizeof *bk);
	bv = calloc(NG_FLOW_MAX, sizeof *bv);
	bdel = calloc(NG_FLOW_MAX, sizeof *bdel);
	if (!vf || !vr || !vd || !agg || !touched || !bk || !bv || !bdel) {
		ng_log("viz: out of memory, network map off");
		viz_free();
		return -1;
	}
	live = 1;
	viz_clear();
	return 0;
}

static int retention_ms(void)
{
	int s = g_pol.viz_retention_s;
	if (s <= 0)
		return 0;
	if (s < 60)
		s = 60;
	if (s > 3600)
		s = 3600;
	return s * 1000;
}

/* ---------- flow table ---------- */

static uint32_t khash(const struct ng_flow_key *k)
{
	const uint8_t *p = (const void *)k;
	uint32_t h = 2166136261u;
	for (size_t i = 0; i < sizeof *k; i++)
		h = (h ^ p[i]) * 16777619u;
	return h & (VF_HB - 1);
}

static int vf_find(const struct ng_flow_key *k)
{
	for (int i = hhead[khash(k)]; i >= 0; i = vf[i].hnext)
		if (!memcmp(&vf[i].k, k, sizeof *k))
			return i;
	return -1;
}

/* recency list: every flow with new traffic moves to the head, so the
 * tail is the flow quiet the longest (evicted first when the table is
 * full, swept first when it has aged out). O(1) instead of a scan of all
 * VF_MAX slots per new flow, which ate half a core in connection bursts. */
static void lru_remove(int s)
{
	vflow *f = &vf[s];
	if (f->lprev >= 0) vf[f->lprev].lnext = f->lnext; else lru_head = f->lnext;
	if (f->lnext >= 0) vf[f->lnext].lprev = f->lprev; else lru_tail = f->lprev;
	f->lprev = f->lnext = -1;
}

static void lru_push(int s)
{
	vf[s].lprev = -1;
	vf[s].lnext = lru_head;
	if (lru_head >= 0)
		vf[lru_head].lprev = s;
	lru_head = s;
	if (lru_tail < 0)
		lru_tail = s;
}

static void lru_touch(int s)
{
	if (lru_head != s) {
		lru_remove(s);
		lru_push(s);
	}
}

static void vf_unlink(int s)
{
	int *pp = &hhead[khash(&vf[s].k)];
	while (*pp >= 0 && *pp != s)
		pp = &vf[*pp].hnext;
	if (*pp == s)
		*pp = vf[s].hnext;
	lru_remove(s);
	vf[s].used = 0;
	vf[s].hnext = free_head;
	free_head = s;
	n_used--;
}

static int vf_alloc(const struct ng_flow_key *k)
{
	if (free_head < 0) /* full: the flow quiet the longest goes */
		vf_unlink(lru_tail);
	int s = free_head;
	free_head = vf[s].hnext;
	uint16_t gen = (uint16_t)(vf[s].gen + 1);
	memset(&vf[s], 0, sizeof vf[s]);
	vf[s].gen = gen;
	vf[s].k = *k;
	vf[s].used = 1;
	uint32_t b = khash(k);
	vf[s].hnext = hhead[b];
	hhead[b] = s;
	lru_push(s);
	n_used++;
	return s;
}

static void vf_host(vflow *f)
{
	if (f->host[0] || f->host_tries >= 5)
		return;
	f->host_tries++;
	const char *h = iphost_lookup(f->uid, f->k.fam, f->k.raddr);
	if (h)
		snprintf(f->host, sizeof f->host, "%s", h);
}

/* ---------- reading the BPF map ---------- */

typedef struct {
	long long now;
	uint64_t r0;
	uint64_t tx, rx;
	uint32_t blocked;
} pollctx;

static uint32_t d32(uint32_t cur, uint32_t old) { return cur >= old ? cur - old : cur; }
static uint64_t d64(uint64_t cur, uint64_t old) { return cur >= old ? cur - old : cur; }

static void account(const struct ng_flow_key *k, const struct ng_flow *v,
                    long long mono, pollctx *pc)
{
	int s = vf_find(k);
	if (s < 0) {
		s = vf_alloc(k);
		vflow *f = &vf[s];
		f->uid = v->uid;
		f->lport = v->lport;
		f->first_ms = pc->now - (mono - (long long)v->first_ns) / 1000000LL;
		f->last_ms = f->first_ms;
		f->gate = (uint8_t)(cookie_gate(k->cookie) + 1);
		vf_host(f);
		if (!polls || (long long)v->first_ns < last_poll_ns) {
			/* predates our previous read (daemon start, or a flow we
			 * had forgotten): its counters are history, not this second */
			f->kfirst = v->first_ns;
			f->ktx = v->tx_bytes;
			f->krx = v->rx_bytes;
			f->ktxp = v->tx_pkts;
			f->krxp = v->rx_pkts;
			f->kdrops = v->drops;
			f->krefused = v->refused;
			f->ttx = v->tx_bytes;
			f->trx = v->rx_bytes;
			f->ttxp = v->tx_pkts;
			f->trxp = v->rx_pkts;
			f->tdrops = v->drops;
			f->trefused = v->refused;
			f->verdict = v->verdict;
			f->rule_id = v->rule_id;
			f->last_ms = pc->now - (mono - (long long)v->last_ns) / 1000000LL;
			return;
		}
		f->kfirst = v->first_ns;
	}
	vflow *f = &vf[s];
	if (f->kfirst != v->first_ns) { /* the kernel entry was recreated */
		f->kfirst = v->first_ns;
		f->ktx = f->krx = 0;
		f->ktxp = f->krxp = f->kdrops = f->krefused = 0;
	}
	uint64_t tx = d64(v->tx_bytes, f->ktx), rx = d64(v->rx_bytes, f->krx);
	uint32_t txp = d32(v->tx_pkts, f->ktxp), rxp = d32(v->rx_pkts, f->krxp);
	uint32_t dr = d32(v->drops, f->kdrops), rf = d32(v->refused, f->krefused);
	f->ktx = v->tx_bytes;
	f->krx = v->rx_bytes;
	f->ktxp = v->tx_pkts;
	f->krxp = v->rx_pkts;
	f->kdrops = v->drops;
	f->krefused = v->refused;
	if (v->verdict) {
		f->verdict = v->verdict;
		f->rule_id = v->rule_id;
	}
	if (!f->lport)
		f->lport = v->lport;
	if (!(tx | rx | txp | rxp | dr | rf))
		return;
	f->last_ms = pc->now;
	lru_touch(s);
	f->ttx += tx;
	f->trx += rx;
	f->ttxp += txp;
	f->trxp += rxp;
	f->tdrops += dr;
	f->trefused += rf;
	vf_host(f);
	vrec *r = &vr[vr_n % VREC_CAP];
	r->slot = (uint16_t)s;
	r->gen = f->gen;
	r->tx = tx > 0xffffffffu ? 0xffffffffu : (uint32_t)tx;
	r->rx = rx > 0xffffffffu ? 0xffffffffu : (uint32_t)rx;
	r->txp = txp;
	r->rxp = rxp;
	r->drops = dr > 0xffff ? 0xffff : (uint16_t)dr;
	r->refused = rf > 0xffff ? 0xffff : (uint16_t)rf;
	vr_n++;
	pc->tx += tx;
	pc->rx += rx;
	pc->blocked += dr + rf;
}

static vframe *frame_at(int i) /* 0 = oldest */
{
	return &fr[(fr_head - fr_n + i + VFR_CAP * 2) % VFR_CAP];
}

static void trim(long long now)
{
	long long keep = retention_ms();
	while (fr_n) {
		vframe *o = frame_at(0);
		if (o->ts >= now - keep && o->r0 + VREC_CAP >= vr_n)
			break;
		fr_n--;
	}
	long long oldest = fr_n ? frame_at(0)->ts : now;
	while (vd_n) {
		vdns *d = &vd[(vd_head - vd_n + VDNS_CAP) % VDNS_CAP];
		if (d->ts >= oldest - 1000)
			break;
		vd_n--;
	}
}

/* the whole kernel map in one batch read (or the old two-syscalls-per-entry
 * walk where the kernel has no batch ops) */
static int read_flows(void)
{
	int n = bp_dump("flows", bk, bv, NG_FLOW_MAX, sizeof *bk, sizeof *bv);
	if (n >= 0)
		return n;
	struct ng_flow_key k, nk;
	int have = bp_next("flows", NULL, &nk) == 0;
	n = 0;
	for (int guard = 0; have && guard < NG_FLOW_MAX * 2 && n < NG_FLOW_MAX; guard++) {
		k = nk;
		have = bp_next("flows", &k, &nk) == 0;
		if (bp_get("flows", &k, &bv[n]) == 0)
			bk[n++] = k;
	}
	return n;
}

static void poll_flows(long long now)
{
	long long mono = now_ns();
	pollctx pc = { .now = now, .r0 = vr_n };
	int n = read_flows(), nd = 0;
	for (int i = 0; i < n; i++) {
		account(&bk[i], &bv[i], mono, &pc);
		if (mono - (long long)bv[i].last_ns > KIDLE_NS)
			bdel[nd++] = bk[i];
	}
	/* idle kernel entries go; their counters are in the history */
	bp_delete_many("flows", bdel, nd, sizeof *bdel);
	if (span_n)
		span[(span_head - 1 + SPAN_CAP) % SPAN_CAP].t1 = now;
	vframe *f = &fr[fr_head];
	f->ts = now;
	f->r0 = pc.r0;
	f->nr = (uint32_t)(vr_n - pc.r0);
	f->tx = pc.tx;
	f->rx = pc.rx;
	f->blocked = pc.blocked;
	fr_head = (fr_head + 1) % VFR_CAP;
	if (fr_n < VFR_CAP)
		fr_n++;
	polls++;
	last_poll_ns = mono;
	trim(now);
}

/* forget flows no record in the window refers to any more: from the quiet
 * end of the recency list until the first flow still in use */
static void sweep(long long now)
{
	long long oldest = fr_n ? frame_at(0)->ts : now;
	while (lru_tail >= 0 && vf[lru_tail].last_ms < oldest - 1000 &&
	       vf[lru_tail].last_ms < now - KIDLE_NS / 1000000LL)
		vf_unlink(lru_tail);
}

/* unit tests: the recency list, the free list and the hash chains agree */
int viz_check(void)
{
	if (!live)
		return 0;
	int n = 0, prev = -1;
	for (int s = lru_head; s >= 0; s = vf[s].lnext) {
		if (!vf[s].used || vf[s].lprev != prev || ++n > VF_MAX)
			return -1;
		prev = s;
	}
	if (prev != lru_tail || n != n_used)
		return -2;
	int nf = 0;
	for (int s = free_head; s >= 0; s = vf[s].hnext)
		if (vf[s].used || ++nf > VF_MAX)
			return -3;
	if (nf + n_used != VF_MAX)
		return -4;
	int nh = 0;
	for (int b = 0; b < VF_HB; b++)
		for (int s = hhead[b]; s >= 0; s = vf[s].hnext)
			if (!vf[s].used || khash(&vf[s].k) != (uint32_t)b || ++nh > VF_MAX)
				return -5;
	return nh == n_used ? 0 : -6;
}

const char *viz_cap_name(int cap)
{
	return cap == VIZ_CAP_ALWAYS ? "always" : cap == VIZ_CAP_OFF ? "off" : "auto";
}

int viz_cap_parse(const char *s)
{
	if (!s) return -1;
	if (!strcmp(s, "auto")) return VIZ_CAP_AUTO;
	if (!strcmp(s, "always")) return VIZ_CAP_ALWAYS;
	if (!strcmp(s, "off")) return VIZ_CAP_OFF;
	return -1;
}

int viz_recording(void) { return rec; }

static void set_rec(int on, long long now)
{
	rec = on;
	if (on) {
		rec_since = now;
		span[span_head].t0 = span[span_head].t1 = now;
		span_head = (span_head + 1) % SPAN_CAP;
		if (span_n < SPAN_CAP)
			span_n++;
		last_poll = 0; /* first read right away: the baseline */
	}
	bp_set_flags(); /* flags.acct = rec */
	ng_log("viz: recording %s (%s)", on ? "on" : "off", viz_cap_name(g_pol.viz_capture));
}

static int want_rec(long long now)
{
	if (g_pol.viz_capture == VIZ_CAP_ALWAYS)
		return 1;
	return g_pol.viz_capture == VIZ_CAP_AUTO && last_view_ms &&
	       now - last_view_ms < VIZ_LINGER_MS;
}

void viz_tick(long long now)
{
	if (!retention_ms() || g_pol.viz_capture == VIZ_CAP_OFF) {
		if (rec)
			set_rec(0, now);
		if (live) {
			ng_log("viz: network map off, history dropped");
			viz_free();
		}
		return;
	}
	int want = want_rec(now);
	if (want && !live && viz_alloc() < 0)
		return;
	if (want != rec)
		set_rec(want, now);
	/* now < last: the wall clock was set back; run now, do not wait for it */
	if (rec && (now - last_poll >= POLL_MS || now < last_poll)) {
		last_poll = now;
		poll_flows(now);
	}
	if (live && (now - last_sweep >= SWEEP_MS || now < last_sweep)) {
		last_sweep = now;
		trim(now);
		sweep(now);
		if (!rec && !fr_n && !vd_n) { /* everything recorded has aged out */
			viz_free();
			span_head = span_n = 0;
		}
	}
}

/* ---------- DNS gate ---------- */

void viz_dns(const viz_dns_t *d)
{
	if (!rec)
		return;
	vdns *e = &vd[vd_head];
	memset(e, 0, sizeof *e);
	long long now = now_ms();
	e->ts = d->arrived_ms ? d->arrived_ms : now;
	long long lat = now - e->ts;
	e->lat_ms = (uint16_t)(lat < 0 ? 0 : lat > 65535 ? 65535 : lat);
	e->uid = d->uid;
	e->rule_id = d->rule_id;
	e->qtype = d->qtype;
	e->verdict = (uint8_t)d->verdict;
	e->via = (uint8_t)d->via;
	e->rcode = d->rcode;
	e->nans = (uint8_t)(d->nans > 255 ? 255 : d->nans);
	e->asked = (uint8_t)d->asked;
	e->n_addr = (uint8_t)(d->n_addr > VIZ_DNS_ADDRS ? VIZ_DNS_ADDRS : d->n_addr);
	for (int i = 0; i < e->n_addr; i++) {
		e->afam[i] = d->afam[i];
		memcpy(e->addr[i], d->addr[i], 16);
	}
	snprintf(e->server, sizeof e->server, "%s", d->server ? d->server : "");
	snprintf(e->qname, sizeof e->qname, "%s", d->qname ? d->qname : "");
	vd_head = (vd_head + 1) % VDNS_CAP;
	if (vd_n < VDNS_CAP)
		vd_n++;
}

static const char *via_name(int v)
{
	switch (v) {
	case VIZ_VIA_POLICY:   return "refused";
	case VIZ_VIA_CACHE:    return "cache";
	case VIZ_VIA_UPSTREAM: return "upstream";
	case VIZ_VIA_TIMEOUT:  return "timeout";
	default:               return "failed";
	}
}

static const char *fv_name(int v)
{
	switch (v) {
	case NG_FV_ALLOW: return "allow";
	case NG_FV_DENY:  return "deny";
	case NG_FV_PASS:  return "pass";
	case NG_FV_SYS:   return "sys";
	default:          return "none";
	}
}

static int dns_blocked(const vdns *d)
{
	return d->via == VIZ_VIA_POLICY;
}

/* ---------- the API reply ---------- */

typedef struct {
	uint32_t uid;
	uint64_t tx, rx;
	uint32_t txp, rxp, drops, refused, flows, dns, dns_blocked;
} vapp;

static vapp *app_of(vapp *a, int *n, int cap, uint32_t uid)
{
	for (int i = 0; i < *n; i++)
		if (a[i].uid == uid)
			return &a[i];
	if (*n >= cap)
		return NULL;
	memset(&a[*n], 0, sizeof a[0]);
	a[*n].uid = uid;
	return &a[(*n)++];
}

static int weight_cmp(const void *pa, const void *pb)
{
	const vagg *a = &agg[*(const int *)pa], *b = &agg[*(const int *)pb];
	uint64_t wa = a->tx + a->rx + 2000ull * (a->drops + a->refused);
	uint64_t wb = b->tx + b->rx + 2000ull * (b->drops + b->refused);
	return wa < wb ? 1 : wa > wb ? -1 : 0;
}

static void addr_str(int fam, const uint8_t *a, char out[46])
{
	if (fam == 4)
		inet_ntop(AF_INET, a, out, 46);
	else
		inet_ntop(AF_INET6, a, out, 46);
}

static void json_str(sbuf *o, const char *key, const char *v)
{
	sb_printf(o, "\"%s\":\"", key);
	sb_putsz(o, v ? v : "");
	sb_puts(o, "\"");
}

static void series_json(sbuf *o, long long oldest, long long now,
                        uint32_t uid_filter)
{
	long long t0 = oldest / 1000 * 1000;
	long long span = now - t0 + 1000;
	long long step = 1000;
	while (span / step > SERIES_MAX)
		step += 1000;
	int nb = (int)(span / step) + 1;
	uint64_t *tx = calloc((size_t)nb, 8), *rx = calloc((size_t)nb, 8);
	uint32_t *bl = calloc((size_t)nb, 4), *dq = calloc((size_t)nb, 4),
	         *db = calloc((size_t)nb, 4);
	if (!tx || !rx || !bl || !dq || !db)
		goto out;
	for (int i = 0; i < fr_n; i++) {
		vframe *f = frame_at(i);
		int b = (int)((f->ts - t0) / step);
		if (b < 0 || b >= nb)
			continue;
		if (uid_filter == NG_UID_NONE) {
			tx[b] += f->tx;
			rx[b] += f->rx;
			bl[b] += f->blocked;
			continue;
		}
		for (uint32_t r = 0; r < f->nr; r++) {
			vrec *x = &vr[(f->r0 + r) % VREC_CAP];
			vflow *fl = &vf[x->slot];
			if (!fl->used || fl->gen != x->gen || !ng_uid_match(fl->uid, uid_filter))
				continue;
			tx[b] += x->tx;
			rx[b] += x->rx;
			bl[b] += x->drops + x->refused;
		}
	}
	for (int i = 0; i < vd_n; i++) {
		vdns *d = &vd[(vd_head - vd_n + i + VDNS_CAP) % VDNS_CAP];
		int b = (int)((d->ts - t0) / step);
		if (b < 0 || b >= nb || !ng_uid_match(d->uid, uid_filter))
			continue;
		dq[b]++;
		if (dns_blocked(d)) {
			db[b]++;
			bl[b]++;
		}
	}
	sb_printf(o, ",\"series\":{\"t0\":%lld,\"step\":%lld,\"tx\":[", t0, step);
	for (int i = 0; i < nb; i++)
		sb_printf(o, i ? ",%llu" : "%llu", (unsigned long long)tx[i]);
	sb_puts(o, "],\"rx\":[");
	for (int i = 0; i < nb; i++)
		sb_printf(o, i ? ",%llu" : "%llu", (unsigned long long)rx[i]);
	sb_puts(o, "],\"blocked\":[");
	for (int i = 0; i < nb; i++)
		sb_printf(o, i ? ",%u" : "%u", bl[i]);
	sb_puts(o, "],\"dns\":[");
	for (int i = 0; i < nb; i++)
		sb_printf(o, i ? ",%u" : "%u", dq[i]);
	sb_puts(o, "],\"dns_blocked\":[");
	for (int i = 0; i < nb; i++)
		sb_printf(o, i ? ",%u" : "%u", db[i]);
	sb_puts(o, "]}");
out:
	free(tx);
	free(rx);
	free(bl);
	free(dq);
	free(db);
}

void viz_json(sbuf *o, long long t0, long long t1, uint32_t uid_filter,
              int want_series, int flow_limit, int dns_limit)
{
	long long now = now_ms();
	/* someone is looking: in auto mode that starts (or keeps) the
	 * recording; the first read happens on the next tick */
	last_view_ms = now;
	if (!rec && retention_ms() && g_pol.viz_capture != VIZ_CAP_OFF &&
	    (live || viz_alloc() == 0))
		set_rec(1, now);
	sb_printf(o, "{\"ok\":true,\"on\":%s,\"retention_s\":%d,\"now\":%lld,"
	             "\"capture\":\"%s\",\"recording\":%s,\"rec_since\":%lld,"
	             "\"linger_s\":%d",
	          live ? "true" : "false", retention_ms() / 1000, now,
	          viz_cap_name(g_pol.viz_capture), rec ? "true" : "false",
	          rec ? rec_since : 0, VIZ_LINGER_MS / 1000);
	if (!live) {
		sb_puts(o, "}");
		return;
	}
	/* recorded stretches still inside the history */
	long long oldest_kept = now - retention_ms();
	sb_puts(o, ",\"spans\":[");
	for (int i = 0, k = 0; i < span_n; i++) {
		int j = (span_head - span_n + i + SPAN_CAP) % SPAN_CAP;
		if (span[j].t1 < oldest_kept)
			continue;
		sb_printf(o, "%s[%lld,%lld]", k++ ? "," : "", span[j].t0, span[j].t1);
	}
	sb_puts(o, "]");
	if (t1 <= 0 || t1 > now)
		t1 = now;
	if (t0 < 0)
		t0 = t1 + t0; /* relative: that many ms before t1 */
	if (t0 <= 0 || t0 >= t1)
		t0 = t1 - 10000;
	if (flow_limit <= 0 || flow_limit > 2000)
		flow_limit = 300;
	if (dns_limit < 0 || dns_limit > 2000)
		dns_limit = 300;
	long long oldest = fr_n ? frame_at(0)->ts : now;
	sb_printf(o, ",\"oldest\":%lld,\"t0\":%lld,\"t1\":%lld,\"mode\":\"%s\","
	             "\"flows_kept\":%d,\"records\":%llu",
	          oldest, t0, t1, g_pol.mode_enforce ? "enforce" : "monitor",
	          n_used, (unsigned long long)(vr_n < VREC_CAP ? vr_n : VREC_CAP));

	/* flows: sum the window's records per slot */
	int nt = 0;
	for (int i = 0; i < fr_n; i++) {
		vframe *f = frame_at(i);
		if (f->ts <= t0 || f->ts > t1)
			continue;
		for (uint32_t r = 0; r < f->nr; r++) {
			vrec *x = &vr[(f->r0 + r) % VREC_CAP];
			vflow *fl = &vf[x->slot];
			if (!fl->used || fl->gen != x->gen || !ng_uid_match(fl->uid, uid_filter))
				continue;
			vagg *a = &agg[x->slot];
			if (!a->touched) {
				memset(a, 0, sizeof *a);
				a->touched = 1;
				touched[nt++] = x->slot;
			}
			a->tx += x->tx;
			a->rx += x->rx;
			a->txp += x->txp;
			a->rxp += x->rxp;
			a->drops += x->drops;
			a->refused += x->refused;
		}
	}

	/* apps: every uid active in the window, flows + lookups */
	enum { APPS_CAP = 1024 };
	vapp *apps = calloc(APPS_CAP, sizeof *apps);
	int na = 0;
	uint64_t ttx = 0, trx = 0, gtx = 0, grx = 0;
	uint32_t tdr = 0, trf = 0, tdq = 0, tdb = 0;
	for (int i = 0; i < nt && apps; i++) {
		vagg *a = &agg[touched[i]];
		ttx += a->tx;
		trx += a->rx;
		tdr += a->drops;
		trf += a->refused;
		if (vf[touched[i]].gate) { /* the gate's own lookups, not an app */
			gtx += a->tx;
			grx += a->rx;
			continue;
		}
		vapp *p = app_of(apps, &na, APPS_CAP, vf[touched[i]].uid);
		if (!p)
			continue;
		p->tx += a->tx;
		p->rx += a->rx;
		p->txp += a->txp;
		p->rxp += a->rxp;
		p->drops += a->drops;
		p->refused += a->refused;
		p->flows++;
	}
	int nd_win = 0;
	for (int i = 0; i < vd_n; i++) {
		vdns *d = &vd[(vd_head - vd_n + i + VDNS_CAP) % VDNS_CAP];
		if (d->ts <= t0 || d->ts > t1 || !ng_uid_match(d->uid, uid_filter))
			continue;
		nd_win++;
		tdq++;
		tdb += dns_blocked(d);
		vapp *p = apps ? app_of(apps, &na, APPS_CAP, d->uid) : NULL;
		if (p) {
			p->dns++;
			p->dns_blocked += dns_blocked(d);
		}
	}
	sb_printf(o, ",\"total\":{\"tx\":%llu,\"rx\":%llu,\"drops\":%u,\"refused\":%u,"
	             "\"flows\":%d,\"dns\":%u,\"dns_blocked\":%u},"
	             "\"gate\":{\"tx\":%llu,\"rx\":%llu}",
	          (unsigned long long)ttx, (unsigned long long)trx, tdr, trf, nt,
	          tdq, tdb, (unsigned long long)gtx, (unsigned long long)grx);

	sb_puts(o, ",\"apps\":[");
	for (int i = 0; i < na; i++) {
		vapp *p = &apps[i];
		char pkg[160];
		pol_name_of_uid(p->uid, pkg, sizeof pkg);
		sb_printf(o, "%s{\"uid\":%u,", i ? "," : "", p->uid);
		json_str(o, "pkg", pkg);
		sb_printf(o, ",\"tx\":%llu,\"rx\":%llu,\"txp\":%u,\"rxp\":%u,"
		             "\"drops\":%u,\"refused\":%u,\"flows\":%u,\"dns\":%u,"
		             "\"dns_blocked\":%u}",
		          (unsigned long long)p->tx, (unsigned long long)p->rx,
		          p->txp, p->rxp, p->drops, p->refused, p->flows, p->dns,
		          p->dns_blocked);
	}
	sb_puts(o, "]");
	free(apps);

	qsort(touched, (size_t)nt, sizeof *touched, weight_cmp);
	sb_puts(o, ",\"flows\":[");
	for (int i = 0; i < nt && i < flow_limit; i++) {
		int s = touched[i];
		vflow *f = &vf[s];
		vagg *a = &agg[s];
		char ip[46], pkg[160];
		addr_str(f->k.fam, f->k.raddr, ip);
		pol_name_of_uid(f->uid, pkg, sizeof pkg);
		sb_printf(o, "%s{\"id\":%d,\"uid\":%u,", i ? "," : "", s, f->uid);
		json_str(o, "pkg", pkg);
		sb_puts(o, ",");
		json_str(o, "host", f->host);
		sb_puts(o, ",");
		json_str(o, "ip", ip);
		sb_printf(o, ",\"fam\":%u,\"port\":%u,\"lport\":%u,\"proto\":%u,"
		             "\"v\":\"%s\",\"rule\":%u,\"gate\":%u,"
		             "\"tx\":%llu,\"rx\":%llu,\"txp\":%u,\"rxp\":%u,"
		             "\"drops\":%u,\"refused\":%u,\"first\":%lld,\"last\":%lld,"
		             "\"ttx\":%llu,\"trx\":%llu,\"tdrops\":%u,\"trefused\":%u}",
		          f->k.fam, f->k.rport, f->lport, f->k.proto,
		          fv_name(f->verdict), f->rule_id, f->gate,
		          (unsigned long long)a->tx, (unsigned long long)a->rx,
		          a->txp, a->rxp, a->drops, a->refused, f->first_ms,
		          f->last_ms, (unsigned long long)f->ttx,
		          (unsigned long long)f->trx, f->tdrops, f->trefused);
	}
	sb_printf(o, "],\"more_flows\":%d", nt > flow_limit ? nt - flow_limit : 0);
	for (int i = 0; i < nt; i++)
		agg[touched[i]].touched = 0;

	/* lookups, newest first */
	sb_puts(o, ",\"dns\":[");
	int shown = 0;
	for (int i = vd_n - 1; i >= 0 && shown < dns_limit; i--) {
		vdns *d = &vd[(vd_head - vd_n + i + VDNS_CAP) % VDNS_CAP];
		if (d->ts <= t0 || d->ts > t1 || !ng_uid_match(d->uid, uid_filter))
			continue;
		char pkg[160];
		if (d->uid == NG_UID_NONE)
			snprintf(pkg, sizeof pkg, "unknown");
		else
			pol_name_of_uid(d->uid, pkg, sizeof pkg);
		sb_printf(o, "%s{\"ts\":%lld,\"uid\":%u,", shown ? "," : "", d->ts,
		          d->uid);
		json_str(o, "pkg", pkg);
		sb_puts(o, ",");
		json_str(o, "q", d->qname);
		sb_printf(o, ",\"qtype\":%u,\"v\":\"%s\",\"via\":\"%s\",", d->qtype,
		          dns_verdict_name(d->verdict), via_name(d->via));
		json_str(o, "server", d->server);
		sb_printf(o, ",\"rcode\":%u,\"ms\":%u,\"n\":%u,\"asked\":%s,"
		             "\"rule\":%u,\"addrs\":[",
		          d->rcode, d->lat_ms, d->nans, d->asked ? "true" : "false",
		          d->rule_id);
		for (int k = 0; k < d->n_addr; k++) {
			char ip[46];
			addr_str(d->afam[k], d->addr[k], ip);
			sb_printf(o, "%s\"%s\"", k ? "," : "", ip);
		}
		sb_puts(o, "]}");
		shown++;
	}
	sb_printf(o, "],\"more_dns\":%d", nd_win > shown ? nd_win - shown : 0);

	if (want_series)
		series_json(o, oldest, now, uid_filter);
	sb_puts(o, "}");
}

/* tests: pretend the gate's upstream sockets are these cookies */
void viz_set_gate_lookup(int (*fn)(uint64_t))
{
	cookie_gate = fn ? fn : dns_upstream_of_cookie;
}
