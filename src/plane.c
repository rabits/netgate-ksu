/* SPDX-License-Identifier: GPL-2.0
 * plane.c — compile the policy into the BPF maps.
 *
 *   static rows   uid_action (app modes), ip rules, gate upstream:53
 *   learned rows  {uid, ip} -> allow, produced by the DNS gate when an
 *                 ALLOW host rule matched the name the app resolved.
 *
 * Learned rows live in a userspace table that is the source of truth:
 * every rebuild (rule change, rescan, sweep) wipes the maps and replays
 * the table, installing only rows whose host rule still exists, is
 * enabled, still allows and still belongs to that uid. Disabling a rule
 * therefore revokes its IPs immediately (egress drops mid-stream) and
 * re-enabling restores them without waiting for the app to re-resolve.
 *
 * Lifetime of a learned row = max(DNS TTL, learn_floor_s), refreshed by
 * every new resolution: the TTL alone (often 60 s) would cut long-lived
 * connections, because egress re-checks every packet.
 *
 * The table outlives the daemon (NG_LEARNED): netd and the apps keep their
 * answers over a restart and do not ask the gate again.
 *
 * Retro-apply: a new allow rule immediately opens the IPs the gate has
 * already seen for matching names (answer cache + ip->host memory), so
 * "allow" works right away even though netd and the app cache the old
 * answer and won't ask the gate again until its TTL runs out.
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>

typedef struct {
	uint32_t uid;
	uint8_t fam;
	uint8_t proto;
	uint16_t port;
	uint8_t addr[16];
	uint32_t rule_id;
	long long expires_ms;  /* wall clock */
	long long seen_ms;
	char host[128];        /* name whose answer produced the row */
} learn_e;

static learn_e *learn;
static int n_learn, cap_learn;
static int g_dirty;      /* rows not saved yet */

/* ---- gap-free apply ----
 * pol_apply_bpf() rewrites rows in place (one map update replaces one
 * element atomically) and deletes only the keys the pass did not write.
 * Wiping first would leave an instant with empty maps on every rule edit,
 * in which allowed apps get EPERM on connect and drops on egress. */
#define N_TMAP 5
static const char *const TMAP[N_TMAP] = { "pol4", "pol6", "uid_action", "cidr4", "cidr6" };
static const size_t TKS[N_TMAP] = { sizeof(struct ng_key4), sizeof(struct ng_key6),
                                    sizeof(uint32_t), sizeof(struct ng_lpm4),
                                    sizeof(struct ng_lpm6) };
typedef struct { uint8_t b[sizeof(struct ng_key6)]; } tkey;
_Static_assert(sizeof(struct ng_lpm6) <= sizeof(tkey) && sizeof(struct ng_lpm4) <= sizeof(tkey),
               "tkey must hold every tracked key");
static tkey *tk[N_TMAP];
static int ntk[N_TMAP], captk[N_TMAP], g_applying;

static int map_put(const char *map, const void *key, const void *val)
{
	for (int m = 0; g_applying && m < N_TMAP; m++) {
		if (strcmp(map, TMAP[m]))
			continue;
		if (ntk[m] == captk[m]) {
			int nc = captk[m] ? captk[m] * 2 : 1024;
			tkey *nv = realloc(tk[m], (size_t)nc * sizeof *nv);
			if (!nv)
				break; /* key unrecorded: the sweep removes it, next apply restores */
			tk[m] = nv;
			captk[m] = nc;
		}
		memset(&tk[m][ntk[m]], 0, sizeof(tkey));
		memcpy(tk[m][ntk[m]++].b, key, TKS[m]);
	}
	return bp_update(map, key, val);
}

static int tkey_cmp(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(tkey));
}

static void sweep_untouched(int m)
{
	if (ntk[m])
		qsort(tk[m], (size_t)ntk[m], sizeof(tkey), tkey_cmp);
	/* collect first: deleting while walking would restart the walk */
	tkey *stale = NULL;
	int ns = 0, cs = 0, guard = 0;
	tkey cur, prev;
	int have_prev = 0;
	while (guard++ < 200000) {
		memset(&cur, 0, sizeof cur);
		if (bp_next(TMAP[m], have_prev ? prev.b : NULL, cur.b) < 0)
			break;
		if (!ntk[m] || !bsearch(&cur, tk[m], (size_t)ntk[m], sizeof(tkey), tkey_cmp)) {
			if (ns == cs) {
				int nc = cs ? cs * 2 : 64;
				tkey *nv = realloc(stale, (size_t)nc * sizeof *nv);
				if (!nv)
					break;
				stale = nv;
				cs = nc;
			}
			stale[ns++] = cur;
		}
		prev = cur;
		have_prev = 1;
	}
	for (int i = 0; i < ns; i++)
		bp_delete(TMAP[m], stale[i].b);
	free(stale);
}

/* ---- low level map rows ---- */
static struct ng_verdict mk_verdict(uint8_t proto, uint16_t port, uint32_t rule_id,
                                    int action, long long expires_ms)
{
	struct ng_verdict v;
	memset(&v, 0, sizeof v);
	v.action = (uint8_t)action;
	v.proto = proto;
	v.dport = port;
	v.rule_id = rule_id;
	if (expires_ms) {
		long long left = expires_ms - now_ms();
		if (left < 1)
			left = 1;
		v.expires_ns = (uint64_t)now_ns() + (uint64_t)left * 1000000ULL;
	}
	return v;
}

static void put_row(uint32_t uid, int fam, const void *addr, uint8_t proto,
                    uint16_t port, uint32_t rule_id, int action,
                    long long expires_ms)
{
	struct ng_verdict v = mk_verdict(proto, port, rule_id, action, expires_ms);
	if (fam == 4) {
		struct ng_key4 k = { .uid = uid };
		memcpy(&k.daddr, addr, 4);
		map_put("pol4", &k, &v);
	} else {
		struct ng_key6 k = { .uid = uid };
		memcpy(k.daddr, addr, 16);
		map_put("pol6", &k, &v);
	}
}

/* subnet ip rule -> LPM row {32 uid bits + prefix}; host bits cleared */
static void put_cidr(const ip_rule *r, uint32_t uid)
{
	struct ng_verdict v = mk_verdict(r->proto, r->port, r->rule_id,
	                                 r->action == ACT_DENY ? NG_ACT_DENY : NG_ACT_ALLOW,
	                                 r->expires_ms);
	uint8_t a[16];
	int n = r->fam == 4 ? 4 : 16;
	memcpy(a, r->fam == 4 ? (const void *)&r->ip4 : (const void *)r->ip6, (size_t)n);
	for (int i = 0; i < n; i++) {
		int keep = r->prefix - i * 8;
		a[i] &= keep >= 8 ? 0xff : keep <= 0 ? 0 : (uint8_t)(0xff << (8 - keep));
	}
	if (r->fam == 4) {
		struct ng_lpm4 k = { .prefixlen = 32u + r->prefix, .uid = uid };
		memcpy(k.daddr, a, 4);
		map_put("cidr4", &k, &v);
	} else {
		struct ng_lpm6 k = { .prefixlen = 32u + r->prefix, .uid = uid };
		memcpy(k.daddr, a, 16);
		map_put("cidr6", &k, &v);
	}
}

static int get_row(uint32_t uid, int fam, const void *addr, struct ng_verdict *v)
{
	if (fam == 4) {
		struct ng_key4 k = { .uid = uid };
		memcpy(&k.daddr, addr, 4);
		return bp_get("pol4", &k, v);
	}
	struct ng_key6 k = { .uid = uid };
	memcpy(k.daddr, addr, 16);
	return bp_get("pol6", &k, v);
}

static void del_row(uint32_t uid, int fam, const void *addr)
{
	if (fam == 4) {
		struct ng_key4 k = { .uid = uid };
		memcpy(&k.daddr, addr, 4);
		bp_delete("pol4", &k);
	} else {
		struct ng_key6 k = { .uid = uid };
		memcpy(k.daddr, addr, 16);
		bp_delete("pol6", &k);
	}
}

void bp_set_flags(void)
{
	struct ng_flags f;
	uint32_t z = 0;
	memset(&f, 0, sizeof f);
	f.mode = g_pol.mode_enforce ? NG_MODE_ENFORCE : NG_MODE_MONITOR;
	f.daemon_uid = getuid();
	f.default_allow = g_pol.app_default == ACT_ALLOW;
	app_rule *sys = pol_app_find("system");
	f.sys_allow = sys && sys->has_def && sys->def == ACT_ALLOW;
	f.acct = (uint32_t)viz_recording(); /* per-flow counting only while the map records */
	if (bp_update("flags", &z, &f))
		ng_log("bpf: flags write failed: %s", strerror(errno));
}

/* a learned row may be installed only while its rule allows for that uid */
static int learn_live(const learn_e *e, host_rule **hr_out)
{
	app_rule *owner = NULL;
	host_rule *hr = pol_find_host(e->rule_id, &owner);
	if (hr_out)
		*hr_out = hr;
	if (!hr || !owner)
		return -1; /* rule gone: drop the row */
	if (strcmp(owner->pkg, "system") ? pol_app_uid(owner) != e->uid
	                                 : e->uid >= NG_FIRST_APP_UID)
		return -1; /* rule moved to another uid (reinstall/rescan) */
	if (!hr->enabled || hr->action != ACT_ALLOW ||
	    (hr->expires_ms && hr->expires_ms < now_ms()))
		return 0;  /* keep, but don't install */
	return 1;
}

/* explicit ip rules win over learned rows on the same {uid, ip} key.
 * Asked of the policy, not the map: mid-apply the map still holds the
 * previous generation. Mirrors the install condition in pol_apply_bpf. */
static int static_row_present(uint32_t uid, int fam, const void *addr)
{
	long long now = now_ms();
	for (int i = 0; i < g_pol.n_ipr; i++) {
		ip_rule *r = &g_pol.ipr[i];
		if (!r->enabled || r->action == ACT_ASK || r->fam != fam ||
		    (r->expires_ms && r->expires_ms < now) ||
		    r->prefix != (fam == 4 ? 32 : 128) || pol_ip_rule_uid(r) != uid)
			continue;
		if (fam == 4 ? !memcmp(&r->ip4, addr, 4) : !memcmp(r->ip6, addr, 16))
			return 1;
	}
	return 0;
}

static void install_learn(const learn_e *e)
{
	if (static_row_present(e->uid, e->fam, e->addr))
		return;
	put_row(e->uid, e->fam, e->addr, e->proto, e->port, e->rule_id,
	        NG_ACT_ALLOW, e->expires_ms);
}

static void upstream_row(const char *srv, void *ctx)
{
	(void)ctx;
	char ipb[64];
	snprintf(ipb, sizeof ipb, "%s", srv);
	char *cl = strchr(ipb, ':');
	if (cl && !strchr(cl + 1, ':'))
		*cl = 0; /* v4 "ip:port"; bare v6 keeps its colons */
	struct in_addr a4;
	struct in6_addr a6;
	if (inet_pton(AF_INET, ipb, &a4) == 1)
		put_row(NG_UID_ANY, 4, &a4, 0, 53, 0, NG_ACT_ALLOW, 0);
	else if (inet_pton(AF_INET6, ipb, &a6) == 1)
		put_row(NG_UID_ANY, 6, &a6, 0, 53, 0, NG_ACT_ALLOW, 0);
}

void pol_apply_bpf(void)
{
	for (int m = 0; m < N_TMAP; m++)
		ntk[m] = 0;
	g_applying = 1;
	bp_set_flags();

	/* gate upstreams (the default list and every network's own servers):
	 * port 53 only. The gate's own sockets are exempt by cookie anyway; an
	 * any-port row here would let every app talk DoH to 8.8.8.8:443 past
	 * the gate (FINDINGS #5). */
	ng_upstreams_each(upstream_row, NULL);

	/* app modes */
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		if (!a->has_def)
			continue;
		uint32_t uid = pol_app_uid(a);
		if (uid == NG_UID_NONE)
			continue;
		enum rule_action act = pol_app_action(uid, NULL);
		struct ng_uid_act ua;
		memset(&ua, 0, sizeof ua);
		/* ask = deny at the packet level; the gate prompts per name and
		 * an approved name becomes an allow host rule */
		ua.action = act == ACT_ALLOW ? NG_ACT_ALLOW
		          : act == ACT_KILL ? NG_ACT_KILL : NG_ACT_DENY;
		map_put("uid_action", &uid, &ua);
	}

	/* ip rules: exact addresses -> pol rows, subnets -> LPM rows */
	for (int i = 0; i < g_pol.n_ipr; i++) {
		ip_rule *r = &g_pol.ipr[i];
		if (!r->enabled || r->action == ACT_ASK)
			continue;
		if (r->expires_ms && r->expires_ms < now_ms())
			continue;
		uint32_t uid = pol_ip_rule_uid(r);
		if (uid == NG_UID_NONE)
			continue;
		if (r->prefix != (r->fam == 4 ? 32 : 128)) {
			put_cidr(r, uid);
			continue;
		}
		put_row(uid, r->fam, r->fam == 4 ? (void *)&r->ip4 : (void *)r->ip6,
		        r->proto, r->port, r->rule_id,
		        r->action == ACT_DENY ? NG_ACT_DENY : NG_ACT_ALLOW,
		        r->expires_ms);
	}

	/* learned rows */
	long long now = now_ms();
	int w = 0;
	for (int i = 0; i < n_learn; i++) {
		learn_e *e = &learn[i];
		if (e->expires_ms < now)
			continue;
		int live = learn_live(e, NULL);
		if (live < 0)
			continue;
		if (live)
			install_learn(e);
		learn[w++] = *e;
	}
	n_learn = w;
	g_applying = 0;
	for (int m = 0; m < N_TMAP; m++)
		sweep_untouched(m);
}

/* the row of {uid, addr}, made if there is none */
static learn_e *learn_slot(uint32_t uid, int fam, const void *addr)
{
	for (int i = 0; i < n_learn; i++)
		if (learn[i].uid == uid && learn[i].fam == fam &&
		    !memcmp(learn[i].addr, addr, fam == 4 ? 4 : 16))
			return &learn[i];
	if (n_learn == cap_learn) {
		if (cap_learn >= NG_MAX_LEARN) {
			/* full: evict the row closest to expiry */
			int v = 0;
			for (int i = 1; i < n_learn; i++)
				if (learn[i].expires_ms < learn[v].expires_ms)
					v = i;
			del_row(learn[v].uid, learn[v].fam, learn[v].addr);
			learn[v] = learn[--n_learn];
		} else {
			int nc = cap_learn ? cap_learn * 2 : 256;
			learn_e *nl = realloc(learn, (size_t)nc * sizeof *nl);
			if (!nl)
				return NULL;
			learn = nl;
			cap_learn = nc;
		}
	}
	learn_e *e = &learn[n_learn++];
	memset(e, 0, sizeof *e);
	e->uid = uid;
	e->fam = (uint8_t)fam;
	memcpy(e->addr, addr, fam == 4 ? 4 : 16);
	return e;
}

/* record + install one learned row; returns 1 if a row was (re)installed */
int plane_learn(uint32_t uid, int fam, const void *addr, uint32_t rule_id,
                long long ttl_s, const char *host)
{
	host_rule *hr = NULL;
	learn_e probe;
	memset(&probe, 0, sizeof probe);
	probe.uid = uid;
	probe.rule_id = rule_id;
	if (learn_live(&probe, &hr) < 0)
		return 0;

	long long floor = g_pol.learn_floor_s > 0 ? g_pol.learn_floor_s : 0;
	if (ttl_s < floor)
		ttl_s = floor;
	if (ttl_s > 7 * 86400)
		ttl_s = 7 * 86400;
	if (ttl_s < 30)
		ttl_s = 30;
	long long now = now_ms();

	learn_e *e = learn_slot(uid, fam, addr);
	if (!e)
		return 0;
	e->rule_id = rule_id;
	e->proto = hr->proto;
	e->port = hr->port;
	if (now + ttl_s * 1000 > e->expires_ms)
		e->expires_ms = now + ttl_s * 1000;
	e->seen_ms = now;
	if (host)
		snprintf(e->host, sizeof e->host, "%s", host);
	g_dirty = 1;
	if (learn_live(e, NULL) == 1) {
		install_learn(e);
		return 1;
	}
	return 0;
}

void plane_sweep(void)
{
	long long now = now_ms();
	int w = 0;
	for (int i = 0; i < n_learn; i++) {
		learn_e *e = &learn[i];
		if (e->expires_ms < now) {
			struct ng_verdict v;
			if (get_row(e->uid, e->fam, e->addr, &v) == 0 &&
			    v.rule_id == e->rule_id)
				del_row(e->uid, e->fam, e->addr);
			continue;
		}
		learn[w++] = *e;
	}
	n_learn = w;
}

/* ---- over a restart ---- */
int plane_dirty(void) { return g_dirty; }

void plane_save(const char *path)
{
	sbuf o;
	sb_init(&o);
	sb_puts(&o, "#netgate-learned v1\n");
	for (int i = 0; i < n_learn; i++) {
		const learn_e *e = &learn[i];
		char ab[64];
		if (!e->host[0])
			continue;
		if (e->fam == 4)
			ip4str(*(const uint32_t *)e->addr, ab);
		else
			ip6str(e->addr, ab);
		sb_printf(&o, "%u\t%s\t%lld\t%s\n", e->uid, ab, e->expires_ms, e->host);
	}
	if (write_file_atomic(path, o.b, o.len) < 0)
		ng_log("plane: save failed: %s", strerror(errno));
	else
		g_dirty = 0;
	sb_free(&o);
}

/* Rows keep the end of life they had. Which rule opens them is asked of the
 * policy as it is now: it may have changed, and rule numbers are reused. */
void plane_load(const char *path)
{
	char *buf;
	size_t len;
	int n = 0;
	long long now = now_ms();
	if (read_file(path, &buf, &len) < 0)
		return;
	char *save = buf;
	for (char *ln = strtok_r(buf, "\n", &save); ln;
	     ln = strtok_r(NULL, "\n", &save)) {
		unsigned uid;
		char ab[64], host[128];
		long long exp;
		uint8_t a[16];
		uint32_t a4, rid;
		enum rule_action act;
		if (*ln == '#' || sscanf(ln, "%u\t%63s\t%lld\t%127s", &uid, ab, &exp, host) != 4 ||
		    exp <= now)
			continue;
		int fam = !str2ip4(ab, &a4) ? 4 : !str2ip6(ab, a) ? 6 : 0;
		if (fam == 4)
			memcpy(a, &a4, 4);
		if (!fam || !pol_match_dns(uid, host, &act, &rid) || act != ACT_ALLOW)
			continue;
		host_rule *hr = pol_find_host(rid, NULL);
		learn_e *e = hr ? learn_slot(uid, fam, a) : NULL;
		if (!e)
			continue;
		if (exp > now + 7 * 86400000LL)
			exp = now + 7 * 86400000LL;
		e->rule_id = rid;
		e->proto = hr->proto;
		e->port = hr->port;
		e->expires_ms = exp;
		e->seen_ms = now;
		snprintf(e->host, sizeof e->host, "%s", host);
		iphost_learn(uid, fam, a, host, exp - now); /* the monitor's names */
		n++;
	}
	free(buf);
	if (n)
		ng_log("plane: %d opened address(es) kept over the restart", n);
}

/* ---- retro-apply ---- */
typedef struct {
	uint32_t rule_id, uid;
	host_rule *hr;
	int n;
} retro_ctx;

/* the rule only opens a name it actually decides for this uid: a more
 * specific rule (e.g. deny =ads.example.com under allow example.com, or
 * an app's own rule over the system bucket) keeps its addresses shut */
static int retro_wins(const retro_ctx *c, uint32_t uid, const char *host)
{
	enum rule_action act;
	uint32_t rid = 0;
	return host && host_rule_match(c->hr, host) &&
	       pol_match_dns(uid, host, &act, &rid) &&
	       rid == c->rule_id && act == ACT_ALLOW;
}

static void retro_cb(const char *host, int fam, const uint8_t *addr,
                     long long ttl_left_s, void *vctx)
{
	retro_ctx *c = vctx;
	if (retro_wins(c, c->uid, host))
		c->n += plane_learn(c->uid, fam, addr, c->rule_id, ttl_left_s,
		                    host);
}

static void retro_uid_cb(uint32_t uid, const char *host, int fam,
                         const uint8_t *addr, long long ttl_left_s, void *vctx)
{
	retro_ctx *c = vctx;
	if (retro_wins(c, uid, host))
		c->n += plane_learn(uid, fam, addr, c->rule_id, ttl_left_s, host);
}

/* open already-known IPs for an allow host rule; returns rows installed */
int plane_retro(uint32_t rule_id)
{
	app_rule *owner = NULL;
	host_rule *hr = pol_find_host(rule_id, &owner);
	if (!hr || !owner || hr->action != ACT_ALLOW || !hr->enabled)
		return 0;
	retro_ctx c = { .rule_id = rule_id, .hr = hr, .n = 0 };
	if (!strcmp(owner->pkg, "system")) {
		/* bucket rule: each privileged uid that resolved the name (the
		 * shared cache does not know who asked) */
		iphost_foreach(NG_UID_SYS, retro_uid_cb, &c);
	} else {
		c.uid = pol_app_uid(owner);
		if (c.uid == NG_UID_NONE)
			return 0;
		dns_cache_foreach(retro_cb, &c);
		iphost_foreach(c.uid, retro_uid_cb, &c);
	}
	if (c.n)
		ng_log("plane: rule r%u retro-applied to %d known address(es)",
		       rule_id, c.n);
	return c.n;
}

int plane_count(void) { return n_learn; }

/* JSON array of learned rows (uid_filter NG_UID_NONE = all) */
void plane_learned_json(sbuf *o, uint32_t uid_filter)
{
	long long now = now_ms();
	int first = 1;
	sb_puts(o, "[");
	for (int i = 0; i < n_learn; i++) {
		learn_e *e = &learn[i];
		if (!ng_uid_match(e->uid, uid_filter))
			continue;
		char ab[64];
		if (e->fam == 4)
			ip4str(*(uint32_t *)e->addr, ab);
		else
			ip6str(e->addr, ab);
		sb_printf(o, "%s{\"uid\":%u,\"ip\":\"%s\",\"rule_id\":%u,"
		             "\"ttl_s\":%lld,\"active\":%s,\"host\":\"",
		          first ? "" : ",", e->uid, ab, e->rule_id,
		          (e->expires_ms - now) / 1000,
		          learn_live(e, NULL) == 1 ? "true" : "false");
		sb_putsz(o, e->host);
		sb_puts(o, "\"}");
		first = 0;
	}
	sb_puts(o, "]");
}

/* ---- rule hit accounting ----
 * The connect/sendmsg hooks bump rhits[rule_id]; totals only grow (the map
 * is never wiped by rebuilds), so the delta since the previous harvest is
 * what the rule earned. Feeds once-rule budgets and the Rules tab. */
typedef struct { uint32_t id; uint64_t tot; } hitrow;
static hitrow *hit_prev;
static int n_hit_prev, cap_hit_prev;

void bp_harvest_hits(void)
{
	uint32_t key, nkey;
	int have = bp_next("rhits", NULL, &nkey) == 0;
	int guard = 0;
	while (have && guard++ < 20000) {
		uint64_t tot = 0;
		key = nkey;
		if (bp_get("rhits", &key, &tot) == 0 && key) {
			int k;
			for (k = 0; k < n_hit_prev; k++)
				if (hit_prev[k].id == key)
					break;
			if (k == n_hit_prev) {
				if (n_hit_prev == cap_hit_prev) {
					int nc = cap_hit_prev ? cap_hit_prev * 2 : 128;
					hitrow *nh = realloc(hit_prev, (size_t)nc * sizeof *nh);
					if (!nh)
						return;
					hit_prev = nh;
					cap_hit_prev = nc;
				}
				hit_prev[n_hit_prev].id = key;
				hit_prev[n_hit_prev].tot = 0;
				n_hit_prev++;
			}
			if (tot > hit_prev[k].tot) {
				uint64_t d = tot - hit_prev[k].tot;
				hit_prev[k].tot = tot;
				pol_note_hits(key, (uint32_t)(d > 0xffffffffu ? 0xffffffffu : d));
			}
		}
		have = bp_next("rhits", &key, &nkey) == 0;
	}
}
