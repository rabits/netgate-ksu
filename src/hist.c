/* SPDX-License-Identifier: GPL-2.0
 * hist.c — per-app destination history ("where has this app gone").
 *
 * One row per (uid, destination). The destination is the DNS name when the
 * gate saw the app resolve it (queries and the connections to the answered
 * addresses merge into one row), else the literal IP. Rows keep counters,
 * up to 4 ports, the last address and first/last-seen times. Persisted as
 * TSV in NG_RUNDIR so the Apps tab survives reboots.
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <ctype.h>

#define HIST_MAX   20000
#define HASH_BITS  16
#define HASH_N     (1u << HASH_BITS)
#define NPORTS     4

typedef struct {
	uint32_t uid;
	char dest[128];
	char last_ip[46];
	uint16_t ports[NPORTS];
	uint8_t protos;          /* bit0 tcp, bit1 udp, bit2 other */
	uint8_t is_ip;           /* dest is a literal address */
	uint32_t dns, allowed, blocked;
	uint32_t rule_id;        /* last deciding rule */
	long long first_ms, last_ms;
	int used;
} hist_e;

static hist_e *rows;
static int n_rows, cap_rows;
static int32_t *htab;        /* index+1, 0 = empty */
static int g_dirty;

static uint32_t hkey(uint32_t uid, const char *d)
{
	uint32_t h = 2166136261u ^ uid;
	for (; *d; d++)
		h = (h ^ (uint8_t)*d) * 16777619u;
	return h;
}

static void rehash(void)
{
	if (!htab)
		htab = calloc(HASH_N, sizeof *htab);
	if (!htab)
		return;
	memset(htab, 0, HASH_N * sizeof *htab);
	for (int i = 0; i < n_rows; i++) {
		if (!rows[i].used)
			continue;
		uint32_t h = hkey(rows[i].uid, rows[i].dest) & (HASH_N - 1);
		while (htab[h])
			h = (h + 1) & (HASH_N - 1);
		htab[h] = i + 1;
	}
}

static hist_e *find(uint32_t uid, const char *dest)
{
	if (!htab)
		return NULL;
	uint32_t h = hkey(uid, dest) & (HASH_N - 1);
	while (htab[h]) {
		hist_e *e = &rows[htab[h] - 1];
		if (e->uid == uid && !strcmp(e->dest, dest))
			return e;
		h = (h + 1) & (HASH_N - 1);
	}
	return NULL;
}

static hist_e *insert(uint32_t uid, const char *dest)
{
	if (!htab)
		rehash();
	if (!htab)
		return NULL;
	if (n_rows >= HIST_MAX) {
		/* evict the stalest quarter of the time span, then compact */
		long long mn = rows[0].last_ms, mx = rows[0].last_ms;
		for (int i = 1; i < n_rows; i++) {
			if (rows[i].last_ms < mn) mn = rows[i].last_ms;
			if (rows[i].last_ms > mx) mx = rows[i].last_ms;
		}
		long long cut = mn + (mx - mn) / 4;
		int w = 0;
		for (int i = 0; i < n_rows; i++)
			if (rows[i].last_ms > cut)
				rows[w++] = rows[i];
		if (w == n_rows)
			w = n_rows - 1; /* all equal: drop the last */
		n_rows = w;
		rehash();
	}
	if (n_rows == cap_rows) {
		int nc = cap_rows ? cap_rows * 2 : 1024;
		if (nc > HIST_MAX)
			nc = HIST_MAX;
		hist_e *nr = realloc(rows, (size_t)nc * sizeof *nr);
		if (!nr)
			return NULL;
		rows = nr;
		cap_rows = nc;
	}
	hist_e *e = &rows[n_rows];
	memset(e, 0, sizeof *e);
	e->used = 1;
	e->uid = uid;
	snprintf(e->dest, sizeof e->dest, "%s", dest);
	uint32_t h = hkey(uid, e->dest) & (HASH_N - 1);
	while (htab[h])
		h = (h + 1) & (HASH_N - 1);
	htab[h] = ++n_rows;
	return e;
}

void hist_note(uint32_t uid, const char *host, int fam, const void *addr,
               uint8_t proto, uint16_t port, int allowed, int kind,
               uint32_t rule_id)
{
	char ipb[46] = "";
	if (addr) {
		if (fam == 4)
			ip4str(*(const uint32_t *)addr, ipb);
		else
			ip6str(addr, ipb);
	}
	const char *dest = host && host[0] ? host : ipb;
	if (!dest[0] || uid == NG_UID_NONE)
		return;
	hist_e *e = find(uid, dest);
	if (!e) {
		e = insert(uid, dest);
		if (!e)
			return;
		e->is_ip = !(host && host[0]);
		e->first_ms = now_ms();
	}
	e->last_ms = now_ms();
	if (ipb[0])
		snprintf(e->last_ip, sizeof e->last_ip, "%s", ipb);
	if (rule_id)
		e->rule_id = rule_id;
	if (kind == HK_DNS) {
		e->dns++;
	} else {
		if (allowed)
			e->allowed++;
		else
			e->blocked++;
		e->protos |= proto == 6 ? 1 : proto == 17 ? 2 : 4;
		if (port) {
			int k;
			for (k = 0; k < NPORTS && e->ports[k]; k++)
				if (e->ports[k] == port)
					break;
			if (k < NPORTS && !e->ports[k])
				e->ports[k] = port;
		}
	}
	g_dirty = 1;
}

int hist_dirty(void) { return g_dirty; }
int hist_count(void) { return n_rows; }

void hist_clear(uint32_t uid)
{
	int w = 0;
	for (int i = 0; i < n_rows; i++)
		if (!ng_uid_match(rows[i].uid, uid))
			rows[w++] = rows[i];
	n_rows = w;
	rehash();
	g_dirty = 1;
}

void hist_forget(uint32_t app_id)
{
	int w = 0;
	for (int i = 0; i < n_rows; i++)
		if (!ng_same_app(rows[i].uid, app_id))
			rows[w++] = rows[i];
	if (w == n_rows)
		return;
	n_rows = w;
	rehash();
	g_dirty = 1;
}

/* ---- persistence: TSV, one row per line ---- */
void hist_save(const char *path)
{
	sbuf o;
	sb_init(&o);
	sb_puts(&o, "#netgate-history v1\n");
	for (int i = 0; i < n_rows; i++) {
		hist_e *e = &rows[i];
		sb_printf(&o, "%u\t%s\t%s\t%u,%u,%u,%u\t%u\t%u\t%u\t%u\t%u\t%u\t%lld\t%lld\n",
		          e->uid, e->dest, e->last_ip[0] ? e->last_ip : "-",
		          e->ports[0], e->ports[1], e->ports[2], e->ports[3],
		          e->protos, e->is_ip, e->dns, e->allowed, e->blocked,
		          e->rule_id, e->first_ms, e->last_ms);
	}
	if (write_file_atomic(path, o.b ? o.b : "", o.len) < 0)
		ng_log("hist: save failed: %s", strerror(errno));
	else
		g_dirty = 0;
	sb_free(&o);
}

void hist_load(const char *path)
{
	char *buf;
	size_t len;
	n_rows = 0;
	rehash();
	if (read_file(path, &buf, &len) < 0)
		return;
	char *save = buf;
	for (char *ln = strtok_r(buf, "\n", &save); ln;
	     ln = strtok_r(NULL, "\n", &save)) {
		if (*ln == '#')
			continue;
		char *f[12];
		int nf = 0;
		char *s2 = ln;
		for (char *t = strsep(&s2, "\t"); t && nf < 12; t = strsep(&s2, "\t"))
			f[nf++] = t;
		if (nf != 12 || !f[1][0] || strlen(f[1]) >= 128)
			continue;
		hist_e *e = insert((uint32_t)strtoul(f[0], NULL, 10), f[1]);
		if (!e)
			break;
		if (strcmp(f[2], "-"))
			snprintf(e->last_ip, sizeof e->last_ip, "%s", f[2]);
		unsigned p[4] = { 0 };
		sscanf(f[3], "%u,%u,%u,%u", &p[0], &p[1], &p[2], &p[3]);
		for (int k = 0; k < NPORTS; k++)
			e->ports[k] = (uint16_t)p[k];
		e->protos = (uint8_t)atoi(f[4]);
		e->is_ip = (uint8_t)atoi(f[5]);
		e->dns = (uint32_t)strtoul(f[6], NULL, 10);
		e->allowed = (uint32_t)strtoul(f[7], NULL, 10);
		e->blocked = (uint32_t)strtoul(f[8], NULL, 10);
		e->rule_id = (uint32_t)strtoul(f[9], NULL, 10);
		e->first_ms = atoll(f[10]);
		e->last_ms = atoll(f[11]);
	}
	free(buf);
	g_dirty = 0;
	ng_log("hist: %d rows loaded", n_rows);
}

/* ---- views ---- */
static int ci_contains(const char *hay, const char *needle)
{
	if (!needle || !*needle)
		return 1;
	size_t nl = strlen(needle);
	for (; *hay; hay++)
		if (!strncasecmp(hay, needle, nl))
			return 1;
	return 0;
}

typedef struct {
	uint32_t uid;
	int dests;
	unsigned long long dns, allowed, blocked;
	long long last_ms;
	int listed;
} uid_sum;

static uid_sum *sums;
static int n_sums;

static uid_sum *sum_of(uint32_t uid)
{
	for (int i = 0; i < n_sums; i++)
		if (sums[i].uid == uid)
			return &sums[i];
	return NULL;
}

static void build_sums(void)
{
	free(sums);
	sums = NULL;
	n_sums = 0;
	int cap = 0;
	for (int i = 0; i < n_rows; i++) {
		hist_e *e = &rows[i];
		uid_sum *s = sum_of(e->uid);
		if (!s) {
			if (n_sums == cap) {
				cap = cap ? cap * 2 : 64;
				uid_sum *ns = realloc(sums, (size_t)cap * sizeof *ns);
				if (!ns)
					return;
				sums = ns;
			}
			s = &sums[n_sums++];
			memset(s, 0, sizeof *s);
			s->uid = e->uid;
		}
		s->dests++;
		s->dns += e->dns;
		s->allowed += e->allowed;
		s->blocked += e->blocked;
		if (e->last_ms > s->last_ms)
			s->last_ms = e->last_ms;
	}
}

static int count_rules(const char *pkg, uint32_t uid)
{
	int n = 0;
	app_rule *a = pol_app_find(pkg);
	if (a)
		n += a->nhosts;
	for (int i = 0; i < g_pol.n_ipr; i++) {
		ip_rule *r = &g_pol.ipr[i];
		if ((r->pkg[0] && !strcmp(r->pkg, pkg)) ||
		    (!r->pkg[0] && r->uid == uid && uid != NG_UID_NONE))
			n++;
	}
	return n;
}

static void app_row(sbuf *o, int *first, const char *pkg, uint32_t uid)
{
	int expl = 0;
	enum rule_action mode;
	app_rule *a = pol_app_find(pkg);
	if (!strcmp(pkg, "system")) {
		expl = a && a->has_def;
		mode = expl ? a->def : ACT_DENY;
	} else {
		mode = pol_app_action(uid, &expl);
	}
	uid_sum sys, *s = NULL;
	if (uid == NG_UID_SYS) {
		/* the bucket row totals every privileged uid */
		memset(&sys, 0, sizeof sys);
		for (int i = 0; i < n_sums; i++) {
			uid_sum *x = &sums[i];
			if (x->uid >= NG_FIRST_APP_UID)
				continue;
			sys.dests += x->dests;
			sys.dns += x->dns;
			sys.allowed += x->allowed;
			sys.blocked += x->blocked;
			if (x->last_ms > sys.last_ms)
				sys.last_ms = x->last_ms;
		}
		s = sys.dests ? &sys : NULL;
	} else if (uid != NG_UID_NONE) {
		s = sum_of(uid);
		if (s)
			s->listed = 1;
	}
	sb_puts(o, *first ? "{\"pkg\":\"" : ",{\"pkg\":\"");
	*first = 0;
	sb_putsz(o, pkg);
	sb_printf(o, "\",\"uid\":%d,\"mode\":\"%s\",\"explicit\":%s,\"rules\":%d",
	          uid >= NG_UID_SYS ? -1 : (int)uid, pol_act_name(mode),
	          expl ? "true" : "false", count_rules(pkg, uid));
	int sh = uid < NG_UID_SYS ? pol_uid_pkg_count(uid) : 0;
	if (sh > 1)
		sb_printf(o, ",\"shared\":%d", sh - 1);
	if (a && a->label[0]) {
		sb_puts(o, ",\"label\":\"");
		sb_putsz(o, a->label);
		sb_puts(o, "\"");
	}
	if (s)
		sb_printf(o, ",\"dests\":%d,\"dns\":%llu,\"allowed\":%llu,"
		             "\"blocked\":%llu,\"last_ms\":%lld",
		          s->dests, s->dns, s->allowed, s->blocked, s->last_ms);
	sb_puts(o, "}");
}

/* every installed package (filtered by query), uids seen without a
 * package ("uid:N"), and the "system" bucket */
void hist_apps_json(sbuf *o, const char *query)
{
	build_sums();
	int first = 1;
	sb_printf(o, "{\"ok\":true,\"default\":\"%s\",\"apps\":[",
	          pol_act_name(g_pol.app_default));
	if (ci_contains("system", query))
		app_row(o, &first, "system", NG_UID_SYS);
	int np = pol_pkg_count();
	for (int i = 0; i < np; i++) {
		uint32_t uid;
		const char *pkg = pol_pkg_at(i, &uid);
		if (!pkg)
			continue;
		app_rule *a = pol_app_find(pkg);
		if (!ci_contains(pkg, query) &&
		    !(a && a->label[0] && ci_contains(a->label, query)))
			continue;
		app_row(o, &first, pkg, uid);
	}
	for (int i = 0; i < n_sums; i++) {
		if (sums[i].listed || pol_pkg_of_uid(sums[i].uid))
			continue;
		char nm[32];
		snprintf(nm, sizeof nm, "uid:%u", sums[i].uid);
		if (!ci_contains(nm, query))
			continue;
		app_row(o, &first, nm, sums[i].uid);
	}
	/* policy entries for packages not installed (kept rules) */
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		if (!strcmp(a->pkg, "system") || !strcmp(a->pkg, "*") ||
		    !strncmp(a->pkg, "uid:", 4) ||
		    pol_uid_of(a->pkg) != NG_UID_NONE || !ci_contains(a->pkg, query))
			continue;
		app_row(o, &first, a->pkg, NG_UID_NONE);
	}
	sb_puts(o, "]}");
}

static int cmp_last_desc(const void *a, const void *b)
{
	const hist_e *x = *(hist_e *const *)a, *y = *(hist_e *const *)b;
	return x->last_ms < y->last_ms ? 1 : x->last_ms > y->last_ms ? -1 : 0;
}

/* destinations of one uid, newest first, with what currently covers each */
void hist_app_json(sbuf *o, uint32_t uid)
{
	int n = 0;
	for (int i = 0; i < n_rows; i++)
		n += ng_uid_match(rows[i].uid, uid);
	hist_e **v = malloc(sizeof *v * (size_t)(n ? n : 1));
	if (!v) {
		sb_puts(o, "[]");
		return;
	}
	n = 0;
	for (int i = 0; i < n_rows; i++)
		if (ng_uid_match(rows[i].uid, uid))
			v[n++] = &rows[i];
	qsort(v, (size_t)n, sizeof *v, cmp_last_desc);
	sb_puts(o, "[");
	for (int i = 0; i < n; i++) {
		hist_e *e = v[i];
		sb_puts(o, i ? ",{\"dest\":\"" : "{\"dest\":\"");
		sb_putsz(o, e->dest);
		sb_printf(o, "\",\"uid\":%u,\"is_ip\":%s,\"ip\":\"%s\",\"ports\":[",
		          e->uid, e->is_ip ? "true" : "false", e->last_ip);
		for (int k = 0, f = 1; k < NPORTS; k++)
			if (e->ports[k]) {
				sb_printf(o, "%s%u", f ? "" : ",", e->ports[k]);
				f = 0;
			}
		sb_printf(o, "],\"tcp\":%s,\"udp\":%s,\"dns\":%u,\"allowed\":%u,"
		             "\"blocked\":%u,\"first_ms\":%lld,\"last_ms\":%lld",
		          (e->protos & 1) ? "true" : "false",
		          (e->protos & 2) ? "true" : "false",
		          e->dns, e->allowed, e->blocked, e->first_ms, e->last_ms);
		/* what decides this destination now */
		enum rule_action act;
		uint32_t rid = 0;
		if (!e->is_ip && pol_match_dns(e->uid, e->dest, &act, &rid)) {
			sb_printf(o, ",\"cover\":{\"by\":\"host\",\"rule_id\":%u,"
			             "\"action\":\"%s\"}", rid, pol_act_name(act));
		} else {
			ip_rule *hit = NULL;
			uint32_t ip4;
			uint8_t ip6[16];
			int fam = 0;
			const char *lit = e->is_ip ? e->dest : e->last_ip;
			if (lit[0] && !str2ip4(lit, &ip4))
				fam = 4;
			else if (lit[0] && !str2ip6(lit, ip6))
				fam = 6;
			if (fam)
				hit = pol_ip_cover(e->uid, fam, fam == 4 ? (void *)&ip4 : (void *)ip6);
			if (hit)
				sb_printf(o, ",\"cover\":{\"by\":\"ip\",\"rule_id\":%u,"
				             "\"action\":\"%s\"}", hit->rule_id,
				          pol_act_name(hit->action));
		}
		sb_puts(o, "}");
	}
	sb_puts(o, "]");
	free(v);
}
