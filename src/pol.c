/* SPDX-License-Identifier: GPL-2.0
 * pol.c — policy store: load/apply/match/save + pkg<->uid resolution.
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <errno.h>

policy_t g_pol;

static const char *act2s(enum rule_action a)
{
	switch (a) {
	case ACT_ALLOW: return "allow";
	case ACT_ASK:   return "ask";
	default:        return "deny";
	}
}

static enum rule_action s2act(const char *s)
{
	if (!s) return ACT_DENY;
	if (!strcmp(s, "allow")) return ACT_ALLOW;
	if (!strcmp(s, "ask"))   return ACT_ASK;
	return ACT_DENY;
}

/* ---------- pkg resolution ---------- */
uint32_t pol_uid_of(const char *pkg)
{
	for (int i = 0; i < g_pol.n_pkgmap; i++)
		if (!strcmp(g_pol.pkgmap[i].pkg, pkg))
			return g_pol.pkgmap[i].uid;
	return 0xffffffffu;
}

const char *pol_pkg_of_uid(uint32_t uid)
{
	for (int i = 0; i < g_pol.n_pkgmap; i++)
		if (g_pol.pkgmap[i].uid == uid)
			return g_pol.pkgmap[i].pkg;
	return NULL;
}

static void pkgmap_set(const char *pkg, uint32_t uid)
{
	for (int i = 0; i < g_pol.n_pkgmap; i++) {
		if (!strcmp(g_pol.pkgmap[i].pkg, pkg)) {
			g_pol.pkgmap[i].uid = uid;
			return;
		}
	}
	if (g_pol.n_pkgmap >= (int)(sizeof g_pol.pkgmap / sizeof g_pol.pkgmap[0]))
		return;
	snprintf(g_pol.pkgmap[g_pol.n_pkgmap].pkg,
	         sizeof g_pol.pkgmap[0].pkg, "%s", pkg);
	g_pol.pkgmap[g_pol.n_pkgmap].uid = uid;
	g_pol.n_pkgmap++;
}

typedef struct { int n; } pkgctx;
static void pkg_line(char *line, void *vctx)
{
	pkgctx *c = vctx;
	char *p = strstr(line, "uid:");
	int ulen = 4;
	if (!p)
		p = strstr(line, "uid=");
	if (!p) {
		p = strstr(line, "userId=");
		ulen = 7;
	}
	if (!p)
		return;
	uint32_t uid = strtoul(p + ulen, NULL, 10);
	char *s2 = strstr(line, "package:");
	if (!s2)
		return;
	s2 += 8;
	char *e = strcspn(s2, " \r\n") + s2;
	*e = 0;
	pkgmap_set(s2, uid);
	c->n++;
}

int pol_rescan_pkgs(void)
{
	/* /data/system/packages.list: "pkg uid flags gids..." — authoritative
	 * uid map without binder (cmd package fails from daemon children:
	 * BR_FAILED_REPLY). Labels come from the apps route via PM fallback. */
	char *buf;
	size_t len;
	int n = 0;
	if (read_file("/data/system/packages.list", &buf, &len) == 0) {
		char *save = buf;
		for (char *ln = strtok_r(buf, "\n", &save); ln;
		     ln = strtok_r(NULL, "\n", &save)) {
			char *sp = strchr(ln, ' ');
			if (!sp)
				continue;
			uint32_t uid = strtoul(sp + 1, NULL, 10);
			*sp = 0;
			if (!isdigit(ln[0]))
				pkgmap_set(ln, uid);
			*sp = ' ';
			n++;
		}
		free(buf);
	}
	ng_log("rescan: n=%d (packages.list)", n);
	return n;
}




/* app label from packages.xml */
static void load_labels(void)
{
	char *buf;
	if (read_file("/data/system/packages.xml", &buf, NULL) < 0)
		return;
	char *p = buf;
	while ((p = strstr(p, "<package name=\"")) != NULL) {
		p += strlen("<package name=\"");
		char pkg[128];
		char *e = strchr(p, '"');
		if (!e)
			break;
		size_t l = (size_t)(e - p);
		if (l >= sizeof pkg)
			l = sizeof pkg - 1;
		memcpy(pkg, p, l);
		pkg[l] = 0;
		/* find label within this package element (until next <package) */
		char *nxt = strstr(e, "<package name=");
		char *end = nxt ? nxt : buf + strlen(buf);
		char *q = NULL;
		for (char *t = e; t + 20 < end; t++)
			if (!strncmp(t, "android:label=\"", 15)) { q = t + 15; break; }
		if (q) {
			char lab[64];
			char *qe = strchr(q, '"');
			if (qe && qe - q < (int)sizeof lab) {
				memcpy(lab, q, qe - q);
				lab[qe - q] = 0;
				for (int i = 0; i < g_pol.n_apps; i++)
					if (!strcmp(g_pol.apps[i].pkg, pkg)) {
						snprintf(g_pol.apps[i].label,
						         sizeof g_pol.apps[i].label,
						         "%s", lab);
					}
			}
		}
		if (!nxt)
			break;
		p = nxt;
	}
	free(buf);
}

/* ---------- matching ---------- */
int host_rule_match(const host_rule *hr, const char *name)
{
	size_t nl = strlen(name);
	if (hr->pattern[0] == '=' && hr->pattern[1]) {
		const char *ex = hr->pattern + 1;
		return !strcasecmp(ex, name);
	}
	size_t dl = strlen(hr->pattern);
	if (!dl)
		return 0;
	if (nl == dl)
		return !strcasecmp(hr->pattern, name);
	if (nl > dl && name[nl - dl - 1] == '.')
		return !strcasecmp(hr->pattern, name + nl - dl);
	return 0;
}

int pol_match_dns(uint32_t uid, const char *qname, enum rule_action *act,
                  uint32_t *rule_id)
{
	const char *pkg = pol_pkg_of_uid(uid);
	/* most specific first: host rules of this app */
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		int hit;
		if (!strcmp(a->pkg, "system"))
			hit = uid < 10000; /* system/global bucket: privileged uids */
		else
			hit = pkg && !strcmp(a->pkg, pkg);
		if (!hit)
			continue;
		for (int h = 0; h < a->nhosts; h++) {
			host_rule *hr = &a->hosts[h];
			if (!hr->enabled || (hr->expires_ms && hr->expires_ms < now_ms()))
				continue;
			if (host_rule_match(hr, qname)) {
				*act = hr->action;
				*rule_id = hr->rule_id;
				return 1;
			}
		}
	}
	return 0;
}

static int g_dirty; /* plane state changed (disable/consume): rebuild soon */
int pol_take_dirty(void)
{
	int d = g_dirty;
	g_dirty = 0;
	return d;
}

void pol_note_hits(uint32_t rule_id, uint32_t n)
{
	long long now = now_ms();
	for (int i = 0; i < g_pol.n_apps; i++) {
		for (int h = 0; h < g_pol.apps[i].nhosts; h++) {
			host_rule *hr = &g_pol.apps[i].hosts[h];
			if (hr->rule_id != rule_id)
				continue;
			hr->hits += n;
			hr->last_hit_ms = now;
			if (hr->enabled && hr->once_hits && hr->hits >= hr->once_hits) {
				hr->enabled = 0;
				g_dirty = 1;
			}
			return;
		}
	}
	for (int i = 0; i < g_pol.n_ipr; i++) {
		ip_rule *r = &g_pol.ipr[i];
		if (r->rule_id != rule_id)
			continue;
		r->hits += n;
		r->last_hit_ms = now;
		if (r->enabled && r->once_hits && r->hits >= r->once_hits) {
			r->enabled = 0;
			g_dirty = 1;
		}
		return;
	}
}

/* ---------- load ---------- */
static int pol_load_buf(char *buf, size_t len);
static int pol_defaults(void);
int pol_load(const char *path)
{
	char *buf;
	size_t len;
	if (read_file(path, &buf, &len) < 0) {
		ng_log("pol: no policy at %s, defaults", path);
		return -1;
	}
	pol_defaults();
	int rc = pol_load_buf(buf, len);
	free(buf);
	return rc;
}

static int pol_defaults(void)
{
	memset(&g_pol, 0, sizeof g_pol);
	g_pol.mode_enforce = 1;
	g_pol.app_default = ACT_DENY;
	g_pol.prompt_timeout_ms = 60000;
	g_pol.on_timeout_allow = 0;
	g_pol.learn_allow = 1;

	g_pol.cache_ttl_floor = 60;
	g_pol.next_rule_id = 1;
	return 0;
}


static int pol_load_buf(char *buf, size_t len)
{
	jval *root = json_parse(buf, len);
	if (!root) {
		ng_log("pol: parse error in policy");
		return -1;
	}
	const char *mode = jstr(root, "mode");
	g_pol.mode_enforce = mode && !strcmp(mode, "enforce");
	g_pol.app_default = s2act(jstr(root, "default"));
	g_pol.prompt_timeout_ms = (int)jnum(root, "prompt_timeout_ms", 60000);
	g_pol.on_timeout_allow = jbool(root, "on_timeout_allow", 0);
	g_pol.learn_allow = jbool(root, "learn_allow", 1);
	g_pol.cache_ttl_floor = (long long)jnum(root, "cache_ttl_floor", 60);

	g_pol.dns_open_default = jbool(root, "dns_open_default", 1);

jval *ups = jobj_get(root, "upstream_dns");
	if (ups && ups->kind == 'A') {
		for (jval *v = ups->child; v && g_pol.n_upstream < NG_MAX_UPSTREAM; v = v->next)
			if (v->kind == 'S' && v->str) {
				snprintf(g_pol.upstream[g_pol.n_upstream],
				         sizeof g_pol.upstream[0], "%s", v->str);
				g_pol.n_upstream++;
			}
	}
	(void)ups;
	jval *apps = jobj_get(root, "apps");
	if (apps && apps->kind == 'A') {
		for (jval *a = apps->child; a && g_pol.n_apps < NG_MAX_APPS; a = a->next) {
			if (a->kind != 'O')
				continue;
			const char *pkg = jstr(a, "pkg");
			if (!pkg)
				continue;
			app_rule *ar = &g_pol.apps[g_pol.n_apps++];
			snprintf(ar->pkg, sizeof ar->pkg, "%s", pkg);
			ar->enabled = 1;
			ar->def = s2act(jstr(a, "action"));
			ar->uid_base = pol_uid_of(pkg);
			jval *hs = jobj_get(a, "hosts");
			if (hs && hs->kind == 'A') {
				for (jval *h = hs->child; h && ar->nhosts < 16; h = h->next) {
					if (h->kind != 'O')
						continue;
					const char *pat = jstr(h, "host");
					if (!pat)
						continue;
					host_rule *hr = &ar->hosts[ar->nhosts++];
					snprintf(hr->pattern, sizeof hr->pattern, "%s", pat);
					hr->exact = pat[0] == '=';
					hr->action = s2act(jstr(h, "action"));
					hr->proto = (uint8_t)jnum(h, "proto", 0);
					hr->port = (uint16_t)jnum(h, "port", 0);
					hr->expires_ms = (long long)jnum(h, "expires_ms", 0);
					hr->enabled = jbool(h, "enabled", 1);
					hr->once_hits = (uint32_t)jnum(h, "once_hits", 0);
					hr->hits = (uint32_t)jnum(h, "hits", 0);
					hr->last_hit_ms = (long long)jnum(h, "last_hit_ms", 0);
					const char *hd = jstr(h, "desc");
					if (hd)
						snprintf(hr->desc, sizeof hr->desc, "%s", hd);
					hr->rule_id = g_pol.next_rule_id++;
				}
			}
		}
	}
	jval *ips = jobj_get(root, "ip_rules");
	if (ips && ips->kind == 'A') {
		for (jval *r = ips->child; r && g_pol.n_ipr < NG_MAX_IPRULES; r = r->next) {
			if (r->kind != 'O')
				continue;
			ip_rule *ir = &g_pol.ipr[g_pol.n_ipr++];
			const char *pkg = jstr(r, "pkg");
			if (pkg)
				snprintf(ir->pkg, sizeof ir->pkg, "%s", pkg);
			ir->uid = r->kind ? (uint32_t)jnum(r, "uid", 0xffffffffL) : 0xffffffffu;
			const char *dst = jstr(r, "dest");
			if (dst) {
				char tmp[64];
				snprintf(tmp, sizeof tmp, "%s", dst);
				char *slash = strchr(tmp, '/');
				int plen = 0;
				if (slash) {
					*slash = 0;
					plen = atoi(slash + 1);
				}
				if (!str2ip4(tmp, &ir->ip4)) {
					ir->fam = 4;
					ir->prefix = plen ? (uint8_t)plen : 32;
				} else if (!str2ip6(tmp, ir->ip6)) {
					ir->fam = 6;
					ir->prefix = plen ? (uint8_t)plen : 128;
				} else {
					g_pol.n_ipr--;
					continue;
				}
			}
			ir->proto = (uint8_t)jnum(r, "proto", 0);
			ir->port = (uint16_t)jnum(r, "port", 0);
			ir->action = s2act(jstr(r, "action"));
			ir->expires_ms = (long long)jnum(r, "expires_ms", 0);
			ir->enabled = jbool(r, "enabled", 1);
			ir->once_hits = (uint32_t)jnum(r, "once_hits", 0);
			ir->hits = (uint32_t)jnum(r, "hits", 0);
			ir->last_hit_ms = (long long)jnum(r, "last_hit_ms", 0);
			const char *rd = jstr(r, "desc");
			if (rd)
				snprintf(ir->desc, sizeof ir->desc, "%s", rd);
			ir->rule_id = g_pol.next_rule_id++;
		}
	}
	json_free(root);
	load_labels();
	pol_rescan_pkgs();
	ng_log("pol: loaded mode=%s default=%s apps=%d iprules=%d",
	     g_pol.mode_enforce ? "enforce" : "monitor", act2s(g_pol.app_default),
	     g_pol.n_apps, g_pol.n_ipr);
	return 0;
}

int pol_import_json(const char *json, size_t len, char *err, size_t errl)
{
	char *cp = malloc(len + 1);
	if (!cp) { snprintf(err, errl, "oom"); return -1; }
	memcpy(cp, json, len);
	cp[len] = 0;
	pol_defaults();
	int rc = pol_load_buf(cp, len);
	free(cp);
	if (rc != 0)
		snprintf(err, errl, "parse error (expect full policy dump format)");
	return rc == 0 ? 0 : -1;
}

int pol_patch_rule_json(const char *json, size_t len, char *err, size_t errl)
{
	jval *r = json_parse(json, len);
	if (!r) { snprintf(err, errl, "bad json"); return -1; }
	uint32_t id = (uint32_t)jnum(r, "rule_id", 0);
	void *found = NULL;
	int is_host = 0;
	for (int i = 0; !found && i < g_pol.n_apps; i++)
		for (int h = 0; h < g_pol.apps[i].nhosts; h++)
			if (g_pol.apps[i].hosts[h].rule_id == id) {
				found = &g_pol.apps[i].hosts[h]; is_host = 1; break;
			}
	for (int i = 0; !found && i < g_pol.n_ipr; i++)
		if (g_pol.ipr[i].rule_id == id) { found = &g_pol.ipr[i]; break; }
	if (!found) { json_free(r); snprintf(err, errl, "rule_id not found"); return -1; }
	long long v;
	const char *d;
	int en;
	if (is_host) {
		host_rule *hr = found;
		if ((d = jstr(r, "desc"))) snprintf(hr->desc, sizeof hr->desc, "%s", d);
		if ((v = jnum(r, "expires_ms", -1)) != -1) hr->expires_ms = v;
		if ((v = jnum(r, "once_hits", -1)) != -1) hr->once_hits = (uint32_t)v;
		if ((en = jbool(r, "enabled", -1)) != -1) hr->enabled = en;
	} else {
		ip_rule *ir = found;
		if ((d = jstr(r, "desc"))) snprintf(ir->desc, sizeof ir->desc, "%s", d);
		if ((v = jnum(r, "expires_ms", -1)) != -1) ir->expires_ms = v;
		if ((v = jnum(r, "once_hits", -1)) != -1) ir->once_hits = (uint32_t)v;
		if ((en = jbool(r, "enabled", -1)) != -1) ir->enabled = en;
	}
	g_dirty = 1;
	json_free(r);
	pol_apply_bpf();
	return 0;
}

void pol_counts(int *total, int *active)
{
	int t = 0, a = 0;
	for (int i = 0; i < g_pol.n_apps; i++) {
		t += g_pol.apps[i].nhosts;
		for (int h = 0; h < g_pol.apps[i].nhosts; h++)
			if (g_pol.apps[i].hosts[h].enabled)
				a++;
	}
	t += g_pol.n_ipr;
	for (int i = 0; i < g_pol.n_ipr; i++)
		if (g_pol.ipr[i].enabled)
			a++;
	*total = t;
	*active = a;
}

/* ---------- save ---------- */
void pol_json_dump(sbuf *o)
{
	sb_puts(o, "{\n  \"version\": 1,\n  \"mode\": ");
	sb_printf(o, "\"%s\",\n  \"default\": \"%s\",\n",
	          g_pol.mode_enforce ? "enforce" : "monitor",
	          act2s(g_pol.app_default));
	sb_printf(o, "  \"prompt_timeout_ms\": %d,\n  \"on_timeout_allow\": %s,\n",
	          g_pol.prompt_timeout_ms,
	          g_pol.on_timeout_allow ? "true" : "false");
	sb_puts(o, "  \"upstream_dns\": [");
	for (int i = 0; i < g_pol.n_upstream; i++)
		sb_printf(o, "%s\"%s\"", i ? ", " : "", g_pol.upstream[i]);
	sb_puts(o, "],\n  \"apps\": [\n");
	int first = 1;
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		if (!a->enabled && !a->nhosts)
			continue;
		sb_printf(o, "    %s{ \"pkg\": \"", first ? "" : ",");
		first = 0;
		sb_putsz(o, a->pkg);
		sb_printf(o, "\", \"action\": \"%s\"", act2s(a->def));
		if (a->label[0]) {
			sb_puts(o, ", \"label\": \"");
			sb_putsz(o, a->label);
			sb_puts(o, "\"");
		}
		if (a->nhosts) {
			sb_puts(o, ", \"hosts\": [");
			for (int h = 0; h < a->nhosts; h++) {
				host_rule *hr = &a->hosts[h];
				sb_printf(o, "%s{ \"host\": \"", h ? ", " : "");
				sb_putsz(o, hr->pattern);
				sb_printf(o, "\", \"action\": \"%s\", \"rule_id\": %u",
				          act2s(hr->action), hr->rule_id);
				if (hr->proto)
					sb_printf(o, ", \"proto\": %u", hr->proto);
				if (hr->port)
					sb_printf(o, ", \"port\": %u", hr->port);
				if (hr->expires_ms)
					sb_printf(o, ", \"expires_ms\": %lld", hr->expires_ms);
				if (!hr->enabled)
					sb_puts(o, ", \"enabled\": false");
				if (hr->hits)
					sb_printf(o, ", \"hits\": %u", hr->hits);
				if (hr->last_hit_ms)
					sb_printf(o, ", \"last_hit_ms\": %lld", hr->last_hit_ms);
				if (hr->once_hits)
					sb_printf(o, ", \"once_hits\": %u", hr->once_hits);
				if (hr->desc[0]) {
					sb_puts(o, ", \"desc\": \"");
					sb_putsz(o, hr->desc);
					sb_puts(o, "\"");
				}
				sb_puts(o, " }");
			}
			sb_puts(o, " ]");
		}
		sb_puts(o, " }");
		sb_puts(o, "\n");
	}
	sb_puts(o, "  ],\n  \"ip_rules\": [\n");
	first = 1;
	for (int i = 0; i < g_pol.n_ipr; i++) {
		ip_rule *r = &g_pol.ipr[i];
		char ab[64];
		if (r->fam == 4)
			ip4str(r->ip4, ab);
		else
			ip6str(r->ip6, ab);
		sb_printf(o, "    %s{ \"dest\": \"%s/%u\", \"uid\": %u, \"action\": \"%s\", \"rule_id\": %u",
		          first ? "" : ",", ab, r->prefix, r->uid, act2s(r->action),
		          r->rule_id);
		if (r->pkg[0]) {
			sb_puts(o, ", \"pkg\": \"");
			sb_putsz(o, r->pkg);
			sb_puts(o, "\"");
		}
		if (r->proto)
			sb_printf(o, ", \"proto\": %u", r->proto);
		if (r->port)
			sb_printf(o, ", \"port\": %u", r->port);
		if (r->expires_ms)
			sb_printf(o, ", \"expires_ms\": %lld", r->expires_ms);
		if (!r->enabled)
			sb_puts(o, ", \"enabled\": false");
		if (r->hits)
			sb_printf(o, ", \"hits\": %u", r->hits);
		if (r->last_hit_ms)
			sb_printf(o, ", \"last_hit_ms\": %lld", r->last_hit_ms);
		if (r->once_hits)
			sb_printf(o, ", \"once_hits\": %u", r->once_hits);
		if (r->desc[0]) {
			sb_puts(o, ", \"desc\": \"");
			sb_putsz(o, r->desc);
			sb_puts(o, "\"");
		}
		sb_puts(o, " }");
		first = 0;
		sb_puts(o, "\n");
	}
	sb_puts(o, "  ]\n}\n");
}

void pol_save(const char *path)
{
	sbuf o;
	sb_init(&o);
	pol_json_dump(&o);
	if (write_file_atomic(path, o.b, o.len) < 0)
		ng_log("pol: save failed: %s", strerror(errno));
	sb_free(&o);
}

/* ---------- CRUD via API ---------- */
/* rule spec JSON:
 * {"pkg":"com.x","action":"deny|allow|ask"}                    (app default)
 * {"pkg":"com.x","host":"example.com","action":"allow",
 *  "port":0,"proto":0,"ttl_ms":0}                              (host rule)
 * {"uid":N,"dest":"1.2.3.4/32","action":"allow",...}           (ip rule)
 */
int pol_add_rule_json(const char *json, size_t len, char *err, size_t errl)
{
	jval *r = json_parse(json, len);
	if (!r) { snprintf(err, errl, "bad json"); return -1; }
	const char *pkg = jstr(r, "pkg");
	const char *host = jstr(r, "host");
	const char *dest = jstr(r, "dest");
	const char *action = jstr(r, "action");
	enum rule_action act = s2act(action);

	if (pkg && !host && !dest) {
		/* set app default */
		app_rule *a = NULL;
		for (int i = 0; i < g_pol.n_apps; i++)
			if (!strcmp(g_pol.apps[i].pkg, pkg)) { a = &g_pol.apps[i]; break; }
		if (!a) {
			if (g_pol.n_apps >= NG_MAX_APPS) { json_free(r); snprintf(err, errl, "full"); return -1; }
			a = &g_pol.apps[g_pol.n_apps++];
			snprintf(a->pkg, sizeof a->pkg, "%s", pkg);
		}
		a->enabled = 1;
		a->def = act;
		a->uid_base = pol_uid_of(pkg);
		json_free(r);
		pol_apply_bpf();
		return 0;
	}
	if (pkg && host) {
		app_rule *a = NULL;
		for (int i = 0; i < g_pol.n_apps; i++)
			if (!strcmp(g_pol.apps[i].pkg, pkg)) { a = &g_pol.apps[i]; break; }
		if (!a) {
			if (g_pol.n_apps >= NG_MAX_APPS) { json_free(r); snprintf(err, errl, "full"); return -1; }
			a = &g_pol.apps[g_pol.n_apps++];
			snprintf(a->pkg, sizeof a->pkg, "%s", pkg);
			a->enabled = 1;
			a->def = ACT_DENY;
			a->uid_base = pol_uid_of(pkg);
		}
		if (a->nhosts >= 16) { json_free(r); snprintf(err, errl, "too many hosts"); return -1; }
		host_rule *hr = &a->hosts[a->nhosts++];
		memset(hr, 0, sizeof *hr);
		snprintf(hr->pattern, sizeof hr->pattern, "%s", host);
		hr->exact = host[0] == '=';
		hr->action = act;
		hr->proto = (uint8_t)jnum(r, "proto", 0);
		hr->port = (uint16_t)jnum(r, "port", 0);
		long long ttl = (long long)jnum(r, "ttl_ms", 0);
		hr->expires_ms = ttl ? now_ms() + ttl : 0;
		hr->rule_id = g_pol.next_rule_id++;
		hr->enabled = jbool(r, "enabled", 1);
		hr->once_hits = (uint32_t)jnum(r, "once_hits", 0);
		hr->hits = 0;
		hr->last_hit_ms = 0;
		const char *d = jstr(r, "desc");
		if (d)
			snprintf(hr->desc, sizeof hr->desc, "%s", d);
		long long exp = (long long)jnum(r, "expires_ms", 0);
		if (exp)
			hr->expires_ms = exp;
		g_dirty = 1;
		json_free(r);
		pol_apply_bpf();
		return 0;
	}
	if (dest) {
		if (g_pol.n_ipr >= NG_MAX_IPRULES) { json_free(r); snprintf(err, errl, "full"); return -1; }
		ip_rule *ir = &g_pol.ipr[g_pol.n_ipr++];
		memset(ir, 0, sizeof *ir);
		ir->uid = (uint32_t)jnum(r, "uid", 0xffffffffL);
		if (pkg)
			snprintf(ir->pkg, sizeof ir->pkg, "%s", pkg);
		char tmp[64];
		snprintf(tmp, sizeof tmp, "%s", dest);
		char *slash = strchr(tmp, '/');
		int plen = 0;
		if (slash) { *slash = 0; plen = atoi(slash + 1); }
		if (!str2ip4(tmp, &ir->ip4)) { ir->fam = 4; ir->prefix = plen ? (uint8_t)plen : 32; }
		else if (!str2ip6(tmp, ir->ip6)) { ir->fam = 6; ir->prefix = plen ? (uint8_t)plen : 128; }
		else { g_pol.n_ipr--; json_free(r); snprintf(err, errl, "bad dest"); return -1; }
		ir->proto = (uint8_t)jnum(r, "proto", 0);
		ir->port = (uint16_t)jnum(r, "port", 0);
		ir->action = act;
		long long ttl = (long long)jnum(r, "ttl_ms", 0);
		ir->expires_ms = ttl ? now_ms() + ttl : 0;
		ir->rule_id = g_pol.next_rule_id++;
		ir->enabled = jbool(r, "enabled", 1);
		ir->once_hits = (uint32_t)jnum(r, "once_hits", 0);
		const char *d = jstr(r, "desc");
		if (d)
			snprintf(ir->desc, sizeof ir->desc, "%s", d);
		long long exp = (long long)jnum(r, "expires_ms", 0);
		if (exp)
			ir->expires_ms = exp;
		g_dirty = 1;
		json_free(r);
		pol_apply_bpf();
		return 0;
	}
	json_free(r);
	snprintf(err, errl, "need pkg or dest (+host)");
	return -1;
}

/* id_spec: "app:<pkg>" | "host:<pkg>:<rule_id>" | "ip:<rule_id>" */
int pol_del_rule(const char *spec, char *err, size_t errl)
{
	if (!strncmp(spec, "app:", 4)) {
		const char *pkg = spec + 4;
		for (int i = 0; i < g_pol.n_apps; i++) {
			if (!strcmp(g_pol.apps[i].pkg, pkg)) {
				g_pol.apps[i] = g_pol.apps[g_pol.n_apps - 1];
				g_pol.n_apps--;
				pol_apply_bpf();
				return 0;
			}
		}
		snprintf(err, errl, "app not found");
		return -1;
	}
	if (!strncmp(spec, "host:", 5)) {
		char *colon = strchr(spec + 5, ':');
		if (!colon) { snprintf(err, errl, "host:<pkg>:<id>"); return -1; }
		char pkg[128];
		size_t l = (size_t)(colon - (spec + 5));
		if (l >= sizeof pkg) l = sizeof pkg - 1;
		memcpy(pkg, spec + 5, l);
		pkg[l] = 0;
		uint32_t id = (uint32_t)strtoul(colon + 1, NULL, 10);
		for (int i = 0; i < g_pol.n_apps; i++) {
			if (strcmp(g_pol.apps[i].pkg, pkg))
				continue;
			for (int h = 0; h < g_pol.apps[i].nhosts; h++) {
				if (g_pol.apps[i].hosts[h].rule_id == id) {
					g_pol.apps[i].hosts[h] =
						g_pol.apps[i].hosts[g_pol.apps[i].nhosts - 1];
					g_pol.apps[i].nhosts--;
					pol_apply_bpf();
					return 0;
				}
			}
		}
		snprintf(err, errl, "rule not found");
		return -1;
	}
	if (!strncmp(spec, "ip:", 3)) {
		uint32_t id = (uint32_t)strtoul(spec + 3, NULL, 10);
		for (int i = 0; i < g_pol.n_ipr; i++) {
			if (g_pol.ipr[i].rule_id == id) {
				g_pol.ipr[i] = g_pol.ipr[g_pol.n_ipr - 1];
				g_pol.n_ipr--;
				pol_apply_bpf();
				return 0;
			}
		}
		snprintf(err, errl, "rule not found");
		return -1;
	}
	snprintf(err, errl, "bad spec");
	return -1;
}

void pol_sweep(void)
{
	long long now = now_ms();
	int ch = 0;
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		for (int h = a->nhosts - 1; h >= 0; h--) {
			if (a->hosts[h].expires_ms && a->hosts[h].expires_ms < now) {
				a->hosts[h] = a->hosts[a->nhosts - 1];
				a->nhosts--;
				ch = 1;
			}
		}
	}
	for (int i = g_pol.n_ipr - 1; i >= 0; i--) {
		if (g_pol.ipr[i].expires_ms && g_pol.ipr[i].expires_ms < now) {
			g_pol.ipr[i] = g_pol.ipr[g_pol.n_ipr - 1];
			g_pol.n_ipr--;
			ch = 1;
		}
	}
	pol_sweep_learn();
	if (ch) {
		g_dirty = 1;
		pol_apply_bpf();
	}
}
