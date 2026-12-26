/* SPDX-License-Identifier: GPL-2.0
 * pol.c — policy store: load/save/match/CRUD + pkg<->uid resolution.
 *
 * Model (what the WebUI shows as "app mode" + "destination list"):
 *   app_rule  one per package (or "uid:<N>" pseudo-package, or the
 *             "system" bucket = every uid < 10000). Its mode (def) is
 *             explicit (has_def) or follows the global default.
 *   host_rule domain pattern for that app: "example.com" = the name and
 *             every subdomain, "=host.example.com" = exactly that name.
 *             An allow rule opens, for that app only, the IPs the DNS gate
 *             hands out for matching names (plane.c "learned" entries).
 *   ip_rule   literal destination (IP or CIDR) for a uid/pkg or anyone.
 * Rule ids are stable across restarts (stored in policy.json).
 *
 * Rules belong to packages, never to app uids: Android gives the uid of a
 * removed app to the next one installed ("who owns a uid" below).
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <limits.h>
#include <errno.h>
#include <sys/stat.h>

policy_t g_pol;

const char *pol_act_name(enum rule_action a)
{
	switch (a) {
	case ACT_ALLOW: return "allow";
	case ACT_ASK:   return "ask";
	case ACT_KILL:  return "kill";
	default:        return "deny";
	}
}

int pol_parse_act(const char *s, enum rule_action *out)
{
	if (!s)
		return -1;
	if (!strcmp(s, "allow")) *out = ACT_ALLOW;
	else if (!strcmp(s, "deny") || !strcmp(s, "block")) *out = ACT_DENY;
	else if (!strcmp(s, "ask")) *out = ACT_ASK;
	else if (!strcmp(s, "kill")) *out = ACT_KILL;
	else return -1;
	return 0;
}

static enum rule_action s2act(const char *s)
{
	enum rule_action a = ACT_DENY;
	pol_parse_act(s, &a);
	return a;
}

/* ---------- pkg resolution ---------- */
static struct { char pkg[128]; uint32_t uid; } pkgmap[NG_MAX_PKGS];
static int n_pkgmap;
static unsigned pkg_gen = 1; /* bumped per packages.list read (pol_app_uid cache) */
static uint64_t pkg_sum;     /* changes when a package or its uid does */
static struct stat pkg_seen; /* the file the map was read from */

uint64_t pol_pkg_sum(void) { return pkg_sum; }

/* the system replaces the file on every install, update and removal */
int pol_pkgs_stale(void)
{
	struct stat st;
	return stat(NG_PACKAGES_LIST, &st) == 0 &&
	       (st.st_ino != pkg_seen.st_ino || st.st_size != pkg_seen.st_size ||
	        st.st_mtim.tv_sec != pkg_seen.st_mtim.tv_sec ||
	        st.st_mtim.tv_nsec != pkg_seen.st_mtim.tv_nsec);
}

uint32_t pol_uid_of(const char *pkg)
{
	if (!pkg || !pkg[0])
		return NG_UID_NONE;
	if (!strncmp(pkg, "uid:", 4) && isdigit((unsigned char)pkg[4]))
		return (uint32_t)strtoul(pkg + 4, NULL, 10);
	for (int i = 0; i < n_pkgmap; i++)
		if (!strcmp(pkgmap[i].pkg, pkg))
			return pkgmap[i].uid;
	return NG_UID_NONE;
}

const char *pol_pkg_of_uid(uint32_t uid)
{
	for (int i = 0; i < n_pkgmap; i++)
		if (pkgmap[i].uid == uid)
			return pkgmap[i].pkg;
	return NULL;
}

int pol_pkg_count(void) { return n_pkgmap; }

/* packages installed under this uid (sharedUserId): the kernel sees them
 * as one app, so their rules and modes act on all of them */
int pol_uid_pkg_count(uint32_t uid)
{
	int n = 0;
	for (int i = 0; i < n_pkgmap; i++)
		n += pkgmap[i].uid == uid;
	return n;
}

const char *pol_pkg_at(int i, uint32_t *uid)
{
	if (i < 0 || i >= n_pkgmap)
		return NULL;
	if (uid)
		*uid = pkgmap[i].uid;
	return pkgmap[i].pkg;
}

/* canonical display name for a uid: package, else "uid:<N>" */
void pol_name_of_uid(uint32_t uid, char *out, size_t n)
{
	const char *p = pol_pkg_of_uid(uid);
	if (p)
		snprintf(out, n, "%s", p);
	else
		snprintf(out, n, "uid:%u", uid);
}

int pol_rescan_pkgs(void)
{
	/* /data/system/packages.list: "pkg uid flags gids..." — authoritative
	 * uid map without binder (cmd package fails from daemon children:
	 * BR_FAILED_REPLY). */
	char *buf;
	size_t len;
	int n = 0;
	struct stat st; /* taken first: a file replaced meanwhile is read again */
	memset(&st, 0, sizeof st);
	stat(NG_PACKAGES_LIST, &st);
	if (read_file(NG_PACKAGES_LIST, &buf, &len) < 0) {
		ng_log("rescan: %s unreadable, keeping %d entries",
		       NG_PACKAGES_LIST, n_pkgmap);
		return n_pkgmap;
	}
	n_pkgmap = 0;
	pkg_gen++; /* cached app uids are stale */
	pkg_seen = st;
	pkg_sum = 14695981039346656037ULL;
	char *save = buf;
	for (char *ln = strtok_r(buf, "\n", &save); ln;
	     ln = strtok_r(NULL, "\n", &save)) {
		char *sp = strchr(ln, ' ');
		if (!sp || isdigit((unsigned char)ln[0]))
			continue;
		*sp = 0;
		if (n_pkgmap >= NG_MAX_PKGS || strlen(ln) >= sizeof pkgmap[0].pkg)
			continue;
		snprintf(pkgmap[n_pkgmap].pkg, sizeof pkgmap[0].pkg, "%s", ln);
		pkgmap[n_pkgmap].uid = (uint32_t)strtoul(sp + 1, NULL, 10);
		for (const char *c = ln; *c; c++)
			pkg_sum = (pkg_sum ^ (uint8_t)*c) * 1099511628211ULL;
		pkg_sum = (pkg_sum ^ pkgmap[n_pkgmap].uid) * 1099511628211ULL;
		n_pkgmap++;
		n++;
	}
	free(buf);
	ng_log("rescan: %d packages", n);
	return n;
}

/* ---------- apps ---------- */
/* package -> uid is a scan of packages.list; the DNS gate asks it for
 * every app rule on every lookup, so the answer is kept in the rule until
 * the package list is read again (300 apps with rules: 220 us -> ~1 us) */
uint32_t pol_app_uid(const app_rule *a)
{
	app_rule *m = (app_rule *)a; /* cache fields only */
	if (m->uid_gen != pkg_gen) {
		m->uid_cache = (!strcmp(a->pkg, "system") || !strcmp(a->pkg, "*"))
		                       ? NG_UID_NONE : pol_uid_of(a->pkg);
		m->uid_gen = pkg_gen;
	}
	return m->uid_cache;
}

app_rule *pol_app_find(const char *pkg)
{
	for (int i = 0; i < g_pol.n_apps; i++)
		if (!strcmp(g_pol.apps[i].pkg, pkg))
			return &g_pol.apps[i];
	return NULL;
}

static app_rule *app_add(const char *pkg)
{
	app_rule *a = pol_app_find(pkg);
	if (a)
		return a;
	if (g_pol.n_apps >= NG_MAX_APPS || strlen(pkg) >= sizeof a->pkg)
		return NULL;
	a = &g_pol.apps[g_pol.n_apps++];
	memset(a, 0, sizeof *a);
	snprintf(a->pkg, sizeof a->pkg, "%s", pkg);
	a->def = ACT_DENY;
	return a;
}

static void app_free(app_rule *a)
{
	free(a->hosts);
	a->hosts = NULL;
	a->nhosts = a->cap_hosts = 0;
}

static void app_remove(int i)
{
	app_free(&g_pol.apps[i]);
	g_pol.apps[i] = g_pol.apps[g_pol.n_apps - 1];
	memset(&g_pol.apps[g_pol.n_apps - 1], 0, sizeof g_pol.apps[0]);
	g_pol.n_apps--;
}

static host_rule *host_add(app_rule *a)
{
	if (a->nhosts >= NG_MAX_HOSTS_PER_APP)
		return NULL;
	if (a->nhosts == a->cap_hosts) {
		int nc = a->cap_hosts ? a->cap_hosts * 2 : 8;
		host_rule *nh = realloc(a->hosts, (size_t)nc * sizeof *nh);
		if (!nh)
			return NULL;
		a->hosts = nh;
		a->cap_hosts = nc;
	}
	host_rule *hr = &a->hosts[a->nhosts++];
	memset(hr, 0, sizeof *hr);
	return hr;
}

/* Effective mode of a uid: the most restrictive explicit mode among the
 * app entries mapping to it (shared uids), else the global default. */
static int act_rank(enum rule_action a)
{
	return a == ACT_KILL ? 3 : a == ACT_DENY ? 2 : a == ACT_ASK ? 1 : 0;
}

enum rule_action pol_app_action(uint32_t uid, int *explicit_out)
{
	int found = 0;
	enum rule_action best = ACT_ALLOW;
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		if (!a->has_def || pol_app_uid(a) != uid)
			continue;
		if (!found || act_rank(a->def) > act_rank(best))
			best = a->def;
		found = 1;
	}
	if (explicit_out)
		*explicit_out = found;
	return found ? best : g_pol.app_default;
}

/* ---------- who owns a uid ----------
 * The kernel only knows uids, and Android gives the uid of a removed app to
 * the next one it installs. Whatever is kept per uid (rules written as
 * "uid:N", history, open questions) must not reach the new app, also when
 * the change happened while the daemon was not running. So the last owner of
 * every app uid is kept on disk (NG_OWNERS: "uid<TAB>package", one line per
 * package), also after the app is gone. A uid whose packages are all others
 * than before starts clean. */
typedef struct { uint32_t uid; char pkg[128]; } owner_e;
static owner_e *own;
static int n_own;
static int own_known;  /* there is a record to compare with */
static int own_synced; /* compared: rules may be bound to today's owners */

/* N of "uid:N" */
static uint32_t raw_uid(const char *pkg)
{
	return !strncmp(pkg, "uid:", 4) && isdigit((unsigned char)pkg[4])
	               ? (uint32_t)strtoul(pkg + 4, NULL, 10) : NG_UID_NONE;
}

static uint32_t raw_ip_uid(const ip_rule *r)
{
	return r->uid != NG_UID_NONE ? r->uid : raw_uid(r->pkg);
}

static void owners_load(void)
{
	char *buf;
	size_t len;
	if (own_known || read_file(NG_OWNERS, &buf, &len) < 0)
		return;
	int lines = 0;
	for (const char *c = buf; *c; c++)
		lines += *c == '\n';
	own = calloc((size_t)lines + 1, sizeof *own);
	char *save = buf;
	for (char *ln = strtok_r(buf, "\n", &save); own && ln && n_own <= lines;
	     ln = strtok_r(NULL, "\n", &save)) {
		char *tab = strchr(ln, '\t');
		if (!tab || !isdigit((unsigned char)ln[0]) || !tab[1] ||
		    strlen(tab + 1) >= sizeof own[0].pkg)
			continue;
		own[n_own].uid = (uint32_t)strtoul(ln, NULL, 10);
		snprintf(own[n_own++].pkg, sizeof own[0].pkg, "%s", tab + 1);
	}
	own_known = n_own > 0;
	free(buf);
}

void pol_owners_save(void)
{
	sbuf o;
	if (!own_synced)
		return;
	sb_init(&o);
	for (int i = 0; i < n_own; i++)
		sb_printf(&o, "%u\t%s\n", own[i].uid, own[i].pkg);
	char *old = NULL;
	size_t len = 0;
	int same = read_file(NG_OWNERS, &old, &len) == 0 && len == o.len &&
	           (!len || !memcmp(old, o.b, len));
	free(old);
	if (!same && write_file_atomic(NG_OWNERS, o.b ? o.b : "", o.len) < 0)
		ng_log("owners: save failed: %s", strerror(errno));
	sb_free(&o);
}

/* rules written for the uid itself; returns how many went */
static int raw_drop(uint32_t app_id)
{
	int n = 0;
	for (int i = g_pol.n_apps - 1; i >= 0; i--)
		if (ng_same_app(raw_uid(g_pol.apps[i].pkg), app_id)) {
			n += g_pol.apps[i].nhosts + g_pol.apps[i].has_def;
			app_remove(i);
		}
	for (int i = g_pol.n_ipr - 1; i >= 0; i--)
		if (ng_same_app(raw_ip_uid(&g_pol.ipr[i]), app_id)) {
			g_pol.ipr[i] = g_pol.ipr[--g_pol.n_ipr];
			n++;
		}
	return n;
}

/* two entries acted on one uid together: the stricter of two equal rules won */
static void host_merge(app_rule *to, const host_rule *hr)
{
	host_rule *x = NULL;
	for (int h = 0; h < to->nhosts && !x; h++)
		if (!strcmp(to->hosts[h].pattern, hr->pattern) &&
		    to->hosts[h].proto == hr->proto && to->hosts[h].port == hr->port)
			x = &to->hosts[h];
	if (x) {
		if (x->enabled != hr->enabled ? hr->enabled
		    : (x->action == ACT_ALLOW && hr->action != ACT_ALLOW))
			*x = *hr;
	} else if ((x = host_add(to))) {
		*x = *hr;
	} else {
		ng_log("owners: %s: no room for rule r%u", to->pkg, hr->rule_id);
	}
}

/* A policy written before rules were bound (version 2) is imported: whose
 * "uid:N" was meant is unknown, and it may be another app's by now. Left out
 * rather than given to the wrong one. */
static int raw_leave_out(void)
{
	int n = 0;
	for (int i = 0; i < n_pkgmap; i++)
		if (pkgmap[i].uid >= NG_FIRST_APP_UID)
			n += raw_drop(pkgmap[i].uid);
	if (n)
		ng_log("pol: %d rule(s) of an old policy name only a uid: left out", n);
	return n;
}

/* "uid:N" rules of an installed app become rules of its package. Uids of
 * other users and sandboxes have no line in packages.list: they stay, and go
 * with the app (raw_drop). */
static int raw_bind(void)
{
	int n = 0;
	for (int i = g_pol.n_apps - 1; i >= 0; i--) {
		app_rule *a = &g_pol.apps[i];
		uint32_t uid = raw_uid(a->pkg);
		const char *pkg = uid >= NG_FIRST_APP_UID && uid < NG_UID_SYS
		                          ? pol_pkg_of_uid(uid) : NULL;
		if (!pkg)
			continue;
		ng_log("owners: rules of uid %u now belong to %s", uid, pkg);
		n++;
		app_rule *to = pol_app_find(pkg);
		if (!to) {
			snprintf(a->pkg, sizeof a->pkg, "%s", pkg);
			a->uid_gen = 0;
			continue;
		}
		if (a->has_def && (!to->has_def || act_rank(a->def) > act_rank(to->def))) {
			to->def = a->def;
			to->has_def = 1;
		}
		if (!to->label[0])
			snprintf(to->label, sizeof to->label, "%s", a->label);
		for (int h = 0; h < a->nhosts; h++)
			host_merge(to, &a->hosts[h]);
		app_remove(i);
	}
	for (int i = 0; i < g_pol.n_ipr; i++) {
		ip_rule *r = &g_pol.ipr[i];
		uint32_t uid = raw_ip_uid(r);
		const char *pkg = uid >= NG_FIRST_APP_UID && uid < NG_UID_SYS
		                          ? pol_pkg_of_uid(uid) : NULL;
		if (!pkg)
			continue;
		snprintf(r->pkg, sizeof r->pkg, "%s", pkg);
		r->uid = NG_UID_NONE;
		n++;
	}
	return n;
}

/* Compare the package list with the owners on record. Returns OWN_RULES if
 * rules were bound or dropped, OWN_REUSED if a uid went to another app. The
 * caller saves what changed first and the record last (pol_owners_save), so
 * an interrupted change is found again. */
int pol_owners_sync(void)
{
	int rc = 0, n = 0;
	if (!n_pkgmap)
		return 0; /* no list: nothing is known about any uid */
	owners_load();
	for (int i = 0; i < n_pkgmap; i++) {
		uint32_t uid = pkgmap[i].uid;
		if (uid < NG_FIRST_APP_UID || pol_pkg_of_uid(uid) != pkgmap[i].pkg)
			continue; /* each uid once */
		const char *old = NULL;
		int same = 0;
		for (int k = 0; k < n_own && !same; k++)
			if (own[k].uid == uid) {
				old = own[k].pkg;
				same = pol_uid_of(old) == uid;
			}
		if (same || !own_known)
			continue;
		/* without an old owner: a rule for a uid nobody had */
		int dropped = raw_drop(uid);
		if (dropped)
			rc |= OWN_RULES;
		if (!old) {
			if (dropped)
				ng_log("owners: uid %u is now %s: %d rule(s) made for the bare uid dropped",
				       uid, pkgmap[i].pkg, dropped);
			continue;
		}
		rc |= OWN_REUSED;
		hist_forget(uid);
		mon_forget(uid);
		comp_forget_app(uid);
		ng_log("owners: uid %u went from %s to %s: %d rule(s) of the uid dropped, "
		       "history cleared", uid, old, pkgmap[i].pkg, dropped);
	}
	owner_e *now = calloc((size_t)(n_pkgmap + n_own), sizeof *now);
	if (now) {
		for (int i = 0; i < n_pkgmap; i++)
			if (pkgmap[i].uid >= NG_FIRST_APP_UID) {
				now[n].uid = pkgmap[i].uid;
				memcpy(now[n++].pkg, pkgmap[i].pkg, sizeof now[0].pkg);
			}
		for (int k = 0; k < n_own; k++)
			if (!pol_pkg_of_uid(own[k].uid))
				now[n++] = own[k];
		free(own);
		own = now;
		n_own = n;
		own_known = 1;
	}
	own_synced = 1;
	if (raw_bind())
		rc |= OWN_RULES;
	return rc;
}

/* a request names an app by uid: the package it stands for, else as given */
const char *pol_canon_pkg(const char *pkg)
{
	uint32_t uid = pkg ? raw_uid(pkg) : NG_UID_NONE;
	const char *p = uid >= NG_FIRST_APP_UID && uid < NG_UID_SYS
	                        ? pol_pkg_of_uid(uid) : NULL;
	return p ? p : pkg;
}

/* ---------- matching ---------- */
/* normalize a user-entered domain: lowercase, strip "*." and trailing
 * dots; "=" prefix (exact) is kept. Returns 0 if usable. */
int pol_norm_host(const char *in, char *out, size_t n)
{
	int exact = 0;
	while (*in == ' ')
		in++;
	if (*in == '=') {
		exact = 1;
		in++;
	}
	if (!strncmp(in, "*.", 2))
		in += 2;
	size_t k = 0;
	if (exact && k + 1 < n)
		out[k++] = '=';
	for (; *in && *in != ' ' && k + 1 < n; in++) {
		unsigned char c = (unsigned char)*in;
		if (isupper(c))
			c = (unsigned char)tolower(c);
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_'))
			return -1;
		out[k++] = (char)c;
	}
	while (k > (size_t)exact && out[k - 1] == '.')
		k--;
	out[k] = 0;
	if (k <= (size_t)exact || out[exact] == '.')
		return -1;
	return 0;
}

int host_rule_match(const host_rule *hr, const char *name)
{
	size_t nl = strlen(name);
	if (hr->pattern[0] == '=')
		return hr->pattern[1] && !strcasecmp(hr->pattern + 1, name);
	size_t dl = strlen(hr->pattern);
	if (!dl)
		return 0;
	if (nl == dl)
		return !strcasecmp(hr->pattern, name);
	if (nl > dl && name[nl - dl - 1] == '.')
		return !strcasecmp(hr->pattern, name + nl - dl);
	return 0;
}

/* Most specific enabled host rule for (uid, name): the all-apps "*"
 * blocklist (deny only) beats everything, then the uid's own rules beat
 * the "system" bucket, exact beats suffix, longer suffix beats shorter,
 * deny beats allow on a tie. */
int pol_match_dns(uint32_t uid, const char *qname, enum rule_action *act,
                  uint32_t *rule_id)
{
	host_rule *best = NULL;
	long best_score = -1;
	long long now = now_ms();
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		long base;
		int global = 0;
		if (!strcmp(a->pkg, "*")) {
			/* all-apps DNS blocklist: matches every uid and outranks
			 * any per-uid or system rule, so a listed domain is denied
			 * even for apps in Allow-all mode */
			base = 2000000L;
			global = 1;
		} else if (!strcmp(a->pkg, "system")) {
			if (uid >= NG_FIRST_APP_UID)
				continue;
			base = 0;
		} else {
			if (pol_app_uid(a) != uid)
				continue;
			base = 1000000L;
		}
		for (int h = 0; h < a->nhosts; h++) {
			host_rule *hr = &a->hosts[h];
			if (!hr->enabled || (hr->expires_ms && hr->expires_ms < now))
				continue;
			if (global && hr->action != ACT_DENY)
				continue; /* the blocklist only denies */
			if (!host_rule_match(hr, qname))
				continue;
			long score = base +
			             (hr->pattern[0] == '=' ? 500000L : 0) +
			             (long)strlen(hr->pattern) * 2 +
			             (hr->action != ACT_ALLOW ? 1 : 0);
			if (score > best_score) {
				best_score = score;
				best = hr;
			}
		}
	}
	if (!best)
		return 0;
	*act = best->action;
	*rule_id = best->rule_id;
	return 1;
}

host_rule *pol_find_host(uint32_t rule_id, app_rule **owner)
{
	if (!rule_id)
		return NULL;
	for (int i = 0; i < g_pol.n_apps; i++)
		for (int h = 0; h < g_pol.apps[i].nhosts; h++)
			if (g_pol.apps[i].hosts[h].rule_id == rule_id) {
				if (owner)
					*owner = &g_pol.apps[i];
				return &g_pol.apps[i].hosts[h];
			}
	return NULL;
}

ip_rule *pol_find_ip(uint32_t rule_id)
{
	if (!rule_id)
		return NULL;
	for (int i = 0; i < g_pol.n_ipr; i++)
		if (g_pol.ipr[i].rule_id == rule_id)
			return &g_pol.ipr[i];
	return NULL;
}

/* does `addr` (network order, 4 or 16 bytes) fall inside the rule's prefix */
int pol_ip_in_rule(const ip_rule *r, int fam, const void *addr)
{
	if (r->fam != fam)
		return 0;
	const uint8_t *a = addr, *b = fam == 4 ? (const uint8_t *)&r->ip4 : r->ip6;
	int bits = r->prefix, full = bits / 8, rem = bits % 8;
	if (memcmp(a, b, (size_t)full))
		return 0;
	if (!rem)
		return 1;
	uint8_t m = (uint8_t)(0xff << (8 - rem));
	return (a[full] & m) == (b[full] & m);
}

/* The ip rule the hooks consult for {uid, addr} (ng_policy order): the
 * app's own rules before uid-wildcard ones, the longest prefix inside a
 * scope (an exact address is the longest); on a tie the later rule wins,
 * as it overwrites the same map key. Port and proto are not considered. */
ip_rule *pol_ip_cover(uint32_t uid, int fam, const void *addr)
{
	long long now = now_ms();
	uint32_t scope[2] = { uid, NG_UID_ANY };
	for (int s = 0; s < 2; s++) {
		ip_rule *best = NULL;
		for (int i = 0; i < g_pol.n_ipr; i++) {
			ip_rule *r = &g_pol.ipr[i];
			if (!r->enabled || r->action == ACT_ASK ||
			    (r->expires_ms && r->expires_ms < now) ||
			    pol_ip_rule_uid(r) != scope[s] || !pol_ip_in_rule(r, fam, addr))
				continue;
			if (!best || r->prefix >= best->prefix)
				best = r;
		}
		if (best)
			return best;
	}
	return NULL;
}

/* uid an ip rule applies to (NG_UID_ANY for wildcard rows) */
uint32_t pol_ip_rule_uid(const ip_rule *r)
{
	uint32_t uid = r->uid;
	if (uid == NG_UID_NONE && r->pkg[0])
		uid = pol_uid_of(r->pkg);
	if (uid == NG_UID_NONE && r->pkg[0])
		return NG_UID_NONE; /* pkg not installed: rule dormant */
	if (uid == NG_UID_NONE)
		uid = NG_UID_ANY;
	return uid;
}

static int g_dirty; /* plane state changed (disable/consume): rebuild soon */
int pol_take_dirty(void)
{
	int d = g_dirty;
	g_dirty = 0;
	return d;
}
void pol_mark_dirty(void) { g_dirty = 1; }

void pol_note_hits(uint32_t rule_id, uint32_t n)
{
	long long now = now_ms();
	host_rule *hr = pol_find_host(rule_id, NULL);
	if (hr) {
		hr->hits += n;
		hr->last_hit_ms = now;
		if (hr->enabled && hr->once_hits && hr->hits >= hr->once_hits) {
			hr->enabled = 0;
			g_dirty = 1;
		}
		return;
	}
	ip_rule *r = pol_find_ip(rule_id);
	if (r) {
		r->hits += n;
		r->last_hit_ms = now;
		if (r->enabled && r->once_hits && r->hits >= r->once_hits) {
			r->enabled = 0;
			g_dirty = 1;
		}
	}
}

/* ---------- load ---------- */
static void pol_free_all(void)
{
	for (int i = 0; i < g_pol.n_apps; i++)
		app_free(&g_pol.apps[i]);
}

static void pol_defaults(void)
{
	pol_free_all();
	memset(&g_pol, 0, sizeof g_pol);
	g_pol.mode_enforce = 1;
	g_pol.app_default = ACT_DENY;
	g_pol.prompt_timeout_ms = 60000;
	g_pol.on_timeout_allow = 0;
	g_pol.dns_open_default = 1;
	g_pol.learn_floor_s = NG_LEARN_FLOOR_DEFAULT_S;
	g_pol.cache_ttl_floor = 60;
	g_pol.viz_retention_s = VIZ_RETENTION_DEFAULT;
	g_pol.viz_capture = VIZ_CAP_AUTO;
	g_pol.notify = NOTIFY_ALL;
	g_pol.status_card = 1;
	g_pol.next_rule_id = 1;
}

static int parse_dest(const char *dst, ip_rule *ir)
{
	char tmp[64];
	snprintf(tmp, sizeof tmp, "%s", dst);
	char *slash = strchr(tmp, '/');
	int plen = -1;
	if (slash) {
		*slash = 0;
		plen = atoi(slash + 1);
	}
	if (!str2ip4(tmp, &ir->ip4)) {
		ir->fam = 4;
		if (plen < 0 || plen > 32)
			plen = 32;
	} else if (!str2ip6(tmp, ir->ip6)) {
		ir->fam = 6;
		if (plen < 0 || plen > 128)
			plen = 128;
	} else {
		return -1;
	}
	ir->prefix = (uint8_t)plen;
	return 0;
}

/* ids: keep stored ids when present and unique; number the rest after */
static int id_taken(uint32_t id)
{
	return pol_find_host(id, NULL) || pol_find_ip(id);
}

static void host_from_json(host_rule *hr, jval *h)
{
	char norm[192];
	const char *pat = jstr(h, "host");
	if (pol_norm_host(pat, norm, sizeof norm) == 0)
		snprintf(hr->pattern, sizeof hr->pattern, "%s", norm);
	else
		snprintf(hr->pattern, sizeof hr->pattern, "%s", pat);
	hr->exact = hr->pattern[0] == '=';
	hr->action = s2act(jstr(h, "action"));
	hr->proto = (uint8_t)jnum(h, "proto", 0);
	hr->port = (uint16_t)jnum(h, "port", 0);
	hr->expires_ms = (long long)jnum(h, "expires_ms", 0);
	hr->enabled = jbool(h, "enabled", 1);
	hr->once_hits = (uint32_t)jnum(h, "once_hits", 0);
	hr->hits = (uint32_t)jnum(h, "hits", 0);
	hr->last_hit_ms = (long long)jnum(h, "last_hit_ms", 0);
	hr->created_ms = (long long)jnum(h, "created_ms", 0);
	const char *hd = jstr(h, "desc");
	if (hd)
		snprintf(hr->desc, sizeof hr->desc, "%s", hd);
}

static int g_left_out; /* rules the last load could not place */
int pol_left_out(void) { return g_left_out; }

static int pol_load_buf(const char *buf, size_t len)
{
	jval *root = json_parse(buf, len);
	if (!root || root->kind != 'O') {
		json_free(root);
		ng_log("pol: parse error in policy");
		return -1;
	}
	int version = (int)jnum(root, "version", 3);
	const char *mode = jstr(root, "mode");
	g_pol.mode_enforce = !mode || strcmp(mode, "monitor");
	g_pol.app_default = s2act(jstr(root, "default"));
	if (g_pol.app_default == ACT_KILL)
		g_pol.app_default = ACT_DENY;
	g_pol.prompt_timeout_ms = (int)jnum(root, "prompt_timeout_ms", 60000);
	g_pol.on_timeout_allow = jbool(root, "on_timeout_allow", 0);
	g_pol.cache_ttl_floor = (long long)jnum(root, "cache_ttl_floor", 60);
	g_pol.dns_open_default = jbool(root, "dns_open_default", 1);
	g_pol.learn_floor_s = (long long)jnum(root, "learn_floor_s",
	                                      NG_LEARN_FLOOR_DEFAULT_S);
	g_pol.viz_retention_s = (int)jnum(root, "viz_retention_s",
	                                  VIZ_RETENTION_DEFAULT);
	int cap = viz_cap_parse(jstr(root, "viz_capture"));
	g_pol.viz_capture = cap < 0 ? VIZ_CAP_AUTO : cap;
	int nt = notify_parse(jstr(root, "notify"));
	g_pol.notify = nt < 0 ? NOTIFY_ALL : nt;
	g_pol.status_card = jbool(root, "status_card", 1);

	g_pol.upstream_network = jbool(root, "upstream_network", 0);
	jval *ups = jobj_get(root, "upstream_dns");
	if (ups && ups->kind == 'A') {
		for (jval *v = ups->child; v && g_pol.n_upstream < NG_MAX_UPSTREAM; v = v->next)
			if (v->kind == 'S' && v->str && v->str[0]) {
				snprintf(g_pol.upstream[g_pol.n_upstream],
				         sizeof g_pol.upstream[0], "%s", v->str);
				g_pol.n_upstream++;
			}
	}

	/* pass 1: rules with their stored ids (0 = assign later) */
	jval *apps = jobj_get(root, "apps");
	if (apps && apps->kind == 'A') {
		for (jval *a = apps->child; a; a = a->next) {
			if (a->kind != 'O')
				continue;
			const char *pkg = jstr(a, "pkg");
			if (!pkg || !pkg[0])
				continue;
			app_rule *ar = app_add(pkg);
			if (!ar)
				continue;
			const char *act = jstr(a, "action");
			enum rule_action pa;
			if (act && !pol_parse_act(act, &pa)) {
				ar->def = pa;
				ar->has_def = 1;
			}
			const char *lab = jstr(a, "label");
			if (lab)
				snprintf(ar->label, sizeof ar->label, "%s", lab);
			jval *hs = jobj_get(a, "hosts");
			if (!hs || hs->kind != 'A')
				continue;
			for (jval *h = hs->child; h; h = h->next) {
				if (h->kind != 'O' || !jstr(h, "host"))
					continue;
				uint32_t id = (uint32_t)jnum(h, "rule_id", 0);
				if (id && id_taken(id))
					id = 0;
				host_rule *hr = host_add(ar);
				if (!hr)
					break;
				host_from_json(hr, h);
				hr->rule_id = id;
			}
		}
	}
	jval *ips = jobj_get(root, "ip_rules");
	if (ips && ips->kind == 'A') {
		for (jval *r = ips->child; r && g_pol.n_ipr < NG_MAX_IPRULES; r = r->next) {
			if (r->kind != 'O' || !jstr(r, "dest"))
				continue;
			ip_rule *ir = &g_pol.ipr[g_pol.n_ipr];
			memset(ir, 0, sizeof *ir);
			if (parse_dest(jstr(r, "dest"), ir) < 0)
				continue;
			const char *pkg = jstr(r, "pkg");
			if (pkg)
				snprintf(ir->pkg, sizeof ir->pkg, "%s", pkg);
			double u = jnum(r, "uid", -1);
			ir->uid = (u < 0 || u >= 4294967295.0) ? NG_UID_NONE : (uint32_t)u;
			if (ir->uid == NG_UID_ANY)
				ir->uid = NG_UID_NONE;
			ir->proto = (uint8_t)jnum(r, "proto", 0);
			ir->port = (uint16_t)jnum(r, "port", 0);
			ir->action = s2act(jstr(r, "action"));
			ir->expires_ms = (long long)jnum(r, "expires_ms", 0);
			ir->enabled = jbool(r, "enabled", 1);
			ir->once_hits = (uint32_t)jnum(r, "once_hits", 0);
			ir->hits = (uint32_t)jnum(r, "hits", 0);
			ir->last_hit_ms = (long long)jnum(r, "last_hit_ms", 0);
			ir->created_ms = (long long)jnum(r, "created_ms", 0);
			const char *rd = jstr(r, "desc");
			if (rd)
				snprintf(ir->desc, sizeof ir->desc, "%s", rd);
			uint32_t id = (uint32_t)jnum(r, "rule_id", 0);
			ir->rule_id = (id && !id_taken(id)) ? id : 0;
			g_pol.n_ipr++;
		}
	}
	json_free(root);

	/* pass 2: next id after the highest stored one; number the rest */
	uint32_t maxid = 0;
	for (int i = 0; i < g_pol.n_apps; i++)
		for (int h = 0; h < g_pol.apps[i].nhosts; h++)
			if (g_pol.apps[i].hosts[h].rule_id > maxid)
				maxid = g_pol.apps[i].hosts[h].rule_id;
	for (int i = 0; i < g_pol.n_ipr; i++)
		if (g_pol.ipr[i].rule_id > maxid)
			maxid = g_pol.ipr[i].rule_id;
	g_pol.next_rule_id = maxid + 1;
	for (int i = 0; i < g_pol.n_apps; i++)
		for (int h = 0; h < g_pol.apps[i].nhosts; h++)
			if (!g_pol.apps[i].hosts[h].rule_id)
				g_pol.apps[i].hosts[h].rule_id = g_pol.next_rule_id++;
	for (int i = 0; i < g_pol.n_ipr; i++)
		if (!g_pol.ipr[i].rule_id)
			g_pol.ipr[i].rule_id = g_pol.next_rule_id++;

	g_left_out = 0;
	if (own_synced) { /* else pol_owners_sync() does it, after its check */
		if (version < 3)
			g_left_out = raw_leave_out();
		raw_bind();
	}

	ng_log("pol: loaded mode=%s default=%s apps=%d iprules=%d next_id=%u",
	       g_pol.mode_enforce ? "enforce" : "monitor",
	       pol_act_name(g_pol.app_default), g_pol.n_apps, g_pol.n_ipr,
	       g_pol.next_rule_id);
	return 0;
}

int pol_load(const char *path)
{
	char *buf;
	size_t len;
	pol_defaults();
	if (n_pkgmap == 0)
		pol_rescan_pkgs();
	if (read_file(path, &buf, &len) < 0) {
		ng_log("pol: no policy at %s, defaults", path);
		return -1;
	}
	int rc = pol_load_buf(buf, len);
	free(buf);
	if (rc < 0)
		pol_defaults();
	return rc;
}

int pol_import_json(const char *json, size_t len, char *err, size_t errl)
{
	jval *probe = json_parse(json, len);
	int ok = probe && probe->kind == 'O';
	json_free(probe);
	if (!ok) {
		snprintf(err, errl, "parse error (expect full policy dump format)");
		return -1;
	}
	pol_defaults();
	return pol_load_buf(json, len) == 0 ? 0 : -1;
}

/* ---------- save ---------- */
static void dump_host(sbuf *o, const host_rule *hr)
{
	sb_puts(o, "{ \"host\": \"");
	sb_putsz(o, hr->pattern);
	sb_printf(o, "\", \"action\": \"%s\", \"rule_id\": %u",
	          pol_act_name(hr->action), hr->rule_id);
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
	if (hr->created_ms)
		sb_printf(o, ", \"created_ms\": %lld", hr->created_ms);
	if (hr->desc[0]) {
		sb_puts(o, ", \"desc\": \"");
		sb_putsz(o, hr->desc);
		sb_puts(o, "\"");
	}
	sb_puts(o, " }");
}

void pol_ip_dest_str(const ip_rule *r, char *out, size_t n)
{
	char ab[64];
	if (r->fam == 4)
		ip4str(r->ip4, ab);
	else
		ip6str(r->ip6, ab);
	if (r->prefix != (r->fam == 4 ? 32 : 128))
		snprintf(out, n, "%s/%u", ab, r->prefix);
	else
		snprintf(out, n, "%s", ab);
}

void pol_dump_ip_rule(sbuf *o, const ip_rule *r)
{
	char dst[80];
	pol_ip_dest_str(r, dst, sizeof dst);
	sb_printf(o, "{ \"dest\": \"%s\", \"action\": \"%s\", \"rule_id\": %u",
	          dst, pol_act_name(r->action), r->rule_id);
	if (r->uid != NG_UID_NONE)
		sb_printf(o, ", \"uid\": %u", r->uid);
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
	if (r->created_ms)
		sb_printf(o, ", \"created_ms\": %lld", r->created_ms);
	if (r->desc[0]) {
		sb_puts(o, ", \"desc\": \"");
		sb_putsz(o, r->desc);
		sb_puts(o, "\"");
	}
	sb_puts(o, " }");
}

void pol_dump_host_rule(sbuf *o, const host_rule *hr) { dump_host(o, hr); }

void pol_json_dump(sbuf *o)
{
	sb_puts(o, "{\n  \"version\": 3,\n");
	sb_printf(o, "  \"mode\": \"%s\",\n  \"default\": \"%s\",\n",
	          g_pol.mode_enforce ? "enforce" : "monitor",
	          pol_act_name(g_pol.app_default));
	sb_printf(o, "  \"prompt_timeout_ms\": %d,\n  \"on_timeout_allow\": %s,\n",
	          g_pol.prompt_timeout_ms,
	          g_pol.on_timeout_allow ? "true" : "false");
	sb_printf(o, "  \"notify\": \"%s\",\n  \"status_card\": %s,\n",
	          notify_name(g_pol.notify), g_pol.status_card ? "true" : "false");
	sb_printf(o, "  \"dns_open_default\": %s,\n  \"learn_floor_s\": %lld,\n"
	             "  \"cache_ttl_floor\": %lld,\n  \"viz_retention_s\": %d,\n"
	             "  \"viz_capture\": \"%s\",\n",
	          g_pol.dns_open_default ? "true" : "false",
	          g_pol.learn_floor_s, g_pol.cache_ttl_floor, g_pol.viz_retention_s,
	          viz_cap_name(g_pol.viz_capture));
	sb_puts(o, "  \"upstream_dns\": [");
	for (int i = 0; i < g_pol.n_upstream; i++) {
		sb_puts(o, i ? ", \"" : "\"");
		sb_putsz(o, g_pol.upstream[i]);
		sb_puts(o, "\"");
	}
	sb_printf(o, "],\n  \"upstream_network\": %s,\n  \"apps\": [\n",
	          g_pol.upstream_network ? "true" : "false");
	int first = 1;
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		if (!a->has_def && !a->nhosts && !a->label[0])
			continue;
		sb_puts(o, first ? "    { \"pkg\": \"" : "   ,{ \"pkg\": \"");
		first = 0;
		sb_putsz(o, a->pkg);
		sb_puts(o, "\"");
		if (a->has_def)
			sb_printf(o, ", \"action\": \"%s\"", pol_act_name(a->def));
		if (a->label[0]) {
			sb_puts(o, ", \"label\": \"");
			sb_putsz(o, a->label);
			sb_puts(o, "\"");
		}
		if (a->nhosts) {
			sb_puts(o, ", \"hosts\": [\n");
			for (int h = 0; h < a->nhosts; h++) {
				sb_puts(o, h ? "       ," : "        ");
				dump_host(o, &a->hosts[h]);
				sb_puts(o, "\n");
			}
			sb_puts(o, "      ]");
		}
		sb_puts(o, " }\n");
	}
	sb_puts(o, "  ],\n  \"ip_rules\": [\n");
	for (int i = 0; i < g_pol.n_ipr; i++) {
		sb_puts(o, i ? "   ," : "    ");
		pol_dump_ip_rule(o, &g_pol.ipr[i]);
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
 * {"pkg":"com.x","action":"allow|deny|ask|kill|default"}         app mode
 * {"pkg":"com.x","host":"example.com","action":"allow",
 *  "port":0,"proto":0,"ttl_ms":0,"once_hits":0,"desc":"..."}      host rule
 * {"pkg"|"uid":N,"dest":"1.2.3.4[/24]","action":"allow",...}     ip rule
 * A rule identical in (app, pattern|dest, proto, port) is updated in
 * place (keeps its id and statistics) instead of being duplicated.
 * *id_out = the created/updated rule id (0 for app-mode changes). */
int pol_add_rule_json(const char *json, size_t len, char *err, size_t errl,
                      uint32_t *id_out)
{
	jval *r = json_parse(json, len);
	uint32_t dummy;
	if (!id_out)
		id_out = &dummy;
	*id_out = 0;
	if (!r || r->kind != 'O') {
		json_free(r);
		snprintf(err, errl, "bad json");
		return -1;
	}
	const char *pkg = jstr(r, "pkg");
	const char *host = jstr(r, "host");
	const char *dest = jstr(r, "dest");
	const char *action = jstr(r, "action");
	enum rule_action act = ACT_DENY;
	long long now = now_ms();
	int rc = -1;

	if (pkg && !pkg[0])
		pkg = NULL;
	pkg = pol_canon_pkg(pkg);
	if (pkg && !strcmp(pkg, "*")) {
		/* "*" is the all-apps DNS blocklist: a domain (host), deny only */
		if (!host || dest) {
			snprintf(err, errl, "\"*\" blocks a domain for all apps: "
			         "give a host, not an address or a mode");
			goto out;
		}
		if (action && strcmp(action, "deny")) {
			snprintf(err, errl, "the all-apps blocklist only denies");
			goto out;
		}
	}
	if (pkg && !host && !dest) {
		app_rule *a = app_add(pkg);
		if (!a) {
			snprintf(err, errl, "app table full");
		} else if (action && !strcmp(action, "default")) {
			a->has_def = 0;
			rc = 0;
		} else if (pol_parse_act(action, &act) < 0) {
			snprintf(err, errl, "bad action");
		} else if (!strcmp(pkg, "system") &&
		           act != ACT_ALLOW && act != ACT_DENY) {
			/* privileged uids are never held or killed by mode:
			 * the bucket is either open or rule-listed */
			snprintf(err, errl, "system services: mode allow or deny");
		} else {
			a->def = act;
			a->has_def = 1;
			rc = 0;
		}
		goto out;
	}
	if (pol_parse_act(action, &act) < 0 || act == ACT_KILL) {
		snprintf(err, errl, "bad action (allow|deny|ask)");
		goto out;
	}
	long long ttl = (long long)jnum(r, "ttl_ms", 0);
	long long exp = (long long)jnum(r, "expires_ms", 0);
	if (ttl > 0)
		exp = now + ttl;
	if (host) {
		char norm[192];
		if (!pkg) {
			snprintf(err, errl, "host rule needs pkg");
			goto out;
		}
		if (pol_norm_host(host, norm, sizeof norm) < 0) {
			snprintf(err, errl, "bad host pattern");
			goto out;
		}
		app_rule *a = app_add(pkg);
		if (!a) {
			snprintf(err, errl, "app table full");
			goto out;
		}
		uint8_t proto = (uint8_t)jnum(r, "proto", 0);
		uint16_t port = (uint16_t)jnum(r, "port", 0);
		host_rule *hr = NULL;
		for (int h = 0; h < a->nhosts; h++)
			if (!strcmp(a->hosts[h].pattern, norm) &&
			    a->hosts[h].proto == proto && a->hosts[h].port == port)
				hr = &a->hosts[h];
		if (!hr) {
			hr = host_add(a);
			if (!hr) {
				snprintf(err, errl, "too many hosts for this app");
				goto out;
			}
			snprintf(hr->pattern, sizeof hr->pattern, "%s", norm);
			hr->exact = norm[0] == '=';
			hr->proto = proto;
			hr->port = port;
			hr->rule_id = g_pol.next_rule_id++;
			hr->created_ms = now;
		}
		hr->action = act;
		hr->expires_ms = exp;
		hr->enabled = jbool(r, "enabled", 1);
		hr->once_hits = (uint32_t)jnum(r, "once_hits", 0);
		if (hr->once_hits && hr->hits >= hr->once_hits)
			hr->hits = 0; /* re-armed one-shot */
		const char *d = jstr(r, "desc");
		if (d)
			snprintf(hr->desc, sizeof hr->desc, "%s", d);
		*id_out = hr->rule_id;
		rc = 0;
		goto out;
	}
	if (dest) {
		ip_rule tmp;
		memset(&tmp, 0, sizeof tmp);
		if (pkg && !strcmp(pkg, "system")) {
			/* the bucket has no uid of its own; a pkg-bound row
			 * would stay dormant forever */
			snprintf(err, errl, "address rules for system services "
			         "need a uid (the bucket takes domain rules)");
			goto out;
		}
		if (parse_dest(dest, &tmp) < 0) {
			snprintf(err, errl, "bad dest");
			goto out;
		}
		double u = jnum(r, "uid", -1);
		tmp.uid = (u < 0 || u >= 4294967295.0) ? NG_UID_NONE : (uint32_t)u;
		if (tmp.uid == NG_UID_ANY)
			tmp.uid = NG_UID_NONE;
		if (tmp.uid >= NG_FIRST_APP_UID && tmp.uid < NG_UID_SYS &&
		    pol_pkg_of_uid(tmp.uid)) {
			pkg = pol_pkg_of_uid(tmp.uid);
			tmp.uid = NG_UID_NONE;
		}
		if (pkg)
			snprintf(tmp.pkg, sizeof tmp.pkg, "%s", pkg);
		tmp.proto = (uint8_t)jnum(r, "proto", 0);
		tmp.port = (uint16_t)jnum(r, "port", 0);
		ip_rule *ir = NULL;
		for (int i = 0; i < g_pol.n_ipr; i++) {
			ip_rule *x = &g_pol.ipr[i];
			if (x->fam == tmp.fam && x->prefix == tmp.prefix &&
			    x->uid == tmp.uid && !strcmp(x->pkg, tmp.pkg) &&
			    x->proto == tmp.proto && x->port == tmp.port &&
			    (tmp.fam == 4 ? x->ip4 == tmp.ip4
			                  : !memcmp(x->ip6, tmp.ip6, 16)))
				ir = x;
		}
		if (!ir) {
			if (g_pol.n_ipr >= NG_MAX_IPRULES) {
				snprintf(err, errl, "ip rule table full");
				goto out;
			}
			ir = &g_pol.ipr[g_pol.n_ipr++];
			*ir = tmp;
			ir->rule_id = g_pol.next_rule_id++;
			ir->created_ms = now;
		}
		ir->action = act;
		ir->expires_ms = exp;
		ir->enabled = jbool(r, "enabled", 1);
		ir->once_hits = (uint32_t)jnum(r, "once_hits", 0);
		if (ir->once_hits && ir->hits >= ir->once_hits)
			ir->hits = 0;
		const char *d = jstr(r, "desc");
		if (d)
			snprintf(ir->desc, sizeof ir->desc, "%s", d);
		*id_out = ir->rule_id;
		rc = 0;
		goto out;
	}
	snprintf(err, errl, "need pkg (+host) or dest");
out:
	json_free(r);
	if (rc == 0) {
		g_dirty = 1;
		pol_apply_bpf();
	}
	return rc;
}

int pol_patch_rule_json(const char *json, size_t len, char *err, size_t errl)
{
	jval *r = json_parse(json, len);
	if (!r) { snprintf(err, errl, "bad json"); return -1; }
	uint32_t id = (uint32_t)jnum(r, "rule_id", 0);
	app_rule *owner = NULL;
	host_rule *hr = pol_find_host(id, &owner);
	ip_rule *ir = hr ? NULL : pol_find_ip(id);
	if (!hr && !ir) {
		json_free(r);
		snprintf(err, errl, "rule_id not found");
		return -1;
	}
	const char *d = jstr(r, "desc");
	double v;
	int en;
	enum rule_action act;
	const char *as = jstr(r, "action");
	if (as && (pol_parse_act(as, &act) < 0 || act == ACT_KILL)) {
		json_free(r);
		snprintf(err, errl, "bad action");
		return -1;
	}
	long long *exp = hr ? &hr->expires_ms : &ir->expires_ms;
	uint32_t *once = hr ? &hr->once_hits : &ir->once_hits;
	uint32_t *hits = hr ? &hr->hits : &ir->hits;
	int *enabled = hr ? &hr->enabled : &ir->enabled;
	char *desc = hr ? hr->desc : ir->desc;
	if (d)
		snprintf(desc, 96, "%s", d);
	if ((v = jnum(r, "expires_ms", -1)) != -1)
		*exp = (long long)v;
	if ((v = jnum(r, "ttl_ms", -1)) > 0)
		*exp = now_ms() + (long long)v;
	if ((v = jnum(r, "once_hits", -1)) != -1) {
		*once = (uint32_t)v;
		if (*once)
			*hits = 0;
	}
	if ((en = jbool(r, "enabled", -1)) != -1)
		*enabled = en;
	if (as) {
		if (hr) {
			if (owner && !strcmp(owner->pkg, "*") && act != ACT_DENY) {
				json_free(r);
				snprintf(err, errl, "the all-apps blocklist only denies");
				return -1;
			}
			hr->action = act;
		} else
			ir->action = act;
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

static int del_host_by_id(uint32_t id, const char *pkg_or_null)
{
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		if (pkg_or_null && strcmp(a->pkg, pkg_or_null))
			continue;
		for (int h = 0; h < a->nhosts; h++) {
			if (a->hosts[h].rule_id != id)
				continue;
			a->hosts[h] = a->hosts[a->nhosts - 1];
			a->nhosts--;
			if (!a->nhosts && !a->has_def && !a->label[0])
				app_remove(i);
			return 0;
		}
	}
	return -1;
}

static int del_ip_by_id(uint32_t id)
{
	for (int i = 0; i < g_pol.n_ipr; i++) {
		if (g_pol.ipr[i].rule_id == id) {
			g_pol.ipr[i] = g_pol.ipr[g_pol.n_ipr - 1];
			g_pol.n_ipr--;
			return 0;
		}
	}
	return -1;
}

/* id_spec: "id:<n>" | "app:<pkg>" | "host:<pkg>:<id>" | "ip:<id>" */
int pol_del_rule(const char *spec, char *err, size_t errl)
{
	int rc = -1;
	if (!strncmp(spec, "app:", 4)) {
		/* the app's mode and all its host rules */
		app_rule *a = pol_app_find(pol_canon_pkg(spec + 4));
		if (a) {
			app_remove((int)(a - g_pol.apps));
			rc = 0;
		} else {
			snprintf(err, errl, "app not found");
		}
	} else if (!strncmp(spec, "host:", 5)) {
		const char *colon = strrchr(spec + 5, ':');
		char pkg[128];
		if (!colon) {
			snprintf(err, errl, "host:<pkg>:<id>");
			return -1;
		}
		size_t l = (size_t)(colon - (spec + 5));
		if (l >= sizeof pkg)
			l = sizeof pkg - 1;
		memcpy(pkg, spec + 5, l);
		pkg[l] = 0;
		rc = del_host_by_id((uint32_t)strtoul(colon + 1, NULL, 10), pkg);
		if (rc)
			snprintf(err, errl, "rule not found");
	} else if (!strncmp(spec, "ip:", 3)) {
		rc = del_ip_by_id((uint32_t)strtoul(spec + 3, NULL, 10));
		if (rc)
			snprintf(err, errl, "rule not found");
	} else if (!strncmp(spec, "id:", 3)) {
		uint32_t id = (uint32_t)strtoul(spec + 3, NULL, 10);
		rc = del_host_by_id(id, NULL);
		if (rc)
			rc = del_ip_by_id(id);
		if (rc)
			snprintf(err, errl, "rule not found");
	} else {
		snprintf(err, errl, "bad spec");
	}
	if (rc == 0) {
		g_dirty = 1;
		pol_apply_bpf();
	}
	return rc;
}

/* window rules: drop when their time is up */
void pol_sweep(void)
{
	long long now = now_ms();
	int ch = 0;
	for (int i = g_pol.n_apps - 1; i >= 0; i--) {
		app_rule *a = &g_pol.apps[i];
		for (int h = a->nhosts - 1; h >= 0; h--) {
			if (a->hosts[h].expires_ms && a->hosts[h].expires_ms < now) {
				a->hosts[h] = a->hosts[a->nhosts - 1];
				a->nhosts--;
				ch = 1;
			}
		}
		if (!a->nhosts && !a->has_def && !a->label[0])
			app_remove(i);
	}
	for (int i = g_pol.n_ipr - 1; i >= 0; i--) {
		if (g_pol.ipr[i].expires_ms && g_pol.ipr[i].expires_ms < now) {
			g_pol.ipr[i] = g_pol.ipr[g_pol.n_ipr - 1];
			g_pol.n_ipr--;
			ch = 1;
		}
	}
	plane_sweep();
	if (ch) {
		g_dirty = 1;
		pol_apply_bpf();
	}
}
