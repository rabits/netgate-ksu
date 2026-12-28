/* SPDX-License-Identifier: GPL-2.0
 * route.c — API methods (unix socket / `netgated ctl`, WebUI via ksu.exec).
 *
 * Bodies are JSON objects; the legacy "key=value" form is still accepted
 * by monitor/monitor.agg. Replies are JSON objects with "ok".
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <unistd.h>


daemon_state g_d = {
	.policy_path = NG_RUNDIR "/policy.json",
	.desired_path = NG_RUNDIR "/desired.json",
};

void policy_changed(int rebuild_fw)
{
	pol_save(g_d.policy_path);
	if (rebuild_fw)
		fw_rebuild(g_pol.mode_enforce);
}

/* The record of who owns a uid is written after what follows from it. */
int owners_sync(void)
{
	int rc = pol_owners_sync();
	if (rc & OWN_RULES)
		pol_save(g_d.policy_path);
	if (rc & OWN_REUSED)
		hist_save(NG_HISTORY);
	pol_owners_save();
	return rc;
}

/* Apps come and go: rules follow their package to its uid, and a uid that
 * went to another app starts clean. One stat() when nothing changed. */
void packages_sync(int force)
{
	uint64_t was = pol_pkg_sum();
	if (!force && !pol_pkgs_stale())
		return;
	pol_rescan_pkgs();
	int rc = owners_sync();
	if (force || rc || pol_pkg_sum() != was) {
		pol_apply_bpf();
		fw_rebuild(g_pol.mode_enforce);
	}
}

static jval *body_json(const char *body)
{
	while (*body == ' ' || *body == '\n')
		body++;
	if (*body != '{')
		return NULL;
	return json_parse(body, strlen(body));
}

static void reply_err(sbuf *o, const char *err)
{
	sb_puts(o, "{\"ok\":false,\"error\":\"");
	sb_putsz(o, err);
	sb_puts(o, "\"}");
}

/* "since=123&limit=5" style, for old callers */
static long long kv_num(const char *body, const char *key, long long dflt)
{
	char pat[32];
	snprintf(pat, sizeof pat, "%s=", key);
	const char *p = strstr(body, pat);
	return p ? atoll(p + strlen(pat)) : dflt;
}

/* uid of a request: {"uid":N} or {"pkg":"name"} */
static uint32_t req_uid(jval *j, char *pkg_out, size_t pn)
{
	const char *pkg = jstr(j, "pkg");
	double u = jnum(j, "uid", -1);
	uint32_t uid = NG_UID_NONE;
	pkg = pol_canon_pkg(pkg);
	if (pkg && pkg[0]) {
		uid = !strcmp(pkg, "system") ? NG_UID_SYS : pol_uid_of(pkg);
		if (pkg_out)
			snprintf(pkg_out, pn, "%s", pkg);
	} else if (u >= 0) {
		uid = (uint32_t)u;
		if (pkg_out)
			pol_name_of_uid(uid, pkg_out, pn);
	}
	return uid;
}

/* best-effort registrable domain: a.b.example.co.uk -> example.co.uk */
static void domain_of(const char *host, char *out, size_t n)
{
	const char *dots[8];
	int nd = 0;
	for (const char *p = host; *p; p++)
		if (*p == '.') {
			if (nd == 8) {
				memmove(dots, dots + 1, sizeof dots[0] * 7);
				nd = 7;
			}
			dots[nd++] = p;
		}
	if (nd < 2) {
		snprintf(out, n, "%s", host);
		return;
	}
	const char *last = dots[nd - 1] + 1;
	const char *sld = dots[nd - 2] + 1;
	size_t sll = (size_t)(dots[nd - 1] - sld);
	int two_level = strlen(last) == 2 && sll <= 3 &&
	                (!strncmp(sld, "co", sll) || !strncmp(sld, "com", sll) ||
	                 !strncmp(sld, "net", sll) || !strncmp(sld, "org", sll) ||
	                 !strncmp(sld, "gov", sll) || !strncmp(sld, "edu", sll) ||
	                 !strncmp(sld, "ac", sll));
	if (two_level && nd >= 3)
		snprintf(out, n, "%s", dots[nd - 3] + 1);
	else if (two_level)
		snprintf(out, n, "%s", host);
	else
		snprintf(out, n, "%s", sld);
}

/* add a rule from JSON; on success reply with id + retro-applied count */
static void do_rule_add(const char *json, size_t len, sbuf *o)
{
	char err[128] = "";
	uint32_t id = 0;
	if (pol_add_rule_json(json, len, err, sizeof err, &id) < 0) {
		reply_err(o, err);
		return;
	}
	int applied = id ? plane_retro(id) : 0;
	policy_changed(1);
	sb_printf(o, "{\"ok\":true,\"rule_id\":%u,\"applied\":%d}", id, applied);
}

static void app_json(sbuf *o, const char *pkg, uint32_t uid)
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
	sb_puts(o, "{\"ok\":true,\"pkg\":\"");
	sb_putsz(o, pkg);
	sb_printf(o, "\",\"uid\":%d,\"mode\":\"%s\",\"explicit\":%s,"
	             "\"default\":\"%s\",\"enforce\":%s,\"label\":\"",
	          uid >= NG_UID_SYS ? -1 : (int)uid, pol_act_name(mode),
	          expl ? "true" : "false", pol_act_name(g_pol.app_default),
	          g_pol.mode_enforce ? "true" : "false");
	sb_putsz(o, a ? a->label : "");
	int sh = uid < NG_UID_SYS ? pol_uid_pkg_count(uid) : 0;
	sb_printf(o, "\",\"shared\":%d,\"hosts\":[", sh > 1 ? sh - 1 : 0);
	for (int h = 0; a && h < a->nhosts; h++) {
		if (h)
			sb_puts(o, ",");
		pol_dump_host_rule(o, &a->hosts[h]);
	}
	sb_puts(o, "],\"ips\":[");
	int first = 1;
	for (int i = 0; i < g_pol.n_ipr; i++) {
		ip_rule *r = &g_pol.ipr[i];
		int mine = r->pkg[0] ? !strcmp(r->pkg, pkg)
		                     : (uid < NG_UID_SYS && r->uid == uid);
		if (!mine)
			continue;
		if (!first)
			sb_puts(o, ",");
		first = 0;
		pol_dump_ip_rule(o, r);
	}
	sb_puts(o, "],\"dests\":");
	if (uid != NG_UID_NONE)
		hist_app_json(o, uid);
	else
		sb_puts(o, "[]");
	sb_puts(o, ",\"learned\":");
	if (uid != NG_UID_NONE)
		plane_learned_json(o, uid);
	else
		sb_puts(o, "[]");
	sb_puts(o, "}");
}

static void status_json(sbuf *o)
{
	int rt = 0, ra = 0;
	pol_counts(&rt, &ra);
	sb_printf(o, "{\"ok\":true,\"version\":\"%s\"", NG_VERSION);
	sb_printf(o, ",\"uptime_ms\":%lld", now_ms() - g_d.start_ms);
	sb_printf(o, ",\"mode\":\"%s\"", g_pol.mode_enforce ? "enforce" : "monitor");
	sb_printf(o, ",\"default\":\"%s\"", pol_act_name(g_pol.app_default));
	sb_printf(o, ",\"attach_mask\":%d,\"progs_attached\":%d,\"progs_expected\":%d",
	          g_d.attach_mask, bp_count_named("/sys/fs/cgroup"), NG_CGROUP_PROGS);
	sb_printf(o, ",\"anchor_fails\":%d,\"panic\":%s", g_d.anchor_fails,
	          g_d.panic_airplane ? "true" : "false");
	sb_puts(o, ",\"bpf_err\":\"");
	sb_putsz(o, g_d.bpf_err);
	sb_printf(o, "\",\"rules_total\":%d,\"rules_active\":%d", rt, ra);
	sb_printf(o, ",\"learned\":%d,\"history\":%d,\"packages\":%d",
	          plane_count(), hist_count(), pol_pkg_count());
	sb_printf(o, ",\"dns_open_default\":%s,\"learn_floor_s\":%lld",
	          g_pol.dns_open_default ? "true" : "false", g_pol.learn_floor_s);
	sb_printf(o, ",\"boot\":{\"mode\":\"%s\",\"root\":\"", g_d.boot_early ? "early" : "late");
	sb_putsz(o, g_d.root);
	sb_puts(o, "\"},");
	netd_status_json(o);
	sb_puts(o, ",");
	fw_status_json(o);
	sb_puts(o, ",");
	dns_stats_json(o);
	if (!g_d.no_radio) {
		sb_puts(o, ",");
		radio_json(o);
		sb_puts(o, ",");
		radio_mount_status_json(o);
	}
	sb_puts(o, ",");
	persist_json(o);
	sb_puts(o, ",");
	comp_json(o);
	sb_puts(o, "}");
}

static int set_default(const char *d)
{
	enum rule_action a;
	if (pol_parse_act(d, &a) < 0 || a == ACT_KILL)
		return -1;
	g_pol.app_default = a;
	return 0;
}

static void answer_prompt(jval *j, sbuf *o)
{
	uint32_t id = (uint32_t)jnum(j, "id", 0);
	const char *d = jstr(j, "decision");
	const char *rem = jstr(j, "remember");
	const prompt *p = prompt_find(id);
	if (!p || !d) {
		reply_err(o, "unknown prompt");
		return;
	}
	if (p->decided) {
		reply_err(o, "already decided");
		return;
	}
	int allow = !strncmp(d, "allow", 5);
	if (!rem)
		rem = "host";
	uint32_t rid = 0;
	int applied = 0;
	if (strcmp(rem, "none") && !(!allow && !strcmp(rem, "once"))) {
		char pat[200], dom[192];
		if (!strcmp(rem, "domain")) {
			domain_of(p->host, dom, sizeof dom);
			snprintf(pat, sizeof pat, "%s", dom);
		} else {
			snprintf(pat, sizeof pat, "=%s", p->host);
		}
		sbuf rj;
		sb_init(&rj);
		sb_puts(&rj, "{\"pkg\":\"");
		sb_putsz(&rj, p->pkg);
		sb_puts(&rj, "\",\"host\":\"");
		sb_putsz(&rj, pat);
		sb_printf(&rj, "\",\"action\":\"%s\",\"desc\":\"prompt\"%s}",
		          allow ? "allow" : "deny",
		          !strcmp(rem, "once") ? ",\"ttl_ms\":3600000" : "");
		char err[128] = "";
		if (pol_add_rule_json(rj.b, rj.len, err, sizeof err, &rid) < 0) {
			sb_free(&rj);
			reply_err(o, err);
			return;
		}
		sb_free(&rj);
		if (allow)
			applied = plane_retro(rid);
		policy_changed(1);
	}
	if (!rid)
		comp_forget(p->uid, p->host);
	prompt_answer(id, allow, rid);
	sb_printf(o, "{\"ok\":true,\"rule_id\":%u,\"applied\":%d}", rid, applied);
}

static void read_log(sbuf *o)
{
	char *buf;
	size_t len;
	sb_puts(o, "{\"ok\":true,\"lines\":[");
	if (read_file(NG_RUNDIR "/netgated.out", &buf, &len) == 0) {
		char *start = buf + (len > 12000 ? len - 12000 : 0);
		if (start != buf) {
			char *nl = strchr(start, '\n');
			start = nl ? nl + 1 : start;
		}
		int first = 1;
		char *save = start;
		for (char *ln = strtok_r(start, "\n", &save); ln;
		     ln = strtok_r(NULL, "\n", &save)) {
			sb_puts(o, first ? "\"" : ",\"");
			first = 0;
			sb_putsz(o, ln);
			sb_puts(o, "\"");
		}
		free(buf);
	}
	sb_puts(o, "]}");
}

static void flags_json(sbuf *o)
{
	char *buf;
	size_t len;
	sb_puts(o, "{\"ok\":true,\"flags\":{");
	if (read_file(NG_MODDIR "/config/module.conf", &buf, &len) == 0) {
		int first = 1;
		char *save = buf;
		for (char *ln = strtok_r(buf, "\n", &save); ln;
		     ln = strtok_r(NULL, "\n", &save)) {
			char *eq = strchr(ln, '=');
			if (*ln == '#' || !eq)
				continue;
			*eq = 0;
			sb_puts(o, first ? "\"" : ",\"");
			first = 0;
			sb_putsz(o, ln);
			sb_puts(o, "\":\"");
			sb_putsz(o, eq + 1);
			sb_puts(o, "\"");
		}
		free(buf);
	}
	sb_puts(o, "}}");
}

static int flags_set(jval *j)
{
	const char *k = jstr(j, "key"), *v = jstr(j, "value");
	if (!k || !v || !*k || strlen(k) >= 32 || strlen(v) >= 16)
		return 0;
	for (const char *c = k; *c; c++)
		if (!((*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == '_'))
			return 0;
	/* module.conf is sourced by the root scripts: a value is one plain
	 * word (0/1, auto/early/late, a component name), nothing a shell acts on */
	for (const char *c = v; *c; c++)
		if (!((*c >= 'A' && *c <= 'Z') || (*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') ||
		      *c == '_' || *c == '.' || *c == '/' || *c == '-'))
			return 0;
	char *buf;
	size_t len;
	const char *F = NG_MODDIR "/config/module.conf";
	if (read_file(F, &buf, &len) < 0)
		return 0;
	sbuf o2;
	sb_init(&o2);
	int found = 0;
	char *save = buf;
	for (char *ln = strtok_r(buf, "\n", &save); ln;
	     ln = strtok_r(NULL, "\n", &save)) {
		if (!strncmp(ln, k, strlen(k)) && ln[strlen(k)] == '=') {
			sb_printf(&o2, "%s=%s\n", k, v);
			found = 1;
		} else {
			sb_printf(&o2, "%s\n", ln);
		}
	}
	if (!found)
		sb_printf(&o2, "%s=%s\n", k, v);
	int ok = write_file_atomic(F, o2.b, o2.len) == 0;
	sb_free(&o2);
	free(buf);
	return ok;
}

int api_route(const char *method, const char *body, size_t blen, sbuf *o)
{
	(void)blen;
	jval *j = body_json(body);
	int rc = 0;

	packages_sync(0); /* a rule must meet the app that has the uid now */
	if (!strcmp(method, "status")) {
		status_json(o);
	} else if (!strcmp(method, "rules")) {
		bp_harvest_hits();
		pol_json_dump(o);
	} else if (!strcmp(method, "packages")) {
		sb_puts(o, "{\"ok\":true,\"packages\":[");
		for (int i = 0; i < pol_pkg_count(); i++) {
			uint32_t uid;
			const char *p = pol_pkg_at(i, &uid);
			sb_puts(o, i ? ",{\"pkg\":\"" : "{\"pkg\":\"");
			sb_putsz(o, p);
			sb_printf(o, "\",\"uid\":%u}", uid);
		}
		sb_puts(o, "]}");
	} else if (!strcmp(method, "rules.add")) {
		do_rule_add(body, strlen(body), o);
	} else if (!strcmp(method, "app.mode")) {
		/* {"pkg":..., "mode":"allow|deny|ask|kill|default"} */
		const char *pkg = j ? jstr(j, "pkg") : NULL;
		const char *m = j ? jstr(j, "mode") : NULL;
		if (!pkg || !m) {
			reply_err(o, "need pkg and mode");
		} else {
			sbuf rj;
			sb_init(&rj);
			sb_puts(&rj, "{\"pkg\":\"");
			sb_putsz(&rj, pkg);
			sb_puts(&rj, "\",\"action\":\"");
			sb_putsz(&rj, m);
			sb_puts(&rj, "\"}");
			do_rule_add(rj.b, rj.len, o);
			sb_free(&rj);
		}
	} else if (!strcmp(method, "rules.del")) {
		char err[128] = "", spec[256];
		const char *s = j ? jstr(j, "spec") : NULL;
		if (!s && j && jnum(j, "rule_id", 0) > 0) {
			snprintf(spec, sizeof spec, "id:%u", (uint32_t)jnum(j, "rule_id", 0));
			s = spec;
		} else if (!s) {
			snprintf(spec, sizeof spec, "%s", body);
			spec[strcspn(spec, "\n")] = 0;
			s = spec;
		}
		if (pol_del_rule(s, err, sizeof err) < 0) {
			reply_err(o, err);
		} else {
			policy_changed(1);
			sb_puts(o, "{\"ok\":true}");
		}
	} else if (!strcmp(method, "rules.set")) {
		char err[128] = "";
		if (pol_patch_rule_json(body, strlen(body), err, sizeof err) < 0) {
			reply_err(o, err);
		} else {
			uint32_t id = j ? (uint32_t)jnum(j, "rule_id", 0) : 0;
			int applied = plane_retro(id);
			policy_changed(1);
			sb_printf(o, "{\"ok\":true,\"rule_id\":%u,\"applied\":%d}", id, applied);
		}
	} else if (!strcmp(method, "rules.import")) {
		char err[128] = "";
		if (pol_import_json(body, strlen(body), err, sizeof err) < 0) {
			reply_err(o, err);
			pol_load(g_d.policy_path); /* back to the saved policy */
			dns_upstream_sync();
		} else {
			dns_upstream_sync();
			pol_apply_bpf();
			policy_changed(1);
			sb_printf(o, "{\"ok\":true,\"left_out\":%d}", pol_left_out());
		}
	} else if (!strcmp(method, "monitor")) {
		long long since = j ? (long long)jnum(j, "since", 0) : kv_num(body, "since", 0);
		int limit = (int)(j ? jnum(j, "limit", 300) : kv_num(body, "limit", 300));
		uint32_t uid = j ? req_uid(j, NULL, 0) : NG_UID_NONE;
		if (limit <= 0 || limit > NG_EVT_RING_CAP)
			limit = 300;
		mon_json(o, since, limit, uid);
	} else if (!strcmp(method, "viz")) {
		/* Monitor network map: window (t0, t1] in wall ms (t1 0 = now;
		 * t0 0 = 10 s before t1, negative = that many ms before t1),
		 * optional app filter, series = the whole history's per-second
		 * totals for the timeline */
		uint32_t uid = j ? req_uid(j, NULL, 0) : NG_UID_NONE;
		viz_json(o, j ? (long long)jnum(j, "t0", 0) : 0,
		         j ? (long long)jnum(j, "t1", 0) : 0, uid,
		         j ? jbool(j, "series", 0) : 0,
		         j ? (int)jnum(j, "limit", 300) : 300,
		         j ? (int)jnum(j, "dns_limit", 300) : 300);
	} else if (!strcmp(method, "monitor.agg")) {
		long long since = j ? (long long)jnum(j, "since", 0) : kv_num(body, "since", 0);
		mon_agg_json(o, since);
	} else if (!strcmp(method, "stats")) {
		bp_harvest_hits();
		mon_stats_json(o);
	} else if (!strcmp(method, "prompts")) {
		mon_prompts_json(o);
	} else if (!strcmp(method, "prompts.answer")) {
		if (!j)
			reply_err(o, "bad json");
		else
			answer_prompt(j, o);
	} else if (!strcmp(method, "asks")) {
		/* addresses the app on screen was refused and no rule covers */
		comp_asks_json(o, j ? req_uid(j, NULL, 0) : NG_UID_NONE);
	} else if (!strcmp(method, "asks.answer")) {
		if (!j || comp_answer(req_uid(j, NULL, 0), jstr(j, "decision"),
		                      jobj_get(j, "dests"), o) < 0)
			reply_err(o, "need pkg, decision (allow|deny|later) and dests");
	} else if (!strcmp(method, "learned")) {
		uint32_t uid = j ? req_uid(j, NULL, 0) : NG_UID_NONE;
		sb_puts(o, "{\"ok\":true,\"learned\":");
		plane_learned_json(o, uid);
		sb_puts(o, "}");
	} else if (!strcmp(method, "apps.list") || !strcmp(method, "apps")) {
		hist_apps_json(o, j ? jstr(j, "q") : NULL);
	} else if (!strcmp(method, "app.get")) {
		char pkg[160] = "";
		uint32_t uid = j ? req_uid(j, pkg, sizeof pkg) : NG_UID_NONE;
		if (!pkg[0])
			reply_err(o, "need pkg or uid");
		else {
			bp_harvest_hits();
			app_json(o, pkg, uid);
		}
	} else if (!strcmp(method, "hist.clear")) {
		uint32_t uid = j ? req_uid(j, NULL, 0) : NG_UID_NONE;
		if (j && (jstr(j, "pkg") || jnum(j, "uid", -1) >= 0) &&
		    uid == NG_UID_NONE) {
			reply_err(o, "unknown app");
		} else {
			hist_clear(uid);
			sb_puts(o, "{\"ok\":true}");
		}
	} else if (!strcmp(method, "log")) {
		read_log(o);
	} else if (!strcmp(method, "unlock")) {
		sb_printf(o, "{\"ok\":%s}",
		          !g_d.no_radio && radio_unlock_run(5, g_d.desired_path) == 0
		          ? "true" : "false");
	} else if (!strcmp(method, "mode")) {
		const char *m = j ? jstr(j, "mode") : NULL;
		if (m && (!strcmp(m, "enforce") || !strcmp(m, "monitor"))) {
			g_pol.mode_enforce = !strcmp(m, "enforce");
			bp_set_flags();
			policy_changed(1);
			sb_puts(o, "{\"ok\":true}");
		} else {
			reply_err(o, "mode must be enforce|monitor");
		}
	} else if (!strcmp(method, "default")) {
		const char *d = j ? jstr(j, "default") : NULL;
		if (d && set_default(d) == 0) {
			pol_apply_bpf();
			policy_changed(1);
			sb_puts(o, "{\"ok\":true}");
		} else {
			reply_err(o, "default must be allow|deny|ask");
		}
	} else if (!strcmp(method, "radio")) {
		const char *what = j ? jstr(j, "what") : NULL;
		int on = j ? jbool(j, "on", -1) : -1;
		int r = (!g_d.no_radio && what && on >= 0) ? radio_set(what, on) : -1;
		if (r == 0) {
			radio_mark_desired(what, on); /* explicit intent wins */
			radio_redrive();
			radio_save_desired(g_d.desired_path);
			unlink(NG_RUNDIR "/boot-locked"); /* manual = settled */
		}
		sb_printf(o, "{\"ok\":%s}", r == 0 ? "true" : "false");
	} else if (!strcmp(method, "config.set")) {
		if (!j) {
			reply_err(o, "bad json");
		} else {
			const char *d = jstr(j, "default");
			if (d && set_default(d) < 0) {
				reply_err(o, "default must be allow|deny|ask");
				goto out;
			}
			g_pol.prompt_timeout_ms = (int)jnum(j, "prompt_timeout_ms",
			                                    g_pol.prompt_timeout_ms);
			if (g_pol.prompt_timeout_ms < 5000)
				g_pol.prompt_timeout_ms = 5000;
			g_pol.on_timeout_allow = jbool(j, "on_timeout_allow",
			                               g_pol.on_timeout_allow);
			g_pol.dns_open_default = jbool(j, "dns_open_default",
			                               g_pol.dns_open_default);
			g_pol.learn_floor_s = (long long)jnum(j, "learn_floor_s",
			                                      (double)g_pol.learn_floor_s);
			g_pol.cache_ttl_floor = (long long)jnum(j, "cache_ttl_floor",
			                                        (double)g_pol.cache_ttl_floor);
			int vr = (int)jnum(j, "viz_retention_s", g_pol.viz_retention_s);
			if (vr < 0 || vr > 3600) {
				reply_err(o, "viz_retention_s must be 0..3600");
				goto out;
			}
			const char *vc = jstr(j, "viz_capture");
			int cap = vc ? viz_cap_parse(vc) : g_pol.viz_capture;
			if (cap < 0) {
				reply_err(o, "viz_capture must be auto|always|off");
				goto out;
			}
			const char *nt = jstr(j, "notify");
			if (nt && notify_parse(nt) < 0) {
				reply_err(o, "notify must be off|ask|all");
				goto out;
			}
			if (nt)
				g_pol.notify = notify_parse(nt);
			g_pol.status_card = jbool(j, "status_card", g_pol.status_card);
			g_pol.viz_retention_s = vr;
			g_pol.viz_capture = cap;
			int un = jbool(j, "upstream_network", g_pol.upstream_network);
			if (un != g_pol.upstream_network) {
				g_pol.upstream_network = un;
				if (un)
					netdns_kick();
			}
			jval *ups = jobj_get(j, "upstream_dns");
			if (ups && ups->kind == 'A') {
				g_pol.n_upstream = 0;
				for (jval *v = ups->child;
				     v && g_pol.n_upstream < NG_MAX_UPSTREAM; v = v->next)
					if (v->kind == 'S' && v->str && *v->str) {
						snprintf(g_pol.upstream[g_pol.n_upstream],
						         sizeof g_pol.upstream[0], "%s", v->str);
						g_pol.n_upstream++;
					}
			}
			dns_upstream_sync(); /* no-op unless the effective list moved */
			pol_apply_bpf();
			policy_changed(1);
			sb_puts(o, "{\"ok\":true}");
		}
	} else if (!strcmp(method, "rescan")) {
		packages_sync(1);
		sb_printf(o, "{\"ok\":true,\"packages\":%d}", pol_pkg_count());
	} else if (!strcmp(method, "flags")) {
		flags_json(o);
	} else if (!strcmp(method, "flags.set")) {
		sb_printf(o, "{\"ok\":%s}", j && flags_set(j) ? "true" : "false");
	} else if (!strcmp(method, "factory.reset")) {
		char *def = NULL;
		if (read_file(NG_MODDIR "/config/policy.json", &def, NULL) < 0 || !def) {
			reply_err(o, "no default policy");
			goto out;
		}
		write_file_atomic(g_d.policy_path, def, strlen(def));
		free(def);
		pol_load(g_d.policy_path);
		dns_upstream_sync();
		pol_apply_bpf();
		fw_rebuild(g_pol.mode_enforce);
		mon_clear();
		viz_clear();
		comp_clear();
		hist_clear(NG_UID_NONE);
		if (!g_d.no_radio) {
			radio_set("wifi", 0);
			radio_set("mobile", 0);
			radio_set("airplane", 1);
			radio_mark_desired("wifi", 0);
			radio_mark_desired("mobile", 0);
			radio_mark_desired("airplane", 1);
			radio_save_desired(g_d.desired_path);
			radio_redrive();
		}
		ng_log("api: factory reset — minimum policy, radios off");
		sb_puts(o, "{\"ok\":true}");
	} else if (!strcmp(method, "reload")) {
		pol_load(g_d.policy_path);
		dns_upstream_sync();
		pol_apply_bpf();
		fw_rebuild(g_pol.mode_enforce);
		sb_puts(o, "{\"ok\":true}");
	} else if (!strcmp(method, "save")) {
		pol_save(g_d.policy_path);
		hist_save(NG_HISTORY);
		plane_save(NG_LEARNED);
		if (!g_d.no_radio)
			radio_save_desired(g_d.desired_path);
		sb_puts(o, "{\"ok\":true}");
	} else {
		reply_err(o, "unknown method");
		rc = -1;
	}
out:
	json_free(j);
	return rc;
}
