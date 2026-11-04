/* SPDX-License-Identifier: GPL-2.0
 * fw.c — netfilter (legacy iptables) mirror of the policy, as the DD chain.
 *
 * Layering reality on this kernel (6.6 / android15): cgroup egress BPF runs
 * AFTER filter/OUTPUT, so the netfilter chain cannot key off egress marks for
 * new packets — it must decide itself. Division of labour:
 *   - sock_addr hooks: fine-grained per-flow check at connect/sendmsg,
 *     DNS redirect, EPERM feedback;
 *   - DD chain (here): coarse owner/destination netfilter gate — the
 *     fail-closed net for raw sockets, bypasses, and a live counter panel
 *     (iptables -L DD -v shows hits per rule);
 *   - cgroup egress: per-packet re-validation (policy revocation, TTL
 *     expiry) of whatever netfilter let through, plus mark/telemetry.
 *
 * DD order: lo -> established -> sys -> DENY rows -> ALLOW ip rows ->
 * app-owner ACCEPT rows -> tail (DROP enforce / RETURN monitor).
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>

static long g_netd_pid;
static int g_v4_ok, g_v6_ok;
static long long g_last_repair_ms;

static const char *BASE_V4 =
	"*filter\n"
	":DD - [0:0]\n"
	"-A DD -o lo -j ACCEPT\n"
	"-A DD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
	"-A DD -m mark --mark 0x4E000000/0xFF000000 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 67 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 68 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 546 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 547 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 123 -j ACCEPT\n"
	"-A DD -p 2 -j ACCEPT\n"
	"-A DD -m owner --uid-owner 0 -p udp -m udp --dport 53 -j ACCEPT\n"
	"-A DD -m owner --uid-owner 0 -p tcp -m tcp --dport 53 -j ACCEPT\n"
	"-A DD -m owner --uid-owner 1052 -p udp -m udp --dport 53 -j ACCEPT\n";

static const char *BASE_V6 =
	"*filter\n"
	":DD - [0:0]\n"
	"-A DD -o lo -j ACCEPT\n"
	"-A DD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
	"-A DD -m mark --mark 0x4E000000/0xFF000000 -j ACCEPT\n"
	"-A DD -p 58 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 546 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 547 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 123 -j ACCEPT\n"
	"-A DD -m owner --uid-owner 0 -p udp -m udp --dport 53 -j ACCEPT\n"
	"-A DD -m owner --uid-owner 0 -p tcp -m tcp --dport 53 -j ACCEPT\n";

static void fmt4(uint32_t raw, char *out, size_t n)
{
	snprintf(out, n, "%u.%u.%u.%u", raw & 0xffu, (raw >> 8) & 0xffu,
	         (raw >> 16) & 0xffu, (raw >> 24) & 0xffu);
}

static const char *proto_tok(uint8_t p, int v6)
{
	static const char *t[] = { NULL, "icmp", NULL, NULL, NULL, NULL, "tcp",
	                           NULL, NULL, NULL, NULL, NULL, NULL, NULL,
	                           NULL, "raw", NULL, "udp" };
	static const char *v6t[] = { NULL, NULL, NULL, NULL, NULL, NULL,
	                             "tcp", NULL, NULL, NULL, NULL, NULL,
	                             NULL, NULL, NULL, "raw", NULL, "udp" };
	if (!p)
		return NULL;
	if (v6)
		return p == 58 ? "ipv6-icmp" : (p < 18 ? v6t[p] : NULL);
	return p == 1 ? "icmp" : (p < 18 ? t[p] : NULL);
}

static void ip_lines(sbuf *o, int v6)
{
	/* denys first (carve-outs), then allows */
	for (int pass = 0; pass < 2; pass++) {
		for (int i = 0; i < g_pol.n_ipr; i++) {
			ip_rule *r = &g_pol.ipr[i];
			if (!r->enabled)
				continue;
			int want_deny = pass == 0;
			int is_deny = r->action == ACT_DENY;
			if (want_deny != is_deny || r->action == ACT_ASK)
				continue;
			if (r->expires_ms && r->expires_ms < now_ms())
				continue;
			if ((r->fam == 6) != (v6 != 0))
				continue;
			char dst[64];
			if (r->fam == 4) {
				char b[16];
				fmt4(r->ip4, b, sizeof b);
				snprintf(dst, sizeof dst, "-d %s/%u", b,
				         r->prefix ? r->prefix : 32);
			} else {
				char b[64];
				inet_ntop(AF_INET6, r->ip6, b, sizeof b);
				snprintf(dst, sizeof dst, "-d %s/%u", b,
				         r->prefix ? r->prefix : 128);
			}
			const char *pt = proto_tok(r->proto, v6);
			if (r->uid != 0xffffffffu && r->uid != 0xfffffffeU) {
				sb_printf(o, "-A DD -m owner --uid-owner %u %s",
				          r->uid, dst);
			} else {
				sb_printf(o, "-A DD %s", dst);
			}
			if (pt) {
				sb_printf(o, " -p %s", pt);
				sb_printf(o, " -m %s", pt);
			}
			if (r->port)
				sb_printf(o, " --dport %u", r->port);
			sb_printf(o, " -j %s\n",
			          is_deny ? (v6 ? "DROP" : "DROP")
			                  : "ACCEPT");
		}
	}
}

static void app_lines(sbuf *o)
{
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		if (!a->enabled || a->def != ACT_ALLOW)
			continue;
		uint32_t uid = a->uid_base;
		if (uid == 0xffffffffu)
			uid = pol_uid_of(a->pkg);
		if (uid == 0xffffffffu)
			continue;
		sb_printf(o, "-A DD -m owner --uid-owner %u -j ACCEPT\n", uid);
	}
}

static char *build(int v6, int enforce)
{
	sbuf o;
	sb_init(&o);
	sb_puts(&o, v6 ? BASE_V6 : BASE_V4);
	ip_lines(&o, v6);
	app_lines(&o);
	sb_printf(&o, "-A DD -j %s\nCOMMIT\n", enforce ? "DROP" : "RETURN");
	return o.b;
}

static void pre_clean(int v6)
{
	char cmd[128];
	snprintf(cmd, sizeof cmd,
	         "%s -w -F DD 2>/dev/null; %s -w -X DD 2>/dev/null;"
	         " %s -w -F DD_MIRROR 2>/dev/null; %s -w -X DD_MIRROR 2>/dev/null; true",
	         v6 ? "ip6tables" : "iptables", v6 ? "ip6tables" : "iptables",
	         v6 ? "ip6tables" : "iptables", v6 ? "ip6tables" : "iptables");
	run_sh(cmd);
}

static int restore_blob(int v6, const char *rules)
{
	char path[256];
	snprintf(path, sizeof path, NG_RUNDIR "/.fw.tmp");
	if (write_file_atomic(path, rules, strlen(rules)) < 0)
		return -1;
	char cmd[512];
	snprintf(cmd, sizeof cmd, "%s-restore -w < %s 2>&1",
	         v6 ? "ip6tables" : "iptables", path);
	FILE *pf = popen(cmd, "r");
	char lb[512] = { 0 };
	int rc = -1;
	if (pf) {
		size_t got = fread(lb, 1, sizeof lb - 1, pf);
		lb[got] = 0;
		rc = WEXITSTATUS(pclose(pf));
	}
	unlink(path);
	if (rc != 0)
		ng_log("fw: restore v6=%d rc=%d out=[%s]", v6, rc, lb);
	return rc;
}

static int anchor_present(int v6)
{
	char cmd[256];
	/* our jump must precede every other appended rule in OUTPUT
	 * (netd's leading icmp-type-14 DROP is a deny and harmless) */
	snprintf(cmd, sizeof cmd,
	         "%s -S OUTPUT 2>/dev/null | grep -E '^-A ' | head -1",
	         v6 ? "ip6tables" : "iptables");
	FILE *f = popen(cmd, "r");
	if (!f)
		return 0;
	char out[256] = { 0 };
	if (!fgets(out, sizeof out, f))
		out[0] = 0;
	pclose(f);
	if (!strncmp(out, "-A OUTPUT -j DD", 15))
		return 1;
	/* tolerate netd's benign leading icmp deny */
	if (!strncmp(out, "-A OUTPUT -p icmp -m icmp --icmp-type 14", 43)) {
		snprintf(cmd, sizeof cmd,
		         "%s -S OUTPUT 2>/dev/null | grep -E '^-A ' | sed -n 2p",
		         v6 ? "ip6tables" : "iptables");
		f = popen(cmd, "r");
		if (f) {
			memset(out, 0, sizeof out);
			if (fgets(out, sizeof out, f))
				;
			pclose(f);
			return !strncmp(out, "-A OUTPUT -j DD", 15);
		}
	}
	return 0;
}

static int ensure_anchor(void)
{
	int ok = 1;
	for (int v6 = 0; v6 <= 1; v6++) {
		if (anchor_present(v6))
			continue;
		run_sh(v6 ? "ip6tables -w 5 -I OUTPUT 1 -j DD 2>/dev/null"
		                 : "iptables -w 5 -I OUTPUT 1 -j DD 2>/dev/null");
		if (!anchor_present(v6))
			ok = 0;
		g_last_repair_ms = now_ms();
	}
	return ok;
}

int fw_rebuild(int enforce)
{
	pre_clean(0);
	pre_clean(1);
	char *b4 = build(0, enforce);
	char *b6 = build(1, enforce);
	g_v4_ok = b4 && restore_blob(0, b4) == 0;
	g_v6_ok = b6 && restore_blob(1, b6) == 0;
	free(b4);
	free(b6);
	int a = ensure_anchor();
	ng_log("fw: DD rebuilt %s v4=%d v6=%d anchor=%d rules=%d+%d",
	     enforce ? "enforce" : "monitor", g_v4_ok, g_v6_ok, a,
	     g_pol.n_ipr, g_pol.n_apps);
	return (g_v4_ok && g_v6_ok && a) ? 0 : -1;
}

int fw_apply_mode(int enforce)
{
	return fw_rebuild(enforce);
}

int fw_apply(void)
{
	return fw_rebuild(g_pol.mode_enforce);
}

int fw_watchdog_check(void)
{
	/* netd restart: its iptablesRestore can rebuild tables wholesale */
	long pid = 0;
	FILE *f = fopen("/data/misc/net/netd_pid", "r");
	if (f) {
		if (fscanf(f, "%ld", &pid) != 1)
			pid = 0;
		fclose(f);
	}
	int netd_restarted = pid && g_netd_pid && pid != g_netd_pid;
	if (pid)
		g_netd_pid = pid;

	if (!anchor_present(0) || !anchor_present(1) || netd_restarted) {
		if (netd_restarted)
			ng_log("fw: netd restart detected");
		/* full rebuild: our chains may have been flushed with the table */
		fw_rebuild(g_pol.mode_enforce);
		return ensure_anchor() ? 1 : 0;
	}
	return 1;
}

void fw_mirror_update(void)
{
	/* kept for API symmetry; fw_rebuild covers everything */
}

void fw_remove(void)
{
	run_sh("iptables -w 5 -D OUTPUT -j DD 2>/dev/null");
	run_sh("ip6tables -w 5 -D OUTPUT -j DD 2>/dev/null");
	run_sh("iptables -w 5 -F DD 2>/dev/null; iptables -w 5 -X DD 2>/dev/null");
	run_sh("ip6tables -w 5 -F DD 2>/dev/null; ip6tables -w 5 -X DD 2>/dev/null");
	ng_log("fw: DD removed");
}

int fw_foreign_jumps(void)
{
	return -1; /* not served in v1 rewrite; UI falls back */
}

void fw_status_json(sbuf *o)
{
	char out[256] = { 0 };
	FILE *f;
	int v4 = 0, v6 = 0;
	f = popen("iptables -S DD 2>/dev/null | wc -l", "r");
	if (f) {
		if (fgets(out, sizeof out, f))
			v4 = atoi(out) > 1;
		pclose(f);
	}
	f = popen("ip6tables -S DD 2>/dev/null | wc -l", "r");
	if (f) {
		if (fgets(out, sizeof out, f))
			v6 = atoi(out) > 1;
		pclose(f);
	}
	sb_printf(o, "\"fw\":{\"v4_chain\":%s,\"v6_chain\":%s,"
	             "\"anchor_v4\":%s,\"anchor_v6\":%s,"
	             "\"netd_pid\":%ld,\"last_repair_ms\":%lld}",
	            v4 ? "true" : "false", v6 ? "true" : "false",
	            anchor_present(0) ? "true" : "false",
	            anchor_present(1) ? "true" : "false",
	            g_netd_pid, g_last_repair_ms);
}
