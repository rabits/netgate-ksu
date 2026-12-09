/* SPDX-License-Identifier: GPL-2.0
 * fw.c — netfilter (legacy iptables) layer: the DD chain.
 *
 * On this kernel (6.6 / android15) cgroup egress BPF runs AFTER
 * filter/OUTPUT, so DD must decide on its own for new packets:
 *   - sock_addr hooks: per-flow check at connect/sendmsg, DNS redirect,
 *     fast EPERM feedback;
 *   - DD (here): the fail-closed net for raw sockets and anything that
 *     bypasses the sock_addr hooks;
 *   - cgroup egress: per-packet re-validation (revoked rules, expired
 *     learned IPs, killed apps) + mark/telemetry.
 *
 * DD asks the same BPF maps through xt_bpf (`-m bpf --object-pinned`
 * socket filter programs from netgate_obs.bpf.o), so learned DNS answers
 * and app modes need no iptables rule each. Without xt_bpf the chain falls
 * back to owner/destination rows mirrored from the policy.
 *
 * DD order: lo -> kill rows -> established -> plumbing -> ip deny rows ->
 * xt policy match | fallback rows -> tail (DROP enforce / RETURN monitor).
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/wait.h>
#include <arpa/inet.h>

/* every iptables invocation goes through fw_sh (tests replace it):
 * runs `cmd` with `input` on stdin, captures up to on-1 bytes of output,
 * returns the exit status */
static int sh_default(const char *cmd, const char *input, char *out, size_t on)
{
	char path[256] = "";
	sbuf full;
	sb_init(&full);
	sb_printf(&full, "{ %s; }", cmd);
	if (input) {
		snprintf(path, sizeof path, NG_RUNDIR "/.fw.%d.tmp", getpid());
		if (write_file_atomic(path, input, strlen(input)) < 0) {
			sb_free(&full);
			return -1;
		}
		sb_printf(&full, " < %s", path);
	}
	sb_puts(&full, " 2>&1");
	FILE *pf = popen(full.b, "r");
	int rc = -1;
	if (pf) {
		size_t got = 0;
		char tmp[512];
		size_t n;
		while ((n = fread(tmp, 1, sizeof tmp, pf)) > 0)
			if (out && got + 1 < on) {
				size_t c = n < on - 1 - got ? n : on - 1 - got;
				memcpy(out + got, tmp, c);
				got += c;
			}
		if (out && on)
			out[got] = 0;
		rc = WEXITSTATUS(pclose(pf));
	}
	if (path[0])
		unlink(path);
	sb_free(&full);
	return rc;
}
int (*fw_sh)(const char *cmd, const char *input, char *out, size_t on) = sh_default;

static long g_netd_pid;
static int g_v4_ok, g_v6_ok, g_xt_used, g_xt_failed;
static long long g_last_repair_ms;

static const char *PLUMB_V4 =
	"-A DD -p udp -m udp --dport 67 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 68 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 123 -m owner --uid-owner 0-9999 -j ACCEPT\n"
	"-A DD -p 2 -j ACCEPT\n"
	"-A DD -m owner --uid-owner 0 -p udp -m udp --dport 53 -j ACCEPT\n"
	"-A DD -m owner --uid-owner 0 -p tcp -m tcp --dport 53 -j ACCEPT\n"
	"-A DD -m owner --uid-owner 1052 -p udp -m udp --dport 53 -j ACCEPT\n";

static const char *PLUMB_V6 =
	"-A DD -p 58 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 546 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 547 -j ACCEPT\n"
	"-A DD -p udp -m udp --dport 123 -m owner --uid-owner 0-9999 -j ACCEPT\n"
	"-A DD -m owner --uid-owner 0 -p udp -m udp --dport 53 -j ACCEPT\n"
	"-A DD -m owner --uid-owner 0 -p tcp -m tcp --dport 53 -j ACCEPT\n";

static const char *proto_tok(uint8_t p, int v6)
{
	switch (p) {
	case 6:  return "tcp";
	case 17: return "udp";
	case 1:  return v6 ? NULL : "icmp";
	case 58: return v6 ? "ipv6-icmp" : NULL;
	default: return NULL;
	}
}

static void ip_row(sbuf *o, const ip_rule *r, int v6, const char *target)
{
	char ab[64];
	if (r->fam == 4)
		ip4str(r->ip4, ab);
	else
		inet_ntop(AF_INET6, r->ip6, ab, sizeof ab);
	uint32_t uid = pol_ip_rule_uid(r);
	if (uid == NG_UID_NONE)
		return; /* pkg not installed */
	sb_puts(o, "-A DD");
	if (uid != NG_UID_ANY)
		sb_printf(o, " -m owner --uid-owner %u", uid);
	sb_printf(o, " -d %s/%u", ab, r->prefix);
	const char *pt = proto_tok(r->proto, v6);
	if (pt) {
		sb_printf(o, " -p %s", pt);
		if (r->port && (r->proto == 6 || r->proto == 17))
			sb_printf(o, " -m %s --dport %u", pt, r->port);
	} else if (r->port) {
		return; /* port without tcp/udp cannot be expressed: skip */
	}
	sb_printf(o, " -j %s\n", target);
}

static int ip_rule_live(const ip_rule *r, int v6)
{
	return r->enabled && r->action != ACT_ASK &&
	       !(r->expires_ms && r->expires_ms < now_ms()) &&
	       (r->fam == 6) == (v6 != 0);
}

char *fw_build(int v6, int enforce, int use_xt)
{
	sbuf o;
	sb_init(&o);
	sb_puts(&o, "*filter\n:DD - [0:0]\n-A DD -o lo -j ACCEPT\n");

	/* killed apps: before ESTABLISHED, so existing flows die too */
	for (int i = 0; i < g_pol.n_apps; i++) {
		app_rule *a = &g_pol.apps[i];
		uint32_t uid = pol_app_uid(a);
		if (!a->has_def || a->def != ACT_KILL || uid == NG_UID_NONE)
			continue;
		sb_printf(&o, "-A DD -m owner --uid-owner %u -j DROP\n", uid);
	}
	sb_puts(&o, "-A DD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n");
	sb_puts(&o, v6 ? PLUMB_V6 : PLUMB_V4);

	/* explicit deny rows carve out of everything below */
	for (int i = 0; i < g_pol.n_ipr; i++)
		if (ip_rule_live(&g_pol.ipr[i], v6) && g_pol.ipr[i].action == ACT_DENY)
			ip_row(&o, &g_pol.ipr[i], v6, "DROP");

	/* allow rows: only without xt_bpf (the match reads every ip rule,
	 * exact and subnet, from the same maps as the hooks) */
	for (int i = 0; i < g_pol.n_ipr; i++) {
		ip_rule *r = &g_pol.ipr[i];
		if (ip_rule_live(r, v6) && r->action == ACT_ALLOW && !use_xt)
			ip_row(&o, r, v6, "ACCEPT");
	}

	if (use_xt) {
		sb_printf(&o, "-A DD -m bpf --object-pinned %s -j ACCEPT\n",
		          v6 ? NG_XT6_PIN : NG_XT4_PIN);
	} else {
		/* fallback: app modes as owner rows. Learned DNS answers cannot
		 * be mirrored here, so "allow example.com" rules need xt_bpf
		 * when the app mode is deny. */
		for (int i = 0; i < g_pol.n_apps; i++) {
			app_rule *a = &g_pol.apps[i];
			uint32_t uid = pol_app_uid(a);
			if (uid == NG_UID_NONE || !a->has_def)
				continue;
			if (pol_app_action(uid, NULL) == ACT_ALLOW)
				sb_printf(&o, "-A DD -m owner --uid-owner %u -j ACCEPT\n", uid);
		}
		if (g_pol.app_default == ACT_ALLOW) {
			/* apps without an explicit mode follow the default */
			for (int i = 0; i < g_pol.n_apps; i++) {
				app_rule *a = &g_pol.apps[i];
				uint32_t uid = pol_app_uid(a);
				if (uid != NG_UID_NONE && a->has_def &&
				    pol_app_action(uid, NULL) != ACT_ALLOW)
					sb_printf(&o, "-A DD -m owner --uid-owner %u -j DROP\n",
					          uid);
			}
			sb_puts(&o, "-A DD -m owner --uid-owner 10000-2147483647 -j ACCEPT\n");
		}
	}
	sb_printf(&o, "-A DD -j %s\nCOMMIT\n", enforce ? "DROP" : "RETURN");
	return o.b;
}

/* remnants of older versions; DD itself is replaced atomically by the
 * restore (a declared user chain is flushed inside the same commit) */
static void pre_clean(int v6)
{
	static int done[2];
	if (done[v6])
		return;
	done[v6] = 1;
	const char *ipt = v6 ? "ip6tables" : "iptables";
	char cmd[256];
	snprintf(cmd, sizeof cmd,
	         "%s -w -F DD_MIRROR 2>/dev/null; %s -w -X DD_MIRROR 2>/dev/null; true",
	         ipt, ipt);
	fw_sh(cmd, NULL, NULL, 0);
}

static int restore_blob(int v6, const char *rules, char *errout, size_t en)
{
	char lb[512] = "";
	/* --noflush is essential: without it the restore flushes the whole
	 * filter table, wiping netd's own chains (bw_*, fw_*, oem_*) */
	int rc = fw_sh(v6 ? "ip6tables-restore -w --noflush"
	                  : "iptables-restore -w --noflush", rules, lb, sizeof lb);
	if (rc != 0) {
		ng_log("fw: restore v6=%d rc=%d out=[%s]", v6, rc, lb);
		if (errout)
			snprintf(errout, en, "%s", lb);
	}
	return rc;
}

static int anchor_present(int v6)
{
	char cmd[256], out[256] = "";
	/* our jump must precede every other appended rule in OUTPUT
	 * (netd's leading icmp-type-14 DROP is a deny and harmless) */
	snprintf(cmd, sizeof cmd,
	         "%s -S OUTPUT 2>/dev/null | grep -E '^-A ' | grep -v -- "
	         "'--icmp-type 14' | head -1",
	         v6 ? "ip6tables" : "iptables");
	fw_sh(cmd, NULL, out, sizeof out);
	return !strncmp(out, "-A OUTPUT -j DD", 15);
}

static int ensure_anchor(void)
{
	int ok = 1;
	for (int v6 = 0; v6 <= 1; v6++) {
		if (anchor_present(v6))
			continue;
		const char *ipt = v6 ? "ip6tables" : "iptables";
		char cmd[200];
		snprintf(cmd, sizeof cmd,
		         "%s -w 5 -D OUTPUT -j DD 2>/dev/null; "
		         "%s -w 5 -I OUTPUT 1 -j DD 2>/dev/null", ipt, ipt);
		fw_sh(cmd, NULL, NULL, 0);
		if (!anchor_present(v6))
			ok = 0;
		g_last_repair_ms = now_ms();
	}
	return ok;
}

static int apply_family(int v6, int enforce)
{
	int use_xt = bp_xt_ready() && !g_xt_failed;
	char *b = fw_build(v6, enforce, use_xt);
	char err[512] = "";
	int rc = b ? restore_blob(v6, b, err, sizeof err) : -1;
	free(b);
	if (rc != 0 && use_xt) {
		/* xt_bpf refused (module missing / pin unreadable): fall back */
		ng_log("fw: xt_bpf match rejected, using the iptables fallback");
		g_xt_failed = 1;
		use_xt = 0;
		b = fw_build(v6, enforce, 0);
		rc = b ? restore_blob(v6, b, NULL, 0) : -1;
		free(b);
	}
	if (!v6)
		g_xt_used = use_xt && rc == 0;
	return rc == 0;
}

int fw_rebuild(int enforce)
{
	pre_clean(0);
	pre_clean(1);
	g_v4_ok = apply_family(0, enforce);
	g_v6_ok = apply_family(1, enforce);
	int a = ensure_anchor();
	ng_log("fw: DD rebuilt %s v4=%d v6=%d anchor=%d xt=%d ip_rules=%d",
	       enforce ? "enforce" : "monitor", g_v4_ok, g_v6_ok, a, g_xt_used,
	       g_pol.n_ipr);
	return (g_v4_ok && g_v6_ok && a) ? 0 : -1;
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
		fw_rebuild(g_pol.mode_enforce);
		return ensure_anchor() ? 1 : 0;
	}
	return 1;
}

void fw_remove(void)
{
	fw_sh("iptables -w 5 -D OUTPUT -j DD; iptables -w 5 -F DD; iptables -w 5 -X DD",
	      NULL, NULL, 0);
	fw_sh("ip6tables -w 5 -D OUTPUT -j DD; ip6tables -w 5 -F DD; ip6tables -w 5 -X DD",
	      NULL, NULL, 0);
	ng_log("fw: DD removed");
}

void fw_status_json(sbuf *o)
{
	sb_printf(o, "\"fw\":{\"v4_chain\":%s,\"v6_chain\":%s,"
	             "\"anchor_v4\":%s,\"anchor_v6\":%s,\"xt_bpf\":%s,"
	             "\"netd_pid\":%ld,\"last_repair_ms\":%lld}",
	          g_v4_ok ? "true" : "false", g_v6_ok ? "true" : "false",
	          anchor_present(0) ? "true" : "false",
	          anchor_present(1) ? "true" : "false",
	          g_xt_used ? "true" : "false",
	          g_netd_pid, g_last_repair_ms);
}
