/* SPDX-License-Identifier: GPL-2.0
 * main.c — netgated: firewall daemon + netgatectl client.
 *
 *   netgated serve  --bpf <o> --policy <json> --desired <json>
 *   netgated ctl <method> [json]      (Unix socket JSON-RPC-ish)
 *   netgated detach                   (full teardown for uninstall)
 *   netgated version
 */
#include "ng.h"
#include <linux/bpf.h>

long sys_bpf(int cmd, void *attr, size_t size);

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <arpa/inet.h>

volatile int g_stop;
static const char *g_policy_path = NG_RUNDIR "/policy.json";
static const char *g_desired_path = NG_RUNDIR "/desired.json";
static const char *g_bpf_path = NG_RUNDIR "/netgate.bpf.o";
static const char *g_bpf2_path = NG_RUNDIR "/netgate_obs.bpf.o";
static long long g_start_ms;
static int g_attach_mask;
static int g_anchor_fails;
static int g_panic_airplane;
static char g_bpf_err[128];
extern int api_listen_fd(void);
extern int api_start_http(int port);
extern int api_http_fd(void);
extern void api_http_accept(void);

static const char *act_name(enum rule_action a)
{
	return a == ACT_ALLOW ? "allow" : a == ACT_ASK ? "ask" : "deny";
}

/* ---------- routing ---------- */
int api_route(const char *method, const char *body, size_t blen, sbuf *o)
{
	(void)blen;
	if (!strcmp(method, "status")) {
		sb_puts(o, "{\"ok\":true,\"version\":\"1.0.0\"");
		sb_printf(o, ",\"uptime_ms\":%lld", now_ms() - g_start_ms);
		sb_printf(o, ",\"mode\":\"%s\"", g_pol.mode_enforce ? "enforce" : "monitor");
		sb_printf(o, ",\"default\":\"%s\"", act_name(g_pol.app_default));
		sb_printf(o, ",\"attach_mask\":%d", g_attach_mask);
		sb_printf(o, ",\"anchor_fails\":%d,\"panic\":%s", g_anchor_fails,
		          g_panic_airplane ? "true" : "false");
		sb_printf(o, ",\"bpf_err\":\"%s\"", g_bpf_err);
		{
			int rt = 0, ra = 0;
			pol_counts(&rt, &ra);
			sb_printf(o, ",\"rules_total\":%d,\"rules_active\":%d", rt, ra);
		}
		sb_puts(o, ",");
		fw_status_json(o);
		sb_puts(o, ",");
		radio_json(o);
		sb_puts(o, ",");
		radio_mount_status_json(o);
		sb_puts(o, "}");
		return 0;
	}
	if (!strcmp(method, "rules")) {
		bp_harvest_hits();
		pol_json_dump(o);
		return 0;
	}
	if (!strcmp(method, "apps")) {
		sb_puts(o, "{\"apps\":[");
		for (int i = 0; i < g_pol.n_apps; i++) {
			app_rule *a = &g_pol.apps[i];
			uint32_t uid = a->uid_base != 0xffffffffu ? a->uid_base
			              : pol_uid_of(a->pkg);
			sb_printf(o, "%s{\"pkg\":\"", i ? "," : "");
			sb_putsz(o, a->pkg);
			sb_printf(o, "\",\"label\":\"");
			sb_putsz(o, a->label);
			sb_printf(o, "\",\"uid\":%u,\"action\":\"%s\",\"hosts\":[",
			          uid == 0xffffffffu ? 0u : uid, act_name(a->def));
			for (int h = 0; h < a->nhosts; h++) {
				sb_printf(o, "%s{\"host\":\"", h ? "," : "");
				sb_putsz(o, a->hosts[h].pattern);
				sb_printf(o, "\",\"action\":\"%s\",\"id\":%u,\"hits\":%u%s}",
				          act_name(a->hosts[h].action),
				          a->hosts[h].rule_id, a->hosts[h].hits,
				          a->hosts[h].expires_ms ? ",\"tmp\":true" : "");
			}
			sb_puts(o, "]}");
		}
		sb_puts(o, "]}");
		return 0;
	}
	if (!strcmp(method, "packages")) {
		sb_puts(o, "{\"packages\":[");
		for (int i = 0; i < g_pol.n_pkgmap; i++)
			sb_printf(o, "%s{\"pkg\":\"%s\",\"uid\":%u}", i ? "," : "",
			          g_pol.pkgmap[i].pkg, g_pol.pkgmap[i].uid);
		sb_puts(o, "]}");
		return 0;
	}
	if (!strcmp(method, "rules.add")) {
		char err[128] = "";
		int rc = pol_add_rule_json(body, strlen(body), err, sizeof err);
		sb_printf(o, "{\"ok\":%s,\"error\":\"%s\"}", rc == 0 ? "true" : "false", err);
		if (rc == 0) {
			pol_save(g_policy_path);
				fw_rebuild(g_pol.mode_enforce);
		}
		return 0;
	}
	if (!strcmp(method, "rules.del")) {
		char err[128] = "";
		char spec[256];
		snprintf(spec, sizeof spec, "%s", body);
		char *nl = strchr(spec, '\n');
		if (nl)
			*nl = 0;
		int rc = pol_del_rule(spec, err, sizeof err);
		sb_printf(o, "{\"ok\":%s,\"error\":\"%s\"}", rc == 0 ? "true" : "false", err);
		if (rc == 0) {
			pol_save(g_policy_path);
				fw_rebuild(g_pol.mode_enforce);
		}
		return 0;
	}
	if (!strcmp(method, "monitor")) {
		long long since = 0;
		int limit = 300;
		const char *p = strstr(body, "since=");
		if (p)
			since = atoll(p + 6);
		p = strstr(body, "limit=");
		if (p)
			limit = atoi(p + 6);
		mon_json(o, since, limit);
		return 0;
	}
	if (!strcmp(method, "stats")) {
		bp_harvest_hits();
		mon_stats_json(o);
		return 0;
	}
	if (!strcmp(method, "prompts")) {
		mon_prompts_json(o);
		return 0;
	}
	if (!strcmp(method, "prompts.answer")) {
		jval *j = json_parse(body, strlen(body));
		if (!j) {
			sb_puts(o, "{\"ok\":false,\"error\":\"bad json\"}");
			return 0;
		}
		uint32_t id = (uint32_t)jnum(j, "id", 0);
		const char *d = jstr(j, "decision");
		int allow = d && strstr(d, "allow") != NULL;
		prompt_answer(id, allow ? 1 : 2);
		json_free(j);
		sb_puts(o, "{\"ok\":true}");
		return 0;
	}
	if (!strcmp(method, "log")) {
		char *buf;
		size_t len;
		sb_puts(o, "{\"ok\":true,\"lines\":[");
		if (read_file("/data/adb/netgate_ksu/netgated.out", &buf, &len) == 0) {
			char *start = buf + (len > 6000 ? len - 6000 : 0);
			while (start < buf + len && *start != ']')
				start++;   /* land inside a timestamp bracket */
			if (strchr(start, ']')) start = strchr(start, ']') + 2;
			int first = 1;
			char *save = start;
			for (char *ln = strtok_r(start, "\n", &save); ln;
			     ln = strtok_r(NULL, "\n", &save)) {
				sb_printf(o, "%s\"", first ? "" : ",");
				first = 0;
				sb_putsz(o, ln);
				sb_puts(o, "\"");
			}
			free(buf);
		}
		sb_puts(o, "]}");
		return 0;
	}
	if (!strcmp(method, "unlock")) {
		sb_printf(o, "{\"ok\":%s}", radio_unlock_run(5, g_desired_path) == 0 ? "true" : "false");
		return 0;
	}
	if (!strcmp(method, "mode")) {
		jval *j = json_parse(body, strlen(body));
		const char *m = j ? jstr(j, "mode") : NULL;
		if (m && (!strcmp(m, "enforce") || !strcmp(m, "monitor"))) {
			g_pol.mode_enforce = !strcmp(m, "enforce");
			bp_set_flags();
			fw_apply_mode(g_pol.mode_enforce);
			pol_save(g_policy_path);
			sb_puts(o, "{\"ok\":true}");
		} else
			sb_puts(o, "{\"ok\":false,\"error\":\"mode\"}");
		json_free(j);
		return 0;
	}
	if (!strcmp(method, "default")) {
		jval *j = json_parse(body, strlen(body));
		const char *d = j ? jstr(j, "default") : NULL;
		if (d && (!strcmp(d, "allow") || !strcmp(d, "deny") || !strcmp(d, "ask"))) {
			g_pol.app_default = !strcmp(d, "allow") ? ACT_ALLOW
			                    : !strcmp(d, "ask") ? ACT_ASK : ACT_DENY;
			bp_set_flags();
			pol_apply_bpf();
			pol_save(g_policy_path);
				fw_rebuild(g_pol.mode_enforce);
			sb_puts(o, "{\"ok\":true}");
		} else
			sb_puts(o, "{\"ok\":false,\"error\":\"default\"}");
		json_free(j);
		return 0;
	}
	if (!strcmp(method, "radio")) {
		jval *j = json_parse(body, strlen(body));
		const char *what = j ? jstr(j, "what") : NULL;
		int on = j ? jbool(j, "on", -1) : -1;
		int rc = what && on >= 0 ? radio_set(what, on) : -1;
		if (rc == 0) { radio_mark_desired(what, on); radio_redrive(); } /* explicit intent wins */
		radio_save_desired(g_desired_path);
		if (rc == 0)
			unlink("/data/adb/netgate_ksu/boot-locked"); /* manual = settled */
		json_free(j);
		sb_printf(o, "{\"ok\":%s}", rc == 0 ? "true" : "false");
		return 0;
	}
	if (!strcmp(method, "config.set")) {
		jval *j = json_parse(body, strlen(body));
		if (!j) {
			sb_puts(o, "{\"ok\":false,\"error\":\"bad json\"}");
			return 0;
		}
		const char *d = jstr(j, "default");
		if (d && (!strcmp(d, "allow") || !strcmp(d, "deny") || !strcmp(d, "ask"))) {
			g_pol.app_default = !strcmp(d, "allow") ? ACT_ALLOW
			                    : !strcmp(d, "ask") ? ACT_ASK : ACT_DENY;
		}
		g_pol.prompt_timeout_ms = (int)jnum(j, "prompt_timeout_ms", g_pol.prompt_timeout_ms);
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
			dns_gate_stop();
			if (dns_gate_start("127.0.0.1", 53) < 0)
				ng_log("config.set: gate restart failed: %s", dns_last_error());
		}
		bp_set_flags();
		pol_apply_bpf();
		pol_save(g_policy_path);
		json_free(j);
		sb_puts(o, "{\"ok\":true}");
		return 0;
	}
	if (!strcmp(method, "rescan")) {
		pol_rescan_pkgs();
		pol_apply_bpf();
		sb_puts(o, "{\"ok\":true}");
		return 0;
	}
	if (!strcmp(method, "rules.set")) {
		char err[128] = "";
		int rc = pol_patch_rule_json(body, strlen(body), err, sizeof err);
		sb_printf(o, "{\"ok\":%s,\"error\":\"%s\"}", rc == 0 ? "true" : "false", err);
		if (rc == 0) {
			pol_save(g_policy_path);
				fw_rebuild(g_pol.mode_enforce);
		}
		return 0;
	}
	if (!strcmp(method, "rules.import")) {
		char err[128] = "";
		int rc = pol_import_json(body, strlen(body), err, sizeof err);
		sb_printf(o, "{\"ok\":%s,\"error\":\"%s\"}", rc == 0 ? "true" : "false", err);
		if (rc == 0) {
			pol_apply_bpf();
			pol_save(g_policy_path);
				fw_rebuild(g_pol.mode_enforce);
		}
		return 0;
	}
	if (!strcmp(method, "monitor.agg")) {
		long long since = 0;
		const char *p = strstr(body, "since=");
		if (p)
			since = atoll(p + 6);
		mon_agg_json(o, since);
		return 0;
	}
	if (!strcmp(method, "flags")) {
		char *buf;
		size_t len;
		sb_puts(o, "{\"ok\":true,\"flags\":{");
		if (read_file("/data/adb/modules/netgate_ksu/config/module.conf",
		              &buf, &len) == 0) {
			int first = 1;
			char *save = buf;
			for (char *ln = strtok_r(buf, "\n", &save); ln;
			     ln = strtok_r(NULL, "\n", &save)) {
				if (*ln == '#' || !strchr(ln, '='))
					continue;
				char *eq = strchr(ln, '=');
				*eq = 0;
				sb_printf(o, "%s\"%s\":\"%s\"", first ? "" : ",", ln,
				          eq + 1);
				first = 0;
			}
			free(buf);
		}
		sb_puts(o, "}}");
		return 0;
	}
	if (!strcmp(method, "flags.set")) {
		jval *j = json_parse(body, strlen(body));
		const char *k = jstr(j, "key"), *v = jstr(j, "value");
		int ok = 0;
		if (k && v && *k && strlen(k) < 32 && strlen(v) < 16) {
			char *buf;
			size_t len;
			const char *F = "/data/adb/modules/netgate_ksu/config/module.conf";
			if (read_file(F, &buf, &len) == 0) {
				sbuf o2;
				sb_init(&o2);
				int found = 0;
				char *save = buf;
				for (char *ln = strtok_r(buf, "\n", &save); ln;
				     ln = strtok_r(NULL, "\n", &save)) {
					if (!strncmp(ln, k, strlen(k)) && ln[strlen(k)] == '=') {
						sb_printf(&o2, "%s=%s\n", k, v);
						found = 1;
					} else
						sb_printf(&o2, "%s\n", ln);
				}
				if (!found)
					sb_printf(&o2, "%s=%s\n", k, v);
				ok = write_file_atomic(F, o2.b, o2.len) == 0;
				sb_free(&o2);
				free(buf);
			}
		}
		json_free(j);
		sb_printf(o, "{\"ok\":%s}", ok ? "true" : "false");
		return 0;
	}
	if (!strcmp(method, "factory.reset")) {
		char *def = NULL;
		if (read_file("/data/adb/modules/netgate_ksu/config/policy.json",
		              &def, NULL) < 0 || !def) {
			sb_puts(o, "{\"ok\":false,\"error\":\"no default policy\"}");
			return 0;
		}
		write_file_atomic(g_policy_path, def, strlen(def));
		free(def);
		pol_load(g_policy_path);
		pol_apply_bpf();
		fw_rebuild(g_pol.mode_enforce);
		mon_clear();
		radio_set("wifi", 0);
		radio_set("mobile", 0);
		radio_set("airplane", 1);
		radio_mark_desired("wifi", 0);
		radio_mark_desired("mobile", 0);
		radio_mark_desired("airplane", 1);
		radio_save_desired(g_desired_path);
		radio_redrive();
		ng_log("api: factory reset — minimum policy, radios off, desired updated");
		sb_puts(o, "{\"ok\":true}");
		return 0;
	}
	if (!strcmp(method, "reload")) {
		pol_load(g_policy_path);
		pol_apply_bpf();
		sb_puts(o, "{\"ok\":true}");
		return 0;
	}
	if (!strcmp(method, "save")) {
		pol_save(g_policy_path);
		radio_save_desired(g_desired_path);
		sb_puts(o, "{\"ok\":true}");
		return 0;
	}
	sb_puts(o, "{\"error\":\"unknown method\"}");
	return 0;
}

/* ---------- serve ---------- */
static int add_fd(int ep, int fd)
{
	struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };
	return epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
}

static int dns_upstream_idx(int fd)
{
	for (int i = 0; i < NG_MAX_UPSTREAM; i++)
		if (dns_upstream_fd(i) == fd)
			return i;
	return -1;
}

int cmd_serve(void)
{
	g_start_ms = now_ms();
	mon_init();
	mkdir(NG_RUNDIR, 0700);

	if (bp_load_object(g_bpf_path) < 0) {
		snprintf(g_bpf_err, sizeof g_bpf_err, "load failed");
		ng_log("serve: BPF load failed");
		return 2;
	}
	if (bp_load_object(g_bpf2_path) < 0) {
		snprintf(g_bpf_err, sizeof g_bpf_err, "obs load failed");
		ng_log("serve: BPF obs load failed");
		return 2;
	}
	if (pol_load(g_policy_path) < 0)
		ng_log("serve: starting with empty policy (default deny, enforce)");
	radio_load_desired(g_desired_path);

	if (bp_attach_all("/sys/fs/cgroup") < 0) {
		snprintf(g_bpf_err, sizeof g_bpf_err, "attach failed");
		return 2;
	}
	bp_pin_all(NG_BPFPIN);
	bp_ring_start();
	pol_apply_bpf();
	if (fw_apply_mode(g_pol.mode_enforce) < 0)
		ng_log("serve: WARNING fw_apply incomplete");

	if (dns_gate_start("127.0.0.1", 53) < 0) {
		ng_log("serve: DNS gate failed: %s", dns_last_error());
		if (g_pol.mode_enforce) {
			ng_log("serve: forcing monitor mode (no gate)");
			g_pol.mode_enforce = 0;
			bp_set_flags();
		}
	}

	if (api_start(NG_SOCK) < 0)
		return 3;
	char pidbuf[32];
	int n = snprintf(pidbuf, sizeof pidbuf, "%d", getpid());
	write_file_atomic(NG_PIDFILE, pidbuf, (size_t)n);

	int ep = epoll_create1(EPOLL_CLOEXEC);
	int sigfd, tfd;
	{
		sigset_t mask;
		sigemptyset(&mask);
		sigaddset(&mask, SIGTERM);
		sigaddset(&mask, SIGINT);
		sigprocmask(SIG_BLOCK, &mask, NULL);
		sigfd = signalfd(-1, &mask, SFD_CLOEXEC);
		add_fd(ep, sigfd);
	}
	/* A ctl/http peer vanishing mid-write must not kill the firewall;
	 * exec helpers restore SIG_DFL in their child (util.c). */
	signal(SIGPIPE, SIG_IGN);
	tfd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
	struct itimerspec its = {
		.it_interval = { .tv_sec = 1 },
		.it_value = { .tv_sec = 1 },
	};
	timerfd_settime(tfd, 0, &its, NULL);
	add_fd(ep, tfd);

	api_start_http(NG_HTTP_PORT);
	add_fd(ep, api_listen_fd());
	if (api_http_fd() >= 0)
		add_fd(ep, api_http_fd());
	if (dns_gate_fd4() >= 0) add_fd(ep, dns_gate_fd4());
	if (dns_gate_fd6() >= 0) add_fd(ep, dns_gate_fd6());
	if (dns_gate_tcp_fd() >= 0) add_fd(ep, dns_gate_tcp_fd());
	for (int i = 0; i < NG_MAX_UPSTREAM; i++)
		if (dns_upstream_fd(i) >= 0)
			add_fd(ep, dns_upstream_fd(i));

	long long last_watchdog = 0, last_sweep = 0, last_save = 0,
	         last_flush = 0, last_poll = 0, last_rescan = 0;
	ng_log("serve: netgated up (mode=%s)", g_pol.mode_enforce ? "enforce" : "monitor");

	struct epoll_event evs[16];
	while (!g_stop) {
		int got = epoll_wait(ep, evs, 16, 500);
		for (int i = 0; i < got; i++) {
			int fd = evs[i].data.fd;
			if (fd == tfd) {
				uint64_t ticks;
				ssize_t rd = read(fd, &ticks, sizeof ticks);
				(void)rd;
			} else if (fd == sigfd) {
				struct signalfd_siginfo si;
				if (read(fd, &si, sizeof si) == sizeof si &&
				    (si.ssi_signo == SIGTERM || si.ssi_signo == SIGINT))
					g_stop = 1;
			} else if (fd == api_listen_fd()) {
				api_accept();
			} else if (fd == api_http_fd()) {
				api_http_accept();
			} else if (fd == dns_gate_fd4() || fd == dns_gate_fd6()) {
				dns_gate_handle_udp(fd, fd == dns_gate_fd4() ? 4 : 6);
			} else if (fd == dns_gate_tcp_fd()) {
				dns_gate_handle_tcp(fd);
			} else {
				int idx = dns_upstream_idx(fd);
				if (idx >= 0)
					dns_upstream_readable(idx);
			}
		}
		bp_drain_events();

		long long now = now_ms();
		if (now - last_poll >= 2000) {
			last_poll = now;
			radio_poll();
		}
		if (now - last_watchdog >= 15000) {
			last_watchdog = now;
			int attach_ok = bp_verify_attach();
			int anchor_ok = fw_watchdog_check();
			if (!attach_ok || !anchor_ok) {
				g_anchor_fails++;
				ng_log("watchdog: attach=%d anchor=%d fails=%d",
				     attach_ok, anchor_ok, g_anchor_fails);
				if (g_anchor_fails >= 3 && !g_panic_airplane) {
					g_panic_airplane = 1;
					ng_log("watchdog: PANIC airplane-on");
					radio_set("airplane", 1);
				}
			} else {
				g_anchor_fails = 0;
				g_panic_airplane = 0;
			}
			g_attach_mask = bp_query_attached();
		}
		if (now - last_sweep >= 5000) {
			last_sweep = now;
			static int up_reg[NG_MAX_UPSTREAM];
			static int up_init;
			if (!up_init) {
				up_init = 1;
				for (int k = 0; k < NG_MAX_UPSTREAM; k++)
					up_reg[k] = dns_upstream_fd(k);
			}
			for (int ui = 0; ui < NG_MAX_UPSTREAM; ui++) {
				int fd = dns_upstream_fd(ui);
				if (fd >= 0 && fd != up_reg[ui]) {
					up_reg[ui] = fd;
					add_fd(ep, fd);
				}
				if (fd < 0)
					up_reg[ui] = -1;
			}
			pol_sweep();
			radio_bind_watch();
			radio_reconcile(g_desired_path);
			bp_harvest_hits();
			api_http_drain();
			if (pol_take_dirty()) {
				pol_save(g_policy_path);
					fw_rebuild(g_pol.mode_enforce);
			}
		}
		if (now - last_flush >= 30000) {
			last_flush = now;
			mon_flush_file(NG_MONITOR_LOG);
		}
		if (now - last_save >= 3600000) {
			last_save = now; /* hourly checkpoint only; desired is saved
	                       * on transitions (reconcile/tracking/ctl) */
			radio_save_desired(g_desired_path);
		}
		if (now - last_rescan >= 900000) {
			last_rescan = now;
			pol_rescan_pkgs();
			pol_apply_bpf();
		}
		dns_tick();
	}
	ng_log("serve: shutting down");
	api_stop();
	dns_gate_stop();
	unlink(NG_SOCK);
	unlink(NG_PIDFILE);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && !strcmp(argv[1], "ctl")) {
		if (argc < 3) {
			fprintf(stderr, "usage: netgatectl ctl <method> [json]\n");
			return 1;
		}
		return ctl_run(NG_SOCK, argv[2], argc > 3 ? argv[3] : "");
	}
	if (argc >= 2 && !strcmp(argv[1], "shprobe")) {
		char o1[128];
		int rc1 = run_sh_out("/system/bin/settings get global wifi_on",
		                     o1, sizeof o1);
		printf("direct rc=%d out=[%s]\n", rc1, o1);
		char o2[128];
		int rc2 = run_sh_out("setsid /system/bin/settings get global wifi_on",
		                     o2, sizeof o2);
		printf("setsid rc=%d out=[%s]\n", rc2, o2);
		return 0;
	}
	if (argc >= 2 && !strcmp(argv[1], "mapdump")) {
		static const char *ms[] = { "recent", "dns_port", "stats", "pol4",
		                               "uid_action", "exempt", "flags", "hcount" };
		{
			uint64_t w = 0;
			uint32_t z = 0;
			int rc = bp_get("eq_wpos", &z, &w);
			printf("eq_wpos rc=%d w=%llu\n", rc,
			       (unsigned long long)w);
			for (uint32_t ci = 0; ci < 4; ci++) {
				uint64_t cv = 0;
				if (bp_get("hcount", &ci, &cv) == 0)
					printf("hcount[%u]=%llu\n", ci,
					       (unsigned long long)cv);
			}
		}
		{
			struct ng_flags fg;
			uint32_t z = 0;
			int rc = bp_get("flags", &z, &fg);
			printf("flags get rc=%d errno=%s size=%zu mode=%u defallow=%u daemon_uid=%u\n",
			       rc, strerror(errno), sizeof fg, fg.mode, fg.default_allow,
			       fg.daemon_uid);
		}
		for (unsigned i = 0; i < sizeof ms / sizeof ms[0]; i++) {
			int fdi = bp_fd_resolved(ms[i]);
			struct bpf_map_info mi;
			char ib[64];
			uint32_t sz = sizeof mi;
			memset(&mi, 0, sz);
			memset(ib, 0, sizeof ib);
			uint64_t ai;
			union bpf_attr qi;
			memset(&qi, 0, sizeof qi);
			qi.info.bpf_fd = (uint32_t)(fdi < 0 ? 0 : fdi);
			qi.info.info = (uint64_t)(uintptr_t)&mi;
			qi.info.info_len = sz;
			ai = (unsigned long)sys_bpf(16 /*BPF_OBJ_GET_INFO_BY_FD*/, &qi, sizeof qi);
			(void)ai;
			snprintf(ib, sizeof ib, "fd=%d info.type=%u", fdi, mi.type);
			printf("%-10s %s\n", ms[i], ib);
			uint8_t k[32], nk[32];
			int cnt = 0;
			memset(k, 0, sizeof k);
			if (bp_next(ms[i], NULL, nk) == 0) {
				memcpy(k, nk, sizeof k);
				cnt = 1;
			}
			while (cnt < 4096 && bp_next(ms[i], k, nk) == 0) {
				memcpy(k, nk, sizeof k);
				cnt++;
			}
			printf("%-10s entries=%d\n", ms[i], cnt);
		}
		return 0;
	}
	if (argc >= 2 && !strcmp(argv[1], "trylad")) {
		int fd = bp_fd_resolved("events");
		printf("events fd=%d\n", fd);
		for (int i = 0; i < 4; i++) {
			uint8_t buf[256];
			union bpf_attr a;
			memset(&a, 0, sizeof a);
			a.map_fd = fd;
			a.value = (uint64_t)(uintptr_t)buf;
			long rc = sys_bpf(22 /* LOOKUP_AND_DELETE_ELEM */, &a,
			                   sizeof a);
			printf("try %d: rc=%ld errno=%s", i, rc, strerror(errno));
			if (rc == 0)
				printf(" first32=%02x%02x%02x%02x...", buf[0], buf[1],
				       buf[2], buf[3]);
			printf("\n");
			if (rc) break;
		}
		return 0;
	}
	if (argc >= 2 && !strcmp(argv[1], "dnsprobe")) {
		/* unconnected UDP query to argv[2] (default upstream): proves the
		 * sendmsg hook redirect + gate + upstream round-trip. */
		const char *dst = argc > 3 ? argv[3] : "192.168.4.1";
		int fd = socket(AF_INET, SOCK_DGRAM, 0);
		struct sockaddr_in to = { .sin_family = AF_INET,
		                           .sin_port = htons(53) };
		inet_pton(AF_INET, dst, &to.sin_addr);
		uint8_t q[64];
		int ql = 12;
		memset(q, 0, sizeof q);
		q[0] = 0x4e; q[1] = 0x47;      /* id NG */
		q[2] = 0x01;                  /* RD */
		q[5] = 1;                     /* 1 question */
		static const char nm[] = "ng-selftest.local";
		const char *p2 = nm;
		while (*p2) {
			const char *dot = strchr(p2, '.');
			int l = dot ? (int)(dot - p2) : (int)strlen(p2);
			q[ql++] = (uint8_t)l;
			memcpy(q + ql, p2, (size_t)l);
			ql += l;
			p2 += l;
			if (dot)
				p2 += 1;
		}
		q[ql++] = 0; /* label terminator */
		q[ql++] = 0; q[ql++] = 1; /* type A */
		q[ql++] = 0; q[ql++] = 1; /* class IN */
		{ char hx[128]; for (int b2 = 0; b2 < ql && b2 < 40; b2++)
				snprintf(hx + b2 * 2, 3, "%02x", q[b2]);
			printf("wire ql=%d %s\n", ql, hx); }
		if (sendto(fd, q, ql, 0, (void *)&to, sizeof to) != ql) {
			printf("sendto: %s\n", strerror(errno));
			return 1;
		}
		struct timeval tv = { .tv_sec = 3 };
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
		uint8_t r[512];
		ssize_t n = recv(fd, r, sizeof r, 0);
		printf("reply %zd bytes id=%02x%02x flags=%02x%02x ancount=%u\n",
		       n, n >= 2 ? r[0] : 0, n >= 2 ? r[1] : 0,
		       n >= 4 ? r[2] : 0, n >= 4 ? r[3] : 0,
		       n >= 6 ? (r[6] << 8) | r[7] : 0);
		return n > 0 ? 0 : 1;
	}
	if (argc >= 2 && !strcmp(argv[1], "version")) {
		printf("netgated 1.0.0\n");
		return 0;
	}
	if (argc >= 3 && !strcmp(argv[1], "sanitize"))
		return ng_abx_secure_file(argv[2]) < 0 ? 1 : 0;
	if (argc >= 2 && !strcmp(argv[1], "detach")) {
		fw_remove();
		bp_detach_all("/sys/fs/cgroup");
		return 0;
	}
	if (argc >= 2 && !strcmp(argv[1], "serve")) {
		for (int i = 2; i < argc; i++) {
			if (!strcmp(argv[i], "--bpf") && i + 1 < argc) g_bpf_path = argv[++i];
			else if (!strcmp(argv[i], "--policy") && i + 1 < argc) g_policy_path = argv[++i];
			else if (!strcmp(argv[i], "--desired") && i + 1 < argc) g_desired_path = argv[++i];
			else if (!strcmp(argv[i], "--bpf2") && i + 1 < argc) g_bpf2_path = argv[++i];
		}
		return cmd_serve();
	}
	fprintf(stderr,
	        "usage:\n"
	        "  netgated serve [--bpf o] [--policy j] [--desired j]\n"
	        "  netgated ctl <method> [json]\n"
	        "  netgated detach\n"
	        "  netgated version\n");
	return 1;
}
