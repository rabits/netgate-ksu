/* SPDX-License-Identifier: GPL-2.0
 * main.c — netgated: firewall daemon + ctl client.
 *
 *   netgated serve [--bpf o] [--bpf2 o] [--policy j] [--desired j] [--no-radio]
 *   netgated ctl <method> [json]      (unix socket request/reply)
 *   netgated detach                   (full teardown for uninstall)
 *   netgated mapdump | dnsprobe <name> [server] | version
 *   netgated sanitize [--check] <settings_global.xml>  (pin radios for a cold boot)
 *   netgated proppin [--check] <persistent_properties>  (pin the airplane prop)
 *   netgated persist-sync  (write pending session settings behind the pins)
 */
#include "ng.h"
#include <linux/bpf.h>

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
static const char *g_bpf_path = NG_RUNDIR "/netgate.bpf.o";
static const char *g_bpf2_path = NG_RUNDIR "/netgate_obs.bpf.o";

static void add_fd(int ep, int fd)
{
	if (fd < 0)
		return;
	struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };
	if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) < 0 && errno != EEXIST)
		ng_log("serve: epoll add %d: %s", fd, strerror(errno));
}

/* gate/upstream sockets come and go (config.set, upstream reopen):
 * re-register all of them whenever dns.c reports a new generation */
static void sync_gate_fds(int ep)
{
	static int gen = -1;
	if (dns_gate_gen() == gen)
		return;
	gen = dns_gate_gen();
	add_fd(ep, dns_gate_fd4());
	add_fd(ep, dns_gate_fd6());
	add_fd(ep, dns_gate_tcp_fd());
	add_fd(ep, dns_gate_tcp6_fd());
	for (int i = 0; i < NG_UP_SLOTS; i++)
		add_fd(ep, dns_upstream_fd(i));
}

static int dns_upstream_idx(int fd)
{
	for (int i = 0; i < NG_UP_SLOTS; i++)
		if (dns_upstream_fd(i) == fd)
			return i;
	return -1;
}

static int cmd_serve(void)
{
	g_d.start_ms = now_ms();
	mon_init();
	mkdir(NG_RUNDIR, 0700);

	if (bp_load_object(g_bpf_path) < 0) {
		snprintf(g_d.bpf_err, sizeof g_d.bpf_err, "load failed");
		ng_log("serve: BPF load failed");
		return 2;
	}
	if (bp_load_object(g_bpf2_path) < 0) {
		snprintf(g_d.bpf_err, sizeof g_d.bpf_err, "obs load failed");
		ng_log("serve: BPF obs load failed");
		return 2;
	}
	if (pol_load(g_d.policy_path) < 0)
		ng_log("serve: starting with empty policy (default deny, enforce)");
	hist_load(NG_HISTORY);
	owners_sync(); /* uids that changed hands while nothing was running */
	plane_load(NG_LEARNED);
	if (!g_d.no_radio)
		radio_load_desired(g_d.desired_path);
	if (g_d.boot_early)
		radio_monitor_only();

	pol_apply_bpf(); /* maps hold the policy before any hook runs */
	if (bp_attach_all("/sys/fs/cgroup") < 0) {
		snprintf(g_d.bpf_err, sizeof g_d.bpf_err, "attach failed");
		return 2;
	}
	/* only after ours are live, so there is no unguarded moment */
	int stale = bp_detach_named("/sys/fs/cgroup", 1);
	if (stale > 0)
		ng_log("serve: detached %d stale program(s) of a previous run", stale);
	bp_pin_all(NG_BPFPIN);
	bp_ring_start();
	if (fw_rebuild(g_pol.mode_enforce) < 0)
		ng_log("serve: WARNING DD chain incomplete");

	if (dns_gate_start("127.0.0.1", NG_GATE_PORT) < 0) {
		ng_log("serve: DNS gate failed: %s", dns_last_error());
		if (g_pol.mode_enforce) {
			ng_log("serve: forcing monitor mode (no gate)");
			g_pol.mode_enforce = 0;
			bp_set_flags();
			fw_rebuild(0);
		}
	}

	if (api_start(NG_SOCK) < 0)
		return 3;
	char pidbuf[32];
	int n = snprintf(pidbuf, sizeof pidbuf, "%d", getpid());
	write_file_atomic(NG_PIDFILE, pidbuf, (size_t)n);

	int ep = epoll_create1(EPOLL_CLOEXEC);
	sigset_t mask;
	sigemptyset(&mask);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGINT);
	sigprocmask(SIG_BLOCK, &mask, NULL);
	int sigfd = signalfd(-1, &mask, SFD_CLOEXEC);
	add_fd(ep, sigfd);
	/* a ctl/http peer vanishing mid-write must not kill the firewall;
	 * exec helpers restore SIG_DFL in their child (util.c) */
	signal(SIGPIPE, SIG_IGN);
	int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
	struct itimerspec its = {
		.it_interval = { .tv_sec = 1 },
		.it_value = { .tv_sec = 1 },
	};
	timerfd_settime(tfd, 0, &its, NULL);
	add_fd(ep, tfd);

	api_start_http(NG_HTTP_PORT);
	add_fd(ep, api_listen_fd());
	add_fd(ep, api_http_fd());
	/* carry settings/property writes to disk behind the boot pins */
	if (persist_init() >= 0)
		add_fd(ep, persist_fd());
	if (comp_init() >= 0)
		add_fd(ep, comp_fd());

	int attach_ok = 1;
	long long last_attach = 0, last_watchdog = 0, last_sweep = 0, last_save = 0,
	          last_flush = 0, last_poll = 0, last_pkgs = 0, last_rescan = now_ms(),
	          last_hist = now_ms();
	ng_log("serve: netgated up (mode=%s, radio=%s, boot=%s, root=%s)",
	       g_pol.mode_enforce ? "enforce" : "monitor",
	       g_d.no_radio ? "off" : g_d.boot_early ? "monitor" : "on",
	       g_d.boot_early ? "early" : "late", g_d.root[0] ? g_d.root : "?");

	struct epoll_event evs[32];
	while (!g_stop) {
		sync_gate_fds(ep);
		/* lookups may wait for the resolver dump: wake when it has output */
		add_fd(ep, netdns_fd());
		int got = epoll_wait(ep, evs, 32, 250);
		for (int i = 0; i < got; i++) {
			int fd = evs[i].data.fd;
			if (fd == tfd) {
				uint64_t ticks;
				if (read(fd, &ticks, sizeof ticks) < 0)
					(void)0;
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
			} else if (fd == dns_gate_tcp_fd() || fd == dns_gate_tcp6_fd()) {
				dns_gate_handle_tcp(fd);
			} else if (fd == persist_fd()) {
				persist_on_event();
			} else if (fd == comp_fd()) {
				comp_on_event();
			} else if (fd == netdns_fd()) {
				/* read by netdns_tick below */
			} else {
				int idx = dns_upstream_idx(fd);
				if (idx >= 0)
					dns_upstream_readable(idx);
				else
					epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL); /* stale */
			}
		}
		bp_drain_events();
		dns_tick();

		long long now = now_ms();
		netdns_tick(now);
		viz_tick(now);
		persist_tick(now);
		comp_tick(now);
		if (!g_d.no_radio && now - last_poll >= 2000) {
			last_poll = now;
			radio_poll();
		}
		/* a (re)started netd replaces our hooks: put them back at once, a
		 * failed attempt is repeated at the pace of the watchdog below */
		if (now - last_attach >= (attach_ok ? 2000 : 15000)) {
			last_attach = now;
			attach_ok = bp_ensure_attached("/sys/fs/cgroup");
			g_d.attach_mask = bp_query_attached();
		}
		if (now - last_watchdog >= 15000) {
			last_watchdog = now;
			int anchor_ok = fw_watchdog_check();
			if (!attach_ok || !anchor_ok) {
				g_d.anchor_fails++;
				ng_log("watchdog: attach=%d anchor=%d fails=%d",
				       attach_ok, anchor_ok, g_d.anchor_fails);
				if (g_d.anchor_fails >= 3 && !g_d.panic_airplane &&
				    !g_d.no_radio) {
					g_d.panic_airplane = 1;
					ng_log("watchdog: PANIC airplane-on");
					radio_set("airplane", 1);
				}
			} else {
				g_d.anchor_fails = 0;
				g_d.panic_airplane = 0;
			}
		}
		if (now - last_sweep >= 5000) {
			last_sweep = now;
			pol_sweep();
			bp_harvest_hits();
			if (!g_d.no_radio) {
				radio_bind_watch();
				radio_reconcile(g_d.desired_path);
			}
			api_http_drain();
			if (pol_take_dirty()) {
				pol_apply_bpf();
				policy_changed(1);
			}
		}
		if (now - last_flush >= 30000) {
			last_flush = now;
			mon_flush_file(NG_MONITOR_LOG);
		}
		if (now - last_hist >= 120000) {
			last_hist = now;
			if (hist_dirty())
				hist_save(NG_HISTORY);
			if (plane_dirty())
				plane_save(NG_LEARNED);
		}
		if (!g_d.no_radio && now - last_save >= 3600000) {
			last_save = now; /* hourly checkpoint; transitions save too */
			radio_save_desired(g_d.desired_path);
		}
		if (now - last_pkgs >= 1000) {
			last_pkgs = now;
			packages_sync(0);
		}
		if (now - last_rescan >= 300000) {
			last_rescan = now;
			pol_apply_bpf(); /* whatever else touched the maps */
		}
	}
	ng_log("serve: shutting down");
	comp_stop();
	persist_flush();
	hist_save(NG_HISTORY);
	plane_save(NG_LEARNED);
	pol_save(g_d.policy_path);
	mon_flush_file(NG_MONITOR_LOG);
	api_stop();
	dns_gate_stop();
	unlink(NG_SOCK);
	unlink(NG_PIDFILE);
	return 0;
}

static int cmd_mapdump(void)
{
	static const char *ms[] = { "flags", "pol4", "pol6", "uid_action", "exempt",
	                            "dns_port", "recent", "stats", "rhits", "hcount" };
	uint32_t z = 0;
	/* per-CPU arrays: one u64 per possible CPU */
	int ncpu = ng_possible_cpus();
	uint64_t *cv = calloc((size_t)ncpu, sizeof *cv);
	int rc = cv ? bp_get("eq_wpos", &z, cv) : -1;
	printf("eq_wpos rc=%d", rc);
	for (int c = 0; rc == 0 && c < ncpu && c < NG_EQ_CPUS; c++)
		printf(" cpu%d=%llu", c, (unsigned long long)cv[c]);
	printf("\n");
	for (uint32_t ci = 0; cv && ci < 4; ci++) {
		if (bp_get("hcount", &ci, cv) != 0)
			continue;
		unsigned long long sum = 0;
		for (int c = 0; c < ncpu; c++)
			sum += cv[c];
		printf("hcount[%u]=%llu\n", ci, sum);
	}
	free(cv);
	struct ng_flags fg;
	memset(&fg, 0, sizeof fg);
	rc = bp_get("flags", &z, &fg);
	printf("flags rc=%d mode=%u default_allow=%u sys_allow=%u daemon_uid=%u\n",
	       rc, fg.mode, fg.default_allow, fg.sys_allow, fg.daemon_uid);
	printf("flags acct=%u (network map recording)\n", fg.acct);
	for (unsigned i = 0; i < sizeof ms / sizeof ms[0]; i++) {
		uint8_t k[64], nk[64];
		int cnt = 0;
		memset(k, 0, sizeof k);
		if (bp_next(ms[i], NULL, nk) == 0) {
			memcpy(k, nk, sizeof k);
			cnt = 1;
			while (cnt < 100000 && bp_next(ms[i], k, nk) == 0) {
				memcpy(k, nk, sizeof k);
				cnt++;
			}
		}
		printf("%-10s fd=%d entries=%d\n", ms[i], bp_fd_resolved(ms[i]), cnt);
	}
	/* policy rows, human readable */
	struct ng_key4 k4, nk4;
	int have = bp_next("pol4", NULL, &nk4) == 0;
	long long now = now_ns();
	while (have) {
		struct ng_verdict v;
		k4 = nk4;
		if (bp_get("pol4", &k4, &v) == 0) {
			char ab[16];
			printf("pol4 uid=%u ip=%s act=%u proto=%u port=%u rule=%u ttl=%llds\n",
			       k4.uid, ip4str(k4.daddr, ab), v.action, v.proto, v.dport,
			       v.rule_id,
			       v.expires_ns ? (long long)(v.expires_ns - (uint64_t)now) / 1000000000LL
			                    : -1LL);
		}
		have = bp_next("pol4", &k4, &nk4) == 0;
	}
	uint32_t uk, nuk;
	have = bp_next("uid_action", NULL, &nuk) == 0;
	while (have) {
		struct ng_uid_act ua;
		uk = nuk;
		if (bp_get("uid_action", &uk, &ua) == 0)
			printf("uid_action uid=%u act=%u rule=%u\n", uk, ua.action, ua.rule_id);
		have = bp_next("uid_action", &uk, &nuk) == 0;
	}
	return 0;
}

/* one A query through the normal resolver path of this process: proves
 * the sendmsg redirect + gate + upstream round trip */
static int cmd_dnsprobe(const char *name, const char *dst)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(53) };
	inet_pton(AF_INET, dst, &to.sin_addr);
	uint8_t q[300];
	int ql = 12;
	memset(q, 0, sizeof q);
	q[0] = 0x4e; q[1] = 0x47;
	q[2] = 0x01;                  /* RD */
	q[5] = 1;                     /* 1 question */
	const char *p = name;
	while (*p && ql < 260) {
		const char *dot = strchr(p, '.');
		int l = dot ? (int)(dot - p) : (int)strlen(p);
		if (l > 63)
			return 2;
		q[ql++] = (uint8_t)l;
		memcpy(q + ql, p, (size_t)l);
		ql += l;
		p += l + (dot ? 1 : 0);
	}
	q[ql++] = 0;
	q[ql++] = 0; q[ql++] = 1;     /* A */
	q[ql++] = 0; q[ql++] = 1;     /* IN */
	if (sendto(fd, q, (size_t)ql, 0, (void *)&to, sizeof to) != ql) {
		printf("sendto: %s\n", strerror(errno));
		return 1;
	}
	struct timeval tv = { .tv_sec = 5 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	uint8_t r[1500];
	ssize_t n = recv(fd, r, sizeof r, 0);
	if (n < 12) {
		printf("no reply: %s\n", strerror(errno));
		return 1;
	}
	printf("rcode=%u ancount=%u\n", r[3] & 0x0f, (r[6] << 8) | r[7]);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && !strcmp(argv[1], "ctl")) {
		if (argc < 3) {
			fprintf(stderr, "usage: netgated ctl <method> [json]\n");
			return 1;
		}
		return ctl_run(NG_SOCK, argv[2], argc > 3 ? argv[3] : "");
	}
	if (argc >= 2 && !strcmp(argv[1], "mapdump"))
		return cmd_mapdump();
	if (argc >= 2 && !strcmp(argv[1], "verify")) {
		/* load both objects (maps + verifier), attach nothing, exit:
		 * the kernel frees everything with the process */
		for (int i = 2; i < argc; i++) {
			if (!strcmp(argv[i], "--bpf") && i + 1 < argc) g_bpf_path = argv[++i];
			else if (!strcmp(argv[i], "--bpf2") && i + 1 < argc) g_bpf2_path = argv[++i];
		}
		int a = bp_load_object(g_bpf_path);
		int b = bp_load_object(g_bpf2_path);
		printf("verify: netgate.bpf.o=%s netgate_obs.bpf.o=%s xt_matchers=%s\n",
		       a < 0 ? "FAIL" : "ok", b < 0 ? "FAIL" : "ok",
		       bp_xt_ready() ? "ok" : "missing");
		return a < 0 || b < 0 || !bp_xt_ready();
	}
	if (argc >= 3 && !strcmp(argv[1], "dnsprobe"))
		return cmd_dnsprobe(argv[2], argc > 3 ? argv[3] : "8.8.8.8");
	if (argc >= 2 && !strcmp(argv[1], "version")) {
		printf("netgated %s\n", NG_VERSION);
		return 0;
	}
	if (argc >= 3 && !strcmp(argv[1], "sanitize")) {
		/* sanitize [--check] <settings_global.xml>: pin (or verify) the
		 * radio keys a cold boot reads. Exit 0 = pinned. */
		int chk = !strcmp(argv[2], "--check");
		const char *f = chk ? (argc >= 4 ? argv[3] : NULL) : argv[2];
		if (!f) {
			fprintf(stderr, "usage: netgated sanitize [--check] <file>\n");
			return 2;
		}
		int r = ng_abx_secure_file(f, chk);
		if (r < 0) {
			fprintf(stderr, "sanitize: %s: %s\n", f,
			        r == -1 ? "I/O error" :
			        r == -2 ? "not a parsable ABX settings file" :
			                  "airplane_mode_on is missing");
			return 2;
		}
		if (chk)
			printf("%s: %s\n", f, r ? "NOT pinned" : "pinned");
		else
			printf("%s: pinned (%d value%s rewritten)\n", f, r, r == 1 ? "" : "s");
		return chk && r ? 1 : 0;
	}
	if (argc >= 3 && !strcmp(argv[1], "proppin")) {
		/* proppin [--check] <persistent_properties>: pin (atomically) or
		 * verify persist.radio.airplane_mode_on=true. Exit 0 = pinned. */
		int chk = !strcmp(argv[2], "--check");
		const char *f = chk ? (argc >= 4 ? argv[3] : NULL) : argv[2];
		if (!f) {
			fprintf(stderr, "usage: netgated proppin [--check] <file>\n");
			return 2;
		}
		int r = ng_prop_pin_file(f, chk);
		if (r < 0) {
			fprintf(stderr, "proppin: %s: %s\n", f,
			        r == -1 ? "I/O error" : "not a persistent_properties file");
			return 2;
		}
		if (chk)
			printf("%s: %s\n", f, r ? "NOT pinned" : "pinned");
		else
			printf("%s: pinned (%s)\n", f, r ? "rewritten" : "already");
		return chk && r ? 1 : 0;
	}
	if (argc >= 2 && !strcmp(argv[1], "persist-sync")) {
		/* one-shot: write pending session settings/properties behind
		 * the boot pins (the daemon does this continuously) */
		persist_flush();
		for (int i = 0; i < 10 && persist_pending(); i++) {
			usleep(300 * 1000);
			persist_flush();
		}
		sbuf o;
		sb_init(&o);
		sb_puts(&o, "{");
		persist_json(&o);
		sb_puts(&o, "}");
		printf("%s\n", o.b ? o.b : "{}");
		sb_free(&o);
		return persist_pending() ? 1 : 0;
	}
	if (argc >= 3 && !strcmp(argv[1], "netd-patch")) {
		/* netd-patch <netd> <overlay>: write the overlay of this netd
		 * netd-patch --check <netd>:  only say what the binary is
		 * exit 0 = overlay made / known netd, 1 = netd not recognized
		 * (no overlay), 2 = error. One line on stdout says why. */
		int chk = !strcmp(argv[2], "--check");
		const char *in = chk ? (argc >= 4 ? argv[3] : NULL) : argv[2];
		const char *out = chk ? NULL : (argc >= 4 ? argv[3] : NULL);
		if (!in || (!chk && !out)) {
			fprintf(stderr, "usage: netgated netd-patch [--check] <netd> [<overlay>]\n");
			return 2;
		}
		char msg[256];
		int rc = ng_netd_patch(in, out, msg, sizeof msg);
		printf("%s\n", msg);
		return rc;
	}
	if (argc >= 2 && !strcmp(argv[1], "detach")) {
		/* a live daemon would put hooks and chains right back */
		if (stop_daemon(NG_PIDFILE, "netgated", 5000) < 0)
			fprintf(stderr, "detach: the daemon does not stop\n");
		fw_remove();
		int n = bp_detach_named("/sys/fs/cgroup", 0);
		bp_unpin_all(NG_BPFPIN);
		printf("detach: %d program(s) detached, chains removed\n", n < 0 ? 0 : n);
		return n < 0 ? 1 : 0;
	}
	if (argc >= 2 && !strcmp(argv[1], "serve")) {
		for (int i = 2; i < argc; i++) {
			if (!strcmp(argv[i], "--bpf") && i + 1 < argc) g_bpf_path = argv[++i];
			else if (!strcmp(argv[i], "--bpf2") && i + 1 < argc) g_bpf2_path = argv[++i];
			else if (!strcmp(argv[i], "--policy") && i + 1 < argc) g_d.policy_path = argv[++i];
			else if (!strcmp(argv[i], "--desired") && i + 1 < argc) g_d.desired_path = argv[++i];
			else if (!strcmp(argv[i], "--no-radio")) g_d.no_radio = 1;
			else if (!strcmp(argv[i], "--boot") && i + 1 < argc)
				g_d.boot_early = !strcmp(argv[++i], "early");
			else if (!strcmp(argv[i], "--root") && i + 1 < argc)
				snprintf(g_d.root, sizeof g_d.root, "%s", argv[++i]);
		}
		return cmd_serve();
	}
	fprintf(stderr,
	        "usage:\n"
	        "  netgated serve [--bpf o] [--bpf2 o] [--policy j] [--desired j] [--no-radio]\n"
	        "                 [--boot early|late] [--root magisk|ksu]\n"
	        "  netgated netd-patch [--check] <netd> [<overlay>]\n"
	        "  netgated ctl <method> [json]\n"
	        "  netgated detach | mapdump | version\n"
	        "  netgated verify [--bpf o] [--bpf2 o]   (verifier check, no attach)\n"
	        "  netgated dnsprobe <name> [server]\n");
	return 1;
}
