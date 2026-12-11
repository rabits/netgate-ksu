/* ngbench — performance probes for netgate on the phone (developer tool,
 * not part of the module). Runs as root (su).
 *
 *   ngbench progstats <secs> [-- cmd args...]
 *        CPU time of every BPF program on netgate's hooks (netgate's own and
 *        Android's) while sleeping <secs> or while running cmd. Kernel run
 *        statistics are switched on through a BPF_ENABLE_STATS fd only for
 *        the measurement; closing it switches them off again.
 *        Also prints the CPU busy time of the whole phone in that period.
 *   ngbench asuid <uid> cmd args...
 *        run cmd as an app uid (groups inet + net_raw so sockets work)
 *   ngbench sink <port>
 *        TCP listener: accept, read until EOF, close (for connrate)
 *   ngbench connrate <ip> <port> <secs> [uid]
 *        TCP connect + close loop: connections/s and connect latency
 *   ngbench dnsrate <name> <secs> <inflight> [uid] [server]
 *        UDP A queries (connected sockets, as DnsResolver does) through the
 *        gate: answers/s and latency percentiles
 *   ngbench walk <n>
 *        read a private flows-shaped map of n entries the way netgated
 *        does (2 syscalls per entry) and with BPF_MAP_LOOKUP_BATCH
 *   ngbench tcp6 <ipv6> <port> [uid]
 *        one connect() through an AF_INET6 socket (::ffff:a.b.c.d = IPv4)
 *   ngbench testrun <obj.o> <prog-section> <scenario> [repeat] [pkt-bytes]
 *        load one BPF object into PRIVATE maps (nothing is attached or
 *        pinned; the kernel frees it all on exit), fill the maps for a
 *        scenario and time the program with BPF_PROG_TEST_RUN. The test
 *        skb belongs to a dummy socket of uid 0. Prints ns per packet
 *        minus the cost of an empty program of the same type.
 *        scenarios (dst 10.1.2.3:443/tcp):
 *          learned    pol4[uid,dst] allow (an app's allowed DNS answer)
 *          appallow   uid_action allow: every lookup misses first
 *          deny       uid_action deny: packet dropped
 *          sys        privileged uid, no rule (no verdict)
 *        suffixes: +pN (N extra pol4 rows), +cN (N extra subnet rules),
 *                  +a (flags.acct = 1: the network map is recording)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ng.h"
#include "netgate_uapi.h"

void mon_push(const struct ng_event *e) { (void)e; }

static long long mono_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static long bpfc(int cmd, union bpf_attr *a) { return syscall(__NR_bpf, cmd, a, sizeof *a); }

/* ---------------- asuid ---------------- */
static int drop_to(unsigned uid)
{
	gid_t groups[] = { 3003 /* inet */, 3004 /* net_raw */ };
	if (setgroups(2, groups) < 0 || setresgid(uid, uid, uid) < 0 || setresuid(uid, uid, uid) < 0) {
		perror("drop privileges");
		return -1;
	}
	return 0;
}

/* ---------------- progstats ---------------- */
static const struct { int type; const char *name; } HOOKS[] = {
	{ BPF_CGROUP_INET_INGRESS, "ingress" }, { BPF_CGROUP_INET_EGRESS, "egress" },
	{ BPF_CGROUP_INET4_CONNECT, "connect4" }, { BPF_CGROUP_INET6_CONNECT, "connect6" },
	{ BPF_CGROUP_UDP4_SENDMSG, "sendmsg4" }, { BPF_CGROUP_UDP6_SENDMSG, "sendmsg6" },
	{ BPF_CGROUP_UDP4_RECVMSG, "recvmsg4" }, { BPF_CGROUP_UDP6_RECVMSG, "recvmsg6" },
	{ BPF_CGROUP_INET_SOCK_CREATE, "sock_create" },
};
#define MAXP 64
typedef struct { uint32_t id; char hook[16]; char name[20]; uint64_t cnt, ns; } pstat;

static int prog_info(uint32_t id, struct bpf_prog_info *pi)
{
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.prog_id = id;
	int fd = (int)bpfc(BPF_PROG_GET_FD_BY_ID, &a);
	if (fd < 0)
		return -1;
	memset(pi, 0, sizeof *pi);
	memset(&a, 0, sizeof a);
	a.info.bpf_fd = fd;
	a.info.info_len = sizeof *pi;
	a.info.info = (uint64_t)(uintptr_t)pi;
	int rc = (int)bpfc(BPF_OBJ_GET_INFO_BY_FD, &a);
	close(fd);
	return rc;
}

static int collect(pstat *ps)
{
	int n = 0, cg = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY);
	if (cg < 0) { perror("cgroup"); return 0; }
	for (size_t h = 0; h < sizeof HOOKS / sizeof HOOKS[0]; h++) {
		uint32_t ids[MAXP];
		union bpf_attr a;
		memset(&a, 0, sizeof a);
		a.query.target_fd = cg;
		a.query.attach_type = HOOKS[h].type;
		a.query.prog_ids = (uint64_t)(uintptr_t)ids;
		a.query.prog_cnt = MAXP;
		if (bpfc(BPF_PROG_QUERY, &a) < 0)
			continue;
		for (uint32_t i = 0; i < a.query.prog_cnt && n < MAXP; i++) {
			struct bpf_prog_info pi;
			if (prog_info(ids[i], &pi) < 0)
				continue;
			ps[n].id = ids[i];
			snprintf(ps[n].hook, sizeof ps[n].hook, "%s", HOOKS[h].name);
			snprintf(ps[n].name, sizeof ps[n].name, "%s", pi.name);
			ps[n].cnt = pi.run_cnt;
			ps[n].ns = pi.run_time_ns;
			n++;
		}
	}
	close(cg);
	/* the DD chain's xt_bpf matchers */
	const char *pins[] = { "/sys/fs/bpf/netgate/prog_ng_xt4", "/sys/fs/bpf/netgate/prog_ng_xt6" };
	for (int i = 0; i < 2 && n < MAXP; i++) {
		union bpf_attr a;
		memset(&a, 0, sizeof a);
		a.pathname = (uint64_t)(uintptr_t)pins[i];
		int fd = (int)bpfc(BPF_OBJ_GET, &a);
		if (fd < 0)
			continue;
		struct bpf_prog_info pi;
		memset(&pi, 0, sizeof pi);
		memset(&a, 0, sizeof a);
		a.info.bpf_fd = fd;
		a.info.info_len = sizeof pi;
		a.info.info = (uint64_t)(uintptr_t)&pi;
		if (bpfc(BPF_OBJ_GET_INFO_BY_FD, &a) == 0) {
			ps[n].id = pi.id;
			snprintf(ps[n].hook, sizeof ps[n].hook, "DD xt%d", i ? 6 : 4);
			snprintf(ps[n].name, sizeof ps[n].name, "%s", pi.name);
			ps[n].cnt = pi.run_cnt;
			ps[n].ns = pi.run_time_ns;
			n++;
		}
		close(fd);
	}
	return n;
}

static int cpu_jiffies(long long *busy, long long *all)
{
	FILE *f = fopen("/proc/stat", "r");
	long long v[10] = { 0 };
	if (!f) return -1;
	int k = fscanf(f, "cpu %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld",
	               &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]);
	fclose(f);
	if (k < 7) return -1;
	*all = 0;
	for (int i = 0; i < 8; i++) *all += v[i];
	*busy = *all - v[3] - v[4];
	return 0;
}

static int cmd_progstats(int argc, char **argv)
{
	double secs = atof(argv[2]);
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.enable_stats.type = BPF_STATS_RUN_TIME;
	int sfd = (int)bpfc(BPF_ENABLE_STATS, &a);
	if (sfd < 0) { perror("BPF_ENABLE_STATS"); return 1; }
	pstat p0[MAXP], p1[MAXP];
	int n0 = collect(p0);
	long long b0, a0, b1, a1;
	cpu_jiffies(&b0, &a0);
	long long t0 = mono_ns();
	int status = 0;
	if (argc > 4 && !strcmp(argv[3], "--")) {
		pid_t pid = fork();
		if (pid == 0) {
			execvp(argv[4], argv + 4);
			_exit(127);
		}
		waitpid(pid, &status, 0);
	} else {
		struct timespec ts = { (time_t)secs, (long)((secs - (time_t)secs) * 1e9) };
		nanosleep(&ts, NULL);
	}
	long long t1 = mono_ns();
	int n1 = collect(p1);
	cpu_jiffies(&b1, &a1);
	close(sfd); /* stats off */
	double wall = (t1 - t0) / 1e9;
	long hz = sysconf(_SC_CLK_TCK);
	double busy_ms = (b1 - b0) * 1000.0 / hz, all_ms = (a1 - a0) * 1000.0 / hz;
	printf("window %.2f s; phone CPU busy %.0f ms of %.0f ms (%.1f%% of all %ld cores)\n",
	       wall, busy_ms, all_ms, all_ms > 0 ? 100.0 * busy_ms / all_ms : 0, sysconf(_SC_NPROCESSORS_ONLN));
	printf("%-12s %-16s %6s %12s %9s %10s %8s\n", "hook", "program", "id", "runs", "ns/run", "total ms", "%busy");
	double ng_ms = 0, other_ms = 0;
	for (int i = 0; i < n1; i++) {
		uint64_t c0 = 0, s0 = 0;
		for (int j = 0; j < n0; j++)
			if (p0[j].id == p1[i].id && !strcmp(p0[j].hook, p1[i].hook)) { c0 = p0[j].cnt; s0 = p0[j].ns; }
		uint64_t dc = p1[i].cnt - c0, ds = p1[i].ns - s0;
		double ms = ds / 1e6;
		if (!strcmp(p1[i].name, "netgate")) ng_ms += ms; else other_ms += ms;
		printf("%-12s %-16s %6u %12llu %9.0f %10.2f %7.2f%%\n", p1[i].hook, p1[i].name, p1[i].id,
		       (unsigned long long)dc, dc ? (double)ds / dc : 0, ms, busy_ms > 0 ? 100 * ms / busy_ms : 0);
	}
	printf("netgate BPF total %.2f ms (%.3f%% of one core), other BPF on these hooks %.2f ms\n",
	       ng_ms, 100 * ng_ms / (wall * 1000), other_ms);
	return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

/* ---------------- sink / connrate ---------------- */
static int cmd_sink(int port)
{
	int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (bind(s, (void *)&sa, sizeof sa) < 0 || listen(s, 1024) < 0) { perror("sink"); return 1; }
	signal(SIGCHLD, SIG_IGN);
	for (;;) {
		int c = accept(s, NULL, NULL);
		if (c < 0) continue;
		char buf[65536];
		while (read(c, buf, sizeof buf) > 0) {}
		close(c);
	}
}

static int cmp_ll(const void *a, const void *b)
{
	long long x = *(const long long *)a, y = *(const long long *)b;
	return x < y ? -1 : x > y;
}

static void pct(const char *what, long long *lat, long n)
{
	if (!n) { printf("%s: none\n", what); return; }
	qsort(lat, n, sizeof *lat, cmp_ll);
	printf("%s latency us: p50 %.0f  p90 %.0f  p99 %.0f  max %.0f\n", what,
	       lat[n / 2] / 1e3, lat[n * 9 / 10] / 1e3, lat[n * 99 / 100] / 1e3, lat[n - 1] / 1e3);
}

static int cmd_connrate(const char *ip, int port, double secs, int uid)
{
	if (uid >= 0 && drop_to(uid) < 0) return 1;
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
	inet_pton(AF_INET, ip, &sa.sin_addr);
	long cap = 2000000, n = 0, eperm = 0, other = 0;
	long long *lat = malloc(cap * sizeof *lat);
	long long end = mono_ns() + (long long)(secs * 1e9), t0 = mono_ns();
	while (mono_ns() < end) {
		int s = socket(AF_INET, SOCK_STREAM, 0);
		long long a = mono_ns();
		int rc = connect(s, (void *)&sa, sizeof sa);
		long long b = mono_ns();
		if (rc == 0) { if (n < cap) lat[n] = b - a; n++; }
		else if (errno == EPERM) eperm++;
		else other++;
		struct linger lg = { 1, 0 }; /* RST: no TIME_WAIT pile-up */
		setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
		close(s);
	}
	double wall = (mono_ns() - t0) / 1e9;
	printf("connrate: %ld connected (%.0f/s), %ld EPERM, %ld other errors in %.1f s\n",
	       n, n / wall, eperm, other, wall);
	pct("connect", lat, n < cap ? n : cap);
	return 0;
}

/* ---------------- dnsrate ---------------- */
static size_t mkq(uint8_t *q, uint16_t id, const char *name)
{
	size_t n = 12;
	memset(q, 0, 12);
	q[0] = id >> 8; q[1] = id & 0xff; q[2] = 0x01; q[5] = 1;
	const char *p = name;
	while (*p) {
		const char *dot = strchr(p, '.');
		size_t l = dot ? (size_t)(dot - p) : strlen(p);
		q[n++] = (uint8_t)l;
		memcpy(q + n, p, l);
		n += l;
		p += l + (dot ? 1 : 0);
	}
	q[n++] = 0;
	q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;
	return n;
}

static int cmd_dnsrate(const char *name, double secs, int inflight, int uid, const char *server)
{
	if (uid >= 0 && drop_to(uid) < 0) return 1;
	if (inflight < 1) inflight = 1;
	if (inflight > 256) inflight = 256;
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(53) };
	inet_pton(AF_INET, server, &sa.sin_addr);
	struct pollfd pf[256];
	long long sent_at[256];
	uint16_t ids[256];
	long cap = 4000000, n = 0, timeouts = 0, rc_ok = 0, rc_other = 0;
	long long *lat = malloc(cap * sizeof *lat);
	uint8_t q[512], r[1500];
	uint16_t idc = (uint16_t)getpid();
	for (int i = 0; i < inflight; i++) {
		pf[i].fd = socket(AF_INET, SOCK_DGRAM, 0);
		pf[i].events = POLLIN;
		if (connect(pf[i].fd, (void *)&sa, sizeof sa) < 0) { perror("connect"); return 1; }
		ids[i] = idc++;
		size_t ql = mkq(q, ids[i], name);
		sent_at[i] = mono_ns();
		send(pf[i].fd, q, ql, 0);
	}
	long long t0 = mono_ns(), end = t0 + (long long)(secs * 1e9);
	while (mono_ns() < end) {
		int k = poll(pf, inflight, 100);
		long long now = mono_ns();
		for (int i = 0; i < inflight; i++) {
			int resend = 0;
			if (pf[i].revents & POLLIN) {
				ssize_t got = recv(pf[i].fd, r, sizeof r, 0);
				if (got >= 12 && ((r[0] << 8) | r[1]) == ids[i]) {
					if (n < cap) lat[n] = now - sent_at[i];
					n++;
					if ((r[3] & 0x0f) == 0) rc_ok++; else rc_other++;
					resend = 1;
				}
			} else if (now - sent_at[i] > 2000000000LL) {
				timeouts++;
				resend = 1;
			}
			if (resend) {
				ids[i] = idc++;
				size_t ql = mkq(q, ids[i], name);
				sent_at[i] = mono_ns();
				send(pf[i].fd, q, ql, 0);
			}
		}
		(void)k;
	}
	double wall = (mono_ns() - t0) / 1e9;
	printf("dnsrate: %ld answers (%.0f/s; rcode 0: %ld, other: %ld), %ld timeouts, %d in flight, %.1f s\n",
	       n, n / wall, rc_ok, rc_other, timeouts, inflight, wall);
	pct("answer", lat, n < cap ? n : cap);
	return 0;
}

/* ---------------- testrun ---------------- */
static int empty_prog(int type, int attach)
{
	struct bpf_insn ins[2] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0, .imm = 1 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.prog_type = type;
	a.insn_cnt = 2;
	a.insns = (uint64_t)(uintptr_t)ins;
	a.license = (uint64_t)(uintptr_t)"GPL";
	a.expected_attach_type = attach;
	return (int)bpfc(BPF_PROG_LOAD, &a);
}

static int run(int fd, const uint8_t *pkt, uint32_t len, uint32_t repeat, uint32_t *retval, double *ns)
{
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.test.prog_fd = fd;
	a.test.data_in = (uint64_t)(uintptr_t)pkt;
	a.test.data_size_in = len;
	a.test.repeat = repeat;
	if (bpfc(BPF_PROG_TEST_RUN, &a) < 0) { perror("BPF_PROG_TEST_RUN"); return -1; }
	*retval = a.test.retval;
	*ns = a.test.duration;
	return 0;
}

static void fill_pol4(int n)
{
	for (int i = 0; i < n; i++) {
		struct ng_key4 k = { .uid = 10000 + (i % 300), .daddr = htonl(0x0b000000u + (uint32_t)i * 7) };
		struct ng_verdict v = { .action = NG_ACT_ALLOW, .rule_id = 1000 + i };
		bp_update("pol4", &k, &v);
	}
}

static void fill_cidr4(int n, uint32_t uid_of_some)
{
	for (int i = 0; i < n; i++) {
		struct ng_lpm4 k = { .prefixlen = 32 + 8 + (i % 17), .uid = (i % 5) ? 10000 + (i % 300) : uid_of_some };
		uint32_t net = htonl((0x0c000000u + (uint32_t)i * 0x00010100u) & (0xffffffffu << (32 - (8 + i % 17))));
		memcpy(k.daddr, &net, 4);
		struct ng_verdict v = { .action = NG_ACT_ALLOW, .rule_id = 5000 + i };
		bp_update("cidr4", &k, &v);
	}
}

static int cmd_testrun(int argc, char **argv)
{
	const char *obj = argv[2], *sec = argv[3], *scen = argv[4];
	uint32_t repeat = argc > 5 ? (uint32_t)atoi(argv[5]) : 2000000;
	uint32_t plen = argc > 6 ? (uint32_t)atoi(argv[6]) : 1514;
	if (bp_load_object(obj) < 0) { fprintf(stderr, "load %s failed\n", obj); return 1; }
	int fd = bp_prog_fd(sec);
	if (fd < 0) { fprintf(stderr, "no program %s\n", sec); return 1; }

	uint32_t z = 0, uid = 0, dst = htonl(0x0a010203u); /* 10.1.2.3 */
	struct ng_flags fl = { .mode = NG_MODE_ENFORCE, .daemon_uid = 9999,
	                       .acct = strstr(scen, "+a") != NULL };
	bp_update("flags", &z, &fl);
	int npol = 0, ncidr = 0;
	const char *p;
	if ((p = strstr(scen, "+p"))) npol = atoi(p + 2);
	if ((p = strstr(scen, "+c"))) ncidr = atoi(p + 2);
	fill_pol4(npol);
	fill_cidr4(ncidr, uid);
	if (!strncmp(scen, "learned", 7)) {
		struct ng_key4 k = { .uid = uid, .daddr = dst };
		struct ng_verdict v = { .action = NG_ACT_ALLOW, .rule_id = 7 };
		bp_update("pol4", &k, &v);
	} else if (!strncmp(scen, "appallow", 8) || !strncmp(scen, "deny", 4)) {
		struct ng_uid_act ua = { .action = scen[0] == 'a' ? NG_ACT_ALLOW : NG_ACT_DENY, .rule_id = 3 };
		bp_update("uid_action", &uid, &ua);
	} else if (strncmp(scen, "sys", 3)) {
		fprintf(stderr, "unknown scenario %s\n", scen);
		return 1;
	}

	/* eth + IPv4 + TCP ACK, 192.168.40.137:40000 -> 10.1.2.3:443 */
	uint8_t pkt[1600];
	if (plen < 54) plen = 54;
	if (plen > sizeof pkt) plen = sizeof pkt;
	memset(pkt, 0, sizeof pkt);
	pkt[12] = 0x08; pkt[13] = 0x00;
	uint8_t *ip = pkt + 14;
	ip[0] = 0x45; ip[8] = 64; ip[9] = 6;
	uint16_t tot = htons((uint16_t)(plen - 14));
	memcpy(ip + 2, &tot, 2);
	uint32_t src = htonl(0xc0a82889u);
	memcpy(ip + 12, &src, 4);
	memcpy(ip + 16, &dst, 4);
	uint8_t *tcp = ip + 20;
	tcp[0] = 40000 >> 8; tcp[1] = 40000 & 0xff; tcp[2] = 443 >> 8; tcp[3] = 443 & 0xff;
	tcp[12] = 5 << 4; tcp[13] = 0x10;

	int base = empty_prog(BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS);
	uint32_t rv, brv;
	double ns, bns;
	/* warm up (first packet creates the flow / throttle entries) */
	if (run(fd, pkt, plen, 1000, &rv, &ns) < 0) return 1;
	double best = 1e18, bbest = 1e18;
	for (int i = 0; i < 5; i++) {
		if (run(fd, pkt, plen, repeat, &rv, &ns) < 0) return 1;
		if (ns < best) best = ns;
		if (base >= 0 && run(base, pkt, plen, repeat, &brv, &bns) == 0 && bns < bbest) bbest = bns;
	}
	if (bbest > 1e17) bbest = 0;
	/* did the program get past the header parse? (flows counts it) */
	struct ng_flow_key fk, nk;
	struct ng_flow fv;
	unsigned long long pk = 0;
	int have = bp_next("flows", NULL, &nk) == 0;
	while (have) {
		fk = nk;
		have = bp_next("flows", &fk, &nk) == 0;
		if (bp_get("flows", &fk, &fv) == 0) pk += fv.tx_pkts + fv.rx_pkts + fv.drops;
	}
	printf("testrun %-22s %-14s %-24s ret=%u  %6.1f ns/pkt (raw %.1f, empty prog %.1f)  flow-counted pkts=%llu\n",
	       obj, sec, scen, rv, best - bbest, best, bbest, pk);
	return 0;
}

/* one TCP connect through an AF_INET6 socket (Java-style dual-stack: an
 * IPv4 destination is written ::ffff:a.b.c.d) */
static int cmd_tcp6(const char *ip, int port, int uid)
{
	if (uid >= 0 && drop_to(uid) < 0) return 1;
	struct sockaddr_in6 sa = { .sin6_family = AF_INET6, .sin6_port = htons(port) };
	if (inet_pton(AF_INET6, ip, &sa.sin6_addr) != 1) { printf("ERR bad ip\n"); return 2; }
	int s = socket(AF_INET6, SOCK_STREAM, 0);
	if (connect(s, (void *)&sa, sizeof sa) < 0) { printf("ERR %s\n", strerror(errno)); return 1; }
	printf("OK connected\n");
	close(s);
	return 0;
}

/* the daemon's once-a-second read of the flows map: one GET_NEXT_KEY +
 * one LOOKUP syscall per entry today, vs BPF_MAP_LOOKUP_BATCH */
static int cmd_walk(int n)
{
	union bpf_attr a;
	memset(&a, 0, sizeof a);
	a.map_type = BPF_MAP_TYPE_LRU_HASH;
	a.key_size = sizeof(struct ng_flow_key);
	a.value_size = sizeof(struct ng_flow);
	a.max_entries = NG_FLOW_MAX;
	int fd = (int)bpfc(BPF_MAP_CREATE, &a);
	if (fd < 0) { perror("map create"); return 1; }
	struct ng_flow_key k;
	struct ng_flow v;
	memset(&v, 0, sizeof v);
	for (int i = 0; i < n; i++) {
		memset(&k, 0, sizeof k);
		k.cookie = 1000 + i;
		k.fam = 4;
		memset(&a, 0, sizeof a);
		a.map_fd = fd; a.key = (uint64_t)(uintptr_t)&k; a.value = (uint64_t)(uintptr_t)&v;
		bpfc(BPF_MAP_UPDATE_ELEM, &a);
	}
	for (int rep = 0; rep < 3; rep++) {
		long long t0 = mono_ns();
		int cnt = 0;
		struct ng_flow_key cur, nk;
		memset(&a, 0, sizeof a);
		a.map_fd = fd; a.key = 0; a.next_key = (uint64_t)(uintptr_t)&nk;
		int have = bpfc(BPF_MAP_GET_NEXT_KEY, &a) == 0;
		while (have) {
			cur = nk;
			memset(&a, 0, sizeof a);
			a.map_fd = fd; a.key = (uint64_t)(uintptr_t)&cur; a.next_key = (uint64_t)(uintptr_t)&nk;
			have = bpfc(BPF_MAP_GET_NEXT_KEY, &a) == 0;
			memset(&a, 0, sizeof a);
			a.map_fd = fd; a.key = (uint64_t)(uintptr_t)&cur; a.value = (uint64_t)(uintptr_t)&v;
			if (bpfc(BPF_MAP_LOOKUP_ELEM, &a) == 0) cnt++;
		}
		long long t1 = mono_ns();
		/* batch */
		static struct ng_flow_key kb[NG_FLOW_MAX];
		static struct ng_flow vb[NG_FLOW_MAX];
		uint64_t in = 0, out = 0;
		int cntb = 0, first = 1;
		for (;;) {
			memset(&a, 0, sizeof a);
			a.batch.map_fd = fd;
			a.batch.in_batch = first ? 0 : (uint64_t)(uintptr_t)&in;
			a.batch.out_batch = (uint64_t)(uintptr_t)&out;
			a.batch.keys = (uint64_t)(uintptr_t)(kb + cntb);
			a.batch.values = (uint64_t)(uintptr_t)(vb + cntb);
			a.batch.count = 1024;
			long rc = bpfc(BPF_MAP_LOOKUP_BATCH, &a);
			cntb += a.batch.count;
			if (rc < 0) { if (errno != ENOENT) perror("LOOKUP_BATCH"); break; }
			in = out;
			first = 0;
		}
		long long t2 = mono_ns();
		printf("walk %d entries: next_key+lookup %.2f ms (%d read), LOOKUP_BATCH %.2f ms (%d read)\n",
		       n, (t1 - t0) / 1e6, cnt, (t2 - t1) / 1e6, cntb);
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc >= 3 && !strcmp(argv[1], "walk")) return cmd_walk(atoi(argv[2]));
	if (argc >= 4 && !strcmp(argv[1], "tcp6"))
		return cmd_tcp6(argv[2], atoi(argv[3]), argc > 4 ? atoi(argv[4]) : -1);
	if (argc >= 3 && !strcmp(argv[1], "progstats")) return cmd_progstats(argc, argv);
	if (argc >= 4 && !strcmp(argv[1], "asuid")) {
		if (drop_to((unsigned)atoi(argv[2])) < 0) return 1;
		execvp(argv[3], argv + 3);
		perror("exec");
		return 127;
	}
	if (argc >= 3 && !strcmp(argv[1], "sink")) return cmd_sink(atoi(argv[2]));
	if (argc >= 5 && !strcmp(argv[1], "connrate"))
		return cmd_connrate(argv[2], atoi(argv[3]), atof(argv[4]), argc > 5 ? atoi(argv[5]) : -1);
	if (argc >= 5 && !strcmp(argv[1], "dnsrate"))
		return cmd_dnsrate(argv[2], atof(argv[3]), atoi(argv[4]), argc > 5 ? atoi(argv[5]) : -1,
		                   argc > 6 ? argv[6] : "8.8.8.8");
	if (argc >= 5 && !strcmp(argv[1], "testrun")) return cmd_testrun(argc, argv);
	fprintf(stderr, "usage: see the comment at the top of ngbench.c\n");
	return 2;
}
