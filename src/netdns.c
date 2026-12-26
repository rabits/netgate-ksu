/* netdns.c — DNS servers of the default network, for policy
 * "upstream_network": the gate forwards lookups where the phone itself
 * would send them without netgate (the servers DHCP, an IPv6 RA or the
 * network's static config gave it). The policy's upstream_dns list stays
 * the fallback: used when the option is off, and while the network has
 * no servers (airplane mode, still connecting).
 *
 * Which network: the one an unmarked socket routes through, because the
 * gate's upstream sockets are unmarked too. A UDP connect() to a public
 * address on port 0 sends nothing (the BPF hooks let UDP port 0 through
 * without an event), getsockname() gives the source address and
 * getifaddrs() the interface holding it.
 *
 * Its servers: `dumpsys dnsresolver` (served by netd, no system_server),
 * the "NetId:" block whose "Interface names" lists that interface. The
 * dump runs in a child and its pipe is drained from the main loop, so the
 * gate never waits on netd. Refreshed when the interface or the source
 * address changes, every few seconds while the network has no servers yet
 * (DHCP still binding), and every 5 minutes otherwise (a renewed lease
 * can bring other servers).
 *
 * Until a new network's servers are known (netdns_pending) the gate holds
 * lookups for a moment instead of sending them to the fallback: apps ask the
 * instant a network is up, a public server answers "no such name" for a name
 * of the local network, and netd keeps that answer while the network lasts.
 */
#include "ng.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define PROBE_EVERY_MS   2000
#define REFRESH_EVERY_MS 300000
#define RETRY_MS         3000
#define GIVE_UP_MS       30000    /* then fall back to the 5 min cadence */
#define HURRY_MS         500      /* retry pace while lookups wait */
#define DUMP_TIMEOUT_MS  8000
#define DUMP_MAX         (256 * 1024)
#define DUMP_CMD         "/system/bin/timeout 5 /system/bin/dumpsys dnsresolver"

static char net_dns[NG_MAX_UPSTREAM][64];
static int net_n;
static char cur_if[IF_NAMESIZE], cur_src[INET6_ADDRSTRLEN];
static long long last_probe, last_dump, next_try;
static int want;
static int settled;               /* gave up: this network has no servers */
static long long try_since, hurry_at;
static pid_t kid = -1;
static int kfd = -1;
static long long kid_start;
static char *kbuf;
static size_t klen;
static char err[96];

/* ---- effective upstream list ---- */

int ng_upstreams(const char (**list)[64])
{
	if (g_pol.upstream_network && net_n > 0) {
		*list = (const char (*)[64])net_dns;
		return net_n;
	}
	*list = (const char (*)[64])g_pol.upstream;
	return g_pol.n_upstream;
}

static int hurried(long long now)
{
	return now - hurry_at < 1000;
}

/* the effective list changed: the gate's sockets and their egress rows
 * follow (only when the list really differs) */
static void apply(void)
{
	if (dns_upstream_sync())
		pol_apply_bpf();
}

static void set_net(char srv[][64], int n)
{
	int same = n == net_n;
	for (int i = 0; same && i < n; i++)
		same = !strcmp(srv[i], net_dns[i]);
	if (same)
		return;
	for (int i = 0; i < n; i++)
		snprintf(net_dns[i], sizeof net_dns[i], "%s", srv[i]);
	net_n = n;
	if (n)
		ng_log("netdns: %s servers: %s%s%s%s%s%s%s", cur_if, net_dns[0],
		       n > 1 ? ", " : "", n > 1 ? net_dns[1] : "",
		       n > 2 ? ", " : "", n > 2 ? net_dns[2] : "",
		       n > 3 ? ", " : "", n > 3 ? net_dns[3] : "");
	else
		ng_log("netdns: no network servers%s", settled ? ", using upstream_dns" : " yet");
	apply();
}

/* ---- dump parsing ---- */

static int is_ip(const char *s)
{
	unsigned char b[16];
	return inet_pton(AF_INET, s, b) == 1 || inet_pton(AF_INET6, s, b) == 1;
}

static int has_iface(const char *line, const char *iface)
{
	const char *p = strstr(line, "Interface names: [");
	if (!p)
		return 0;
	p += strlen("Interface names: [");
	size_t il = strlen(iface);
	while (*p && *p != ']') {
		while (*p == ' ' || *p == ',')
			p++;
		size_t l = strcspn(p, " ,]");
		if (l == il && !strncmp(p, iface, il))
			return 1;
		p += l;
	}
	return 0;
}

/* `dumpsys dnsresolver` blocks look like
 *   NetId: 101
 *     DNS servers: # IP (total, successes, ...)
 *       192.168.21.1 (64, 34, 0, 26, 4, 115ms, 6s)
 *     Interface names: [wlan0]
 * ("No DNS servers defined" instead of the server list when empty).
 * Fills out[] with the servers of the block listing iface; link-local
 * servers with a scope ("fe80::1%wlan0") are skipped (the gate's sockets
 * carry no scope). Returns the count, or -1 if no block lists iface. */
int netdns_parse(const char *dump, const char *iface, char out[][64], int max)
{
	char srv[NG_MAX_UPSTREAM][64];
	int n = 0, in_srv = 0, match = 0;
	const char *p = dump;
	while (p && *p) {
		const char *e = strchr(p, '\n');
		size_t l = e ? (size_t)(e - p) : strlen(p);
		char line[512];
		if (l >= sizeof line)
			l = sizeof line - 1;
		memcpy(line, p, l);
		line[l] = 0;
		p = e ? e + 1 : NULL;

		const char *t = line + strspn(line, " ");
		if (!strncmp(t, "NetId:", 6)) {
			if (match)
				break; /* the block that lists iface is complete */
			n = 0;
			in_srv = 0;
			match = 0;
			continue;
		}
		if (strstr(t, "DNS servers:") == t) {
			in_srv = 1;
			continue;
		}
		if (in_srv) {
			char tok[64];
			size_t tl = strcspn(t, " (");
			if (t - line >= 4 && tl > 0 && tl < sizeof tok) {
				memcpy(tok, t, tl);
				tok[tl] = 0;
				if (strchr(tok, '%'))
					continue;
				if (is_ip(tok)) {
					if (n < NG_MAX_UPSTREAM)
						snprintf(srv[n++], sizeof srv[0], "%s", tok);
					continue;
				}
			}
			in_srv = 0;
		}
		if (has_iface(t, iface))
			match = 1;
	}
	if (!match)
		return -1;
	if (n > max)
		n = max;
	for (int i = 0; i < n; i++)
		snprintf(out[i], 64, "%s", srv[i]);
	return n;
}

/* ---- route probe ---- */

static int probe(char *ifn, size_t ifl, char *src, size_t sl)
{
	static const struct { int fam; const char *dst; } T[] = {
		{ AF_INET, "8.8.8.8" }, { AF_INET6, "2001:4860:4860::8888" },
	};
	for (unsigned k = 0; k < sizeof T / sizeof T[0]; k++) {
		struct sockaddr_storage d, s;
		memset(&d, 0, sizeof d);
		socklen_t dl;
		if (T[k].fam == AF_INET) {
			struct sockaddr_in *a = (void *)&d;
			a->sin_family = AF_INET;
			inet_pton(AF_INET, T[k].dst, &a->sin_addr);
			dl = sizeof *a;
		} else {
			struct sockaddr_in6 *a = (void *)&d;
			a->sin6_family = AF_INET6;
			inet_pton(AF_INET6, T[k].dst, &a->sin6_addr);
			dl = sizeof *a;
		}
		int fd = socket(T[k].fam, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (fd < 0)
			continue;
		socklen_t sl2 = sizeof s;
		int ok = connect(fd, (void *)&d, dl) == 0 &&
		         getsockname(fd, (void *)&s, &sl2) == 0;
		close(fd);
		if (!ok)
			continue;
		struct ifaddrs *ifa, *i;
		if (getifaddrs(&ifa) < 0)
			continue;
		int hit = 0;
		for (i = ifa; i && !hit; i = i->ifa_next) {
			if (!i->ifa_addr || i->ifa_addr->sa_family != T[k].fam)
				continue;
			if (T[k].fam == AF_INET)
				hit = ((struct sockaddr_in *)(void *)i->ifa_addr)->sin_addr.s_addr ==
				      ((struct sockaddr_in *)(void *)&s)->sin_addr.s_addr;
			else
				hit = !memcmp(&((struct sockaddr_in6 *)(void *)i->ifa_addr)->sin6_addr,
				              &((struct sockaddr_in6 *)(void *)&s)->sin6_addr, 16);
			if (hit)
				snprintf(ifn, ifl, "%s", i->ifa_name);
		}
		freeifaddrs(ifa);
		if (!hit)
			continue;
		if (T[k].fam == AF_INET)
			inet_ntop(AF_INET, &((struct sockaddr_in *)(void *)&s)->sin_addr, src, sl);
		else
			inet_ntop(AF_INET6, &((struct sockaddr_in6 *)(void *)&s)->sin6_addr, src, sl);
		return 0;
	}
	return -1;
}

/* ---- the dump child ---- */

static void reap(void)
{
	if (kfd >= 0)
		close(kfd);
	kfd = -1;
	if (kid > 0 && waitpid(kid, NULL, WNOHANG) == 0) {
		kill(kid, SIGKILL);
		waitpid(kid, NULL, 0);
	}
	kid = -1;
	free(kbuf);
	kbuf = NULL;
	klen = 0;
}

/* Try again soon. After GIVE_UP_MS the network is taken to have no servers;
 * until then those of the last good dump of this network stay in use. */
static void dump_failed(long long now)
{
	next_try = now + (hurried(now) ? HURRY_MS : RETRY_MS);
	if (now - try_since < GIVE_UP_MS)
		return;
	want = 0;
	settled = 1;
	set_net(NULL, 0);
}

static void dump_done(void)
{
	char srv[NG_MAX_UPSTREAM][64];
	int n = kbuf ? netdns_parse(kbuf, cur_if, srv, NG_MAX_UPSTREAM) : -1;
	reap();
	last_dump = now_ms();
	if (n > 0) {
		err[0] = 0;
		want = 0;
		set_net(srv, n);
		return;
	}
	snprintf(err, sizeof err, n < 0 ? "%s: not in the resolver yet" :
	         "%s: network has no DNS servers", cur_if);
	dump_failed(last_dump);
}

static void drain(long long now)
{
	char b[4096];
	for (;;) {
		ssize_t r = read(kfd, b, sizeof b);
		if (r > 0) {
			if (klen + (size_t)r > DUMP_MAX)
				r = (ssize_t)(DUMP_MAX - klen);
			char *nb = realloc(kbuf, klen + (size_t)r + 1);
			if (!nb)
				break;
			kbuf = nb;
			memcpy(kbuf + klen, b, (size_t)r);
			klen += (size_t)r;
			kbuf[klen] = 0;
			if (klen >= DUMP_MAX) {
				dump_done();
				return;
			}
			continue;
		}
		if (r == 0) {
			dump_done();
			return;
		}
		if (errno == EINTR)
			continue;
		break; /* EAGAIN: more later */
	}
	if (now - kid_start > DUMP_TIMEOUT_MS) {
		ng_log("netdns: dumpsys dnsresolver timed out");
		snprintf(err, sizeof err, "dumpsys dnsresolver timed out");
		reap();
		last_dump = now;
		dump_failed(now);
	}
}

static void start_dump(long long now)
{
	int fd = -1;
	pid_t pid = spawn_sh(DUMP_CMD, &fd);
	if (pid < 0) {
		snprintf(err, sizeof err, "cannot run dumpsys: %s", strerror(errno));
		last_dump = now;
		dump_failed(now);
		return;
	}
	kid = pid;
	kfd = fd;
	kid_start = now;
}

/* ---- main loop hooks ---- */

void netdns_kick(void)
{
	want = 1;
	settled = 0;
	try_since = now_ms();
	next_try = 0;
	last_probe = 0;
}

/* which network is the default one now */
static void look(long long now)
{
	char ifn[IF_NAMESIZE] = "", src[INET6_ADDRSTRLEN] = "";
	last_probe = now;
	if (probe(ifn, sizeof ifn, src, sizeof src) < 0) {
		if (cur_if[0])
			ng_log("netdns: no default network");
		cur_if[0] = cur_src[0] = 0;
		snprintf(err, sizeof err, "no default network");
		if (kid > 0)
			reap();
		want = 0;
		set_net(NULL, 0);
	} else if (strcmp(ifn, cur_if) || strcmp(src, cur_src)) {
		ng_log("netdns: default network %s (%s)", ifn, src);
		snprintf(cur_if, sizeof cur_if, "%s", ifn);
		snprintf(cur_src, sizeof cur_src, "%s", src);
		if (kid > 0)
			reap(); /* a dump begun on the old network */
		want = 1;
		settled = 0;
		try_since = now;
		next_try = 0;
		set_net(NULL, 0); /* what it had are another network's */
	}
}

/* Called by the gate per lookup. Without a known network it looks at once:
 * a lookup is often the first sign that one came up. That look changes no
 * upstream (there are no network servers to drop then). */
int netdns_pending(void)
{
	long long now = now_ms();
	if (!g_pol.upstream_network || net_n > 0)
		return 0;
	if (!cur_if[0])
		look(now);
	if (!cur_if[0] || settled)
		return 0;
	hurry_at = now;
	return 1;
}

void netdns_tick(long long now)
{
	if (kid > 0)
		drain(now);
	if (!g_pol.upstream_network) {
		if (kid > 0)
			reap();
		if (net_n) {
			net_n = 0;
			ng_log("netdns: off, using upstream_dns");
			apply();
		}
		cur_if[0] = cur_src[0] = 0;
		err[0] = 0;
		return;
	}
	if (now - last_probe >= PROBE_EVERY_MS)
		look(now);
	if (cur_if[0] && !want && now - last_dump >= REFRESH_EVERY_MS) {
		want = 1;
		try_since = now;
	}
	if (want && cur_if[0] && kid < 0 && now >= next_try)
		start_dump(now);
}

/* status: ,"net":{...} inside the dns object */
void netdns_json(sbuf *o)
{
	const char (*l)[64];
	int n = ng_upstreams(&l);
	sb_printf(o, ",\"upstream_network\":%s,\"source\":\"%s\",\"net_iface\":\"",
	          g_pol.upstream_network ? "true" : "false",
	          g_pol.upstream_network && net_n ? "network" : "upstream_dns");
	sb_putsz(o, cur_if);
	sb_puts(o, "\",\"net_dns\":[");
	for (int i = 0; i < net_n; i++) {
		sb_puts(o, i ? ",\"" : "\"");
		sb_putsz(o, net_dns[i]);
		sb_puts(o, "\"");
	}
	sb_puts(o, "],\"active\":[");
	for (int i = 0; i < n; i++) {
		sb_puts(o, i ? ",\"" : "\"");
		sb_putsz(o, l[i]);
		sb_puts(o, "\"");
	}
	sb_puts(o, "],\"net_error\":\"");
	sb_putsz(o, err);
	sb_puts(o, "\"");
}

/* tests: pretend the default network reported these servers */
void netdns_set_for_test(const char *iface, char srv[][64], int n)
{
	snprintf(cur_if, sizeof cur_if, "%s", iface ? iface : "");
	settled = 0;
	set_net(srv, n);
}
