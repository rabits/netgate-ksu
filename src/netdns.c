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
 *
 * That default network is only what a lookup without a network gets. netd
 * resolves per network and marks each resolver socket with the netId; the
 * egress hook hands the mark to the gate (dns_port), and netdns_of() gives
 * the servers of that very network, from the same dump (every "NetId:"
 * block). The route probe cannot stand in for it: it is a poll, so for up to
 * two seconds after Wi-Fi came back it still named the mobile network (and
 * it was seen to name one for a few seconds while lookups were still made on
 * Wi-Fi). Either way a lookup made on Wi-Fi got the carrier's "no such name"
 * for a local name, and netd kept that answer for as long as the carrier's
 * SOA said.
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

/* every network of the last dump; lookups name theirs by netId */
#define NETS_MAX   16
#define ASK_MAX    8
#define ABSENT_MS  30000          /* a netId no dump has: not asked again for this long */
#define NETS_GAP_MS 300           /* between dumps made for lookups alone */
#define ASK_KEEP_MS 8000          /* a lookup's wish for a dump lasts this long */
static ng_net nets[NETS_MAX];
static int nets_n;
static long long nets_at;         /* when the dump they are from began */
static long long nets_next;       /* no dump for a lookup before this */
static struct { uint32_t netid; long long since; } asked[ASK_MAX];
static int asked_n;               /* netIds lookups wait for */
static struct { uint32_t netid; long long until; } absent[ASK_MAX];
static int absent_i;
static void start_dump(long long now);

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

/* Every "NetId:" block of the dump with its servers (scoped link-local ones
 * skipped, as above); a network without servers is listed with n = 0.
 * Returns the number of networks. */
int netdns_parse_nets(const char *dump, ng_net out[], int max)
{
	int cnt = 0, in_srv = 0;
	ng_net *cur = NULL;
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
			long id = strtol(t + 6, NULL, 10);
			in_srv = 0;
			cur = NULL;
			if (id > 0 && id <= 0xffff && cnt < max) {
				cur = &out[cnt++];
				memset(cur, 0, sizeof *cur);
				cur->netid = (uint32_t)id;
			}
			continue;
		}
		if (!cur)
			continue;
		if (strstr(t, "DNS servers:") == t) {
			in_srv = 1;
			continue;
		}
		if (!in_srv)
			continue;
		char tok[64];
		size_t tl = strcspn(t, " (");
		if (t - line < 4 || !tl || tl >= sizeof tok) {
			in_srv = 0;
			continue;
		}
		memcpy(tok, t, tl);
		tok[tl] = 0;
		if (strchr(tok, '%'))
			continue;
		if (!is_ip(tok)) {
			in_srv = 0;
			continue;
		}
		if (cur->n < NG_MAX_UPSTREAM)
			snprintf(cur->srv[cur->n++], sizeof cur->srv[0], "%s", tok);
	}
	return cnt;
}

/* ---- the networks lookups come on ---- */

static const ng_net *net_find(uint32_t netid)
{
	for (int i = 0; i < nets_n; i++)
		if (nets[i].netid == netid)
			return &nets[i];
	return NULL;
}

/* the servers netd has for this network; 0 if none or not known */
int netdns_net(uint32_t netid, const char (**list)[64])
{
	const ng_net *n = g_pol.upstream_network && netid ? net_find(netid) : NULL;
	if (!n || !n->n)
		return 0;
	*list = (const char (*)[64])n->srv;
	return n->n;
}

/* The servers for a lookup that came on network `netid` at since_ms.
 * > 0: their count. 0: the network has none of its own and the default
 * network's list serves the lookup, unless *pending is set: then a dump
 * that can tell is on its way and the lookup should wait for it. */
int netdns_of(uint32_t netid, long long since_ms, const char (**list)[64], int *pending)
{
	*pending = 0;
	if (!netid || !g_pol.upstream_network)
		return 0;
	if (net_find(netid))
		return netdns_net(netid, list);
	if (nets_at >= since_ms)
		return 0; /* a dump begun after the lookup came does not have it */
	long long now = now_ms();
	for (int i = 0; i < ASK_MAX; i++)
		if (absent[i].netid == netid && absent[i].until > now)
			return 0;
	int k = 0;
	while (k < asked_n && asked[k].netid != netid)
		k++;
	if (k == asked_n) {
		if (asked_n == ASK_MAX)
			return 0;
		asked[asked_n].netid = netid;
		asked[asked_n++].since = since_ms;
	} else if (since_ms < asked[k].since) {
		asked[k].since = since_ms;
	}
	hurry_at = now;
	*pending = 1;
	if (kid < 0 && now >= nets_next)
		start_dump(now);
	return 0;
}

static int same_nets(const ng_net *a, int an, const ng_net *b, int bn)
{
	if (an != bn)
		return 0;
	for (int i = 0; i < an; i++) {
		if (a[i].netid != b[i].netid || a[i].n != b[i].n)
			return 0;
		for (int j = 0; j < a[i].n; j++)
			if (strcmp(a[i].srv[j], b[i].srv[j]))
				return 0;
	}
	return 1;
}

/* a dump (begun at `began`) lists these networks */
static void nets_set(const ng_net *nn, int n, long long began)
{
	int same = same_nets(nn, n, nets, nets_n);
	if (!same) {
		if (n)
			memcpy(nets, nn, (size_t)n * sizeof nets[0]);
		nets_n = n;
	}
	nets_at = began;
	/* what lookups asked for: found, or not there in a dump begun after
	 * they came; a lookup that came later keeps asking */
	long long now = now_ms();
	int left = 0;
	for (int i = 0; i < asked_n; i++) {
		if (net_find(asked[i].netid))
			continue;
		if (asked[i].since > began) {
			asked[left++] = asked[i];
			continue;
		}
		absent[absent_i].netid = asked[i].netid;
		absent[absent_i].until = now + ABSENT_MS;
		absent_i = (absent_i + 1) % ASK_MAX;
	}
	asked_n = left;
	if (same)
		return;
	/* the gate's sockets per network and their egress rows follow */
	dns_nets_sync();
	pol_apply_bpf();
}

/* every server the gate may forward to: the effective default list and
 * each network's own (plane.c opens port 53 to them) */
void ng_upstreams_each(void (*cb)(const char *srv, void *ctx), void *ctx)
{
	const char (*l)[64];
	int n = ng_upstreams(&l);
	for (int i = 0; i < n; i++)
		cb(l[i], ctx);
	if (!g_pol.upstream_network)
		return;
	for (int i = 0; i < nets_n; i++)
		for (int j = 0; j < nets[i].n; j++)
			cb(nets[i].srv[j], ctx);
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
	ng_net nn[NETS_MAX];
	long long began = kid_start;
	int have = kbuf != NULL;
	int nn_n = have ? netdns_parse_nets(kbuf, nn, NETS_MAX) : 0;
	int n = have && cur_if[0] ? netdns_parse(kbuf, cur_if, srv, NG_MAX_UPSTREAM) : -1;
	reap();
	last_dump = now_ms();
	nets_next = last_dump + NETS_GAP_MS;
	if (have)
		nets_set(nn, nn_n, began);
	if (!cur_if[0])
		return; /* made for a lookup's network alone */
	if (n <= 0 && !want && !settled) {
		/* such a dump found the default network gone from the resolver */
		want = 1;
		try_since = last_dump;
	}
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
		nets_next = now + NETS_GAP_MS;
		if (want && cur_if[0])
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
		nets_next = now + NETS_GAP_MS;
		if (want && cur_if[0])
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
		if (kid > 0 && !asked_n)
			reap(); /* unless a lookup waits for its own network */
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
		asked_n = 0;
		if (nets_n) {
			nets_n = 0;
			dns_nets_sync();
			pol_apply_bpf();
		}
		return;
	}
	if (now - last_probe >= PROBE_EVERY_MS)
		look(now);
	if (cur_if[0] && !want && now - last_dump >= REFRESH_EVERY_MS) {
		want = 1;
		try_since = now;
	}
	/* lookups stop waiting after HOLD_MS; a dump that never comes (dumpsys
	 * broken) must not be asked for on their behalf forever */
	int left = 0;
	for (int i = 0; i < asked_n; i++)
		if (now - asked[i].since < ASK_KEEP_MS)
			asked[left++] = asked[i];
	asked_n = left;
	if (kid > 0)
		return;
	if (want && cur_if[0] && now >= next_try)
		start_dump(now);
	else if (now >= nets_next &&
	         (asked_n || (nets_n && now - last_dump >= REFRESH_EVERY_MS)))
		start_dump(now); /* a lookup waits, or the networks' lists are old */
}

/* the dump's pipe, for the main loop to wake on (-1: none in flight) */
int netdns_fd(void)
{
	return kid > 0 ? kfd : -1;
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
	sb_puts(o, "\",\"nets\":[");
	for (int i = 0, first = 1; g_pol.upstream_network && i < nets_n; i++) {
		if (!nets[i].n)
			continue;
		sb_printf(o, "%s{\"netid\":%u,\"dns\":[", first ? "" : ",", nets[i].netid);
		first = 0;
		for (int j = 0; j < nets[i].n; j++) {
			sb_puts(o, j ? ",\"" : "\"");
			sb_putsz(o, nets[i].srv[j]);
			sb_puts(o, "\"");
		}
		sb_puts(o, "]}");
	}
	sb_puts(o, "]");
}

/* tests: pretend the default network reported these servers */
void netdns_set_for_test(const char *iface, char srv[][64], int n)
{
	snprintf(cur_if, sizeof cur_if, "%s", iface ? iface : "");
	settled = 0;
	set_net(srv, n);
}

/* tests: pretend a dump begun now listed these networks */
void netdns_nets_for_test(const ng_net *nn, int n)
{
	nets_set(nn, n > NETS_MAX ? NETS_MAX : n, now_ms());
}
