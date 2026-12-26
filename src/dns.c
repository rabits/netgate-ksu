/* SPDX-License-Identifier: GPL-2.0
 * dns.c — userspace DNS gate on loopback (udp + tcp, v4 + v6).
 *
 * The connect/sendmsg hooks rewrite every app DNS query (53/853) to this
 * gate. cgroup egress records the client source port -> socket uid in the
 * dns_port map (netd's resolver fchown()s its sockets to the requesting
 * app), so each query is attributed to an app.
 *
 * Per query, dns_decide() picks a verdict:
 *   REFUSE  app is killed, or a deny host rule matched, or (no rule and
 *           dns_open_default off and the app is denied)
 *   LEARN   an allow host rule matched: answer, and open the answered IPs
 *           for this uid only (plane_learn, tagged with the rule id)
 *   APP     app mode allows everything: answer, nothing to open
 *   OPEN    no rule: answer, nothing opened (connections still decided by
 *           the packet policy; the monitor shows which host was wanted)
 *   ASK     hold the query until the user answers the prompt
 *
 * Every forwarded query is parked as a pending client entry until the
 * upstream answers, then all clients waiting for that name are answered,
 * each with its own id and its own learning.
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <arpa/inet.h>
#include <limits.h>

#define DNS_BUF   4096
#define QMAX      512      /* queries are small; longer ones are dropped */
#define CACHE_N   1024
#define TXN_N     256
#define PEND_N    256
#define SO_COOKIE_OPT 57

#define UP_RETRY_MS   1500
#define UP_TRIES      3
#define PEND_UP_MS    8000
#define HOLD_MS       4000     /* wait for a new network's servers (netdns.c);
                                * netd itself asks again after 5 s */

enum { PS_FREE = 0, PS_PROMPT, PS_UPSTREAM, PS_HOLD };

typedef struct {
	char qname[192];
	uint16_t qtype;
	uint8_t *raw;
	size_t rawlen;
	long long stored_ms, expires_ms;
} cache_e;

typedef struct {
	int in_use;
	uint16_t gid;
	char qname[192];
	uint16_t qtype;
	uint8_t q[QMAX];
	size_t qlen;
	long long sent_ms;
	int srv, tries;
} txn_e;

typedef struct {
	int state;
	int fd;                 /* udp gate fd, or accepted tcp fd */
	int tcp;
	struct sockaddr_storage cli;
	socklen_t clilen;
	uint8_t q[QMAX];
	size_t qlen;
	char qname[192];
	uint16_t qtype;
	uint32_t uid;
	int verdict;
	uint32_t rule_id;
	uint32_t prompt_id;
	long long created_ms;
	long long arrived_ms;   /* query arrival (created_ms restarts upstream) */
	int via;                /* VIZ_VIA_*: how it ended, for the network map */
	int srv1;               /* upstream index + 1 that answered / timed out */
} pend_e;

typedef struct {
	int fd;
	uint64_t cookie;
	struct sockaddr_storage addr;
	socklen_t alen;
} upstream_t;

static int g_fd4 = -1, g_fd6 = -1, g_tcp4 = -1, g_tcp6 = -1;
static upstream_t g_up[NG_MAX_UPSTREAM];
static int g_nup;
static cache_e cache[CACHE_N];
static txn_e txns[TXN_N];
static pend_e pends[PEND_N];
static uint16_t next_gid;
static char g_err[128];
static int g_gen;   /* bumps whenever a gate/upstream fd is (re)opened */

int dns_gate_gen(void) { return g_gen; }

static struct {
	unsigned long long queries, learn, open, app, refuse, ask, cache_hits,
		upstream_sent, upstream_timeouts, unknown_uid, learned_rows, held;
} st;

const char *dns_last_error(void) { return g_err; }

const char *dns_verdict_name(int v)
{
	switch (v) {
	case NG_DNS_LEARN:  return "learn";
	case NG_DNS_OPEN:   return "open";
	case NG_DNS_REFUSE: return "refuse";
	case NG_DNS_ASK:    return "ask";
	case NG_DNS_APP:    return "app";
	default:            return "?";
	}
}

static uint32_t uid_of_port_bpf(uint16_t port)
{
	struct ng_port_owner po;
	uint32_t k = port;
	if (bp_get("dns_port", &k, &po) == 0)
		return po.uid;
	return NG_UID_NONE;
}
uint32_t (*dns_uid_of_port)(uint16_t port) = uid_of_port_bpf;

/* ---------- decision ---------- */
int dns_decide(uint32_t uid, const char *qname, uint32_t *rule_id)
{
	enum rule_action act;
	uint32_t rid = 0;
	int explicit_mode = 0;

	*rule_id = 0;
	if (uid == NG_UID_NONE) {
		/* unattributed query: still honour the all-apps DNS blocklist */
		if (pol_match_dns(uid, qname, &act, &rid) && act == ACT_DENY) {
			*rule_id = rid;
			return NG_DNS_REFUSE;
		}
		return NG_DNS_OPEN;
	}
	enum rule_action mode = pol_app_action(uid, &explicit_mode);
	if (mode == ACT_KILL)
		return NG_DNS_REFUSE;
	if (pol_match_dns(uid, qname, &act, &rid)) {
		*rule_id = rid;
		if (act == ACT_ALLOW)
			return NG_DNS_LEARN;
		if (act == ACT_ASK)
			return NG_DNS_ASK;
		return NG_DNS_REFUSE;
	}
	if (uid < NG_FIRST_APP_UID && !explicit_mode)
		return NG_DNS_OPEN; /* system plumbing: resolve, packets decide */
	if (mode == ACT_ALLOW)
		return NG_DNS_APP;
	if (mode == ACT_ASK)
		return NG_DNS_ASK;
	return g_pol.dns_open_default ? NG_DNS_OPEN : NG_DNS_REFUSE;
}

/* ---------- sockets ---------- */
static void set_nb(int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	fcntl(fd, F_SETFD, FD_CLOEXEC);
}

static int bind_sock(int fam, int type, const char *ip, int port)
{
	int fd = socket(fam, type, 0);
	if (fd < 0)
		return -1;
	int on = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
	struct sockaddr_storage ss;
	socklen_t sl;
	memset(&ss, 0, sizeof ss);
	if (fam == AF_INET) {
		struct sockaddr_in *a = (void *)&ss;
		a->sin_family = AF_INET;
		a->sin_port = htons((uint16_t)port);
		inet_pton(AF_INET, ip, &a->sin_addr);
		sl = sizeof *a;
	} else {
		struct sockaddr_in6 *a = (void *)&ss;
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
		a->sin6_family = AF_INET6;
		a->sin6_port = htons((uint16_t)port);
		inet_pton(AF_INET6, ip, &a->sin6_addr);
		sl = sizeof *a;
	}
	if (bind(fd, (void *)&ss, sl) < 0 ||
	    (type == SOCK_STREAM && listen(fd, 16) < 0)) {
		snprintf(g_err, sizeof g_err, "bind %s:%d: %s", ip, port,
		         strerror(errno));
		close(fd);
		return -1;
	}
	set_nb(fd);
	return fd;
}

/* "1.2.3.4", "1.2.3.4:5353", "2001:db8::1", "[2001:db8::1]:5353" */
static int parse_addr(const char *s, struct sockaddr_storage *ss, socklen_t *sl)
{
	char host[64];
	int port = 53;
	memset(ss, 0, sizeof *ss);
	if (s[0] == '[') {
		const char *rb = strchr(s, ']');
		if (!rb || (size_t)(rb - s - 1) >= sizeof host)
			return -1;
		memcpy(host, s + 1, (size_t)(rb - s - 1));
		host[rb - s - 1] = 0;
		if (rb[1] == ':')
			port = atoi(rb + 2);
	} else {
		const char *c1 = strchr(s, ':');
		if (c1 && !strchr(c1 + 1, ':')) {
			if ((size_t)(c1 - s) >= sizeof host)
				return -1;
			memcpy(host, s, (size_t)(c1 - s));
			host[c1 - s] = 0;
			port = atoi(c1 + 1);
		} else {
			snprintf(host, sizeof host, "%s", s);
		}
	}
	if (port <= 0 || port > 65535)
		return -1;
	struct sockaddr_in *a4 = (void *)ss;
	struct sockaddr_in6 *a6 = (void *)ss;
	if (inet_pton(AF_INET, host, &a4->sin_addr) == 1) {
		a4->sin_family = AF_INET;
		a4->sin_port = htons((uint16_t)port);
		*sl = sizeof *a4;
		return 0;
	}
	if (inet_pton(AF_INET6, host, &a6->sin6_addr) == 1) {
		a6->sin6_family = AF_INET6;
		a6->sin6_port = htons((uint16_t)port);
		*sl = sizeof *a6;
		return 0;
	}
	return -1;
}

static void up_close(upstream_t *u)
{
	if (u->fd >= 0) {
		if (u->cookie)
			bp_delete("exempt", &u->cookie);
		close(u->fd);
	}
	u->fd = -1;
	u->cookie = 0;
}

/* Unconnected socket + sendto: no route-time failure at open, no ICMP
 * error queue spinning epoll. Its cookie goes into the exempt map so the
 * sendmsg hook does not redirect gate->upstream back into the gate. */
static int up_open(upstream_t *u)
{
	up_close(u);
	int fd = socket(u->addr.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	uint64_t ck = 0;
	socklen_t cl = sizeof ck;
	if (getsockopt(fd, SOL_SOCKET, SO_COOKIE_OPT, &ck, &cl) == 0 &&
	    cl == sizeof ck) {
		uint32_t one = 1;
		if (bp_update("exempt", &ck, &one) < 0)
			ng_log("dns: exempt update failed: %s", strerror(errno));
		u->cookie = ck;
	} else {
		ng_log("dns: SO_COOKIE unavailable: %s", strerror(errno));
	}
	u->fd = fd;
	g_gen++;
	return fd;
}

int dns_gate_start(const char *bind4, int port)
{
	const char (*ul)[64];
	int un = ng_upstreams(&ul);
	g_err[0] = 0;
	g_nup = 0;
	for (int i = 0; i < NG_MAX_UPSTREAM; i++)
		g_up[i].fd = -1;
	for (int i = 0; i < un; i++) {
		upstream_t *u = &g_up[g_nup];
		if (parse_addr(ul[i], &u->addr, &u->alen) < 0) {
			ng_log("dns: bad upstream %s", ul[i]);
			continue;
		}
		if (up_open(u) < 0) {
			ng_log("dns: upstream socket: %s", strerror(errno));
			continue;
		}
		g_nup++;
	}
	if (!g_nup) {
		snprintf(g_err, sizeof g_err, "no usable upstream DNS configured");
		return -1;
	}
	if (!next_gid)
		next_gid = (uint16_t)(now_ns() ^ getpid());
	if (port <= 0)
		port = NG_GATE_PORT;
	g_fd4 = bind_sock(AF_INET, SOCK_DGRAM, bind4 ? bind4 : "127.0.0.1", port);
	if (g_fd4 < 0)
		return -1;
	g_fd6 = bind_sock(AF_INET6, SOCK_DGRAM, "::1", port);
	g_tcp4 = bind_sock(AF_INET, SOCK_STREAM, bind4 ? bind4 : "127.0.0.1", port);
	g_tcp6 = bind_sock(AF_INET6, SOCK_STREAM, "::1", port);
	g_gen++;
	ng_log("dns: gate up on :%d (udp4=%d udp6=%d tcp4=%d tcp6=%d upstreams=%d)",
	       port, g_fd4, g_fd6, g_tcp4, g_tcp6, g_nup);
	return 0;
}

int dns_gate_fd4(void) { return g_fd4; }
int dns_gate_fd6(void) { return g_fd6; }
int dns_gate_tcp_fd(void) { return g_tcp4; }
int dns_gate_tcp6_fd(void) { return g_tcp6; }
static int same_addr(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
	if (a->ss_family != b->ss_family)
		return 0;
	if (a->ss_family == AF_INET) {
		const struct sockaddr_in *x = (const void *)a, *y = (const void *)b;
		return x->sin_port == y->sin_port && x->sin_addr.s_addr == y->sin_addr.s_addr;
	}
	const struct sockaddr_in6 *x = (const void *)a, *y = (const void *)b;
	return x->sin6_port == y->sin6_port && !memcmp(&x->sin6_addr, &y->sin6_addr, 16);
}

/* The effective upstream list changed: the policy's list was replaced
 * (import, reload, settings), or the default network's servers changed
 * while upstream_network is on (netdns.c).
 * Only the upstream sockets follow, and only when the list differs: the
 * gate keeps listening, lookups in flight are re-sent to the new servers
 * on the next tick, and the answer cache is dropped (another resolver may
 * answer differently, e.g. split-horizon names). Returns 1 if changed. */
int dns_upstream_sync(void)
{
	upstream_t nu[NG_MAX_UPSTREAM];
	const char (*ul)[64];
	int un = ng_upstreams(&ul);
	int n = 0;
	memset(nu, 0, sizeof nu);
	for (int i = 0; i < un && n < NG_MAX_UPSTREAM; i++) {
		if (parse_addr(ul[i], &nu[n].addr, &nu[n].alen) < 0) {
			ng_log("dns: bad upstream %s", ul[i]);
			continue;
		}
		n++;
	}
	int same = n == g_nup;
	for (int i = 0; same && i < n; i++)
		same = same_addr(&nu[i].addr, &g_up[i].addr);
	if (same)
		return 0;

	for (int i = 0; i < g_nup; i++)
		up_close(&g_up[i]);
	g_nup = 0;
	for (int i = 0; i < n; i++) {
		upstream_t *u = &g_up[g_nup];
		*u = nu[i];
		u->fd = -1;
		if (up_open(u) < 0) {
			ng_log("dns: upstream socket: %s", strerror(errno));
			continue;
		}
		g_nup++;
	}
	for (int i = 0; i < CACHE_N; i++) {
		free(cache[i].raw);
		memset(&cache[i], 0, sizeof cache[i]);
	}
	for (int i = 0; i < TXN_N; i++)
		if (txns[i].in_use) {
			txns[i].srv = g_nup ? txns[i].srv % g_nup : 0;
			txns[i].sent_ms = 0;          /* re-send on the next tick */
			if (txns[i].tries > 1)
				txns[i].tries--;
		}
	if (g_nup)
		g_err[0] = 0;
	else
		snprintf(g_err, sizeof g_err, "no usable upstream DNS configured");
	g_gen++;
	ng_log("dns: upstream servers changed (%d usable)", g_nup);
	return 1;
}

int dns_upstream_fd(int i) { return i >= 0 && i < g_nup ? g_up[i].fd : -1; }

int dns_upstream_of_cookie(uint64_t cookie)
{
	for (int i = 0; i < g_nup; i++)
		if (g_up[i].fd >= 0 && cookie && g_up[i].cookie == cookie)
			return i;
	return -1;
}

static void up_name(int idx, char *out, size_t n)
{
	out[0] = 0;
	if (idx < 0 || idx >= g_nup)
		return;
	const struct sockaddr_storage *a = &g_up[idx].addr;
	char ip[INET6_ADDRSTRLEN] = "";
	int port;
	if (a->ss_family == AF_INET) {
		const struct sockaddr_in *s = (const void *)a;
		inet_ntop(AF_INET, &s->sin_addr, ip, sizeof ip);
		port = ntohs(s->sin_port);
	} else {
		const struct sockaddr_in6 *s = (const void *)a;
		inet_ntop(AF_INET6, &s->sin6_addr, ip, sizeof ip);
		port = ntohs(s->sin6_port);
	}
	if (port == 53)
		snprintf(out, n, "%s", ip);
	else
		snprintf(out, n, a->ss_family == AF_INET ? "%s:%d" : "[%s]:%d", ip, port);
}

static void pend_free(pend_e *p)
{
	if (p->tcp && p->fd >= 0)
		close(p->fd);
	memset(p, 0, sizeof *p);
	p->fd = -1;
}

void dns_gate_stop(void)
{
	for (int i = 0; i < g_nup; i++)
		up_close(&g_up[i]);
	g_nup = 0;
	for (int i = 0; i < PEND_N; i++)
		if (pends[i].state)
			pend_free(&pends[i]);
	memset(txns, 0, sizeof txns);
	if (g_fd4 >= 0) close(g_fd4);
	if (g_fd6 >= 0) close(g_fd6);
	if (g_tcp4 >= 0) close(g_tcp4);
	if (g_tcp6 >= 0) close(g_tcp6);
	g_fd4 = g_fd6 = g_tcp4 = g_tcp6 = -1;
}

/* ---------- message helpers ---------- */
static size_t skip_name(const uint8_t *m, size_t len, size_t off)
{
	int guard = 0;
	while (off < len && guard++ < 128) {
		uint8_t l = m[off];
		if (!l)
			return off + 1;
		if ((l & 0xc0) == 0xc0)
			return off + 2 <= len ? off + 2 : 0;
		if (l & 0xc0)
			return 0;
		off += 1u + l;
	}
	return 0;
}

/* lowercase dotted name of the question; returns offset after QTYPE/QCLASS */
static size_t question_of(const uint8_t *m, size_t len, char *qname, size_t qn,
                          uint16_t *qtype)
{
	size_t off = 12, n = 0;
	if (len < 17 || ((m[4] << 8) | m[5]) < 1)
		return 0;
	while (off < len) {
		uint8_t l = m[off];
		if (!l)
			break;
		if (l & 0xc0)
			return 0; /* no compression in a question we accept */
		if (off + 1 + l > len || n + l + 2 > qn)
			return 0;
		if (n)
			qname[n++] = '.';
		for (uint8_t i = 0; i < l; i++) {
			char c = (char)m[off + 1 + i];
			/* names end up in JSON, TSV history and rule patterns */
			if (c <= ' ' || c >= 0x7f || c == '"' || c == '\\')
				return 0;
			qname[n++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
		}
		off += 1u + l;
	}
	if (off >= len)
		return 0;
	qname[n] = 0;
	off++;
	if (off + 4 > len)
		return 0;
	*qtype = (uint16_t)((m[off] << 8) | m[off + 1]);
	return off + 4;
}

/* walk the answer section; cb may patch the TTL in place */
typedef void (*rr_cb)(uint16_t type, uint8_t *ttlp, const uint8_t *rd,
                      uint16_t rdlen, void *ctx);
static int walk_answers(uint8_t *m, size_t len, rr_cb cb, void *ctx)
{
	if (len < 12)
		return -1;
	unsigned qd = (unsigned)((m[4] << 8) | m[5]);
	unsigned an = (unsigned)((m[6] << 8) | m[7]);
	size_t off = 12;
	for (unsigned i = 0; i < qd; i++) {
		off = skip_name(m, len, off);
		if (!off || off + 4 > len)
			return -1;
		off += 4;
	}
	for (unsigned i = 0; i < an; i++) {
		off = skip_name(m, len, off);
		if (!off || off + 10 > len)
			return -1;
		uint16_t type = (uint16_t)((m[off] << 8) | m[off + 1]);
		uint16_t rdlen = (uint16_t)((m[off + 8] << 8) | m[off + 9]);
		if (off + 10 + rdlen > len)
			return -1;
		cb(type, m + off + 4, m + off + 10, rdlen, ctx);
		off += 10u + rdlen;
	}
	return 0;
}

static uint32_t rd32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static void min_ttl_cb(uint16_t type, uint8_t *ttlp, const uint8_t *rd,
                       uint16_t rdlen, void *ctx)
{
	(void)rd; (void)rdlen;
	long long *mt = ctx;
	if (type != 1 && type != 28 && type != 5)
		return;
	uint32_t t = rd32(ttlp);
	if (*mt < 0 || (long long)t < *mt)
		*mt = t;
}

static void age_cb(uint16_t type, uint8_t *ttlp, const uint8_t *rd,
                   uint16_t rdlen, void *ctx)
{
	(void)type; (void)rd; (void)rdlen;
	uint32_t age = *(uint32_t *)ctx;
	uint32_t t = rd32(ttlp);
	t = t > age ? t - age : 1;
	ttlp[0] = (uint8_t)(t >> 24);
	ttlp[1] = (uint8_t)(t >> 16);
	ttlp[2] = (uint8_t)(t >> 8);
	ttlp[3] = (uint8_t)t;
}

typedef struct {
	uint32_t uid, rule_id;
	int learn;
	const char *qname;
	int installed;
} learn_ctx;

static void learn_cb(uint16_t type, uint8_t *ttlp, const uint8_t *rd,
                     uint16_t rdlen, void *vctx)
{
	learn_ctx *c = vctx;
	int fam = (type == 1 && rdlen == 4) ? 4 : (type == 28 && rdlen == 16) ? 6 : 0;
	if (!fam)
		return;
	long long ttl = rd32(ttlp);
	iphost_learn(c->uid, fam, rd, c->qname,
	             (ttl < 600 ? 600 : ttl > 86400 ? 86400 : ttl) * 1000);
	if (c->learn)
		c->installed += plane_learn(c->uid, fam, rd, c->rule_id, ttl, c->qname);
}

typedef struct {
	dns_addr_cb cb;
	void *ctx;
	const char *qname;
	long long left;
} foreach_ctx;

static void foreach_cb(uint16_t type, uint8_t *ttlp, const uint8_t *rd,
                       uint16_t rdlen, void *vctx)
{
	(void)ttlp;
	foreach_ctx *c = vctx;
	if (type == 1 && rdlen == 4)
		c->cb(c->qname, 4, rd, c->left, c->ctx);
	else if (type == 28 && rdlen == 16)
		c->cb(c->qname, 6, rd, c->left, c->ctx);
}

void dns_cache_foreach(dns_addr_cb cb, void *ctx)
{
	long long now = now_ms();
	for (int i = 0; i < CACHE_N; i++) {
		cache_e *c = &cache[i];
		if (!c->rawlen || c->expires_ms <= now)
			continue;
		foreach_ctx fc = { cb, ctx, c->qname, (c->expires_ms - now) / 1000 };
		walk_answers(c->raw, c->rawlen, foreach_cb, &fc);
	}
}

static void build_simple(const uint8_t *q, size_t qlen, size_t qend,
                         uint8_t *buf, size_t *blen, uint8_t rcode)
{
	size_t n = qend && qend <= qlen ? qend : 12;
	memcpy(buf, q, n);
	buf[2] = (uint8_t)(0x80 | (q[2] & 0x79)); /* QR, keep opcode + RD */
	buf[3] = (uint8_t)(0x80 | (rcode & 0x0f)); /* RA */
	buf[4] = 0;
	buf[5] = n > 12 ? 1 : 0;
	memset(buf + 6, 0, 6);
	*blen = n;
}

/* ---------- client replies ---------- */
static void viz_ans_cb(uint16_t type, uint8_t *ttlp, const uint8_t *rd,
                       uint16_t rdlen, void *ctx)
{
	(void)ttlp;
	viz_dns_t *d = ctx;
	int fam = (type == 1 && rdlen == 4) ? 4 : (type == 28 && rdlen == 16) ? 6 : 0;
	if (!fam)
		return;
	d->nans++;
	if (d->n_addr < VIZ_DNS_ADDRS) {
		d->afam[d->n_addr] = (uint8_t)fam;
		memcpy(d->addr[d->n_addr], rd, rdlen);
		d->n_addr++;
	}
}

/* the lookup is finished: tell the network map how */
static void viz_report(const pend_e *p, const uint8_t *buf, size_t len)
{
	if (!viz_recording()) /* the map is closed: skip the answer parse too */
		return;
	char srv[64] = "";
	viz_dns_t d;
	memset(&d, 0, sizeof d);
	d.uid = p->uid;
	d.rule_id = p->rule_id;
	d.qname = p->qname;
	d.qtype = p->qtype;
	d.verdict = p->verdict;
	d.via = p->via;
	d.asked = p->prompt_id != 0;
	if (p->srv1)
		up_name(p->srv1 - 1, srv, sizeof srv);
	d.server = srv;
	d.arrived_ms = p->arrived_ms;
	d.rcode = len >= 4 ? buf[3] & 0x0f : 2;
	walk_answers((uint8_t *)buf, len, viz_ans_cb, &d);
	viz_dns(&d);
}

static void send_client(pend_e *p, const uint8_t *buf, size_t len)
{
	viz_report(p, buf, len);
	if (p->tcp) {
		uint8_t hdr[2] = { (uint8_t)(len >> 8), (uint8_t)len };
		struct iovec iov[2] = { { hdr, 2 }, { (void *)buf, len } };
		struct msghdr mh;
		memset(&mh, 0, sizeof mh);
		mh.msg_iov = iov;
		mh.msg_iovlen = 2;
		if (sendmsg(p->fd, &mh, MSG_NOSIGNAL) < 0)
			ng_log("dns: tcp reply: %s", strerror(errno));
		return;
	}
	if (sendto(p->fd, buf, len, 0, (void *)&p->cli, p->clilen) < 0 &&
	    errno != EAGAIN)
		ng_log("dns: reply: %s", strerror(errno));
}

static void reply_rcode(pend_e *p, uint8_t rcode)
{
	uint8_t buf[QMAX];
	size_t bl;
	char qn[192];
	uint16_t qt;
	size_t qend = question_of(p->q, p->qlen, qn, sizeof qn, &qt);
	build_simple(p->q, p->qlen, qend, buf, &bl, rcode);
	send_client(p, buf, bl);
}

/* answer a client from an upstream/cached message, learning per verdict */
static void answer_client(pend_e *p, const uint8_t *raw, size_t rawlen,
                          uint32_t age_s)
{
	uint8_t *buf = malloc(rawlen);
	if (!buf)
		return;
	memcpy(buf, raw, rawlen);
	buf[0] = p->q[0];
	buf[1] = p->q[1];
	/* echo the client's own question bytes (0x20 case randomization) */
	char qn[192];
	uint16_t qt;
	size_t qe = question_of(p->q, p->qlen, qn, sizeof qn, &qt);
	if (qe && qe <= rawlen)
		memcpy(buf + 12, p->q + 12, qe - 12 - 4);
	if (age_s)
		walk_answers(buf, rawlen, age_cb, &age_s);
	learn_ctx lc = { .uid = p->uid, .rule_id = p->rule_id,
	                 .learn = p->verdict == NG_DNS_LEARN && p->rule_id,
	                 .qname = p->qname };
	if (p->uid != NG_UID_NONE)
		walk_answers(buf, rawlen, learn_cb, &lc);
	st.learned_rows += (unsigned)lc.installed;
	send_client(p, buf, rawlen);
	free(buf);
}

/* ---------- cache ---------- */
static cache_e *cache_find(const char *qname, uint16_t qtype)
{
	long long now = now_ms();
	for (int i = 0; i < CACHE_N; i++)
		if (cache[i].rawlen && cache[i].expires_ms > now &&
		    cache[i].qtype == qtype && !strcmp(cache[i].qname, qname))
			return &cache[i];
	return NULL;
}

static void cache_store(const char *qname, uint16_t qtype, const uint8_t *raw,
                        size_t len)
{
	if (len < 12)
		return;
	uint8_t rcode = raw[3] & 0x0f;
	if (rcode != 0 && rcode != 3)
		return; /* SERVFAIL/REFUSED: never cache */
	long long mt = -1;
	uint8_t *tmp = malloc(len);
	if (!tmp)
		return;
	memcpy(tmp, raw, len);
	walk_answers(tmp, len, min_ttl_cb, &mt);
	if (mt < 0)
		mt = g_pol.cache_ttl_floor > 0 ? g_pol.cache_ttl_floor : 60;
	if (mt < 5)
		mt = 5;
	if (mt > 3600)
		mt = 3600;
	long long now = now_ms();
	cache_e *c = NULL, *oldest = &cache[0];
	for (int i = 0; i < CACHE_N; i++) {
		if (cache[i].rawlen && cache[i].qtype == qtype &&
		    !strcmp(cache[i].qname, qname)) {
			c = &cache[i];
			break;
		}
		if (!c && (!cache[i].rawlen || cache[i].expires_ms <= now))
			c = &cache[i];
		if (cache[i].expires_ms < oldest->expires_ms)
			oldest = &cache[i];
	}
	if (!c)
		c = oldest;
	free(c->raw);
	c->raw = tmp;
	c->rawlen = len;
	snprintf(c->qname, sizeof c->qname, "%s", qname);
	c->qtype = qtype;
	c->stored_ms = now;
	c->expires_ms = now + mt * 1000;
}

/* ---------- upstream ---------- */
static int up_send(txn_e *t)
{
	for (int k = 0; k < g_nup; k++) {
		upstream_t *u = &g_up[(t->srv + k) % g_nup];
		if (u->fd < 0 && up_open(u) < 0)
			continue;
		if (sendto(u->fd, t->q, t->qlen, MSG_DONTWAIT, (void *)&u->addr,
		           u->alen) == (ssize_t)t->qlen) {
			t->srv = (t->srv + k) % g_nup;
			t->sent_ms = now_ms();
			st.upstream_sent++;
			return 0;
		}
	}
	t->sent_ms = now_ms();
	return -1;
}

static void start_upstream(pend_e *p)
{
	for (int i = 0; i < TXN_N; i++)
		if (txns[i].in_use && txns[i].qtype == p->qtype &&
		    !strcmp(txns[i].qname, p->qname))
			return; /* already in flight: the answer serves us too */
	txn_e *t = NULL;
	for (int i = 0; i < TXN_N && !t; i++)
		if (!txns[i].in_use)
			t = &txns[i];
	if (!t) {
		reply_rcode(p, 2);
		pend_free(p);
		return;
	}
	memset(t, 0, sizeof *t);
	t->in_use = 1;
	t->gid = ++next_gid;
	snprintf(t->qname, sizeof t->qname, "%s", p->qname);
	t->qtype = p->qtype;
	memcpy(t->q, p->q, p->qlen);
	t->qlen = p->qlen;
	t->q[0] = (uint8_t)(t->gid >> 8);
	t->q[1] = (uint8_t)t->gid;
	t->srv = (int)(p->uid % (unsigned)(g_nup ? g_nup : 1));
	t->tries = 1;
	up_send(t);
}

/* serve from cache, or park for the upstream answer; hold: a new network's
 * servers may be waited for */
static void resolve(pend_e *p, int hold)
{
	cache_e *c = cache_find(p->qname, p->qtype);
	if (c) {
		st.cache_hits++;
		p->via = VIZ_VIA_CACHE;
		answer_client(p, c->raw, c->rawlen,
		              (uint32_t)((now_ms() - c->stored_ms) / 1000));
		pend_free(p);
		return;
	}
	if (hold && netdns_pending()) {
		st.held++;
		p->state = PS_HOLD;
		p->created_ms = now_ms();
		return;
	}
	if (!g_nup) {
		reply_rcode(p, 2);
		pend_free(p);
		return;
	}
	p->state = PS_UPSTREAM;
	p->created_ms = now_ms();
	start_upstream(p);
}

void dns_upstream_readable(int idx)
{
	if (idx < 0 || idx >= g_nup || g_up[idx].fd < 0)
		return;
	for (int burst = 0; burst < 64; burst++) {
		uint8_t buf[DNS_BUF];
		struct sockaddr_storage from;
		socklen_t fl = sizeof from;
		ssize_t n = recvfrom(g_up[idx].fd, buf, sizeof buf, 0, (void *)&from, &fl);
		if (n < 0)
			return;
		if (n < 12)
			continue;
		/* replies only from the configured server */
		if (from.ss_family != g_up[idx].addr.ss_family)
			continue;
		if (from.ss_family == AF_INET) {
			struct sockaddr_in *a = (void *)&from, *b = (void *)&g_up[idx].addr;
			if (a->sin_addr.s_addr != b->sin_addr.s_addr || a->sin_port != b->sin_port)
				continue;
		} else {
			struct sockaddr_in6 *a = (void *)&from, *b = (void *)&g_up[idx].addr;
			if (memcmp(&a->sin6_addr, &b->sin6_addr, 16) || a->sin6_port != b->sin6_port)
				continue;
		}
		uint16_t gid = (uint16_t)((buf[0] << 8) | buf[1]);
		char qname[192];
		uint16_t qtype;
		if (!question_of(buf, (size_t)n, qname, sizeof qname, &qtype))
			continue;
		txn_e *t = NULL;
		for (int i = 0; i < TXN_N; i++)
			if (txns[i].in_use && txns[i].gid == gid &&
			    txns[i].qtype == qtype && !strcmp(txns[i].qname, qname)) {
				t = &txns[i];
				break;
			}
		if (!t)
			continue;
		t->in_use = 0;
		/* "No such name" from the fallback while the network's own servers
		 * are not known: they may have it. SERVFAIL makes the app ask again,
		 * and no cache on the way keeps it. */
		int unsure = (buf[3] & 0x0f) == 3 && netdns_pending();
		if (!unsure)
			cache_store(qname, qtype, buf, (size_t)n);
		for (int i = 0; i < PEND_N; i++) {
			pend_e *p = &pends[i];
			if (p->state != PS_UPSTREAM || p->qtype != qtype ||
			    strcmp(p->qname, qname))
				continue;
			p->via = VIZ_VIA_UPSTREAM;
			p->srv1 = idx + 1;
			if (unsure)
				reply_rcode(p, 2);
			else
				answer_client(p, buf, (size_t)n, 0);
			pend_free(p);
		}
	}
}

/* ---------- queries ---------- */
static pend_e *pend_alloc(void)
{
	for (int i = 0; i < PEND_N; i++)
		if (!pends[i].state)
			return &pends[i];
	/* full: drop the oldest */
	pend_e *o = &pends[0];
	for (int i = 1; i < PEND_N; i++)
		if (pends[i].created_ms < o->created_ms)
			o = &pends[i];
	reply_rcode(o, 2);
	pend_free(o);
	return o;
}

/* takes ownership of tcp fds */
static void handle_query(const uint8_t *q, size_t qlen, uint32_t uid, int fd,
                         int tcp, const struct sockaddr *to, socklen_t tl)
{
	char qname[192];
	uint16_t qtype;
	if (qlen > QMAX || (q[2] & 0x80) ||
	    !question_of(q, qlen, qname, sizeof qname, &qtype)) {
		if (tcp)
			close(fd);
		return;
	}
	st.queries++;
	if (uid == NG_UID_NONE)
		st.unknown_uid++;

	pend_e *p = pend_alloc();
	memset(p, 0, sizeof *p);
	p->fd = fd;
	p->tcp = tcp;
	if (to && tl <= sizeof p->cli) {
		memcpy(&p->cli, to, tl);
		p->clilen = tl;
	}
	memcpy(p->q, q, qlen);
	p->qlen = qlen;
	snprintf(p->qname, sizeof p->qname, "%s", qname);
	p->qtype = qtype;
	p->uid = uid;
	p->created_ms = now_ms();
	p->arrived_ms = p->created_ms;
	p->via = VIZ_VIA_FAIL;

	uint32_t rid = 0;
	int v = dns_decide(uid, qname, &rid);
	if (!g_pol.mode_enforce && (v == NG_DNS_REFUSE || v == NG_DNS_ASK))
		v = NG_DNS_OPEN; /* monitor: transparent forwarder */
	p->verdict = v;
	p->rule_id = rid;
	if (rid && v != NG_DNS_LEARN)
		pol_note_hits(rid, 1); /* deny/ask rules see no connections */
	mon_push_dns(uid, qname, qtype, v, rid, q, qlen);

	switch (v) {
	case NG_DNS_REFUSE:
		st.refuse++;
		p->via = VIZ_VIA_POLICY;
		reply_rcode(p, 5);
		pend_free(p);
		return;
	case NG_DNS_ASK: {
		st.ask++;
		const char *qt = qtype == 28 ? "AAAA" : qtype == 1 ? "A" : "other";
		prompt_new(uid, qname, qt, &p->prompt_id);
		p->state = PS_PROMPT;
		return;
	}
	case NG_DNS_LEARN: st.learn++; break;
	case NG_DNS_APP:   st.app++; break;
	default:           st.open++; break;
	}
	resolve(p, 1);
}

void dns_gate_handle_udp(int fd, int fam)
{
	(void)fam;
	for (int burst = 0; burst < 64; burst++) {
		uint8_t buf[DNS_BUF];
		struct sockaddr_storage from;
		socklen_t fl = sizeof from;
		ssize_t n = recvfrom(fd, buf, sizeof buf, 0, (void *)&from, &fl);
		if (n < 0)
			return;
		if (n < 12)
			continue;
		uint16_t sp = ntohs(from.ss_family == AF_INET ?
		                    ((struct sockaddr_in *)&from)->sin_port :
		                    ((struct sockaddr_in6 *)&from)->sin6_port);
		handle_query(buf, (size_t)n, dns_uid_of_port(sp), fd, 0,
		             (void *)&from, fl);
	}
}

void dns_gate_handle_tcp(int lfd)
{
	struct sockaddr_storage from;
	socklen_t fl = sizeof from;
	int c = accept4(lfd, (void *)&from, &fl, SOCK_CLOEXEC);
	if (c < 0)
		return;
	/* short blocking read: queries arrive with the handshake */
	uint8_t lenb[2], q[QMAX];
	size_t got = 0, want = 2;
	uint8_t *dst = lenb;
	long long deadline = now_ms() + 1000;
	while (got < want) {
		struct pollfd pf = { .fd = c, .events = POLLIN };
		int left = (int)(deadline - now_ms());
		if (left <= 0 || poll(&pf, 1, left) <= 0)
			goto drop;
		ssize_t r = recv(c, dst + got, want - got, MSG_DONTWAIT);
		if (r <= 0)
			goto drop;
		got += (size_t)r;
		if (got == want && dst == lenb) {
			want = (size_t)((lenb[0] << 8) | lenb[1]);
			if (want < 12 || want > QMAX)
				goto drop;
			dst = q;
			got = 0;
		}
	}
	uint16_t sp = ntohs(from.ss_family == AF_INET ?
	                    ((struct sockaddr_in *)&from)->sin_port :
	                    ((struct sockaddr_in6 *)&from)->sin6_port);
	handle_query(q, want, dns_uid_of_port(sp), c, 1, NULL, 0);
	return;
drop:
	close(c);
}

/* the user answered (or the prompt timed out) */
void dns_prompt_decided(uint32_t prompt_id, int allow, uint32_t rule_id)
{
	for (int i = 0; i < PEND_N; i++) {
		pend_e *p = &pends[i];
		if (p->state != PS_PROMPT || p->prompt_id != prompt_id)
			continue;
		if (!allow) {
			p->via = VIZ_VIA_POLICY;
			reply_rcode(p, 5);
			pend_free(p);
			continue;
		}
		/* allowed: learn under the new rule if one was created; re-check
		 * so a rule added for the whole app (mode allow) is honoured */
		uint32_t rid = 0;
		int v = dns_decide(p->uid, p->qname, &rid);
		if (v == NG_DNS_ASK || v == NG_DNS_REFUSE)
			v = rule_id ? NG_DNS_LEARN : NG_DNS_OPEN;
		if (v == NG_DNS_LEARN && !rid)
			rid = rule_id;
		p->verdict = v;
		p->rule_id = rid;
		resolve(p, 1);
	}
}

void dns_tick(void)
{
	long long now = now_ms();
	for (int i = 0; i < TXN_N; i++) {
		txn_e *t = &txns[i];
		if (!t->in_use || now - t->sent_ms < UP_RETRY_MS)
			continue;
		if (t->tries < UP_TRIES && g_nup) {
			t->tries++;
			t->srv = (t->srv + 1) % g_nup;
			up_send(t);
			continue;
		}
		st.upstream_timeouts++;
		t->in_use = 0;
		for (int k = 0; k < PEND_N; k++) {
			pend_e *p = &pends[k];
			if (p->state == PS_UPSTREAM && p->qtype == t->qtype &&
			    !strcmp(p->qname, t->qname)) {
				p->via = VIZ_VIA_TIMEOUT;
				p->srv1 = t->srv + 1;
				reply_rcode(p, 2);
				pend_free(p);
			}
		}
	}
	for (int i = 0; i < PEND_N; i++) {
		pend_e *p = &pends[i];
		long long age = now - p->created_ms;
		if (p->state == PS_UPSTREAM && age > PEND_UP_MS) {
			p->via = VIZ_VIA_TIMEOUT;
			reply_rcode(p, 2);
			pend_free(p);
		} else if (p->state == PS_PROMPT &&
		           age > g_pol.prompt_timeout_ms + 5000) {
			p->via = VIZ_VIA_POLICY;
			reply_rcode(p, 5); /* prompt vanished */
			pend_free(p);
		} else if (p->state == PS_HOLD && (age > HOLD_MS || !netdns_pending())) {
			resolve(p, 0);
		}
	}
	prompts_expire(g_pol.prompt_timeout_ms, g_pol.on_timeout_allow);
}

void dns_stats_json(sbuf *o)
{
	int pend = 0, cached = 0;
	long long now = now_ms();
	for (int i = 0; i < PEND_N; i++)
		pend += pends[i].state != PS_FREE;
	for (int i = 0; i < CACHE_N; i++)
		cached += cache[i].rawlen && cache[i].expires_ms > now;
	sb_printf(o, "\"dns\":{\"up\":%s,\"upstreams\":%d,\"queries\":%llu,"
	             "\"learn\":%llu,\"open\":%llu,\"app\":%llu,\"refuse\":%llu,"
	             "\"ask\":%llu,\"cache_hits\":%llu,\"upstream_sent\":%llu,"
	             "\"upstream_timeouts\":%llu,\"unknown_uid\":%llu,"
	             "\"learned_rows\":%llu,\"held\":%llu,\"pending\":%d,\"cached\":%d,"
	             "\"error\":\"",
	          g_fd4 >= 0 ? "true" : "false", g_nup, st.queries, st.learn,
	          st.open, st.app, st.refuse, st.ask, st.cache_hits,
	          st.upstream_sent, st.upstream_timeouts, st.unknown_uid,
	          st.learned_rows, st.held, pend, cached);
	sb_putsz(o, g_err);
	sb_puts(o, "\"");
	netdns_json(o);
	sb_puts(o, "}");
}
