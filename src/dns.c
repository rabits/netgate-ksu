/* SPDX-License-Identifier: GPL-2.0
 * dns.c — userspace DNS gate on loopback :53 (udp+tcp).
 *
 * The eBPF connect/sendmsg hooks redirect every DNS query here and tag the
 * datagram with skb mark NG_MARK(uid); we recover the uid via IP_RECVFWMARK,
 * consult host policy, and either answer (forwarding + learning IPs into
 * pol4/pol6 with TTL) or REFUSE / hold for a prompt.
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <arpa/inet.h>
#include <limits.h>

#define DNS_MAX   1400
#define CACHE_N   512
#define UP_N      512
#define HOLD_N    128
#define SO_COOKIE 57
#define IP_RECVFWMARK 20
#define IPV6_RECVFWMARK 70 /* added v6.5-ish; probe guarded */

typedef struct {
	char qname[192];
	uint16_t qtype;
	char raw[DNS_MAX];
	size_t rawlen;
	long long expires_ms;
	int up_idx;               /* upstream txn while in flight, -1 done */
} cache_e;

typedef struct {
	int in_use;
	uint16_t gid;             /* our upstream query id */
	uint16_t orig_id;
	char qname[192];
	uint16_t qtype;
	uint32_t uid;
	long long sent_ms;
	int srv;                  /* upstream index */
} up_e;

typedef struct {
	int in_use;
	uint32_t pid;             /* prompt id */
	struct sockaddr_storage cli;
	socklen_t clilen;
	char qbuf[DNS_MAX];
	size_t qlen;
	uint16_t qtype;
	char qname[192];
	uint32_t uid;
	long long created_ms;
} hold_e;

static int g_fd4 = -1, g_fd6 = -1, g_tcp = -1;
static int g_upfd[NG_MAX_UPSTREAM];
static int up_connected[NG_MAX_UPSTREAM];
static struct sockaddr_storage g_upaddr[NG_MAX_UPSTREAM];
static int g_nup;
static cache_e cache[CACHE_N];
static up_e ups[UP_N];
static hold_e holds[HOLD_N];
static uint16_t next_gid = 12345;
static char g_err[128];

const char *dns_last_error(void) { return g_err; }

static int bind_udp(int fam, const char *ip)
{
	int fd = socket(fam, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;
	int on = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
	if (fam == AF_INET) {
		setsockopt(fd, IPPROTO_IP, IP_RECVFWMARK, &on, sizeof on);
		struct sockaddr_in a = { .sin_family = AF_INET };
		inet_pton(AF_INET, ip, &a.sin_addr);
		a.sin_port = htons(53);
		if (bind(fd, (void *)&a, sizeof a) < 0) {
			snprintf(g_err, sizeof g_err, "bind %s:53: %s", ip, strerror(errno));
			close(fd);
			return -1;
		}
	} else {
		setsockopt(fd, IPPROTO_IPV6, IPV6_RECVFWMARK, &on, sizeof on);
		struct sockaddr_in6 a = { .sin6_family = AF_INET6 };
		inet_pton(AF_INET6, ip, &a.sin6_addr);
		a.sin6_port = htons(53);
		if (bind(fd, (void *)&a, sizeof a) < 0) {
			snprintf(g_err, sizeof g_err, "bind [%s]:53: %s", ip, strerror(errno));
			close(fd);
			return -1;
		}
	}
	int fl = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	return fd;
}

static int parse_upstream(const char *s)
{
	char host[64];
	int port = 53;
	const char *colon = strrchr(s, ':');
	if (colon && colon[1] >= '0' && colon[1] <= '9') {
		size_t l = (size_t)(colon - s);
		if (l >= sizeof host)
			l = sizeof host - 1;
		memcpy(host, s, l);
		host[l] = 0;
		port = atoi(colon + 1);
	} else {
		snprintf(host, sizeof host, "%s", s);
	}
	int fd;
	struct sockaddr_storage ss;
	if (strchr(host, ':')) {
		struct sockaddr_in6 *a = (void *)&ss;
		memset(a, 0, sizeof *a);
		a->sin6_family = AF_INET6;
		a->sin6_port = htons((uint16_t)port);
		if (inet_pton(AF_INET6, host, &a->sin6_addr) != 1)
			return -1;
		fd = socket(AF_INET6, SOCK_DGRAM, 0);
	} else {
		struct sockaddr_in *a = (void *)&ss;
		memset(a, 0, sizeof *a);
		a->sin_family = AF_INET;
		a->sin_port = htons((uint16_t)port);
		if (inet_pton(AF_INET, host, &a->sin_addr) != 1)
			return -1;
		fd = socket(AF_INET, SOCK_DGRAM, 0);
	}
	if (fd < 0)
		return -1;
	/* NOTE: no SO_MARK here — Android fwmark policy routing runs at
	 * connect/route-lookup time, before our egress program. A foreign
	 * high mark would misroute (or ENETUNREACH) the upstream socket. */
	/* Register this socket's cookie in the eBPF exempt map so its
	 * connect/sendmsg to upstream:53 is NOT redirected back into the
	 * gate (self-loop). SO_COOKIE is common-socket since 4.17. */
	uint64_t ck = 0;
	socklen_t cl = sizeof ck;
	if (getsockopt(fd, SOL_SOCKET, 57 /*SO_COOKIE*/, &ck, &cl) == 0 &&
	    cl == sizeof ck) {
		uint32_t one = 1;
		if (bp_update("exempt", &ck, &one) < 0)
			ng_log("dns: exempt update failed");
	} else {
		ng_log("dns: SO_COOKIE unavailable: %s", strerror(errno));
	}
	int fl = fcntl(fd, F_GETFL, 0);
	fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	g_upfd[g_nup] = fd;
	memcpy(&g_upaddr[g_nup], &ss, sizeof ss);
	g_nup++;
	return fd;
}

int dns_gate_start(const char *bind4, int port)
{
	(void)port;
	for (int i = 0; i < NG_MAX_UPSTREAM; i++)
		g_upfd[i] = -1;
	g_nup = 0;
	for (int i = 0; i < g_pol.n_upstream; i++)
		if (parse_upstream(g_pol.upstream[i]) < 0)
			ng_log("dns: bad upstream %s", g_pol.upstream[i]);
	if (!g_nup) {
		snprintf(g_err, sizeof g_err, "no usable upstream DNS configured");
		return -1;
	}
	g_fd4 = bind_udp(AF_INET, bind4 ? bind4 : "127.0.0.1");
	if (g_fd4 < 0)
		return -1;
	g_fd6 = bind_udp(AF_INET6, "::1"); /* best effort */
	/* TCP gate for truncated / large answers */
	g_tcp = socket(AF_INET, SOCK_STREAM, 0);
	if (g_tcp >= 0) {
		int on = 1;
		setsockopt(g_tcp, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
		struct sockaddr_in a = { .sin_family = AF_INET };
		inet_pton(AF_INET, bind4 ? bind4 : "127.0.0.1", &a.sin_addr);
		a.sin_port = htons(53);
		if (bind(g_tcp, (void *)&a, sizeof a) == 0 && listen(g_tcp, 8) == 0) {
			int fl = fcntl(g_tcp, F_GETFL, 0);
			fcntl(g_tcp, F_SETFL, fl | O_NONBLOCK);
		} else {
			close(g_tcp);
			g_tcp = -1;
		}
	}
	ng_log("dns: gate up (udp4=%d udp6=%d tcp=%d upstreams=%d)",
	     g_fd4, g_fd6, g_tcp, g_nup);
	return 0;
}

int dns_gate_fd4(void) { return g_fd4; }
int dns_gate_fd6(void) { return g_fd6; }
int dns_gate_tcp_fd(void) { return g_tcp; }
void dns_gate_stop(void)
{
	for (int i = 0; i < g_nup; i++)
		close(g_upfd[i]);
	g_nup = 0;
	if (g_fd4 >= 0) close(g_fd4);
	if (g_fd6 >= 0) close(g_fd6);
	if (g_tcp >= 0) close(g_tcp);
	g_fd4 = g_fd6 = g_tcp = -1;
}

/* ---------- DNS message helpers ---------- */
static size_t name_parse(const uint8_t *m, size_t len, size_t off, char *out, size_t osz)
{
	size_t n = 0;
	int jumped = 0, guard = 0;
	size_t orig = off;
	while (off < len && guard++ < 128) {
		uint8_t l = m[off];
		if (!l) { if (!jumped) orig = off + 1; break; }
		if ((l & 0xc0) == 0xc0) {
			if (off + 1 >= len) return 0;
			size_t p = ((size_t)(l & 0x3f) << 8) | m[off + 1];
			if (!jumped) orig = off + 2;
			off = p;
			jumped = 1;
			continue;
		}
		if (l > 63) return 0;
		off++;
		if (off + l > len) return 0;
		if (n && n + 1 < osz) out[n++] = '.';
		if (n + l < osz) {
			memcpy(out + n, m + off, l);
			n += l;
		} else
			return 0;
		off += l;
	}
	out[n < osz ? n : osz - 1] = 0;
	for (char *p = out; *p; p++)
		if (*p >= 'A' && *p <= 'Z')
			*p += 32;
	return jumped ? orig : off + 1;
}

static int question_of(const uint8_t *m, size_t len, char *qname, uint16_t *qtype)
{
	if (len < 12)
		return 0;
	size_t off = name_parse(m, len, 12, qname, 192);
	if (!off || off + 4 > len)
		return 0;
	*qtype = (uint16_t)((m[off] << 8) | m[off + 1]);
	return 1;
}

static void reply_simple(const uint8_t *q, size_t qlen, uint8_t *buf, size_t *blen,
                         uint8_t rcode)
{
	size_t n = qlen < 12 ? qlen : 12;
	memcpy(buf, q, n);
	buf[2] = 0x81; /* QR + RD mirror */
	buf[3] = rcode;
	buf[4] = q[4]; buf[5] = q[5];   /* QDCOUNT echo */
	buf[6] = 0; buf[7] = 0;         /* answers 0 */
	buf[8] = 0; buf[9] = 0;
	buf[10] = 0; buf[11] = 0;
	*blen = n;
	/* append the question section as-is */
	if (qlen > 12) {
		size_t qs = qlen - 12;
		if (qs > DNS_MAX - n)
			qs = DNS_MAX - n;
		memcpy(buf + n, q + 12, qs);
		*blen = n + qs;
	}
}

/* walk answers; learn IPs; returns min TTL (or -1 none) */
static int learn_answers(const uint8_t *m, size_t len, uint32_t uid,
                         const char *qname, uint32_t rule_id, long long cap_ms)
{
	uint16_t ancount = (uint16_t)((m[6] << 8) | m[7]);
	size_t off = 12;
	int qd = (m[4] << 8) | m[5];
	for (int i = 0; i < qd; i++) {
		while (off < len && m[off]) {
			if ((m[off] & 0xc0) == 0xc0) { off += 2; goto qdone; }
			off += 1 + m[off];
		}
		off++;
qdone:
		off += 4;
	}
	int minttl = -1;
	for (int i = 0; i < ancount && off < len; i++) {
		/* name (compressed) */
		if ((m[off] & 0xc0) == 0xc0)
			off += 2;
		else
			while (off < len && m[off]) {
				if ((m[off] & 0xc0) == 0xc0) { off += 2; break; }
				off += 1 + m[off];
			}
		while (off < len && !m[off]) off++; /* safety */
		if (off + 10 > len)
			break;
		uint16_t type = (uint16_t)((m[off] << 8) | m[off + 1]);
		uint32_t ttl = ((uint32_t)m[off + 5] << 24) | ((uint32_t)m[off + 6] << 16) |
		             ((uint32_t)m[off + 7] << 8) | m[off + 8];
		uint16_t rdlen = (uint16_t)((m[off + 8] << 8) | m[off + 9]);
		(void)type; (void)ttl; (void)rdlen;
		off += 10;
		if (off + rdlen > len)
			break;
		if (type == 1 && rdlen == 4) {         /* A */
			long long exp = now_ms() +
				((long long)ttl < cap_ms / 1000 ? (long long)ttl * 1000 : cap_ms);
			bp_add_learn(uid, 4, m + off, 0, 0, exp, rule_id, 0);
			iphost_learn(4, m + off, qname,
			             ((long long)ttl < 86400 ? ttl : 86400) * 1000);
			if (minttl < 0 || (int)ttl < minttl)
				minttl = (int)ttl;
		} else if (type == 28 && rdlen == 16) { /* AAAA */
			long long exp = now_ms() +
				((long long)ttl < cap_ms / 1000 ? (long long)ttl * 1000 : cap_ms);
			bp_add_learn(uid, 6, m + off, 0, 0, exp, rule_id, 0);
			iphost_learn(6, m + off, qname,
			             ((long long)ttl < 86400 ? ttl : 86400) * 1000);
			if (minttl < 0 || (int)ttl < minttl)
				minttl = (int)ttl;
		}
		off += rdlen;
	}
	return minttl;
}

/* ---------- upstream forwarding ---------- */
static up_e *up_alloc(void)
{
	for (int i = 0; i < UP_N; i++)
		if (!ups[i].in_use)
			return &ups[i];
	long long oldest = LLONG_MAX;
	up_e *o = &ups[0];
	for (int i = 0; i < UP_N; i++)
		if (ups[i].sent_ms < oldest) { oldest = ups[i].sent_ms; o = &ups[i]; }
	return o;
}

static void forward(const uint8_t *q, size_t qlen, uint32_t uid, const char *qname,
                    uint16_t qtype, uint32_t rule_id)
{
	(void)rule_id;
	if (!g_nup)
		return;
	int srv = (int)(uid % (unsigned)g_nup);
	/* lazy connect (see parse_upstream) */
	int *connected = up_connected;
	if (g_upfd[srv] < 0) {
		int fam = g_upaddr[srv].ss_family;
		int fd = socket(fam, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd < 0)
			return;
		g_upfd[srv] = fd;
	}
	if (!connected[srv]) {
		socklen_t nl = g_upaddr[srv].ss_family == AF_INET ?
			sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
		if (connect(g_upfd[srv], (void *)&g_upaddr[srv], nl) < 0) {
			ng_log("dns: connect up: %s", strerror(errno));
			for (int r2 = 1; r2 < g_nup; r2++) {
				int cand = (srv + r2) % g_nup;
				nl = g_upaddr[cand].ss_family == AF_INET ?
					sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
				if (connect(g_upfd[cand], (void *)&g_upaddr[cand], nl) == 0) {
					connected[cand] = 1;
					srv = cand;
					break;
				}
			}
			if (!connected[srv]) {
				ng_log("dns: no upstream reachable yet");
				return;
			}
		} else {
			connected[srv] = 1;
		}
	}
	up_e *u = up_alloc();
	u->in_use = 1;
	u->gid = ++next_gid;
	u->orig_id = (uint16_t)((q[0] << 8) | q[1]);
	u->uid = uid;
	u->qtype = qtype;
	snprintf(u->qname, sizeof u->qname, "%s", qname);
	u->sent_ms = now_ms();
	u->srv = srv;
	uint8_t buf[DNS_MAX];
	memcpy(buf, q, qlen);
	buf[0] = u->gid >> 8;
	buf[1] = u->gid & 0xff;
	socklen_t sl = g_upaddr[srv].ss_family == AF_INET ?
	                sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
	(void)sl;
	if (send(g_upfd[srv], buf, qlen, MSG_DONTWAIT) < 0) {
		ng_log("dns: forward: %s", strerror(errno));
		return;
	}
}

static cache_e *cache_slot(const char *qname, uint16_t qtype)
{
	for (int i = 0; i < CACHE_N; i++)
		if (cache[i].rawlen && !strcasecmp(cache[i].qname, qname) &&
		    cache[i].qtype == qtype)
			return &cache[i];
	static int rr;
	for (int tries = 0; tries < CACHE_N; tries++) {
		int i = (rr++ + CACHE_N * 7) % CACHE_N;
		if (!cache[i].rawlen || cache[i].expires_ms < now_ms())
			return &cache[i];
	}
	int i = rr++ % CACHE_N;
	return &cache[i];
}

static void reply_to(int fd, const struct sockaddr *to, socklen_t tl,
                     const uint8_t *buf, size_t len)
{
	if (sendto(fd, buf, len, 0, to, tl) < 0 && errno != EAGAIN)
		ng_log("dns: reply: %s", strerror(errno));
}

static void cached_reply(const uint8_t *q, size_t qlen, int fd,
                         const struct sockaddr *to, socklen_t tl,
                         const cache_e *c, uint16_t qid)
{
	uint8_t buf[DNS_MAX];
	size_t n = c->rawlen < sizeof buf ? c->rawlen : sizeof buf;
	memcpy(buf, c->raw, n);
	buf[0] = qid >> 8;
	buf[1] = qid & 0xff;
	(void)q; (void)qlen;
	reply_to(fd, to, tl, buf, n);
}

/* process one query; fd/to = where to answer */
static void handle_query(const uint8_t *q, size_t qlen, uint32_t uid,
                         int fd, const struct sockaddr *to, socklen_t tl)
{
	char qname[192];
	uint16_t qtype;
	if (qlen < 12 || !question_of(q, qlen, qname, &qtype)) {
		ng_log("dns: malformed query len=%zu", qlen);
		return;
	}
	ng_log("dns: query from uid=%u %s", uid, qname);
	uint16_t qid = (uint16_t)((q[0] << 8) | q[1]);

	/* reverse and ARPA: always answer (captive portal sanity), pass */
	enum rule_action act = g_pol.app_default;
	uint32_t rule_id = 0;
	int matched = pol_match_dns(uid, qname, &act, &rule_id);
	/* A host rule "hit" means its name was resolved for a covered uid —
	 * count it here, where the match is certain, not only via later
	 * connects (which land on uid-attributed learned entries). */
	if (matched && rule_id)
		pol_note_hits(rule_id, 1);
	if (!matched && g_pol.dns_open_default)
		act = ACT_ALLOW; /* DNS to our gate is infrastructure, not data */
	if (!matched && g_pol.app_default == ACT_ASK && !g_pol.dns_open_default)
		act = ACT_ASK;
	if (!g_pol.mode_enforce)
		act = ACT_ALLOW; /* monitor: gate is a transparent forwarder */
	/* rich monitor record: the query itself, with our decision */
	{
		struct ng_event ev;
		memset(&ev, 0, sizeof ev);
		ev.ts_ns = (uint64_t)(now_ns() % 1000000000000LL);
		ev.uid = uid;
		ev.reason = 6 /* NG_EV_DNSQ */;
		ev.fam = 4;
		ev.proto = 17;
		ev.dport = 53;
		ev.rule_id = rule_id;
		mon_push(&ev);
		mon_note_payload(uid, qname, q, (uint16_t)qlen);
	}

	if (act == ACT_DENY) {
		uint8_t buf[DNS_MAX];
		size_t bl;
		reply_simple(q, qlen, buf, &bl, 5);
		reply_to(fd, to, tl, buf, bl);
		return;
	}

	/* cache? */
	cache_e *c = NULL;
	for (int i = 0; i < CACHE_N; i++) {
		if (cache[i].rawlen && !strcasecmp(cache[i].qname, qname) &&
		    cache[i].qtype == qtype && cache[i].expires_ms > now_ms()) {
			c = &cache[i];
			break;
		}
	}
	if (c && c->up_idx < 0) { /* completed */
		cached_reply(q, qlen, fd, to, tl, c, qid);
		return;
	}

	if (act == ACT_ALLOW) {
		forward(q, qlen, uid, qname, qtype, rule_id);
		if (!c) {
			c = cache_slot(qname, qtype);
			snprintf(c->qname, sizeof c->qname, "%s", qname);
			c->qtype = qtype;
			c->rawlen = 0;
			c->expires_ms = now_ms() + 10000;
			c->up_idx = -1;
		}
		if (c->up_idx < 0) {
			/* placeholder entry pending upstream; reuse the hold slot path
			 * for reply so the *querying* uid gets the answer */
		}
	}

	/* ask: hold the client query with a prompt */
	{
		hold_e *h = NULL;
		for (int i = 0; i < HOLD_N; i++)
			if (!holds[i].in_use) { h = &holds[i]; break; }
		if (!h)
			h = &holds[0];
		h->in_use = 1;
		h->pid = 0;
		snprintf(h->qname, sizeof h->qname, "%s", qname);
		h->qtype = qtype;
		h->uid = uid;
		h->created_ms = now_ms();
		memcpy(&h->cli, to, tl);
		h->clilen = tl;
		h->qlen = qlen < DNS_MAX ? qlen : DNS_MAX;
		memcpy(h->qbuf, q, h->qlen);
		const char *pkg = pol_pkg_of_uid(uid);
		(void)pkg;
		if (act == ACT_ASK) {
			(void)pkg;
			prompt_new(uid, qname, qtype == 28 ? "AAAA" : "A", &h->pid);
		}
	}
}

void dns_gate_handle_udp(int fd, int fam)
{
	uint8_t buf[DNS_MAX];
	uint8_t cbuf[128];
	struct sockaddr_in6 from;
	struct msghdr mh;
	struct iovec iov = { buf, sizeof buf };
	memset(&mh, 0, sizeof mh);
	mh.msg_name = &from;
	mh.msg_namelen = sizeof from;
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = cbuf;
	mh.msg_controllen = sizeof cbuf;
	ssize_t n = recvmsg(fd, &mh, 0);
	if (n < 12)
		return;
	uint32_t fwm = 0, uid = 0xffffffffu;
	for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm;
	     cm = CMSG_NXTHDR(&mh, cm)) {
		if ((cm->cmsg_level == IPPROTO_IP || cm->cmsg_level == IPPROTO_IPV6) &&
		    (cm->cmsg_type == IP_RECVFWMARK || cm->cmsg_type == IPV6_RECVFWMARK)) {
			memcpy(&fwm, CMSG_DATA(cm), sizeof fwm);
		}
	}
	(void)fwm;
	/* eBPF egress records src-port -> uid for redirected app DNS */
	struct sockaddr *sa = mh.msg_name;
	uint16_t sp_h = 0;
	if (sa)
		sp_h = ntohs(sa->sa_family == AF_INET ?
		             ((struct sockaddr_in *)sa)->sin_port :
		             ((struct sockaddr_in6 *)sa)->sin6_port);
	struct ng_port_owner po;
	uint32_t pkey = sp_h;
	if (bp_get("dns_port", &pkey, &po) == 0)
		uid = po.uid;
	if (uid == 0xffffffffu && NG_IS_MARK(fwm))
		uid = NG_UID_OF_MARK(fwm);
	handle_query(buf, (size_t)n, uid == 0xffffffffu ? 0 : uid,
	             fd, mh.msg_name, mh.msg_namelen);
}

void dns_upstream_readable(int idx)
{
	uint8_t buf[DNS_MAX];
	struct sockaddr_storage from;
	socklen_t fl = sizeof from;
	ssize_t n = recvfrom(g_upfd[idx], buf, sizeof buf, 0, (void *)&from, &fl);
	if (n == 0 || (n < 0 && (errno == ENOTCONN || errno == ESHUTDOWN))) {
		/* transport gone (radio teardown): EPOLLHUP is level-hot and
		 * cannot be masked off — close the fd so the loop stops seeing
		 * it; forward() reopens and the serve tick re-registers. */
		close(g_upfd[idx]);
		g_upfd[idx] = -1;
		up_connected[idx] = 0;
		ng_log("dns: upstream %d gone, will reopen on next query", idx);
		return;
	}
	if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNREFUSED)) {
		/* hard errors on connected UDP (e.g. ICMP unreachable across a
		 * wifi flap) live in the error queue; EPOLLERR stays level-hot
		 * until drained — drain it or the loop spins at 100% CPU. */
		uint8_t ebuf[128];
		struct msghdr em;
		struct iovec eiov = { ebuf, sizeof ebuf };
		memset(&em, 0, sizeof em);
		em.msg_iov = &eiov;
		em.msg_iovlen = 1;
		while (recvmsg(g_upfd[idx], &em, MSG_ERRQUEUE) >= 0)
			;
		return;
	}
	if (n < 12)
		return;
	uint16_t gid = (uint16_t)((buf[0] << 8) | buf[1]);
	up_e *u = NULL;
	for (int i = 0; i < UP_N; i++)
		if (ups[i].in_use && ups[i].gid == gid) { u = &ups[i]; break; }
	if (!u)
		return;
	char qname[192];
	uint16_t qtype;
	if (!question_of(buf, (size_t)n, qname, &qtype)) {
		u->in_use = 0;
		return;
	}
	uint8_t raw[DNS_MAX];
	memcpy(raw, buf, (size_t)n);
	raw[0] = u->orig_id >> 8;
	raw[1] = u->orig_id & 0xff;
	cache_e *c = cache_slot(qname, qtype);
	snprintf(c->qname, sizeof c->qname, "%s", qname);
	c->qtype = qtype;
	size_t cp = (size_t)n < sizeof c->raw ? (size_t)n : sizeof c->raw;
	memcpy(c->raw, raw, cp);
	c->rawlen = cp;
	c->up_idx = -1;
	int min_ttl = learn_answers(raw, cp, u->uid, qname, 0,
	                            g_pol.cache_ttl_floor * 1000 > 3600000 ? 3600000 :
	                            g_pol.cache_ttl_floor * 1000 ? 86400000 : 300000);
	if (min_ttl < 0)
		min_ttl = (int)g_pol.cache_ttl_floor;
	c->expires_ms = now_ms() + min_ttl * 1000LL;
	/* answer every hold/pending query waiting on this name+type, and any
	 * direct client of the allow path that is still holding in UDP-less
	 * clients: simplest is to reply to holds; plain allow-path clients
	 * retried via bionic timeout get the now-cached answer. */
	for (int i = 0; i < HOLD_N; i++) {
		hold_e *h = &holds[i];
		if (!h->in_use)
			continue;
		if (strcasecmp(h->qname, qname) || h->qtype != qtype)
			continue;
		cached_reply((uint8_t *)h->qbuf, h->qlen, g_fd4,
		               (void *)&h->cli, h->clilen, c,
		               (uint16_t)((h->qbuf[0] << 8) | h->qbuf[1]));
		h->in_use = 0;
	}
	u->in_use = 0;
}

/* prompt decision: allow -> forward + (answer on arrival); deny -> REFUSED */
void dns_prompt_decided(uint32_t prompt_id, int allow)
{
	for (int i = 0; i < HOLD_N; i++) {
		hold_e *h = &holds[i];
		if (!h->in_use || h->pid != prompt_id)
			continue;
		if (allow) {
			forward((uint8_t *)h->qbuf, h->qlen, h->uid, h->qname, h->qtype, 0);
			/* keep hold: upstream reply will answer it; timeout may REFUSE */
		} else {
			uint8_t buf[DNS_MAX];
			size_t bl;
			reply_simple((uint8_t *)h->qbuf, h->qlen, buf, &bl, 5);
			reply_to(g_fd4, (void *)&h->cli, h->clilen, buf, bl);
			h->in_use = 0;
		}
	}
}

void dns_tick(void)
{
	long long now = now_ms();
	for (int i = 0; i < HOLD_N; i++) {
		hold_e *h = &holds[i];
		if (!h->in_use)
			continue;
		int decided = 0;
		long long created = 0;
		if (!prompt_get(h->pid, &decided, &created))
			continue; /* unknown */
		if (decided) {
			dns_prompt_decided(h->pid, decided == 1);
			if (decided == 2)
				continue; /* cleared there */
			/* allow: wait for upstream or timeout below */
		}
		if (now - h->created_ms > g_pol.prompt_timeout_ms) {
			uint8_t buf[DNS_MAX];
			size_t bl;
			reply_simple((uint8_t *)h->qbuf, h->qlen, buf, &bl,
			             g_pol.on_timeout_allow ? 2 : 5);
			reply_to(g_fd4, (void *)&h->cli, h->clilen, buf, bl);
			h->in_use = 0;
		}
	}
	for (int i = 0; i < UP_N; i++) {
		up_e *u = &ups[i];
		if (u->in_use && now - u->sent_ms > 4000) {
			/* retry once on the next server, then drop */
			u->sent_ms = now;
			u->srv = (u->srv + 1) % g_nup;
		}
	}
	prompts_expire(g_pol.prompt_timeout_ms, g_pol.on_timeout_allow);
}

int dns_upstream_fd(int i)
{
	return i < g_nup ? g_upfd[i] : -1;
}

/* ---------- TCP gate (synchronous, small) ---------- */
#include <poll.h>

void dns_gate_handle_tcp(int fd)
{
	int c = accept4(fd, NULL, NULL, SOCK_CLOEXEC);
	if (c < 0)
		return;
	struct timeval tv = { .tv_sec = 3 };
	setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
	uint8_t lenb[2], q[DNS_MAX], ans[DNS_MAX + 2];
	ssize_t r = recv(c, lenb, 2, MSG_WAITALL);
	if (r != 2) { close(c); return; }
	size_t want = (size_t)((lenb[0] << 8) | lenb[1]);
	if (want < 12 || want > DNS_MAX) { close(c); return; }
	r = recv(c, q, want, MSG_WAITALL);
	if (r < 12) { close(c); return; }
	char qname[192];
	uint16_t qtype;
	if (!question_of(q, (size_t)r, qname, &qtype)) { close(c); return; }

	/* TCP peers arrive connected: uid via cookie-less best effort */
	enum rule_action act = g_pol.app_default;
	uint32_t rule_id = 0;
	pol_match_dns(0, qname, &act, &rule_id); /* netd-forwarded TCP: uid 0 */

	size_t bl;
	uint8_t *rp = ans + 2;
	int served = 0;
	if (act == ACT_ALLOW) {
		for (int i = 0; i < CACHE_N; i++)
			if (cache[i].rawlen && !strcasecmp(cache[i].qname, qname) &&
			    cache[i].qtype == qtype && cache[i].expires_ms > now_ms()) {
				memcpy(rp, cache[i].raw, cache[i].rawlen);
				bl = cache[i].rawlen;
				rp[0] = q[0]; rp[1] = q[1];
				served = 1;
				break;
			}
	}
	if (!served) {
		reply_simple(q, (size_t)r, rp, &bl, act == ACT_ALLOW ? 2 : 5);
	}
	ans[0] = (uint8_t)(bl >> 8);
	ans[1] = (uint8_t)bl;
	send(c, ans, bl + 2, 0);
	close(c);
}
