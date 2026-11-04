/* SPDX-License-Identifier: GPL-2.0
 * mon.c — monitor: ring-buffer events -> capped feed + JSONL log,
 * ip->host learning for enrichment, prompt (ask) queue.
 */
#include "ng.h"
#include <unistd.h>
#define NG_EV_DNSQ 6 /* userspace-only reason: gate-observed DNS query */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <limits.h>

static mon_evt ring[NG_EVT_RING_CAP];
static int ring_head, ring_count;
static long long evt_seq;
static int dirty_file;

/* boot-time offset to translate monotonic ns -> wall */
static long long mono_to_wall_ms;
static void init_wall(void)
{
	static int done;
	if (done)
		return;
	struct timespec m, r;
	clock_gettime(CLOCK_MONOTONIC, &m);
	clock_gettime(CLOCK_REALTIME, &r);
	mono_to_wall_ms = (long long)r.tv_sec * 1000 + r.tv_nsec / 1000000 -
	                    ((long long)m.tv_sec * 1000 + m.tv_nsec / 1000000);
	done = 1;
}

void mon_init(void) { init_wall(); }

/* ---- ip -> host ---- */
typedef struct {
	int fam;
	uint8_t addr[16];
	char host[192];
	long long expires_ms;
} iphost_e;
static iphost_e iphost[1024];
static int n_iphost;

void iphost_learn(int fam, const void *addr, const char *host, long long ttl_ms)
{
	if (!host || !host[0])
		return;
	for (int i = 0; i < n_iphost; i++) {
		if (iphost[i].fam == fam &&
		    !memcmp(iphost[i].addr, addr, fam == 4 ? 4 : 16)) {
			if (iphost[i].expires_ms < now_ms() + ttl_ms)
				iphost[i].expires_ms = now_ms() + ttl_ms;
			return; /* first-seen host wins; churn not worth it */
		}
	}
	iphost_e *e;
	if (n_iphost < (int)(sizeof iphost / sizeof iphost[0])) {
		e = &iphost[n_iphost++];
	} else {
		long long min = LLONG_MAX;
		e = &iphost[0];
		for (int i = 0; i < n_iphost; i++)
			if (iphost[i].expires_ms < min) { min = iphost[i].expires_ms; e = &iphost[i]; }
	}
	memset(e, 0, sizeof *e);
	e->fam = fam;
	memcpy(e->addr, addr, fam == 4 ? 4 : 16);
	snprintf(e->host, sizeof e->host, "%s", host);
	e->expires_ms = now_ms() + ttl_ms;
}

const char *iphost_lookup(int fam, const void *addr)
{
	for (int i = 0; i < n_iphost; i++) {
		if (iphost[i].expires_ms < now_ms())
			continue;
		if (iphost[i].fam == fam &&
		    !memcmp(iphost[i].addr, addr, fam == 4 ? 4 : 16))
			return iphost[i].host;
	}
	return NULL;
}

/* ---- events ---- */
void mon_push(const struct ng_event *e)
{
	init_wall();
	mon_evt *m = &ring[ring_head];
	ring_head = (ring_head + 1) % NG_EVT_RING_CAP;
	if (ring_count < NG_EVT_RING_CAP)
		ring_count++;
	memset(m, 0, sizeof *m);
	m->ts_ms = mono_to_wall_ms +
	           (long long)(e->ts_ns % 1000000000000LL) / 1000000LL;
	/* ts_ns is monotonic ns; simpler: recompute from now (we are polled soon
	 * after the event) minus a fudge — accurate enough for a UI feed */
	m->ts_ms = now_ms();
	m->uid = e->uid;
	m->pid = e->pid;
	m->rule_id = e->rule_id;
	m->reason = e->reason;
	m->fam = e->fam;
	m->proto = e->proto;
	m->dport = e->dport;
	memcpy(m->comm, e->comm, 16);
	m->comm[15] = 0;
	const void *addr = e->fam == 4 ? (const void *)&e->daddr4 : (const void *)e->daddr6;
	iphost_lookup(e->fam, addr); /* touch for host name */
	const char *h = iphost_lookup(e->fam, addr);
	if (h)
		snprintf(m->host, sizeof m->host, "%s", h);
	if (e->fam == 4)
		ip4str(e->daddr4, m->ipstr);
	else
		ip6str(e->daddr6, m->ipstr);
	const char *pkg = pol_pkg_of_uid(e->uid);
	if (pkg)
		snprintf(m->pkg, sizeof m->pkg, "%s", pkg);
	else if (e->uid < 10000)
		snprintf(m->pkg, sizeof m->pkg, "uid:%u", e->uid);
	evt_seq++;
	dirty_file = 1;
}

static const char *reason2s(uint8_t r)
{
	switch (r) {
	case NG_EV_ALLOW:   return "allow";
	case NG_EV_DENY:    return "deny";
	case NG_EV_REDIR:   return "dns";
	case NG_EV_EXEMPT:  return "exempt";
	case NG_EV_MONITOR: return "watch";
	case NG_EV_DNSQ:    return "dnsq";
	default:            return "?";
	}
}

void mon_json(sbuf *o, long long since_ms, int limit)
{
	sb_printf(o, "{\"seq\":%lld,\"events\":[", evt_seq);
	int n = 0, first = 1;
	/* walk oldest->newest */
	int start = (ring_head - ring_count + NG_EVT_RING_CAP * 2) % NG_EVT_RING_CAP;
	for (int i = 0; i < ring_count && n < limit; i++) {
		mon_evt *m = &ring[(start + i) % NG_EVT_RING_CAP];
		if (m->ts_ms <= since_ms)
			continue;
		char *ph = NULL;
		if (m->pay_len) {
			ph = malloc(4 + (size_t)m->pay_len * 2 + 1);
			int p2 = sprintf(ph, ",\"pay\":\"");
			for (int x = 0; x < m->pay_len; x++)
				p2 += sprintf(ph + p2, "%02x", m->pay[x]);
			sprintf(ph + p2, "\"");
		}
		sb_printf(o, "%s{\"ts\":%lld,\"uid\":%u,\"pid\":%u,\"pkg\":\"%s\","
		          "\"comm\":\"",
		          first ? "" : ",", m->ts_ms, m->uid, m->pid, m->pkg);
		sb_putsz(o, m->comm);
		sb_printf(o, "\",\"host\":\"%s\",\"ip\":\"%s\",\"fam\":%u,"
		          "\"proto\":%u,\"port\":%u,\"reason\":\"%s\",\"rule_id\":%u%s}",
		          m->host, m->ipstr, m->fam, m->proto, m->dport,
		          reason2s(m->reason), m->rule_id, ph ? ph : "");
		if (ph)
			free(ph);
		first = 0;
		n++;
	}
	sb_puts(o, "]}");
}

void mon_flush_file(const char *path)
{
	if (!dirty_file)
		return;
	dirty_file = 0;
	FILE *f = fopen(path, "a");
	if (!f)
		return;
	int start = (ring_head - 64 + NG_EVT_RING_CAP * 2) % NG_EVT_RING_CAP;
	int cnt = ring_count < 64 ? ring_count : 64;
	for (int i = 0; i < cnt; i++) {
		mon_evt *m = &ring[(start + i) % NG_EVT_RING_CAP];
		fprintf(f, "%lld %u %u %s %s:%u %s %u %s\n", m->ts_ms, m->uid,
		        m->pid, m->pkg, m->ipstr, m->dport, m->host, m->reason,
		        m->comm);
	}
	fclose(f);
}

void mon_stats_json(sbuf *o)
{
	sb_puts(o, "{\"uids\":[");
	uint32_t uid = 0;
	int first = 1;
	struct ng_stats st;
	/* iterate stats map */
	uint8_t key[4], nk[4];
	int have = bp_next("stats", NULL, nk) == 0;
	while (have) {
		memcpy(key, nk, 4);
		if (bp_get("stats", key, &st) == 0) {
			const char *pkg = pol_pkg_of_uid(*(uint32_t *)key);
			sb_printf(o, "%s{\"uid\":%u,\"pkg\":\"%s\",\"allowed\":%llu,"
			          "\"denied\":%llu,\"redirected\":%llu}",
			          first ? "" : ",", *(uint32_t *)key,
			          pkg ? pkg : "",
			          (unsigned long long)st.allowed,
			          (unsigned long long)st.denied,
			          (unsigned long long)st.redirected);
			first = 0;
		}
		have = bp_next("stats", key, nk) == 0;
		uid++;
		if (uid > 65536)
			break;
	}
	sb_puts(o, "]}");
}

/* ---- prompts ---- */
static prompt *p_list;
static uint32_t p_next = 1;

void prompt_new(uint32_t uid, const char *host, const char *qtype, uint32_t *pid_out)
{
	for (prompt *p = p_list; p; p = p->next)
		if (p->uid == uid && !strcmp(p->host, host) && !p->decided) {
			*pid_out = p->id;
			return; /* single prompt per (uid,host) */
		}
	prompt *p = calloc(1, sizeof *p);
	p->id = p_next++;
	p->created_ms = now_ms();
	p->uid = uid;
	snprintf(p->host, sizeof p->host, "%s", host);
	snprintf(p->qtype, sizeof p->qtype, "%s", qtype);
	const char *pkg = pol_pkg_of_uid(uid);
	if (pkg)
		snprintf(p->pkg, sizeof p->pkg, "%s", pkg);
	p->next = p_list;
	p_list = p;
	*pid_out = p->id;
}

int prompt_get(uint32_t id, int *decided, long long *created)
{
	for (prompt *p = p_list; p; p = p->next)
		if (p->id == id) {
			*decided = p->decided;
			*created = p->created_ms;
			return 1;
		}
	return 0;
}

void prompt_answer(uint32_t id, int allow)
{
	for (prompt *p = p_list; p; p = p->next)
		if (p->id == id) {
			p->decided = allow ? 1 : 2;
			return;
		}
}

void prompts_expire(int timeout_ms, int allow_on_timeout)
{
	long long now = now_ms();
	prompt **pp = &p_list;
	while (*pp) {
		prompt *p = *pp;
		int expired = 0;
		if (!p->decided && now - p->created_ms > timeout_ms) {
			p->decided = allow_on_timeout ? 1 : 2;
			dns_prompt_decided(p->id, p->decided == 1);
			expired = 0; /* keep for UI to show resolved briefly? drop */
		}
		if (p->decided && now - p->created_ms > timeout_ms + 15000)
			expired = 1;
		if (expired) {
			*pp = p->next;
			free(p);
		} else
			pp = &p->next;
	}
}

void mon_prompts_json(sbuf *o)
{
	long long now = now_ms();
	sb_puts(o, "{\"prompts\":[");
	int first = 1;
	for (prompt *p = p_list; p; p = p->next) {
		if (p->decided)
			continue;
		sb_printf(o, "%s{\"id\":%u,\"uid\":%u,\"pkg\":\"%s\",\"host\":\"%s\","
		          "\"qtype\":\"%s\",\"age_ms\":%lld}",
		          first ? "" : ",", p->id, p->uid, p->pkg, p->host, p->qtype,
		          now - p->created_ms);
		first = 0;
	}
	sb_puts(o, "]}");
}

void dns_prompt_decided(uint32_t prompt_id, int allow);

/* ---- per-app aggregation over the event ring ---- */
typedef struct {
	uint32_t uid;
	int n, denied, allowed;
	long long last_ms;
	char pkg[128], comm[16];
	struct { char name[160]; int cnt; } top[6];
} agg_e;
static agg_e aggs[128];

static void agg_bump(agg_e *a, const mon_evt *m)
{
	a->n++;
	if (m->reason == NG_EV_DENY) a->denied++;
	if (m->reason == NG_EV_ALLOW || m->reason == NG_EV_MONITOR) a->allowed++;
	if (m->ts_ms > a->last_ms) a->last_ms = m->ts_ms;
	const char *nm = m->host[0] ? m->host : m->ipstr;
	if (!nm[0])
		return;
	for (int i = 0; i < 6; i++) {
		if (!a->top[i].cnt) {
			snprintf(a->top[i].name, sizeof a->top[i].name, "%s/%u", nm, m->dport);
			a->top[i].cnt = 1;
			return;
		}
		if (!strncmp(a->top[i].name, nm, 150)) { a->top[i].cnt++; return; }
	}
	/* full: replace the weakest */
	int w = 0;
	for (int i = 1; i < 6; i++) if (a->top[i].cnt < a->top[w].cnt) w = i;
	snprintf(a->top[w].name, sizeof a->top[w].name, "%s/%u", nm, m->dport);
	a->top[w].cnt = 1;
}

void mon_agg_json(sbuf *o, long long since_ms)
{
	memset(aggs, 0, sizeof aggs);
	int start = (ring_head - ring_count + NG_EVT_RING_CAP) % NG_EVT_RING_CAP;
	for (int i = 0; i < ring_count; i++) {
		mon_evt *m = &ring[(start + i) % NG_EVT_RING_CAP];
		if (m->ts_ms < since_ms)
			continue;
		agg_e *a = NULL;
		int free_slot = -1;
		for (int k = 0; k < 128; k++) {
			if (aggs[k].n && aggs[k].uid == m->uid) { a = &aggs[k]; break; }
			if (free_slot < 0 && !aggs[k].n) free_slot = k;
		}
		if (!a) {
			if (free_slot < 0)
				continue;
			a = &aggs[free_slot];
			a->uid = m->uid;
			const char *pkg = m->pkg[0] ? m->pkg : pol_pkg_of_uid(m->uid);
			snprintf(a->pkg, sizeof a->pkg, "%s", pkg ? pkg : m->comm);
			snprintf(a->comm, sizeof a->comm, "%s", m->comm);
		}
		agg_bump(a, m);
	}
	for (int i = 0; i < 128; i++)
		for (int j = i + 1; j < 128; j++)
			if (aggs[j].n && (!aggs[i].n || aggs[j].last_ms > aggs[i].last_ms)) {
				agg_e t = aggs[i];
				aggs[i] = aggs[j];
				aggs[j] = t;
			}
	sb_puts(o, "{\"aggs\":[");
	for (int i = 0; i < 128 && aggs[i].n; i++) {
		agg_e *a = &aggs[i];
		sb_printf(o, "%s{\"uid\":%u,\"pkg\":\"", i ? "," : "", a->uid);
		sb_putsz(o, a->pkg[0] ? a->pkg : a->comm);
		sb_puts(o, "\",\"comm\":\"");
		sb_putsz(o, a->comm);
		sb_printf(o, "\",\"n\":%d,\"denied\":%d,\"allowed\":%d,\"last_ms\":%lld,"
		           "\"top\":[", a->n, a->denied, a->allowed, a->last_ms);
		for (int k = 0; k < 6 && a->top[k].cnt; k++) {
			sb_printf(o, "%s{\"d\":\"", k ? "," : "");
			sb_putsz(o, a->top[k].name);
			sb_printf(o, "\",\"c\":%d}", a->top[k].cnt);
		}
		sb_puts(o, "]}");
	}
	sb_puts(o, "]}");
}

void mon_note_payload(uint32_t uid, const char *host, const uint8_t *pay,
                      uint16_t len)
{
	if (len > 76)
		len = 76;
	for (int i = 0; i < ring_count; i++) {
		int idx = (ring_head - 1 - i + NG_EVT_RING_CAP * 2) % NG_EVT_RING_CAP;
		mon_evt *m = &ring[idx];
		if (m->uid == uid && (!host[0] || !m->host[0] ||
		                      !strcasecmp(m->host, host)) && !m->pay_len) {
			if (!m->host[0] && host[0])
				snprintf(m->host, sizeof m->host, "%s", host);
			memcpy(m->pay, pay, len);
			m->pay_len = len;
			return;
		}
	}
}

void mon_clear(void)
{
	memset(ring, 0, sizeof ring);
	memset(aggs, 0, sizeof aggs);
	memset(iphost, 0, sizeof iphost);
	ring_head = ring_count = 0;
	evt_seq = 0;
	dirty_file = 0;
	n_iphost = 0;
	prompt *pp2 = p_list;
	while (pp2) {
		prompt *nx = pp2->next;
		free(pp2);
		pp2 = nx;
	}
	p_list = NULL;
	truncate(NG_MONITOR_LOG, 0);
}
