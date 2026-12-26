/* SPDX-License-Identifier: GPL-2.0
 * mon.c — monitor: BPF events + gate DNS queries -> capped feed, JSONL
 * log and per-app history; ip->host memory for enrichment; ask prompts.
 */
#include "ng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>

static mon_evt ring[NG_EVT_RING_CAP];
static int ring_head, ring_count;
static long long evt_seq;   /* events ever pushed */
static long long flushed_seq;

void mon_init(void) {}

/* ---- ip -> host ----
 * Keyed by (uid, address): one CDN address serves many names, and the name
 * this app resolved is the one worth showing for this app's connection. */
#define IPHOST_N 4096
typedef struct {
	uint32_t uid;
	int fam;
	uint8_t addr[16];
	char host[160];
	long long expires_ms;
} iphost_e;
static iphost_e iphost[IPHOST_N];
static int n_iphost;

void iphost_learn(uint32_t uid, int fam, const void *addr, const char *host,
                  long long ttl_ms)
{
	if (!host || !host[0])
		return;
	long long now = now_ms();
	size_t al = fam == 4 ? 4 : 16;
	iphost_e *e = NULL, *victim = NULL;
	for (int i = 0; i < n_iphost; i++) {
		iphost_e *x = &iphost[i];
		if (x->uid == uid && x->fam == fam && !memcmp(x->addr, addr, al)) {
			e = x;
			break;
		}
		if (!victim || x->expires_ms < victim->expires_ms)
			victim = x;
	}
	if (!e) {
		if (n_iphost < IPHOST_N)
			e = &iphost[n_iphost++];
		else
			e = victim;
		memset(e, 0, sizeof *e);
		e->uid = uid;
		e->fam = fam;
		memcpy(e->addr, addr, al);
	}
	snprintf(e->host, sizeof e->host, "%s", host); /* latest name wins */
	if (e->expires_ms < now + ttl_ms)
		e->expires_ms = now + ttl_ms;
}

const char *iphost_lookup(uint32_t uid, int fam, const void *addr)
{
	long long now = now_ms();
	size_t al = fam == 4 ? 4 : 16;
	const char *any = NULL;
	for (int i = 0; i < n_iphost; i++) {
		iphost_e *x = &iphost[i];
		if (x->fam != fam || x->expires_ms < now || memcmp(x->addr, addr, al))
			continue;
		if (x->uid == uid)
			return x->host;
		if (!any)
			any = x->host;
	}
	return any;
}

void iphost_foreach(uint32_t uid_filter, iphost_cb cb, void *ctx)
{
	long long now = now_ms();
	for (int i = 0; i < n_iphost; i++)
		if (iphost[i].expires_ms > now &&
		    ng_uid_match(iphost[i].uid, uid_filter))
			cb(iphost[i].uid, iphost[i].host, iphost[i].fam,
			   iphost[i].addr, (iphost[i].expires_ms - now) / 1000, ctx);
}

/* ---- events ---- */
const char *mon_reason_name(uint8_t r)
{
	switch (r) {
	case NG_EV_ALLOW:   return "allow";
	case NG_EV_DENY:    return "deny";
	case NG_EV_REDIR:   return "redirect";
	case NG_EV_EXEMPT:  return "exempt";
	case NG_EV_MONITOR: return "monitor";
	case NG_EV_DNSQ:    return "dnsq";
	default:            return "?";
	}
}

static mon_evt *ring_next(void)
{
	mon_evt *m = &ring[ring_head];
	ring_head = (ring_head + 1) % NG_EVT_RING_CAP;
	if (ring_count < NG_EVT_RING_CAP)
		ring_count++;
	memset(m, 0, sizeof *m);
	evt_seq++;
	return m;
}

void mon_push(const struct ng_event *e)
{
	mon_evt *m = ring_next();
	long long age_ms = (now_ns() - (long long)e->ts_ns) / 1000000LL;
	if (age_ms < 0 || age_ms > 600000)
		age_ms = 0;
	m->ts_ms = now_ms() - age_ms;
	m->uid = e->uid;
	m->pid = e->pid;
	m->rule_id = e->rule_id;
	m->reason = e->reason;
	m->fam = e->fam;
	m->proto = e->proto;
	m->sub = e->sub;
	m->dport = e->dport;
	memcpy(m->comm, e->comm, 16);
	m->comm[15] = 0;
	const void *addr = e->fam == 4 ? (const void *)&e->daddr4 : (const void *)e->daddr6;
	const char *h = iphost_lookup(e->uid, e->fam, addr);
	if (h)
		snprintf(m->host, sizeof m->host, "%s", h);
	if (e->fam == 4)
		ip4str(e->daddr4, m->ipstr);
	else
		ip6str(e->daddr6, m->ipstr);
	pol_name_of_uid(e->uid, m->pkg, sizeof m->pkg);
	if (e->reason == NG_EV_ALLOW || e->reason == NG_EV_DENY ||
	    e->reason == NG_EV_MONITOR)
		hist_note(e->uid, m->host, e->fam, addr, e->proto, e->dport,
		          e->reason != NG_EV_DENY, HK_CONN, e->rule_id);
	if (e->reason == NG_EV_DENY && !e->rule_id)
		comp_note(e->uid, m->host, m->ipstr, 0);
}

void mon_push_dns(uint32_t uid, const char *qname, uint16_t qtype, int verdict,
                  uint32_t rule_id, const uint8_t *q, size_t qlen)
{
	mon_evt *m = ring_next();
	m->ts_ms = now_ms();
	m->uid = uid;
	m->rule_id = rule_id;
	m->reason = NG_EV_DNSQ;
	m->sub = (uint8_t)verdict;
	m->fam = 4;
	m->proto = 17;
	m->dport = 53;
	m->qtype = qtype;
	snprintf(m->host, sizeof m->host, "%s", qname);
	if (uid == NG_UID_NONE)
		snprintf(m->pkg, sizeof m->pkg, "unknown");
	else
		pol_name_of_uid(uid, m->pkg, sizeof m->pkg);
	if (q && qlen) {
		m->pay_len = (uint16_t)(qlen > sizeof m->pay ? sizeof m->pay : qlen);
		memcpy(m->pay, q, m->pay_len);
	}
	if (uid != NG_UID_NONE)
		hist_note(uid, qname, 0, NULL, 17, 53, verdict != NG_DNS_REFUSE,
		          HK_DNS, rule_id);
	if (verdict == NG_DNS_ASK || (verdict == NG_DNS_REFUSE && !rule_id))
		comp_note(uid, qname, NULL, verdict == NG_DNS_ASK);
}

static void evt_json(sbuf *o, const mon_evt *m)
{
	sb_printf(o, "{\"ts\":%lld,\"uid\":%u,\"pid\":%u,\"pkg\":\"",
	          m->ts_ms, m->uid, m->pid);
	sb_putsz(o, m->pkg);
	sb_puts(o, "\",\"comm\":\"");
	sb_putsz(o, m->comm);
	sb_puts(o, "\",\"host\":\"");
	sb_putsz(o, m->host);
	sb_printf(o, "\",\"ip\":\"%s\",\"fam\":%u,\"proto\":%u,\"port\":%u,"
	             "\"reason\":\"%s\",\"rule_id\":%u",
	          m->ipstr, m->fam, m->proto, m->dport,
	          mon_reason_name(m->reason), m->rule_id);
	if (m->reason == NG_EV_DNSQ)
		sb_printf(o, ",\"dns\":\"%s\",\"qtype\":%u",
		          dns_verdict_name(m->sub), m->qtype);
	if (m->pay_len) {
		sb_puts(o, ",\"pay\":\"");
		for (int x = 0; x < m->pay_len; x++)
			sb_printf(o, "%02x", m->pay[x]);
		sb_puts(o, "\"");
	}
	sb_puts(o, "}");
}

static int evt_match(const mon_evt *m, long long since_ms, uint32_t uid_filter)
{
	return m->ts_ms > since_ms && ng_uid_match(m->uid, uid_filter) &&
	       (uid_filter == NG_UID_NONE || !m->former);
}

/* the newest `limit` matching events, emitted oldest -> newest */
void mon_json(sbuf *o, long long since_ms, int limit, uint32_t uid_filter)
{
	int start = (ring_head - ring_count + NG_EVT_RING_CAP) % NG_EVT_RING_CAP;
	int total = 0;
	for (int i = 0; i < ring_count; i++)
		total += evt_match(&ring[(start + i) % NG_EVT_RING_CAP], since_ms,
		                   uid_filter);
	int skip = total > limit ? total - limit : 0;
	int first = 1;
	sb_printf(o, "{\"seq\":%lld,\"events\":[", evt_seq);
	for (int i = 0; i < ring_count; i++) {
		mon_evt *m = &ring[(start + i) % NG_EVT_RING_CAP];
		if (!evt_match(m, since_ms, uid_filter))
			continue;
		if (skip) {
			skip--;
			continue;
		}
		if (!first)
			sb_puts(o, ",");
		first = 0;
		evt_json(o, m);
	}
	sb_puts(o, "]}");
}

/* append events not yet written, as JSON lines; rotate at 4 MiB */
void mon_flush_file(const char *path)
{
	long long pending = evt_seq - flushed_seq;
	if (pending <= 0)
		return;
	if (pending > ring_count)
		pending = ring_count;
	FILE *f = fopen(path, "a");
	if (!f)
		return;
	if (ftell(f) > 4 * 1024 * 1024) {
		fclose(f);
		char old[256];
		snprintf(old, sizeof old, "%s.1", path);
		rename(path, old);
		f = fopen(path, "a");
		if (!f)
			return;
	}
	sbuf o;
	sb_init(&o);
	for (long long k = pending; k > 0; k--) {
		int idx = (int)((ring_head - k + NG_EVT_RING_CAP * 2L) % NG_EVT_RING_CAP);
		o.len = 0;
		mon_evt tmp = ring[idx];
		tmp.pay_len = 0; /* no payload hex in the log */
		evt_json(&o, &tmp);
		fwrite(o.b, 1, o.len, f);
		fputc('\n', f);
	}
	sb_free(&o);
	fclose(f);
	flushed_seq = evt_seq;
}

void mon_stats_json(sbuf *o)
{
	sb_puts(o, "{\"uids\":[");
	int first = 1, guard = 0;
	struct ng_stats st;
	uint32_t key, nk;
	int have = bp_next("stats", NULL, &nk) == 0;
	while (have && guard++ < 65536) {
		key = nk;
		if (bp_get("stats", &key, &st) == 0) {
			char name[160];
			pol_name_of_uid(key, name, sizeof name);
			sb_printf(o, "%s{\"uid\":%u,\"pkg\":\"", first ? "" : ",", key);
			sb_putsz(o, name);
			sb_printf(o, "\",\"allowed\":%llu,\"denied\":%llu}",
			          (unsigned long long)st.allowed,
			          (unsigned long long)st.denied);
			first = 0;
		}
		have = bp_next("stats", &key, &nk) == 0;
	}
	sb_puts(o, "]}");
}

void mon_totals(unsigned long long *allowed, unsigned long long *denied)
{
	struct ng_stats st;
	uint32_t key, nk;
	int guard = 0, have = bp_next("stats", NULL, &nk) == 0;
	*allowed = *denied = 0;
	while (have && guard++ < 65536) {
		key = nk;
		if (bp_get("stats", &key, &st) == 0) {
			*allowed += st.allowed;
			*denied += st.denied;
		}
		have = bp_next("stats", &key, &nk) == 0;
	}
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
	if (!p) {
		*pid_out = 0;
		return;
	}
	p->id = p_next++;
	p->created_ms = now_ms();
	p->uid = uid;
	snprintf(p->host, sizeof p->host, "%s", host);
	snprintf(p->qtype, sizeof p->qtype, "%s", qtype);
	pol_name_of_uid(uid, p->pkg, sizeof p->pkg);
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

const prompt *prompt_find(uint32_t id)
{
	for (prompt *p = p_list; p; p = p->next)
		if (p->id == id)
			return p;
	return NULL;
}

void prompt_answer(uint32_t id, int allow, uint32_t rule_id)
{
	for (prompt *p = p_list; p; p = p->next)
		if (p->id == id) {
			if (p->decided)
				return;
			p->decided = allow ? 1 : 2;
			dns_prompt_decided(id, allow, rule_id);
			return;
		}
}

/* a rule was made for this name elsewhere (notification, app page) */
void prompt_settle(uint32_t uid, const char *host, int allow, uint32_t rule_id)
{
	for (prompt *p = p_list; p; p = p->next)
		if (p->uid == uid && !p->decided && !strcmp(p->host, host))
			prompt_answer(p->id, allow, rule_id);
}

void prompts_expire(int timeout_ms, int allow_on_timeout)
{
	long long now = now_ms();
	prompt **pp = &p_list;
	while (*pp) {
		prompt *p = *pp;
		if (!p->decided && now - p->created_ms > timeout_ms) {
			p->decided = allow_on_timeout ? 1 : 2;
			dns_prompt_decided(p->id, p->decided == 1, 0);
		}
		if (p->decided && now - p->created_ms > timeout_ms + 15000) {
			*pp = p->next;
			free(p);
		} else {
			pp = &p->next;
		}
	}
}

/* The uid went to another app. The feed keeps what happened under the old
 * name; the new app's page does not show it. */
void mon_forget(uint32_t app_id)
{
	int w = 0;
	for (int i = 0; i < NG_EVT_RING_CAP; i++)
		if (ng_same_app(ring[i].uid, app_id))
			ring[i].former = 1;
	for (int i = 0; i < n_iphost; i++)
		if (!ng_same_app(iphost[i].uid, app_id))
			iphost[w++] = iphost[i];
	n_iphost = w;
	for (prompt *p = p_list; p; p = p->next)
		if (ng_same_app(p->uid, app_id))
			prompt_answer(p->id, 0, 0);
}

void mon_prompts_json(sbuf *o)
{
	long long now = now_ms();
	sb_puts(o, "{\"goto\":");
	comp_goto_json(o);
	sb_puts(o, ",\"prompts\":[");
	int first = 1;
	for (prompt *p = p_list; p; p = p->next) {
		if (p->decided)
			continue;
		sb_printf(o, "%s{\"id\":%u,\"uid\":%u,\"pkg\":\"", first ? "" : ",",
		          p->id, p->uid);
		sb_putsz(o, p->pkg);
		sb_puts(o, "\",\"host\":\"");
		sb_putsz(o, p->host);
		sb_printf(o, "\",\"qtype\":\"%s\",\"age_ms\":%lld}", p->qtype,
		          now - p->created_ms);
		first = 0;
	}
	sb_puts(o, "]}");
}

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
	if (m->reason == NG_EV_DENY ||
	    (m->reason == NG_EV_DNSQ && m->sub == NG_DNS_REFUSE))
		a->denied++;
	else if (m->reason == NG_EV_ALLOW || m->reason == NG_EV_MONITOR)
		a->allowed++;
	if (m->ts_ms > a->last_ms)
		a->last_ms = m->ts_ms;
	const char *nm = m->host[0] ? m->host : m->ipstr;
	if (!nm[0])
		return;
	char key[160];
	snprintf(key, sizeof key, "%s/%u", nm, m->dport);
	int w = 0;
	for (int i = 0; i < 6; i++) {
		if (!a->top[i].cnt) {
			snprintf(a->top[i].name, sizeof a->top[i].name, "%s", key);
			a->top[i].cnt = 1;
			return;
		}
		if (!strcmp(a->top[i].name, key)) {
			a->top[i].cnt++;
			return;
		}
		if (a->top[i].cnt < a->top[w].cnt)
			w = i;
	}
	snprintf(a->top[w].name, sizeof a->top[w].name, "%s", key);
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
			snprintf(a->pkg, sizeof a->pkg, "%s", m->pkg);
			snprintf(a->comm, sizeof a->comm, "%s", m->comm);
		}
		if (!a->comm[0] && m->comm[0])
			snprintf(a->comm, sizeof a->comm, "%s", m->comm);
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

void mon_clear(void)
{
	memset(ring, 0, sizeof ring);
	memset(aggs, 0, sizeof aggs);
	memset(iphost, 0, sizeof iphost);
	ring_head = ring_count = 0;
	evt_seq = flushed_seq = 0;
	n_iphost = 0;
	prompt *pp2 = p_list;
	while (pp2) {
		prompt *nx = pp2->next;
		free(pp2);
		pp2 = nx;
	}
	p_list = NULL;
	if (truncate(NG_MONITOR_LOG, 0) < 0 && errno != ENOENT)
		ng_log("mon: truncate log: %s", strerror(errno));
}
