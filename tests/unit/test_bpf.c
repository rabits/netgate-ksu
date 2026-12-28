/* test_bpf.c — runs the BPF-side policy and the sock_addr hooks
 * (bpf/netgate.bpf.c, which includes netgate_common.h) on the host: the
 * helper pointers are pointed at an in-memory map emulation, so
 * ng_policy(), rule counters, event throttling and the hooks' DNS
 * redirect/reverse translation are checked exactly as compiled into the
 * BPF object. */
#define NG_HOST_TEST
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "netgate.bpf.c"

static int fails, checks;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { fails++; \
	printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); \
	printf("\n"); } } while (0)

typedef struct { struct bpf_map_def *def; u8 *k, *v; u32 n; } hmap;
static hmap hm[24];
static int nhm;
static u64 fake_now = 1000000000000ULL;

static hmap *hm_of(void *def)
{
	for (int i = 0; i < nhm; i++)
		if (hm[i].def == def)
			return &hm[i];
	hm[nhm].def = def;
	return &hm[nhm++];
}

/* first `bits` bits equal, most significant bit of each byte first */
static int bits_eq(const u8 *a, const u8 *b, u32 bits)
{
	u32 full = bits / 8, rem = bits % 8;
	if (memcmp(a, b, full))
		return 0;
	u8 m = (u8)(0xff << (8 - rem));
	return !rem || (a[full] & m) == (b[full] & m);
}

static void *h_exact(hmap *m, const void *key)
{
	struct bpf_map_def *d = m->def;
	for (u32 i = 0; i < m->n; i++)
		if (!memcmp(m->k + i * d->key_size, key, d->key_size))
			return m->v + i * d->value_size;
	return NULL;
}

static void *h_lookup(void *map, const void *key)
{
	hmap *m = hm_of(map);
	struct bpf_map_def *d = m->def;
	if (d->type == BPF_MAP_TYPE_LPM_TRIE) {   /* longest stored prefix */
		u32 want = *(const u32 *)key, best_len = 0;
		void *best = NULL;
		for (u32 i = 0; i < m->n; i++) {
			const u8 *k = m->k + i * d->key_size;
			u32 len = *(const u32 *)k;
			if (len <= want && bits_eq(k + 4, (const u8 *)key + 4, len) &&
			    (!best || len >= best_len)) {
				best = m->v + i * d->value_size;
				best_len = len;
			}
		}
		return best;
	}
	for (u32 i = 0; i < m->n; i++)
		if (!memcmp(m->k + i * d->key_size, key, d->key_size))
			return m->v + i * d->value_size;
	return NULL;
}

static long h_update(void *map, const void *key, const void *val, u64 fl)
{
	hmap *m = hm_of(map);
	struct bpf_map_def *d = m->def;
	void *p = h_exact(m, key);   /* update replaces the same key only */
	if (p) {
		if (fl == BPF_NOEXIST)
			return -17;
		memcpy(p, val, d->value_size);
		return 0;
	}
	m->k = realloc(m->k, (m->n + 1) * d->key_size);
	m->v = realloc(m->v, (m->n + 1) * d->value_size);
	memcpy(m->k + m->n * d->key_size, key, d->key_size);
	memcpy(m->v + m->n * d->value_size, val, d->value_size);
	m->n++;
	return 0;
}

static long h_delete(void *map, const void *key)
{
	hmap *m = hm_of(map);
	struct bpf_map_def *d = m->def;
	for (u32 i = 0; i < m->n; i++)
		if (!memcmp(m->k + i * d->key_size, key, d->key_size)) {
			m->n--;
			memmove(m->k + i * d->key_size, m->k + (i + 1) * d->key_size,
			        (m->n - i) * d->key_size);
			memmove(m->v + i * d->value_size, m->v + (i + 1) * d->value_size,
			        (m->n - i) * d->value_size);
			return 0;
		}
	return -2;
}

static u64 fake_cookie = 1;
static u32 fake_uid = 10265;
static u64 h_cookie(void *ctx) { return fake_cookie; }
static u64 h_uid(void) { return ((u64)fake_uid << 32) | fake_uid; }
static u64 h_ktime(void) { return fake_now; }
static u64 h_pid(void) { return 4242ULL << 32; }
static long h_comm(void *b, u32 l) { strncpy(b, "tester", l); return 0; }
/* one emulated CPU at a time: the per-CPU eq_wpos is a single value here */
static u32 fake_cpu;
static u32 h_cpu(void) { return fake_cpu; }

static void reset(void)
{
	for (int i = 0; i < nhm; i++) {
		free(hm[i].k);
		free(hm[i].v);
	}
	nhm = 0;
	memset(hm, 0, sizeof hm);
}

static u32 ip4(const char *s)
{
	u32 a;
	inet_pton(AF_INET, s, &a);
	return a;
}

/* a bpf_sock_addr as the kernel fills it: raw address words, raw port */
static struct ng_addr_ctx ctx4(const char *ip, u16 port)
{
	struct ng_addr_ctx c = { .user_family = AF_INET, .family = AF_INET,
	                         .type = SOCK_DGRAM, .protocol = 17 };
	c.user_ip4 = ip4(ip);
	c.user_port = htons(port);
	return c;
}

static struct ng_addr_ctx ctx6(const char *ip, u16 port)
{
	struct ng_addr_ctx c = { .user_family = AF_INET6, .family = AF_INET6,
	                         .type = SOCK_DGRAM, .protocol = 17 };
	inet_pton(AF_INET6, ip, c.user_ip6);
	c.user_port = htons(port);
	return c;
}

static int v6eq(const u32 *w, const char *ip)
{
	u32 want[4];
	inet_pton(AF_INET6, ip, want);
	return !memcmp(w, want, 16);
}

static void put4(u32 uid, const char *ip, u8 act, u8 proto, u16 port, u32 rule, u64 exp)
{
	struct ng_key4 k = { .uid = uid, .daddr = ip4(ip) };
	struct ng_verdict v = { .action = act, .proto = proto, .dport = port,
	                        .rule_id = rule, .expires_ns = exp };
	h_update(&pol4, &k, &v, 0);
}

static void put_ua(u32 uid, u8 act, u32 rule)
{
	struct ng_uid_act a = { .action = act, .rule_id = rule };
	h_update(&uid_action, &uid, &a, 0);
}

static int pol4q(u32 uid, const char *ip, u32 proto, u32 port, struct ng_flags *f,
                 u32 *rule)
{
	u32 a = ip4(ip);
	return ng_policy(uid, 4, &a, proto, port, fake_now, f, rule);
}

int main(void)
{
	map_lookup_ptr = h_lookup;
	map_update = h_update;
	map_delete = h_delete;
	sock_cookie = h_cookie;
	cur_uid_gid = h_uid;
	ktime_ns = h_ktime;
	cur_pid_tgid = h_pid;
	cur_comm = h_comm;
	cur_cpu = h_cpu;

	struct ng_flags f = { .mode = NG_MODE_ENFORCE };
	u32 rule;

	printf("[ng_policy]\n");
	put_ua(10001, NG_ACT_KILL, 0);
	put4(10001, "1.1.1.1", NG_ACT_ALLOW, 0, 0, 5, 0);
	CHECK(pol4q(10001, "1.1.1.1", 6, 443, &f, &rule) == 0, "kill beats an allow row");

	put_ua(10002, NG_ACT_DENY, 0);
	put4(10002, "2.2.2.2", NG_ACT_ALLOW, 0, 0, 9, 0);
	CHECK(pol4q(10002, "2.2.2.2", 6, 443, &f, &rule) == 1 && rule == 9,
	      "uid row beats app mode deny");
	CHECK(pol4q(10002, "2.2.2.3", 6, 443, &f, &rule) == 0, "app mode deny elsewhere");

	put4(10003, "3.3.3.3", NG_ACT_DENY, 0, 0, 11, 0);
	put4(NG_UID_ANY, "3.3.3.3", NG_ACT_ALLOW, 0, 0, 12, 0);
	CHECK(pol4q(10003, "3.3.3.3", 6, 80, &f, &rule) == 0 && rule == 11,
	      "uid deny row beats wildcard allow");
	CHECK(pol4q(10009, "3.3.3.3", 6, 80, &f, &rule) == 1 && rule == 12,
	      "wildcard row for others");

	put4(NG_UID_ANY, "9.9.9.9", NG_ACT_ALLOW, 0, 53, 0, 0);
	CHECK(pol4q(10010, "9.9.9.9", 17, 53, &f, &rule) == 1, "upstream row: port 53");
	CHECK(pol4q(10010, "9.9.9.9", 6, 443, &f, &rule) == 0, "upstream row: not 443 (DoH)");

	put4(10011, "4.4.4.4", NG_ACT_ALLOW, 0, 0, 13, fake_now - 1);
	CHECK(pol4q(10011, "4.4.4.4", 6, 443, &f, &rule) == 0, "expired row ignored");
	put4(10011, "4.4.4.5", NG_ACT_ALLOW, 0, 0, 14, fake_now + 5000000000ULL);
	CHECK(pol4q(10011, "4.4.4.5", 6, 443, &f, &rule) == 1, "live row with u64 expiry");
	put4(10011, "4.4.4.6", NG_ACT_ALLOW, 6, 0, 15, 0);
	CHECK(pol4q(10011, "4.4.4.6", 17, 443, &f, &rule) == 0, "proto mismatch");
	CHECK(pol4q(10011, "4.4.4.6", 6, 443, &f, &rule) == 1, "proto match");

	CHECK(pol4q(10012, "5.5.5.5", 6, 443, &f, &rule) == 0, "default deny for apps");
	f.default_allow = 1;
	CHECK(pol4q(10012, "5.5.5.5", 6, 443, &f, &rule) == 1, "default allow for apps");
	CHECK(pol4q(1000, "5.5.5.5", 6, 443, &f, &rule) == -1,
	      "default allow does not cover system uids");
	f.sys_allow = 1;
	CHECK(pol4q(1000, "5.5.5.5", 6, 443, &f, &rule) == 1, "system mode allow");
	f.default_allow = f.sys_allow = 0;
	put_ua(10013, NG_ACT_ALLOW, 0);
	CHECK(pol4q(10013, "6.6.6.6", 6, 443, &f, &rule) == 1, "app mode allow");

	{
		struct ng_key6 k = { .uid = 10014 };
		inet_pton(AF_INET6, "2001:db8::5", k.daddr);
		struct ng_verdict v = { .action = NG_ACT_ALLOW, .rule_id = 21 };
		h_update(&pol6, &k, &v, 0);
		CHECK(ng_policy(10014, 6, k.daddr, 6, 443, fake_now, &f, &rule) == 1 &&
		      rule == 21, "v6 row");
		k.daddr[15] ^= 1;
		CHECK(ng_policy(10014, 6, k.daddr, 6, 443, fake_now, &f, &rule) == 0,
		      "other v6 address");
	}

	printf("[subnets]\n");
	{
		f.default_allow = f.sys_allow = 0;
#define CIDR4(U, NET, PL, ACT, PROTO, PORT, RULE) do { \
		struct ng_lpm4 c = { .prefixlen = 32 + (PL), .uid = (U) }; \
		u32 n_ = ip4(NET); memcpy(c.daddr, &n_, 4); \
		struct ng_verdict v_ = { .action = (ACT), .proto = (PROTO), .dport = (PORT), \
		                         .rule_id = (RULE) }; \
		h_update(&cidr4, &c, &v_, 0); } while (0)
		CIDR4(10020, "10.20.0.0", 16, NG_ACT_ALLOW, 0, 0, 31);
		CHECK(pol4q(10020, "10.20.7.9", 6, 443, &f, &rule) == 1 && rule == 31,
		      "address inside the app's subnet allowed");
		CHECK(pol4q(10020, "10.21.0.1", 6, 443, &f, &rule) == 0, "outside the subnet: default");
		CHECK(pol4q(10021, "10.20.7.9", 6, 443, &f, &rule) == 0, "other uid not covered");
		CIDR4(10020, "10.20.7.0", 24, NG_ACT_DENY, 0, 0, 32);
		CHECK(pol4q(10020, "10.20.7.9", 6, 443, &f, &rule) == 0 && rule == 32,
		      "longer prefix wins (/24 deny inside /16 allow)");
		CHECK(pol4q(10020, "10.20.8.1", 6, 443, &f, &rule) == 1 && rule == 31,
		      "rest of the /16 still allowed");
		put4(10020, "10.20.7.7", NG_ACT_ALLOW, 0, 0, 33, 0);
		CHECK(pol4q(10020, "10.20.7.7", 6, 443, &f, &rule) == 1 && rule == 33,
		      "exact row beats the subnet");
		CIDR4(NG_UID_ANY, "10.20.0.0", 16, NG_ACT_DENY, 0, 0, 34);
		CHECK(pol4q(10020, "10.20.8.1", 6, 443, &f, &rule) == 1 && rule == 31,
		      "app subnet beats a wildcard subnet");
		CHECK(pol4q(10022, "10.20.8.1", 6, 443, &f, &rule) == 0 && rule == 34,
		      "wildcard subnet for other apps");
		put4(NG_UID_ANY, "10.30.0.5", NG_ACT_ALLOW, 0, 0, 35, 0);
		CIDR4(10023, "10.30.0.0", 24, NG_ACT_DENY, 0, 0, 36);
		CHECK(pol4q(10023, "10.30.0.5", 6, 443, &f, &rule) == 0 && rule == 36,
		      "app subnet beats a wildcard exact row");
		CIDR4(10024, "192.0.2.0", 24, NG_ACT_ALLOW, 6, 8443, 37);
		CHECK(pol4q(10024, "192.0.2.9", 6, 8443, &f, &rule) == 1, "subnet with port: match");
		CHECK(pol4q(10024, "192.0.2.9", 6, 443, &f, &rule) == 0, "subnet with port: other port");
		CHECK(pol4q(10024, "192.0.2.9", 17, 8443, &f, &rule) == 0, "subnet with proto: other proto");
		CIDR4(10025, "0.0.0.0", 0, NG_ACT_ALLOW, 0, 0, 38);
		CHECK(pol4q(10025, "203.0.113.1", 6, 443, &f, &rule) == 1 && rule == 38, "/0 covers all");
		put_ua(10026, NG_ACT_KILL, 0);
		CIDR4(10026, "0.0.0.0", 0, NG_ACT_ALLOW, 0, 0, 39);
		CHECK(pol4q(10026, "203.0.113.1", 6, 443, &f, &rule) == 0, "kill beats a subnet allow");

		struct ng_lpm6 c6 = { .prefixlen = 32 + 48, .uid = 10027 };
		inet_pton(AF_INET6, "2001:db8:aa::", c6.daddr);
		struct ng_verdict v6 = { .action = NG_ACT_ALLOW, .rule_id = 40 };
		h_update(&cidr6, &c6, &v6, 0);
		u8 a6[16];
		inet_pton(AF_INET6, "2001:db8:aa:5::1", a6);
		CHECK(ng_policy(10027, 6, a6, 6, 443, fake_now, &f, &rule) == 1 && rule == 40,
		      "v6 /48 covers an address inside");
		inet_pton(AF_INET6, "2001:db8:ab::1", a6);
		CHECK(ng_policy(10027, 6, a6, 6, 443, fake_now, &f, &rule) == 0, "v6 outside the /48");
	}

	printf("[counters + events]\n");
	bump_rule(7);
	bump_rule(7);
	bump_rule(0);
	u32 r7 = 7;
	u64 *hits = h_lookup(&rhits, &r7);
	CHECK(hits && *hits == 2, "rhits counts per rule");
	bump_stats(10001, 0);
	bump_stats(10001, 1);
	struct ng_stats *st = h_lookup(&stats, &(u32){ 10001 });
	CHECK(st && st->allowed == 1 && st->denied == 1, "stats per uid");

	u32 a = ip4("7.7.7.7");
	maybe_emit(10020, 4, &a, 6, 443, NG_EV_ALLOW, 3, fake_now, 1);
	maybe_emit(10020, 4, &a, 6, 443, NG_EV_ALLOW, 3, fake_now + 1000000, 1);
	u64 *wpos = h_lookup(&eq_wpos, &(u32){ 0 });
	CHECK(!wpos, "eq_wpos must exist (ARRAY) before emitting");
	{
		u32 zk = 0;
		u64 zero = 0;
		h_update(&eq_wpos, &zk, &zero, 0);
	}
	fake_now += 10ULL * 1000000000ULL;
	maybe_emit(10020, 4, &a, 6, 443, NG_EV_ALLOW, 3, fake_now, 1);
	maybe_emit(10020, 4, &a, 6, 443, NG_EV_ALLOW, 3, fake_now + 1000000, 1);
	wpos = h_lookup(&eq_wpos, &(u32){ 0 });
	CHECK(wpos && *wpos == 1, "allow events throttled to one per 2 s (%llu)",
	      wpos ? (unsigned long long)*wpos : 0ULL);
	struct ng_event *ev = h_lookup(&eq, &(u32){ 0 });
	CHECK(ev && ev->uid == 10020 && ev->pid == 4242 && ev->rule_id == 3 &&
	      !strcmp(ev->comm, "tester"), "event content");
	maybe_emit(10020, 4, &a, 6, 443, NG_EV_DENY, 0, fake_now + 300000000ULL, 1);
	CHECK(*wpos == 2, "deny after 300 ms emitted");
	u8 v6a[16] = { 0x20, 0x01, 0x0d, 0xb8 }, v6b[16] = { 0x20, 0x01, 0x0d, 0xb8 };
	v6b[15] = 9;
	maybe_emit(10020, 6, v6a, 6, 443, NG_EV_DENY, 0, fake_now + 400000000ULL, 1);
	maybe_emit(10020, 6, v6b, 6, 443, NG_EV_DENY, 0, fake_now + 400000001ULL, 1);
	CHECK(*wpos == 4, "v6 hosts in one /32 are distinct flows");

	printf("[event rings per CPU]\n");
	ev = h_lookup(&eq, &(u32){ 3 });
	CHECK(ev && ev->seq == 3, "an event carries its ring position (%u)", ev ? ev->seq : 0);
	fake_cpu = 5;
	u32 a2 = ip4("7.7.7.8");
	maybe_emit(10021, 4, &a2, 6, 443, NG_EV_DENY, 0, fake_now + 500000000ULL, 1);
	u32 s5 = 5 * NG_EQ_PER_CPU + 4;
	ev = h_lookup(&eq, &s5);
	CHECK(ev && ev->uid == 10021 && ev->seq == 4 && *wpos == 5,
	      "CPU 5 writes its own ring (slot %u)", s5);
	*wpos = NG_EQ_PER_CPU + 2; /* the ring wrapped: position 258 -> slot 2 */
	u32 a3 = ip4("7.7.7.9");
	maybe_emit(10022, 4, &a3, 6, 443, NG_EV_DENY, 0, fake_now + 600000000ULL, 1);
	u32 s5w = 5 * NG_EQ_PER_CPU + 2;
	ev = h_lookup(&eq, &s5w);
	CHECK(ev && ev->uid == 10022 && ev->seq == NG_EQ_PER_CPU + 2,
	      "a wrapped ring reuses its slots, seq tells the laps apart");
	fake_cpu = NG_EQ_CPUS;
	u64 before = *wpos;
	u32 a4 = ip4("7.7.7.10");
	maybe_emit(10023, 4, &a4, 6, 443, NG_EV_DENY, 0, fake_now + 700000000ULL, 1);
	CHECK(*wpos == before, "CPUs past NG_EQ_CPUS record nothing");
	fake_cpu = 0;

	printf("[dns reverse translation]\n");
	reset();
	{
		u32 z = 0;
		struct ng_flags ef = { .mode = NG_MODE_ENFORCE, .acct = 1 };
		h_update(&flags, &z, &ef, 0);
	}
	fake_uid = 10265;
	fake_cookie = 101;
	struct ng_addr_ctx c = ctx4("192.168.21.1", 53), rc;
	CHECK(ng_connect4(&c) == 1 && c.user_ip4 == ip4("127.0.0.1") && c.user_port == htons(53),
	      "resolver socket moved to the gate");
	rc = ctx4("127.0.0.1", 53);
	CHECK(ng_recvmsg4(&rc) == 1 && rc.user_ip4 == ip4("192.168.21.1") && rc.user_port == htons(53),
	      "gate reply carries the asked server as its source");
	rc = ctx4("127.0.0.1", 5353);
	ng_recvmsg4(&rc);
	CHECK(rc.user_ip4 == ip4("127.0.0.1") && rc.user_port == htons(5353),
	      "loopback source on another port untouched");
	rc = ctx4("192.168.21.7", 53);
	ng_recvmsg4(&rc);
	CHECK(rc.user_ip4 == ip4("192.168.21.7"), "real remote source untouched");
	c = ctx4("9.9.9.9", 53);
	CHECK(ng_sendmsg4(&c) == 1 && c.user_ip4 == ip4("127.0.0.1"), "sendto() moved too");
	rc = ctx4("127.0.0.1", 53);
	ng_recvmsg4(&rc);
	CHECK(rc.user_ip4 == ip4("9.9.9.9"), "unconnected socket: the latest server asked");
	c = ctx4("127.0.0.1", 53);
	ng_sendmsg4(&c);
	rc = ctx4("127.0.0.1", 53);
	ng_recvmsg4(&rc);
	CHECK(rc.user_ip4 == ip4("127.0.0.1"), "a query straight to the gate is answered as the gate");
	fake_cookie = 102;
	rc = ctx4("127.0.0.1", 53);
	ng_recvmsg4(&rc);
	CHECK(rc.user_ip4 == ip4("127.0.0.1"), "socket the hooks never moved: untouched");
	fake_cookie = 103;
	{
		u32 one = 1;
		h_update(&exempt, &fake_cookie, &one, 0);
	}
	c = ctx4("8.8.8.8", 53);
	CHECK(ng_connect4(&c) == 1 && c.user_ip4 == ip4("8.8.8.8"), "gate upstream socket not moved");
	CHECK(!h_lookup(&dnsnat, &fake_cookie), "gate upstream socket not recorded");

	fake_cookie = 104;
	struct ng_addr_ctx c6 = ctx6("2001:db8::53", 53), r6;
	CHECK(ng_connect6(&c6) == 1 && v6eq(c6.user_ip6, "::1"), "v6 resolver socket moved to the gate");
	r6 = ctx6("::1", 53);
	CHECK(ng_recvmsg6(&r6) == 1 && v6eq(r6.user_ip6, "2001:db8::53") && r6.user_port == htons(53),
	      "v6 reply source restored");
	fake_cookie = 105;
	c6 = ctx6("::ffff:192.168.21.1", 53);
	ng_sendmsg6(&c6);
	r6 = ctx6("::1", 53);
	ng_recvmsg6(&r6);
	CHECK(v6eq(r6.user_ip6, "::ffff:192.168.21.1"), "v4-mapped server restored on a v6 socket");
	fake_cookie = 106;
	c = ctx4("192.168.21.1", 53);
	ng_connect4(&c);
	r6 = ctx6("::1", 53);
	ng_recvmsg6(&r6);
	CHECK(v6eq(r6.user_ip6, "::1"), "a v4 entry never rewrites a v6 source");

	printf("[route probes]\n");
	fake_uid = 0;
	fake_cookie = 200;
	c = ctx4("8.8.8.8", 0);
	CHECK(ng_connect4(&c) == 1, "resolver IPv4 probe (UDP connect to port 0) allowed for uid 0");
	c6 = ctx6("2000::", 0);
	CHECK(ng_connect6(&c6) == 1, "resolver IPv6 probe allowed");
	c = ctx4("8.8.8.8", 0);
	c.protocol = 6;
	c.type = SOCK_STREAM;
	CHECK(ng_connect4(&c) == 0, "TCP to port 0 still goes through the policy");
	c = ctx4("8.8.8.8", 443);
	CHECK(ng_connect4(&c) == 0, "uid 0 to 8.8.8.8:443 still denied without a rule");

	printf("[flow accounting]\n");
	{
		struct ng_flow_key k;
		struct ng_flow *fl;
		u32 a = ip4("8.8.8.8");
		memset(&k, 0, sizeof k);
		k.cookie = 200;
		memcpy(k.raddr, &a, 4);
		k.rport = 443;
		k.proto = 17;
		k.fam = 4;
		fl = h_lookup(&flows, &k);
		CHECK(fl && fl->refused == 1 && fl->verdict == NG_FV_DENY && fl->uid == 0 &&
		      !fl->tx_bytes && !fl->tx_pkts, "refused connect counted on its flow");
		k.rport = 0;
		k.proto = 6;
		fl = h_lookup(&flows, &k);
		CHECK(fl && fl->refused == 1, "refused TCP attempt: own flow (proto in the key)");
		k.proto = 17;
		CHECK(!h_lookup(&flows, &k), "allowed route probe leaves no flow");

		u64 t = fake_now;
		u32 b = ip4("203.0.113.9");
		flow_acct(300, 10200, 4, &b, 6, 443, 40000, 1500, NG_FL_TX, NG_FV_ALLOW, 7, t);
		flow_acct(300, 10200, 4, &b, 6, 443, 40000, 100, NG_FL_TX, NG_FV_ALLOW, 7, t + 5);
		flow_acct(300, 65534, 4, &b, 6, 443, 40000, 9000, NG_FL_RX, NG_FV_NONE, 0, t + 9);
		flow_acct(300, 10200, 4, &b, 6, 443, 40000, 60, NG_FL_DROP, NG_FV_DENY, 9, t + 12);
		memset(&k, 0, sizeof k);
		k.cookie = 300;
		memcpy(k.raddr, &b, 4);
		k.rport = 443;
		k.proto = 6;
		k.fam = 4;
		fl = h_lookup(&flows, &k);
		CHECK(fl && fl->tx_bytes == 1600 && fl->tx_pkts == 2 && fl->rx_bytes == 9000 &&
		      fl->rx_pkts == 1 && fl->drops == 1 && !fl->refused, "tx / rx / drop counters");
		CHECK(fl && fl->uid == 10200 && fl->lport == 40000 && fl->first_ns == t &&
		      fl->last_ns == t + 12, "uid of the first packet, local port, times");
		CHECK(fl && fl->verdict == NG_FV_DENY && fl->rule_id == 9, "latest verdict and its rule");
		flow_acct(300, 10200, 4, &b, 6, 443, 40000, 10, NG_FL_RX, NG_FV_NONE, 0, t + 20);
		fl = h_lookup(&flows, &k);
		CHECK(fl && fl->verdict == NG_FV_DENY && fl->rule_id == 9 && fl->rx_bytes == 9010,
		      "a received packet leaves the verdict alone");
		flow_acct(300, 10200, 4, &b, 6, 8443, 40000, 10, NG_FL_TX, NG_FV_ALLOW, 7, t);
		CHECK(h_lookup(&flows, &k) && ((struct ng_flow *)h_lookup(&flows, &k))->tx_pkts == 2,
		      "another remote port is another flow");

		u8 a6[16];
		inet_pton(AF_INET6, "2001:db8::7", a6);
		flow_acct(301, 10200, 6, a6, 17, 443, 5000, 1200, NG_FL_TX, NG_FV_PASS, 0, t);
		struct ng_flow_key k6;
		memset(&k6, 0, sizeof k6);
		k6.cookie = 301;
		memcpy(k6.raddr, a6, 16);
		k6.rport = 443;
		k6.proto = 17;
		k6.fam = 6;
		fl = h_lookup(&flows, &k6);
		CHECK(fl && fl->tx_bytes == 1200 && fl->verdict == NG_FV_PASS,
		      "v6 flow keyed by the full address");
		CHECK(sizeof(struct ng_flow_key) == 32 && sizeof(struct ng_flow) == 64,
		      "uapi sizes (daemon and BPF agree)");
	}

	printf("[IPv4-mapped IPv6 (java.net sockets)]\n");
	{
		fake_uid = 10300;
		fake_cookie = 400;
		put4(10300, "198.51.100.7", NG_ACT_ALLOW, 0, 0, 21, 0);
		struct ng_addr_ctx m = ctx6("::ffff:198.51.100.7", 443);
		m.protocol = 6;
		m.type = SOCK_STREAM;
		CHECK(ng_connect6(&m) == 1, "IPv4 rule allows the same address written ::ffff:a.b.c.d");
		m = ctx6("::ffff:198.51.100.8", 443);
		m.protocol = 6;
		m.type = SOCK_STREAM;
		CHECK(ng_connect6(&m) == 0, "no IPv4 rule: still refused");
		struct ng_flow_key k;
		u32 a = ip4("198.51.100.8");
		memset(&k, 0, sizeof k);
		k.cookie = 400;
		memcpy(k.raddr, &a, 4);
		k.rport = 443;
		k.proto = 6;
		k.fam = 4;
		struct ng_flow *fl = h_lookup(&flows, &k);
		CHECK(fl && fl->refused == 1, "the refusal is counted as IPv4, like egress sees it");
		m = ctx6("::ffff:127.0.0.1", 8080);
		m.protocol = 6;
		m.type = SOCK_STREAM;
		CHECK(ng_connect6(&m) == 1, "::ffff:127.0.0.1 is loopback");
		m = ctx6("::ffff:198.51.100.7", 443);
		CHECK(ng_sendmsg6(&m) == 1, "sendto through a dual-stack UDP socket too");
		put_ua(10300, NG_ACT_KILL, 0);
		m = ctx6("::ffff:198.51.100.7", 443);
		m.protocol = 6;
		CHECK(ng_connect6(&m) == 0, "a killed app stays cut off");
		m = ctx6("::ffff:8.8.8.8", 53);
		fake_cookie = 401;
		CHECK(ng_connect6(&m) == 1 && v6eq(m.user_ip6, "::1"), "DNS through it still goes to the gate");
	}

	printf("[counting only while the map records]\n");
	{
		u32 z = 0;
		struct ng_flags ef = { .mode = NG_MODE_ENFORCE, .acct = 0 };
		h_update(&flags, &z, &ef, 0);
		fake_uid = 10301;
		fake_cookie = 500;
		struct ng_addr_ctx c0 = ctx4("203.0.113.77", 443);
		c0.protocol = 6;
		CHECK(ng_connect4(&c0) == 0, "refused as before");
		struct ng_flow_key k;
		u32 a = ip4("203.0.113.77");
		memset(&k, 0, sizeof k);
		k.cookie = 500;
		memcpy(k.raddr, &a, 4);
		k.rport = 443;
		k.proto = 6;
		k.fam = 4;
		CHECK(!h_lookup(&flows, &k), "flags.acct = 0: no flow entry for the refusal");
		CHECK(sizeof(struct ng_flags) == 20, "ng_flags carries acct (daemon and BPF agree)");
	}

	reset();
	printf("%d checks, %d failed\n", checks, fails);
	return fails ? 1 : 0;
}
